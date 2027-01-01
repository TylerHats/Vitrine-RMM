import React, { useEffect, useRef, useState, lazy, Suspense } from 'react';
import {
  Activity,
  Award,
  BarChart3,
  History,
  MessageSquare,
  Package,
  Server,
  ShieldCheck
} from 'lucide-react';
import type {
  ChatMessage,
  CustomFieldDefinition,
  Device,
  DeviceBackupJob,
  DeviceHardwareDetails,
  DeviceItflowStatus,
  DeviceNote,
  DeviceRebootSchedule,
  DeviceRelayAssignments,
  DocumentationArticle,
  HardwareHistoryItem,
  NetworkHistoryItem,
  OemWarranty,
  SessionRecording,
  SoftwareItem,
  DeviceCveStatus,
  TelemetryHistoryResponse,
  WakeOnLanResult
} from '../types/index.js';
import type { OemDriverUpdatesResponse } from '../services/api.js';
import {
  acknowledgeHardwareDrift,
  applyDeviceOemDriverUpdates,
  cancelEnableDeviceWakeOnLan,
  createDeviceNote,
  deleteDeviceNote,
  dispatchDeviceAmtPower,
  elevateRemoteAgent,
  enableDeviceWakeOnLan,
  enforceDeviceDefenderPolicy,
  fetchBackupStorageTargets,
  fetchChatMessages,
  fetchDeviceBannerAcks,
  fetchDeviceCustomFields,
  fetchDeviceDetail,
  fetchDeviceExtendedTelemetry,
  fetchDeviceHardwareDetails,
  fetchDeviceNotes,
  fetchDeviceOemDriverUpdates,
  fetchDeviceRelayAssignments,
  fetchDeviceResticSnapshotFiles,
  fetchDeviceResticSnapshots,
  fetchDeviceSoftware,
  fetchDeviceCveStatus,
  requestDeviceCveCheck,
  fetchDeviceTelemetryHistory,
  fetchDocumentation,
  fetchDeviceBackupJobs,
  fetchHardwareHistory,
  fetchNetworkHistory,
  fetchRecordings,
  fetchWarranty,
  fetchWsTicket,
  forceArchiveDevice,
  getRecordingDownloadUrl,
  offboardDevice,
  provisionDeviceAmt,
  provisionDeviceAmtMebx,
  purgeArchivedDevice,
  refreshDeviceLiveTelemetry,
  restoreDeviceResticSnapshot,
  revealDeviceAmtMebx,
  revealDeviceBitlockerKey,
  revealDeviceOsKey,
  revealDeviceSecretCustomFields,
  runDeviceBackupNow,
  runDeviceResticBackup,
  runEndpointSecurityAction,
  sampleDeviceTelemetryNow,
  saveDeviceCustomFields,
  scanDeviceOemDriverUpdates,
  sendChatMessage,
  sendDeviceBannerNotice,
  syncSingleDeviceToItflow,
  toggleDeviceMaintenance,
  triggerAgentOtaUpdate,
  triggerWarrantyLookup,
  triggerDevicePowerAction,
  uninstallDeviceSoftware,
  updateDeviceRole,
  updateDeviceSite,
  updateDeviceRebootSchedule,
  fetchTenants,
  updateManualWarranty,
  upgradeDeviceSoftware,
  wakeDeviceOnLan
} from '../services/api.js';
import { ConfirmActionModal } from '../components/ConfirmActionModal.js';
import { DeviceActionsModal } from '../components/DeviceActionsModal.js';
import { FloatingToastStack, type FloatingToastItem } from '../components/FloatingToastStack.js';
import { MfaChallengeModal } from '../components/MfaChallengeModal.js';
import { canMutateFleet } from '../utils/permissions.js';
import { DEFAULT_ENABLED_MODULES } from '../utils/modules.js';
import { usePersistedTab } from '../utils/uiPersistence.js';
import { DeviceDetailHeader } from './deviceDetail/DeviceDetailHeader.js';
import { OverviewTab } from './deviceDetail/OverviewTab.js';
const PerformanceTab = lazy(() =>
  import('./deviceDetail/PerformanceTab.js').then((m) => ({ default: m.PerformanceTab }))
);
const HardwareTab = lazy(() =>
  import('./deviceDetail/HardwareTab.js').then((m) => ({ default: m.HardwareTab }))
);
const HistoryTab = lazy(() =>
  import('./deviceDetail/HistoryTab.js').then((m) => ({ default: m.HistoryTab }))
);
const SoftwareTab = lazy(() =>
  import('./deviceDetail/SoftwareTab.js').then((m) => ({ default: m.SoftwareTab }))
);
const DeviceComplianceJitTab = lazy(() =>
  import('./deviceDetail/DeviceComplianceJitTab.js').then((m) => ({ default: m.DeviceComplianceJitTab }))
);
const AttributesTab = lazy(() =>
  import('./deviceDetail/AttributesTab.js').then((m) => ({ default: m.AttributesTab }))
);
const ChatTab = lazy(() =>
  import('./deviceDetail/ChatTab.js').then((m) => ({ default: m.ChatTab }))
);
const InteractiveNoticeModal = lazy(() =>
  import('./deviceDetail/InteractiveNoticeModal.js').then((m) => ({ default: m.InteractiveNoticeModal }))
);
const ResticRestoreModal = lazy(() =>
  import('./deviceDetail/ResticRestoreModal.js').then((m) => ({ default: m.ResticRestoreModal }))
);
import { getErrorMessage, isMfaError, liveMetricsFromDevice } from './deviceDetail/helpers.js';
import type {
  AmtPowerAction,
  BackupStorageTargetItem,
  BannerAckItem,
  ConfirmModalConfig,
  DeviceDetailTab,
  DeviceDetailViewProps,
  ElevationAction,
  ElevationCredentialSource,
  ExtendedTelemetryData,
  LifecycleState,
  LiveMetricsSnapshot,
  OemDriverUpdatesPayload,
  OffboardLapsOverride,
  ResticRestoreRequest,
  ResticSnapshotFileItem,
  ResticSnapshotItem,
  TelemetryRange,
  WarrantyDraft
} from './deviceDetail/types.js';

const DEVICE_DETAIL_TABS: readonly DeviceDetailTab[] = [
  'overview',
  'performance',
  'hardware',
  'history',
  'software',
  'compliance',
  'attributes',
  'chat'
];

const DESTRUCTIVE_AMT_ACTIONS: ReadonlySet<AmtPowerAction> = new Set([
  'hard_off',
  'hard_reset',
  'power_cycle'
]);

interface LatestWolTaskInfo {
  id?: string;
  status?: string;
  stdout?: string | null;
  stderr?: string | null;
  exit_code?: number | null;
  updated_at?: string | null;
}

type DeviceWithWolDetails = Device & {
  pending_wol_task_id?: string | null;
  latest_wol_task?: LatestWolTaskInfo | null;
};

function isTerminalWolStatus(dev?: { wol_status?: string | null; wol_configured_at?: string | null } | null): boolean {
  if (!dev) return false;
  const s = String(dev.wol_status || '').trim().toLowerCase();
  if (!s) return false;
  if (
    s === 'configured' ||
    s === 'failed' ||
    s.startsWith('failed') ||
    s === 'not configured' ||
    s === 'unavailable'
  ) {
    return true;
  }
  if (s.startsWith('enabled') && Boolean(dev.wol_configured_at)) {
    return true;
  }
  return false;
}

function formatLatestWolTaskOutput(task?: LatestWolTaskInfo | null): string | null {
  if (!task) return null;
  const parts = [task.stdout, task.stderr]
    .map((v) => String(v || '').trim())
    .filter(Boolean);
  return parts.length > 0 ? parts.join('\n') : null;
}

const AMT_POWER_LABELS: Record<AmtPowerAction, string> = {
  power_on: 'Power On',
  graceful_off: 'Graceful Shutdown',
  hard_reset: 'Hard Reset',
  power_cycle: 'Power Cycle',
  hard_off: 'Hard Power Off',
  boot_bios: 'Boot to BIOS Setup',
  boot_sol: 'Boot to Serial Console'
};

const DeviceDetailViewInner: React.FC<DeviceDetailViewProps> = ({
  device,
  onBack,
  onOpenRemote,
  onOpenBgTools,
  onOpenLaps,
  onOpenQuarantine,
  onOpenTaskLog,
  currentUser,
  settings,
  enabledModules = DEFAULT_ENABLED_MODULES,
  onRefreshFleet
}) => {
  const canMutate = canMutateFleet(currentUser);

  const [activeTab, setActiveTab] = usePersistedTab<DeviceDetailTab>(
    `device-detail:${device.id}`,
    DEVICE_DETAIL_TABS,
    'overview'
  );

  // Maintenance state (with baseline-tracked optimistic override)
  const propMaintActive = Boolean(device.maintenance_active);
  const propMaintUntil = device.maintenance_until || null;
  const [maintenanceOverride, setMaintenanceOverride] = useState<{
    active: boolean;
    until: string | null;
    propBaselineActive: boolean;
    propBaselineUntil: string | null;
  } | null>(null);
  const isMaintenanceActive =
    maintenanceOverride &&
    maintenanceOverride.propBaselineActive === propMaintActive &&
    maintenanceOverride.propBaselineUntil === propMaintUntil
      ? maintenanceOverride.active
      : propMaintActive;
  const maintenanceUntil =
    maintenanceOverride &&
    maintenanceOverride.propBaselineActive === propMaintActive &&
    maintenanceOverride.propBaselineUntil === propMaintUntil
      ? maintenanceOverride.until
      : propMaintUntil;
  const [maintenanceDuration, setMaintenanceDuration] = useState(60);

  // Device online/offline status (with baseline-tracked action override)
  const [statusOverride, setStatusOverride] = useState<{
    status: Device['status'];
    propBaseline: Device['status'];
  } | null>(null);
  const deviceStatus: Device['status'] =
    statusOverride && statusOverride.propBaseline === device.status
      ? statusOverride.status
      : device.status;

  // Software & Wake/Hardware sync state
  const [softwareItems, setSoftwareItems] = useState<SoftwareItem[]>([]);
  const [cveStatus, setCveStatus] = useState<DeviceCveStatus | null>(null);
  const [requestingCveCheck, setRequestingCveCheck] = useState(false);
  const [wakingUp, setWakingUp] = useState(false);
  const [enablingWol, setEnablingWol] = useState(false);
  const [cancellingWol, setCancellingWol] = useState(false);
  const [wolDetailOverride, setWolDetailOverride] = useState<{
    device: DeviceWithWolDetails;
    propBaselineStatus?: string | null;
    propBaselineConfiguredAt?: string | null;
  } | null>(null);
  const [wolTaskState, setWolTaskState] = useState<{
    pendingTaskId: string | null;
    output: string | null;
    propBaselineStatus?: string | null;
    propBaselineConfiguredAt?: string | null;
  } | null>(null);
  const [provisioningAmt, setProvisioningAmt] = useState(false);
  const [wolNotice, setWolNotice] = useState<string | null>(null);
  const [wolChainResult, setWolChainResult] = useState<WakeOnLanResult | null>(null);
  const [companionDeployNotice, setCompanionDeployNotice] = useState<string | null>(null);
  const [refreshingLiveTelemetry, setRefreshingLiveTelemetry] = useState(false);

  // Warranty state
  const [warranty, setWarranty] = useState<OemWarranty | null>(device.warranty || null);
  const [loadingWarranty, setLoadingWarranty] = useState(false);
  const [warrantyNotice, setWarrantyNotice] = useState<string | null>(null);
  const [editingWarranty, setEditingWarranty] = useState(false);
  const [savingWarranty, setSavingWarranty] = useState(false);
  const [warrantyDraft, setWarrantyDraft] = useState<WarrantyDraft>({
    manufacturer: '',
    serial_number: '',
    purchase_date: '',
    warranty_expiration: '',
    service_level: '',
    status: 'Unknown',
    notes: ''
  });

  // Custom Fields state
  const [customFields, setCustomFields] = useState<CustomFieldDefinition[]>([]);
  const [fieldValues, setFieldValues] = useState<Record<string, string>>({});
  const [revealedSecretFields, setRevealedSecretFields] = useState<Record<string, boolean>>({});
  const [pendingSecretFieldId, setPendingSecretFieldId] = useState<string | null>(null);
  const [showSecretFieldMfa, setShowSecretFieldMfa] = useState(false);
  const [savingFields, setSavingFields] = useState(false);
  const [fieldsSavedNotice, setFieldsSavedNotice] = useState(false);
  const [fieldsErrorNotice, setFieldsErrorNotice] = useState<string | null>(null);
  const fieldsSavedTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  // Chat state
  const [chatMessages, setChatMessages] = useState<ChatMessage[]>([]);
  const [chatInput, setChatInput] = useState('');
  const [sendingChat, setSendingChat] = useState(false);
  const [chatError, setChatError] = useState<string | null>(null);

  // Hardware & Network History state
  const [hardwareHistory, setHardwareHistory] = useState<HardwareHistoryItem[]>([]);
  const [networkHistory, setNetworkHistory] = useState<NetworkHistoryItem[]>([]);
  const [ackingHistId, setAckingHistId] = useState<string | null>(null);

  // BitLocker, OS Product Key & Elevation MFA state
  const [isBitlockerRevealed, setIsBitlockerRevealed] = useState(false);
  const [revealedBitlockerKey, setRevealedBitlockerKey] = useState<string | null>(null);
  const [revealedBitlockerVolumeKeys, setRevealedBitlockerVolumeKeys] = useState<Record<string, string>>({});
  const [showActionsModal, setShowActionsModal] = useState(false);
  const [showBitlockerMfa, setShowBitlockerMfa] = useState(false);
  const [bitlockerError, setBitlockerError] = useState<string | null>(null);
  const [showElevateMfa, setShowElevateMfa] = useState(false);
  const [revealedOsKey, setRevealedOsKey] = useState<string | null>(null);
  const [showOsKeyMfa, setShowOsKeyMfa] = useState(false);
  const [osKeyError, setOsKeyError] = useState<string | null>(null);

  // Live Telemetry & History state
  const [liveMetrics, setLiveMetrics] = useState<LiveMetricsSnapshot | null>(null);
  const liveCpu = liveMetrics ? liveMetrics.cpu : Number(device.cpu_usage ?? 0);
  const liveRam = liveMetrics ? liveMetrics.ram : Number(device.ram_used_gb ?? 0);
  const liveRamTotal = liveMetrics ? liveMetrics.ramTotal : Number(device.ram_total_gb ?? 0);
  const liveDiskFree = liveMetrics ? liveMetrics.diskFree : Number(device.disk_free_gb ?? 0);
  const liveDiskTotal = liveMetrics ? liveMetrics.diskTotal : Number(device.disk_total_gb ?? 0);
  const liveNetRxMbps = liveMetrics ? liveMetrics.netRxMbps : Number(device.net_rx_mbps ?? 0);
  const liveNetTxMbps = liveMetrics ? liveMetrics.netTxMbps : Number(device.net_tx_mbps ?? 0);
  const liveNetMbps = liveMetrics
    ? liveMetrics.netMbpsStr
    : (liveNetRxMbps + liveNetTxMbps).toFixed(2);

  const [telemetryRange, setTelemetryRange] = useState<TelemetryRange>('24h');
  const [customTelemetryWindow, setCustomTelemetryWindow] = useState<{ start: string; end: string } | null>(null);
  const telemetryRequestKey = customTelemetryWindow
    ? `${device.id}:custom:${customTelemetryWindow.start}:${customTelemetryWindow.end}`
    : `${device.id}:${telemetryRange}`;
  const [powerBusy, setPowerBusy] = useState(false);
  const [telemetryState, setTelemetryState] = useState<{
    key: string;
    data: TelemetryHistoryResponse | null;
  }>({ key: '', data: null });
  const telemetryHistory = telemetryState.data;
  const loadingTelemetry = telemetryState.key !== telemetryRequestKey;

  const [samplingTelemetry, setSamplingTelemetry] = useState(false);
  const [telemetryNotice, setTelemetryNotice] = useState<string | null>(null);

  const [hardwareState, setHardwareState] = useState<{
    loaded: boolean;
    data: DeviceHardwareDetails | null;
  }>({ loaded: false, data: null });
  const hardwareDetails = hardwareState.data;
  const loadingHardware = !hardwareState.loaded;

  // Role & Site state
  const [currentRole, setCurrentRole] = useState<string>(device.device_role || 'Workstation');
  const [isManualRole, setIsManualRole] = useState<boolean>(Boolean(device.device_role_manual));
  const [savingRole, setSavingRole] = useState(false);
  const [siteOverride, setSiteOverride] = useState<{ deviceId: string; siteId: string; siteName: string } | null>(null);
  const currentSiteId = siteOverride?.deviceId === device.id ? siteOverride.siteId : (device.site_id || '');
  const currentSiteName = siteOverride?.deviceId === device.id ? siteOverride.siteName : (device.site_name || '');
  const [availableSitesByTenant, setAvailableSitesByTenant] = useState<{ tenantId: string; sites: import('../types/index.js').Site[] }>({ tenantId: '', sites: [] });
  const availableSites = device.tenant_id && availableSitesByTenant.tenantId === device.tenant_id ? availableSitesByTenant.sites : [];
  const [savingSite, setSavingSite] = useState(false);
  const [siteRoleNotice, setSiteRoleNotice] = useState<string | null>(null);
  const [rebootScheduleOverride, setRebootScheduleOverride] = useState<{
    deviceId: string;
    schedule: DeviceRebootSchedule | null;
    nextRunAt: string | null;
    lastRunAt: string | null;
    summary: string | null;
  } | null>(null);
  const [savingRebootSchedule, setSavingRebootSchedule] = useState(false);
  const [rebootScheduleNotice, setRebootScheduleNotice] = useState<string | null>(null);
  const currentRebootSchedule =
    rebootScheduleOverride?.deviceId === device.id
      ? rebootScheduleOverride.schedule
      : (device.reboot_schedule ?? null);
  const currentRebootNextRunAt =
    rebootScheduleOverride?.deviceId === device.id
      ? rebootScheduleOverride.nextRunAt
      : (device.reboot_schedule_next_run_at ?? null);
  const currentRebootLastRunAt =
    rebootScheduleOverride?.deviceId === device.id
      ? rebootScheduleOverride.lastRunAt
      : (device.reboot_schedule_last_run_at ?? null);
  const currentRebootSummary =
    rebootScheduleOverride?.deviceId === device.id
      ? rebootScheduleOverride.summary
      : (device.reboot_schedule_summary ?? null);

  useEffect(() => {
    let cancelled = false;
    const tid = device.tenant_id;
    if (!tid) return;
    fetchTenants()
      .then((list) => {
        if (cancelled) return;
        const tenant = list.find((t) => t.id === tid);
        setAvailableSitesByTenant({ tenantId: tid, sites: Array.isArray(tenant?.sites) ? tenant.sites : [] });
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [device.tenant_id]);

  // Technician Notes, Recordings, Backups, Security & ITFlow state
  const [notes, setNotes] = useState<DeviceNote[]>([]);
  const [newNoteContent, setNewNoteContent] = useState('');
  const [recordings, setRecordings] = useState<SessionRecording[]>([]);
  const [upgradingSoftId, setUpgradingSoftId] = useState<string | null>(null);
  const [uninstallingSoftId, setUninstallingSoftId] = useState<string | null>(null);
  const [softActionMsg, setSoftActionMsg] = useState<string | null>(null);
  const [backupJobs, setBackupJobs] = useState<DeviceBackupJob[]>([]);
  const [runningBackup, setRunningBackup] = useState(false);
  const [securityActionOutput, setSecurityActionOutput] = useState<string | null>(null);
  const [runningSecAction, setRunningSecAction] = useState<string | null>(null);
  const [enforcingDefender, setEnforcingDefender] = useState(false);
  const [linkedDocs, setLinkedDocs] = useState<DocumentationArticle[]>([]);

  const [itflowOverride, setItflowOverride] = useState<DeviceItflowStatus | null>(null);
  const itflowInfo = itflowOverride ?? device.itflow ?? null;
  const [syncingItflow, setSyncingItflow] = useState(false);
  const [itflowNotice, setItflowNotice] = useState<string | null>(null);

  const [relayAssignments, setRelayAssignments] = useState<DeviceRelayAssignments | null>(null);
  const [showSendNoticeModal, setShowSendNoticeModal] = useState(false);
  const [sendingNotice, setSendingNotice] = useState(false);
  const [bannerAcks, setBannerAcks] = useState<BannerAckItem[]>([]);

  const [extendedTelemetry, setExtendedTelemetry] = useState<ExtendedTelemetryData | null>(null);

  // Restic Backup & Restore state
  const [backupTargets, setBackupTargets] = useState<BackupStorageTargetItem[]>([]);
  const [selectedBackupTargetId, setSelectedBackupTargetId] = useState('');
  const [resticIncludePaths, setResticIncludePaths] = useState('');
  const [resticSnapshots, setResticSnapshots] = useState<ResticSnapshotItem[]>([]);
  const [runningRestic, setRunningRestic] = useState(false);
  const [restoringSnapshotId, setRestoringSnapshotId] = useState<string | null>(null);
  const [resticNotice, setResticNotice] = useState<string | null>(null);
  const [browsingSnapshotId, setBrowsingSnapshotId] = useState<string | null>(null);
  const [snapshotFiles, setSnapshotFiles] = useState<ResticSnapshotFileItem[]>([]);
  const [selectedRestoreFiles, setSelectedRestoreFiles] = useState<string[]>([]);
  const [loadingSnapFiles, setLoadingSnapFiles] = useState(false);
  const [resticRestoreReq, setResticRestoreReq] = useState<ResticRestoreRequest | null>(null);

  // Intel AMT & MEBx state
  const [amtNotice, setAmtNotice] = useState<string | null>(null);
  const [amtPowerBusy, setAmtPowerBusy] = useState<string | null>(null);
  const [amtMebxLocal, setAmtMebxLocal] = useState(false);
  const hasAmtMebx = amtMebxLocal || Boolean(device.has_amt_mebx_password);
  const [amtVaultedPendingSync, setAmtVaultedPendingSync] = useState(
    Boolean(device.has_amt_mebx_password && !device.amt_provisioned)
  );
  const [revealedAmtMebx, setRevealedAmtMebx] = useState<string | null>(null);
  const [showAmtMebxMfa, setShowAmtMebxMfa] = useState(false);
  const [amtMebxMfaMode, setAmtMebxMfaMode] = useState<'reveal' | 'provision'>('reveal');
  const [amtProvisionBusy, setAmtProvisionBusy] = useState(false);

  // OEM Driver Updates state
  const [oemUpdateInfo, setOemUpdateInfo] = useState<OemDriverUpdatesPayload | null>(null);
  const [scanningOem, setScanningOem] = useState(false);
  const [applyingOem, setApplyingOem] = useState(false);
  const [oemAutoInstallTool, setOemAutoInstallTool] = useState(false);
  const [oemIncludeBios, setOemIncludeBios] = useState(false);
  const [oemActionNotice, setOemActionNotice] = useState<string | null>(null);

  // Agent Elevation state
  const [showElevateCard, setShowElevateCard] = useState(false);
  const [elevateSource, setElevateSource] = useState<ElevationCredentialSource>('laps');
  const [elevateAction, setElevateAction] = useState<ElevationAction>('elevate_temp_session');
  const [customUsername, setCustomUsername] = useState('.\\Administrator');
  const [customPassword, setCustomPassword] = useState('');
  const [elevatingAgent, setElevatingAgent] = useState(false);
  const [elevateNotice, setElevateNotice] = useState<string | null>(null);

  // Offboarding & Data Archive Vault state (updated only on device.id mount or explicit action)
  const [lifecycleState, setLifecycleState] = useState<LifecycleState>(
    device.lifecycle_state || 'active'
  );
  const [showOffboardCard, setShowOffboardCard] = useState(false);
  const [offboardReason, setOffboardReason] = useState(
    device.offboard_reason || 'Endpoint decommissioned / user offboarded'
  );
  const [offboardLapsOverride, setOffboardLapsOverride] = useState<OffboardLapsOverride>('policy_default');
  const [forceImmediateArchive, setForceImmediateArchive] = useState(false);
  const [offboardingInProgress, setOffboardingInProgress] = useState(false);
  const [offboardNotice, setOffboardNotice] = useState<string | null>(null);

  // Confirmation modal state
  const [confirmModal, setConfirmModal] = useState<ConfirmModalConfig | null>(null);
  const [confirmLoading, setConfirmLoading] = useState(false);

  // Refs synced strictly in useEffect (never read/written during render)
  const autoSampledDeviceRef = useRef<string | null>(null);
  const telemetryRangeRef = useRef<TelemetryRange>(telemetryRange);
  useEffect(() => {
    telemetryRangeRef.current = telemetryRange;
  }, [telemetryRange]);

  const onRefreshFleetRef = useRef(onRefreshFleet);
  useEffect(() => {
    onRefreshFleetRef.current = onRefreshFleet;
  }, [onRefreshFleet]);

  const liveTotalsRef = useRef({ liveRamTotal, liveDiskFree, liveDiskTotal });
  useEffect(() => {
    liveTotalsRef.current = { liveRamTotal, liveDiskFree, liveDiskTotal };
  }, [liveRamTotal, liveDiskFree, liveDiskTotal]);

  const deviceSnapshotRef = useRef(device);
  useEffect(() => {
    deviceSnapshotRef.current = device;
  }, [device]);

  // Cleanup timer for fieldsSavedNotice
  useEffect(() => {
    return () => {
      if (fieldsSavedTimerRef.current !== null) {
        clearTimeout(fieldsSavedTimerRef.current);
      }
    };
  }, []);

  // Auto-dismiss floating device tab toasts (6s non-error, 9s warning/error)
  useEffect(() => {
    const timers: ReturnType<typeof setTimeout>[] = [];
    const schedule = (val: string | null, clear: () => void) => {
      if (!val) return;
      const isErrOrWarn = /^(failed|error|⚠|wol configuration failed)/i.test(val.trim()) || /\bfail(ed)?\b/i.test(val);
      timers.push(setTimeout(clear, isErrOrWarn ? 9000 : 6000));
    };
    schedule(companionDeployNotice, () => setCompanionDeployNotice(null));
    schedule(wolNotice, () => setWolNotice(null));
    schedule(amtNotice, () => setAmtNotice(null));
    schedule(telemetryNotice, () => setTelemetryNotice(null));
    schedule(warrantyNotice, () => setWarrantyNotice(null));
    schedule(itflowNotice, () => setItflowNotice(null));
    schedule(resticNotice, () => setResticNotice(null));
    schedule(oemActionNotice, () => setOemActionNotice(null));
    schedule(fieldsErrorNotice, () => setFieldsErrorNotice(null));
    return () => {
      timers.forEach((t) => clearTimeout(t));
    };
  }, [
    companionDeployNotice,
    wolNotice,
    amtNotice,
    telemetryNotice,
    warrantyNotice,
    itflowNotice,
    resticNotice,
    oemActionNotice,
    fieldsErrorNotice
  ]);

  // Fetch core device resources on device switch with cancellation guard
  useEffect(() => {
    let cancelled = false;

    fetchDeviceRelayAssignments(device.id)
      .then((res) => {
        if (!cancelled) setRelayAssignments(res);
      })
      .catch(() => {
        if (!cancelled) setRelayAssignments(null);
      });

    fetchDeviceBannerAcks(device.id)
      .then((res) => {
        if (!cancelled) setBannerAcks(res);
      })
      .catch(() => {
        if (!cancelled) setBannerAcks([]);
      });

    fetchWarranty(device.id)
      .then((w) => {
        if (!cancelled) setWarranty(w);
      })
      .catch(() => {
        if (!cancelled) setWarranty(null);
      });

    fetchDeviceCustomFields(device.id)
      .then((fields) => {
        if (cancelled) return;
        setCustomFields(fields);
        const vals: Record<string, string> = {};
        fields.forEach((f) => {
          if (f.current_value != null) vals[f.id] = f.current_value;
        });
        setFieldValues(vals);
      })
      .catch(console.error);

    fetchChatMessages(device.id)
      .then((res) => {
        if (!cancelled) setChatMessages(res);
      })
      .catch(console.error);

    fetchHardwareHistory(device.id)
      .then((res) => {
        if (!cancelled) setHardwareHistory(res);
      })
      .catch(console.error);

    fetchNetworkHistory(device.id)
      .then((res) => {
        if (!cancelled) setNetworkHistory(res);
      })
      .catch(console.error);

    fetchDeviceSoftware(device.id)
      .then((res) => {
        if (!cancelled) setSoftwareItems(res);
      })
      .catch(console.error);

    fetchDeviceCveStatus(device.id)
      .then((res) => {
        if (!cancelled) setCveStatus(res);
      })
      .catch(() => {
        if (!cancelled) setCveStatus(null);
      });

    fetchDeviceNotes(device.id)
      .then((res) => {
        if (!cancelled) setNotes(res);
      })
      .catch(console.error);

    fetchRecordings(device.id)
      .then((res) => {
        if (!cancelled) setRecordings(res);
      })
      .catch(console.error);

    fetchDeviceBackupJobs(device.id)
      .then((res) => {
        if (!cancelled) setBackupJobs(res);
      })
      .catch(() => {
        if (!cancelled) setBackupJobs([]);
      });

    fetchDeviceExtendedTelemetry(device.id)
      .then((res) => {
        if (!cancelled) setExtendedTelemetry(res);
      })
      .catch(() => {
        if (!cancelled) setExtendedTelemetry(null);
      });

    fetchDeviceOemDriverUpdates(device.id)
      .then((res) => {
        if (cancelled) return;
        const payload = res as OemDriverUpdatesPayload | null;
        if (payload && payload.success !== false) {
          setOemUpdateInfo(payload);
        } else {
          setOemUpdateInfo(payload || null);
        }
      })
      .catch(() => {
        if (!cancelled) setOemUpdateInfo(null);
      });

    fetchDocumentation({ tenant_id: device.tenant_id })
      .then((res) => {
        if (!cancelled) setLinkedDocs(res);
      })
      .catch(() => {
        if (!cancelled) setLinkedDocs([]);
      });

    fetchDeviceHardwareDetails(device.id)
      .then((res) => {
        if (!cancelled) setHardwareState({ loaded: true, data: res });
      })
      .catch(() => {
        if (!cancelled) setHardwareState({ loaded: true, data: null });
      });

    return () => {
      cancelled = true;
    };
  }, [device.id, device.tenant_id]);

  // Fetch backup storage targets & Restic snapshots only when overview tab (which houses Restic backups) is opened
  useEffect(() => {
    if (!enabledModules.backups || activeTab !== 'overview') return;
    let cancelled = false;

    fetchBackupStorageTargets(device.tenant_id)
      .then((targets) => {
        if (cancelled) return;
        setBackupTargets(targets);
        if (targets.length > 0) {
          setSelectedBackupTargetId((prev) => prev || targets[0].id);
        }
      })
      .catch(() => {
        if (!cancelled) setBackupTargets([]);
      });

    fetchDeviceResticSnapshots(device.id)
      .then((res) => {
        if (!cancelled) setResticSnapshots(res?.snapshots || []);
      })
      .catch(() => {
        if (!cancelled) setResticSnapshots([]);
      });

    return () => {
      cancelled = true;
    };
  }, [device.id, device.tenant_id, enabledModules.backups, activeTab]);

  // Fetch telemetry history only when switching devices, changing timeframe, or dragging a zoom window
  useEffect(() => {
    let cancelled = false;
    const reqKey = customTelemetryWindow
      ? `${device.id}:custom:${customTelemetryWindow.start}:${customTelemetryWindow.end}`
      : `${device.id}:${telemetryRange}`;

    fetchDeviceTelemetryHistory(device.id, telemetryRange, customTelemetryWindow)
      .then((res) => {
        if (cancelled) return;
        setTelemetryState({ key: reqKey, data: res });
        const currentSnap = res.current;
        const devSnap = deviceSnapshotRef.current;
        if (currentSnap && currentSnap.ram_used_gb > 0) {
          setLiveMetrics((prev) =>
            prev
              ? { ...prev, ram: currentSnap.ram_used_gb }
              : {
                  cpu: Number(currentSnap.cpu_usage ?? devSnap.cpu_usage ?? 0),
                  ram: currentSnap.ram_used_gb,
                  ramTotal: Number(currentSnap.ram_total_gb ?? devSnap.ram_total_gb ?? 0),
                  diskFree: Number(currentSnap.disk_free_gb ?? devSnap.disk_free_gb ?? 0),
                  diskTotal: Number(currentSnap.disk_total_gb ?? devSnap.disk_total_gb ?? 0),
                  netRxMbps: Number(devSnap.net_rx_mbps ?? 0),
                  netTxMbps: Number(devSnap.net_tx_mbps ?? 0),
                  netMbpsStr: (Number(devSnap.net_rx_mbps ?? 0) + Number(devSnap.net_tx_mbps ?? 0)).toFixed(2)
                }
          );
        }
      })
      .catch(() => {
        if (!cancelled) {
          setTelemetryState({ key: reqKey, data: null });
        }
      });

    return () => {
      cancelled = true;
    };
  }, [device.id, telemetryRange, customTelemetryWindow]);

  // Auto-sample telemetry once per online device if initial metrics/history are missing
  useEffect(() => {
    if (deviceStatus !== 'online') return;
    if (autoSampledDeviceRef.current === device.id) return;
    const missingMetrics = Number(device.ram_used_gb ?? 0) <= 0 || Number(device.cpu_usage ?? 0) <= 0;
    const noHistoryYet = telemetryHistory !== null && telemetryHistory.sampleCount === 0;
    if (!missingMetrics && !noHistoryYet) return;

    autoSampledDeviceRef.current = device.id;
    let cancelled = false;

    void (async () => {
      await Promise.resolve();
      if (cancelled) return;
      setSamplingTelemetry(true);
      try {
        const res = await sampleDeviceTelemetryNow(device.id, false);
        if (cancelled) return;
        if (res.sampled && res.device) {
          setLiveMetrics(liveMetricsFromDevice(res.device));
          const activeRange = telemetryRangeRef.current;
          const hist = await fetchDeviceTelemetryHistory(device.id, activeRange).catch(() => null);
          if (!cancelled && hist) {
            setTelemetryState({ key: `${device.id}:${activeRange}`, data: hist });
          }
          onRefreshFleetRef.current?.();
        }
      } catch {
        // Ignore transient auto-sample failure
      } finally {
        if (!cancelled) setSamplingTelemetry(false);
      }
    })();

    return () => {
      cancelled = true;
    };
  }, [device.id, deviceStatus, device.ram_used_gb, device.cpu_usage, telemetryHistory]);

  // Poll chat messages while Chat tab is active
  useEffect(() => {
    if (activeTab !== 'chat') return;
    let cancelled = false;

    fetchChatMessages(device.id)
      .then((msgs) => {
        if (!cancelled) setChatMessages(msgs);
      })
      .catch(() => {});

    let chatInFlight = false;
    const chatPollTimer = setInterval(() => {
      if (document.hidden || chatInFlight) return;
      chatInFlight = true;
      fetchChatMessages(device.id)
        .then((msgs) => {
          if (!cancelled) setChatMessages(msgs);
        })
        .catch(() => {})
        .finally(() => {
          chatInFlight = false;
        });
    }, 5000);

    return () => {
      cancelled = true;
      clearInterval(chatPollTimer);
    };
  }, [activeTab, device.id]);

  // Live /ws/telemetry socket: persists across telemetryRange changes with exponential backoff reconnect
  useEffect(() => {
    if (deviceStatus !== 'online') return;
    let cancelled = false;
    let ws: WebSocket | null = null;
    let reconnectTimer: ReturnType<typeof setTimeout> | null = null;
    let reconnectAttempt = 0;

    const clearReconnectTimer = () => {
      if (reconnectTimer !== null) {
        clearTimeout(reconnectTimer);
        reconnectTimer = null;
      }
    };

    const connect = async () => {
      if (cancelled) return;
      clearReconnectTimer();

      let ticketQuery = '';
      try {
        const t = await fetchWsTicket();
        if (t?.ticket) ticketQuery = `&ticket=${encodeURIComponent(t.ticket)}`;
      } catch {
        // Same-origin cookie fallback
      }
      if (cancelled) return;

      const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
      const socket = new WebSocket(
        `${protocol}//${window.location.host}/ws/telemetry?deviceId=${encodeURIComponent(device.id)}${ticketQuery}`
      );
      ws = socket;

      socket.onopen = () => {
        reconnectAttempt = 0;
      };

      socket.onmessage = (event) => {
        if (cancelled) return;
        try {
          const msg = JSON.parse(event.data) as Record<string, unknown>;
          const nextCpu =
            msg.type === 'telemetry_tick'
              ? Number(msg.cpu)
              : typeof msg.cpuUsage === 'number'
                ? Number(msg.cpuUsage)
                : null;
          if (nextCpu === null || !Number.isFinite(nextCpu)) return;

          const nextRam =
            msg.type === 'telemetry_tick' ? Number(msg.ramGb || 0) : Number(msg.ramUsageGb || 0);
          const rawRamTotal = Number(msg.ramTotalGb ?? liveTotalsRef.current.liveRamTotal);
          const rawDiskFree = Number(msg.diskFreeGb ?? liveTotalsRef.current.liveDiskFree);
          const rawDiskTotal = Number(msg.diskTotalGb ?? liveTotalsRef.current.liveDiskTotal);

          const nextRamTotal =
            Number.isFinite(rawRamTotal) && rawRamTotal > 0 ? rawRamTotal : liveTotalsRef.current.liveRamTotal;
          const nextDiskFree =
            Number.isFinite(rawDiskFree) && rawDiskFree >= 0 ? rawDiskFree : liveTotalsRef.current.liveDiskFree;
          const nextDiskTotal =
            Number.isFinite(rawDiskTotal) && rawDiskTotal > 0 ? rawDiskTotal : liveTotalsRef.current.liveDiskTotal;

          const nextRx = Number(msg.netRxMbps ?? 0);
          const nextTx = Number(msg.netTxMbps ?? 0);
          const safeRx = Number.isFinite(nextRx) ? nextRx : 0;
          const safeTx = Number.isFinite(nextTx) ? nextTx : 0;
          const nextNetStr = String(
            msg.type === 'telemetry_tick'
              ? msg.netMbps ?? (safeRx + safeTx).toFixed(2)
              : msg.networkMbps ?? (safeRx + safeTx).toFixed(2)
          );

          setLiveMetrics({
            cpu: nextCpu,
            ram: Number.isFinite(nextRam) ? nextRam : 0,
            ramTotal: nextRamTotal,
            diskFree: nextDiskFree,
            diskTotal: nextDiskTotal,
            netRxMbps: safeRx,
            netTxMbps: safeTx,
            netMbpsStr: nextNetStr
          });

          const activeRange = telemetryRangeRef.current;
          if (activeRange === '1h' || activeRange === '6h') {
            setTelemetryState((prev) => {
              if (!prev.data) return prev;
              const ts = typeof msg.timestamp === 'string' && msg.timestamp ? msg.timestamp : new Date().toISOString();
              const ramPct = nextRamTotal > 0 ? Number(((nextRam / nextRamTotal) * 100).toFixed(1)) : 0;
              const diskUsedPct =
                nextDiskTotal > 0
                  ? Number((((nextDiskTotal - nextDiskFree) / nextDiskTotal) * 100).toFixed(1))
                  : 0;
              const lastPt = prev.data.points[prev.data.points.length - 1];
              if (lastPt && Math.abs(new Date(ts).getTime() - new Date(lastPt.recorded_at).getTime()) < 9000) {
                return prev;
              }
              const nextPoint = {
                recorded_at: ts,
                cpu_usage: nextCpu,
                ram_used_gb: Number.isFinite(nextRam) ? nextRam : 0,
                ram_total_gb: nextRamTotal,
                ram_used_pct: ramPct,
                disk_used_pct: diskUsedPct,
                disk_free_gb: nextDiskFree,
                disk_total_gb: nextDiskTotal,
                net_rx_mbps: safeRx,
                net_tx_mbps: safeTx,
                net_total_mbps: Number((safeRx + safeTx).toFixed(2))
              };
              const nextPoints = [...prev.data.points, nextPoint].slice(-200);
              return {
                ...prev,
                data: {
                  ...prev.data,
                  sampleCount: prev.data.sampleCount + 1,
                  points: nextPoints
                }
              };
            });
          }
        } catch {
          // Ignore malformed WS telemetry payloads
        }
      };

      socket.onclose = (closeEvent) => {
        if (cancelled) return;
        // Policy/auth rejection (1008) cannot recover via blind reconnect
        if (closeEvent.code === 1008) return;
        const delayMs = Math.min(30_000, 1000 * Math.pow(2, reconnectAttempt));
        reconnectAttempt += 1;
        clearReconnectTimer();
        reconnectTimer = setTimeout(() => {
          if (!cancelled) {
            void connect();
          }
        }, delayMs);
      };
    };

    void connect();

    return () => {
      cancelled = true;
      clearReconnectTimer();
      if (ws && (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING)) {
        ws.close();
      }
      ws = null;
    };
  }, [device.id, deviceStatus]);

  // Handlers
  const handleConfirmModalAction = async () => {
    if (!confirmModal) return;
    setConfirmLoading(true);
    try {
      await confirmModal.onConfirm();
      setConfirmModal(null);
    } finally {
      setConfirmLoading(false);
    }
  };

  const handleRoleChange = async (val: string) => {
    if (savingRole) return;
    setSavingRole(true);
    setSiteRoleNotice(null);
    try {
      const res = await updateDeviceRole(
        device.id,
        val === 'auto' ? { auto_detect: true } : { device_role: val }
      );
      if (res.success) {
        setCurrentRole(res.device_role);
        setIsManualRole(Boolean(res.device_role_manual));
        setSiteRoleNotice(`✓ Role updated to ${res.device_role}.`);
        onRefreshFleetRef.current?.();
      }
    } catch {
      setSiteRoleNotice('⚠ Failed to update device role.');
    } finally {
      setSavingRole(false);
    }
  };

  const handleSiteChange = async (nextSiteId: string) => {
    if (savingSite) return;
    setSavingSite(true);
    setSiteRoleNotice(null);
    try {
      const res = await updateDeviceSite(device.id, nextSiteId || null);
      if (res.success) {
        setSiteOverride({ deviceId: device.id, siteId: res.site_id || '', siteName: res.site_name || '' });
        setSiteRoleNotice(`✓ Site updated to ${res.site_name || 'Unassigned (Client Root)'}.`);
        onRefreshFleetRef.current?.();
      }
    } catch {
      setSiteRoleNotice('⚠ Failed to update client site assignment.');
    } finally {
      setSavingSite(false);
    }
  };

  const handleSaveRebootSchedule = async (schedule: DeviceRebootSchedule) => {
    if (savingRebootSchedule) return;
    setSavingRebootSchedule(true);
    setRebootScheduleNotice(null);
    try {
      const res = await updateDeviceRebootSchedule(device.id, schedule);
      if (res.success) {
        setRebootScheduleOverride({
          deviceId: device.id,
          schedule: res.schedule,
          nextRunAt: res.next_run_at,
          lastRunAt: res.last_run_at,
          summary: res.summary
        });
        setRebootScheduleNotice(
          res.schedule?.enabled
            ? `✓ Reboot schedule saved${res.next_run_at ? ` (next: ${new Date(res.next_run_at).toLocaleString()})` : ''}.`
            : '✓ Scheduled reboot disabled.'
        );
        onRefreshFleetRef.current?.();
      } else {
        setRebootScheduleNotice(`⚠ ${res.error || 'Failed to save reboot schedule.'}`);
      }
    } catch (err: unknown) {
      setRebootScheduleNotice(`⚠ ${getErrorMessage(err, 'Failed to save reboot schedule.')}`);
    } finally {
      setSavingRebootSchedule(false);
    }
  };

  const handleRunSecurityAction = async (
    action: 'av_quick_scan' | 'av_full_scan' | 'av_update_signatures' | 'verify_encryption' | 'enable_encryption'
  ) => {
    setRunningSecAction(action);
    setSecurityActionOutput(null);
    try {
      const res = await runEndpointSecurityAction(device.id, action);
      setSecurityActionOutput(res.output || (res.success ? 'Action completed.' : res.error || 'Failed'));
      onRefreshFleet?.();
    } catch (err: unknown) {
      setSecurityActionOutput(getErrorMessage(err, 'Endpoint security command failed'));
    } finally {
      setRunningSecAction(null);
    }
  };

  const handleEnforceDefenderPolicy = async () => {
    setEnforcingDefender(true);
    setSecurityActionOutput(null);
    try {
      const res = await enforceDeviceDefenderPolicy(device.id);
      setSecurityActionOutput(
        res.success
          ? `✓ Defender policy applied:\n${res.output || 'Configured.'}`
          : `⚠ ${res.error || 'Failed to apply Defender policy.'}`
      );
    } catch (err: unknown) {
      setSecurityActionOutput(`⚠ ${getErrorMessage(err, 'Failed to apply Defender policy.')}`);
    } finally {
      setEnforcingDefender(false);
    }
  };

  const handleRunBackupSnapshot = async () => {
    setRunningBackup(true);
    try {
      await runDeviceBackupNow(device.id);
      const updated = await fetchDeviceBackupJobs(device.id);
      setBackupJobs(updated);
    } catch (err: unknown) {
      setResticNotice(`⚠ ${getErrorMessage(err, 'Failed to run backup snapshot.')}`);
    } finally {
      setRunningBackup(false);
    }
  };

  const handleRequestBitlockerReveal = async () => {
    setBitlockerError(null);
    try {
      const res = await revealDeviceBitlockerKey(device.id);
      if (res.mfaRequired) {
        setShowBitlockerMfa(true);
        return;
      }
      if (res.success) {
        setRevealedBitlockerKey(res.bitlocker_key || null);
        setRevealedBitlockerVolumeKeys(res.volume_keys || {});
        setIsBitlockerRevealed(true);
      } else if (res.approvalRequired) {
        setBitlockerError(res.message || 'Recovery key reveal queued for Dual-Control approval.');
      } else {
        setBitlockerError(res.error || 'Unable to reveal BitLocker recovery key.');
      }
    } catch (err: unknown) {
      if (isMfaError(err)) {
        setShowBitlockerMfa(true);
      } else {
        setBitlockerError(getErrorMessage(err, 'Failed to retrieve BitLocker recovery key.'));
      }
    }
  };

  const handleBitlockerMfaSuccess = async () => {
    try {
      const res = await revealDeviceBitlockerKey(device.id);
      if (res.success) {
        setRevealedBitlockerKey(res.bitlocker_key || null);
        setRevealedBitlockerVolumeKeys(res.volume_keys || {});
        setIsBitlockerRevealed(true);
      } else if (res.approvalRequired) {
        setBitlockerError(res.message || 'Recovery key reveal queued for Dual-Control approval.');
      } else {
        setBitlockerError(res.error || 'Unable to reveal BitLocker recovery key.');
      }
    } catch (err: unknown) {
      setBitlockerError(getErrorMessage(err, 'Failed to retrieve BitLocker recovery key.'));
    }
  };

  const handleRevealOsKey = async () => {
    setOsKeyError(null);
    try {
      const res = (await revealDeviceOsKey(device.id)) as {
        success?: boolean;
        mfaRequired?: boolean;
        approvalRequired?: boolean;
        message?: string;
        osProductKey?: string;
        error?: string;
      };
      if (res.mfaRequired) {
        setShowOsKeyMfa(true);
        return;
      }
      if (res.approvalRequired) {
        setOsKeyError(`⏳ ${res.message || 'OS product key reveal submitted for Dual-Control approval.'}`);
        return;
      }
      if (res.success) {
        setRevealedOsKey(res.osProductKey || 'Not captured yet');
      } else {
        setOsKeyError(res.error || 'Unable to reveal OS product key.');
      }
    } catch (err: unknown) {
      if (isMfaError(err)) {
        setShowOsKeyMfa(true);
      } else {
        setOsKeyError(getErrorMessage(err, 'Unable to reveal OS product key.'));
      }
    }
  };

  const handleToggleRevealSecretField = async (fieldId: string) => {
    if (revealedSecretFields[fieldId]) {
      setRevealedSecretFields((prev) => ({ ...prev, [fieldId]: false }));
      setFieldValues((prev) => ({ ...prev, [fieldId]: '••••••••••••' }));
      return;
    }
    setFieldsErrorNotice(null);
    try {
      const res = await revealDeviceSecretCustomFields(device.id, fieldId);
      if (res.mfaRequired) {
        setPendingSecretFieldId(fieldId);
        setShowSecretFieldMfa(true);
        return;
      }
      if (res.success && res.fields) {
        const target = res.fields.find((item) => item.id === fieldId);
        if (target) {
          setFieldValues((prev) => ({ ...prev, [fieldId]: target.current_value || '' }));
          setRevealedSecretFields((prev) => ({ ...prev, [fieldId]: true }));
        }
      } else {
        setFieldsErrorNotice('Unable to decrypt secret custom field.');
      }
    } catch (err: unknown) {
      if (isMfaError(err)) {
        setPendingSecretFieldId(fieldId);
        setShowSecretFieldMfa(true);
      } else {
        setFieldsErrorNotice(getErrorMessage(err, 'Failed to reveal secret custom field.'));
      }
    }
  };

  const handleSaveCustomFields = async () => {
    setSavingFields(true);
    setFieldsErrorNotice(null);
    try {
      const res = await saveDeviceCustomFields(device.id, fieldValues);
      if (res.success) {
        setFieldsSavedNotice(true);
        if (fieldsSavedTimerRef.current !== null) {
          clearTimeout(fieldsSavedTimerRef.current);
        }
        fieldsSavedTimerRef.current = setTimeout(() => setFieldsSavedNotice(false), 3000);
      } else {
        setFieldsErrorNotice('Failed to save custom attributes.');
      }
    } catch (err: unknown) {
      setFieldsErrorNotice(getErrorMessage(err, 'Failed to save custom attributes.'));
    } finally {
      setSavingFields(false);
    }
  };

  const handleAddNote = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newNoteContent.trim()) return;
    try {
      const res = await createDeviceNote(device.id, { content: newNoteContent.trim() });
      if (res.success && res.note) {
        setNotes((prev) => [res.note, ...prev]);
        setNewNoteContent('');
      }
    } catch {
      // Keep input content on error so technician can retry
    }
  };

  const handleRequestDeleteNote = (note: DeviceNote) => {
    setConfirmModal({
      title: 'Delete Technician Runbook Note',
      description: `Permanently delete this runbook note from ${device.hostname}?`,
      confirmLabel: 'Delete Note',
      variant: 'danger',
      onConfirm: async () => {
        const res = await deleteDeviceNote(device.id, note.id);
        if (res.success) {
          setNotes((prev) => prev.filter((n) => n.id !== note.id));
        }
      }
    });
  };

  const handleUpgradeSoftware = async (soft: SoftwareItem) => {
    setUpgradingSoftId(soft.id);
    setSoftActionMsg(null);
    try {
      const res = await upgradeDeviceSoftware(device.id, soft.id);
      if (res.success) {
        const updated = await fetchDeviceSoftware(device.id);
        setSoftwareItems(updated);
        setSoftActionMsg(`✓ "${soft.name}" remediation dispatched.`);
      } else {
        setSoftActionMsg(`⚠ Auto-remediate failed for "${soft.name}".`);
      }
    } catch (err: unknown) {
      setSoftActionMsg(`⚠ Remediation failed: ${getErrorMessage(err, 'Unknown error')}`);
    } finally {
      setUpgradingSoftId(null);
    }
  };

  // While an OSV.dev check is queued or running, refresh status (and the list when it finishes).
  const cveBusy = Boolean(cveStatus?.queued || cveStatus?.running);
  useEffect(() => {
    if (!cveBusy) return;
    let cancelled = false;
    let cveInFlight = false;
    const timer = window.setInterval(async () => {
      if (document.hidden || cveInFlight) return;
      cveInFlight = true;
      try {
        const st = await fetchDeviceCveStatus(device.id);
        if (cancelled) return;
        setCveStatus(st);
        if (!st.queued && !st.running) {
          const sw = await fetchDeviceSoftware(device.id);
          if (!cancelled) setSoftwareItems(sw);
        }
      } catch {
        // keep polling; transient errors are expected while the server restarts
      } finally {
        cveInFlight = false;
      }
    }, 3000);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [cveBusy, device.id]);

  const handleCheckCves = async () => {
    setRequestingCveCheck(true);
    setSoftActionMsg(null);
    try {
      const res = await requestDeviceCveCheck(device.id);
      if (res.error) {
        setSoftActionMsg(`⚠ ${res.error}`);
      } else if (res.status) {
        setCveStatus(res.status);
      }
    } catch (err: unknown) {
      setSoftActionMsg(`⚠ CVE check could not start: ${getErrorMessage(err, 'Request failed')}`);
    } finally {
      setRequestingCveCheck(false);
    }
  };

  const handleRequestUninstallSoftware = (soft: SoftwareItem) => {
    setConfirmModal({
      title: `Silent Uninstall — ${soft.name}`,
      description: `Silently uninstall "${soft.name}" (${soft.version}) from ${device.hostname}? This will run without end-user prompts.`,
      confirmLabel: 'Uninstall Software',
      variant: 'danger',
      onConfirm: async () => {
        setUninstallingSoftId(soft.id);
        setSoftActionMsg(null);
        try {
          const res = await uninstallDeviceSoftware(device.id, soft.id);
          if (res.success) {
            setSoftActionMsg(
              `✓ "${soft.name}" uninstall executed (${res.dispatchedLive ? 'live' : 'completed'}).`
            );
            const updated = await fetchDeviceSoftware(device.id);
            setSoftwareItems(updated);
          } else {
            setSoftActionMsg(`⚠ Uninstall failed: ${res.error || res.output || 'Unknown error'}`);
          }
        } catch (err: unknown) {
          setSoftActionMsg(`⚠ Uninstall failed: ${getErrorMessage(err, 'Unknown error')}`);
        } finally {
          setUninstallingSoftId(null);
        }
      }
    });
  };

  const handleRunResticBackup = async () => {
    setRunningRestic(true);
    setResticNotice(null);
    try {
      const paths = resticIncludePaths
        .split(',')
        .map((p) => p.trim())
        .filter(Boolean);
      const res = await runDeviceResticBackup(device.id, {
        targetId: selectedBackupTargetId || undefined,
        includePaths: paths.length > 0 ? paths : undefined
      });
      setResticNotice(
        res.success ? `✓ Restic backup ${res.status || 'completed'}: ${res.output || ''}` : `⚠ ${res.error || 'Backup failed.'}`
      );
      const snapRes = await fetchDeviceResticSnapshots(device.id, selectedBackupTargetId || undefined).catch(() => null);
      if (snapRes?.snapshots) setResticSnapshots(snapRes.snapshots);
    } catch (err: unknown) {
      setResticNotice(`⚠ ${getErrorMessage(err, 'Backup failed.')}`);
    } finally {
      setRunningRestic(false);
    }
  };

  const handleBrowseSnapshotFiles = async (snapshotId: string) => {
    setLoadingSnapFiles(true);
    setBrowsingSnapshotId(snapshotId);
    setSelectedRestoreFiles([]);
    try {
      const fRes = await fetchDeviceResticSnapshotFiles(device.id, snapshotId, selectedBackupTargetId || undefined);
      setSnapshotFiles(fRes.files || []);
      setResticNotice(`Indexed ${fRes.files?.length || 0} path(s) in ${snapshotId}.`);
    } catch (err: unknown) {
      setResticNotice(`⚠ ${getErrorMessage(err, 'Failed to list snapshot files.')}`);
    } finally {
      setLoadingSnapFiles(false);
    }
  };

  const handleConfirmResticRestore = async (restorePath: string) => {
    if (!resticRestoreReq) return;
    const { snapshotId, includePaths } = resticRestoreReq;
    setRestoringSnapshotId(snapshotId);
    setResticNotice(null);
    try {
      const res = await restoreDeviceResticSnapshot(device.id, {
        targetId: selectedBackupTargetId || undefined,
        snapshotId,
        restorePath,
        includePaths: includePaths && includePaths.length > 0 ? includePaths : undefined
      });
      if (res.success) {
        setResticNotice(
          includePaths && includePaths.length > 0
            ? `✓ Restored ${includePaths.length} selected file(s) to ${restorePath}.`
            : `✓ Snapshot ${snapshotId} restored to ${restorePath}.`
        );
      } else {
        setResticNotice(`⚠ ${res.error || 'Restore failed.'}`);
      }
      setResticRestoreReq(null);
    } catch (err: unknown) {
      setResticNotice(`⚠ ${getErrorMessage(err, 'Restore failed.')}`);
      setResticRestoreReq(null);
    } finally {
      setRestoringSnapshotId(null);
    }
  };

  const handleProvisionMebx = async () => {
    setAmtProvisionBusy(true);
    setAmtNotice(null);
    try {
      const res = await provisionDeviceAmtMebx(device.id);
      if (res?.mfaRequired) {
        setAmtMebxMfaMode('provision');
        setShowAmtMebxMfa(true);
        return;
      }
      if (res?.success) {
        setAmtMebxLocal(Boolean(res.hasMebxPassword ?? true));
        setRevealedAmtMebx(null);
        const isVaultedOnly =
          Boolean(res.vaultedOnly) || res.status === 'vaulted_pending_mebx_sync' || !res.provisioned;
        setAmtVaultedPendingSync(isVaultedOnly);
        setAmtNotice(
          isVaultedOnly
            ? '✓ Randomized MEBx credential generated and encrypted in vault; pending out-of-band MEBx password sync.'
            : '✓ Unique randomized Intel AMT MEBx credential generated, encrypted in vault, and provisioned to AMT firmware.'
        );
      } else {
        setAmtNotice(`Error: ${res?.error || 'Failed to provision MEBx credential'}`);
      }
    } catch (err: unknown) {
      if (isMfaError(err)) {
        setAmtMebxMfaMode('provision');
        setShowAmtMebxMfa(true);
      } else {
        setAmtNotice(`Error: ${getErrorMessage(err, 'Failed to provision MEBx credential')}`);
      }
    } finally {
      setAmtProvisionBusy(false);
    }
  };

  const handleRevealAmtMebx = async () => {
    try {
      const res = (await revealDeviceAmtMebx(device.id)) as {
        success?: boolean;
        mfaRequired?: boolean;
        approvalRequired?: boolean;
        message?: string;
        mebxPassword?: string;
        error?: string;
      };
      if (res.mfaRequired) {
        setAmtMebxMfaMode('reveal');
        setShowAmtMebxMfa(true);
        return;
      }
      if (res.approvalRequired) {
        setAmtNotice(`⏳ ${res.message || 'AMT MEBx reveal submitted for Dual-Control approval.'}`);
        return;
      }
      if (res.success && res.mebxPassword) {
        setRevealedAmtMebx(res.mebxPassword);
      } else {
        setAmtNotice(`Error: ${res.error || 'Failed to decrypt MEBx password'}`);
      }
    } catch (err: unknown) {
      if (isMfaError(err)) {
        setAmtMebxMfaMode('reveal');
        setShowAmtMebxMfa(true);
      } else {
        setAmtNotice(`Error: ${getErrorMessage(err, 'Failed to reveal MEBx password')}`);
      }
    }
  };

  const dispatchAmtPower = async (action: AmtPowerAction) => {
    setAmtPowerBusy(action);
    setAmtNotice(null);
    try {
      const res = await dispatchDeviceAmtPower(device.id, action);
      setAmtNotice(res.success ? `✓ ${res.detail || `${AMT_POWER_LABELS[action]} dispatched.`}` : `Error: ${res.detail || res.error || 'AMT power command failed'}`);
    } catch (err: unknown) {
      setAmtNotice(`Error: ${getErrorMessage(err, 'Failed to dispatch Intel AMT power command')}`);
    } finally {
      setAmtPowerBusy(null);
    }
  };

  const handleAmtPower = (action: AmtPowerAction) => {
    if (DESTRUCTIVE_AMT_ACTIONS.has(action)) {
      const actionLabel = AMT_POWER_LABELS[action];
      setConfirmModal({
        title: `Intel AMT — ${actionLabel}`,
        description: `Send an out-of-band hardware "${actionLabel}" command to ${device.hostname}? Unsaved work in memory will be lost immediately without graceful OS shutdown.`,
        confirmLabel: `Execute ${actionLabel}`,
        variant: action === 'hard_off' ? 'danger' : 'warning',
        onConfirm: () => dispatchAmtPower(action)
      });
      return;
    }
    void dispatchAmtPower(action);
  };

  const handleAckHardwareDrift = async (histId: string) => {
    setAckingHistId(histId);
    try {
      const res = await acknowledgeHardwareDrift(device.id, histId);
      if (res.success) {
        setHardwareHistory((prev) =>
          prev.map((item) =>
            item.id === histId
              ? {
                  ...item,
                  acknowledged: 1,
                  acknowledged_by: currentUser?.username || 'Technician',
                  acknowledged_at: new Date().toISOString()
                }
              : item
          )
        );
      }
    } catch {
      // Ignore transient ack error
    } finally {
      setAckingHistId(null);
    }
  };

  const handleWakeOnLan = async (bootTarget: 'normal' | 'bios_uefi' | 'pxe' = 'normal') => {
    setWakingUp(true);
    setWolNotice('Sending Wake-on-LAN & out-of-band power reachability signal...');
    try {
      const res = await wakeDeviceOnLan(device.id, { wakeAndOnline: true, bootTarget });
      if (res.success) {
        setWolChainResult(res);
        const relayStr = res.dispatchedRelays?.length
          ? `Relayed via peer devices: ${res.dispatchedRelays.join(', ')}.`
          : 'Dispatched via local subnet broadcast.';
        if (res.verifiedOnline) {
          setStatusOverride({ status: 'online', propBaseline: device.status });
          setWolNotice(
            `⚡ Wake & Reachability Check Succeeded for ${res.targetHostname} (${res.targetMac}). ${relayStr} Endpoint verified ONLINE.`
          );
        } else {
          setWolNotice(
            `📡 Wake-on-LAN / peer relay packets dispatched for ${res.targetHostname} (${res.targetMac}). ${relayStr} Awaiting agent check-in before marking online.`
          );
        }
      } else {
        setWolNotice(`Failed to execute reachability check: ${res.error || 'Unknown error'}`);
      }
    } catch {
      setWolNotice('Error communicating with wake relay service.');
    } finally {
      setWakingUp(false);
    }
  };

  const handleRequestOffboard = () => {
    setConfirmModal({
      title: `Offboard Endpoint — ${device.hostname}`,
      description: forceImmediateArchive
        ? `Offboard "${device.hostname}" and immediately archive it into the Data Archive Vault? Reason: "${offboardReason}".`
        : `Execute clean offboarding runbook on "${device.hostname}"? Online endpoints will revert policy and process the configured LAPS action; offline endpoints will queue in pending_offboard.`,
      confirmLabel: 'Execute Clean Offboard',
      variant: 'danger',
      onConfirm: async () => {
        setOffboardingInProgress(true);
        setOffboardNotice(null);
        try {
          const res = await offboardDevice(device.id, {
            reason: offboardReason,
            forceImmediateArchive,
            overrideLapsAction: offboardLapsOverride === 'policy_default' ? undefined : offboardLapsOverride
          });
          if (res.success) {
            const { newLifecycleState, lifecycleState: altLifecycleState } = res;
            const nextState: LifecycleState =
              newLifecycleState ||
              altLifecycleState ||
              (forceImmediateArchive ? 'archived' : 'pending_offboard');
            setLifecycleState(nextState);
            if (nextState === 'archived') {
              setStatusOverride({ status: 'offline', propBaseline: device.status });
            }
            setOffboardNotice(
              `✓ ${res.message || 'Endpoint offboarding processed.'} (LAPS Action: ${res.lapsActionTaken || 'policy default'})`
            );
            onRefreshFleet?.();
          } else if (res.approvalRequired) {
            setShowOffboardCard(true);
            setOffboardNotice(`⏳ ${res.message || 'Endpoint offboarding queued for Dual-Control approval.'}`);
          } else {
            setShowOffboardCard(true);
            setOffboardNotice(`Error: ${res.error || 'Unable to offboard device.'}`);
          }
        } catch (err: unknown) {
          setShowOffboardCard(true);
          setOffboardNotice(`Error: Offboard failed: ${getErrorMessage(err, 'Unknown error')}`);
        } finally {
          setOffboardingInProgress(false);
        }
      }
    });
  };

  const handleRequestForceArchive = () => {
    setConfirmModal({
      title: `Force Move to Archive — ${device.hostname}`,
      description: `Immediately move "${device.hostname}" from pending_offboard to the Data Archive Vault? Any queued live uninstall will be skipped.`,
      confirmLabel: 'Force Move to Archive',
      variant: 'warning',
      onConfirm: async () => {
        try {
          const res = await forceArchiveDevice(device.id);
          if (res.success) {
            const nextState =
              res.lifecycleState === 'active' ||
              res.lifecycleState === 'pending_offboard' ||
              res.lifecycleState === 'archived'
                ? res.lifecycleState
                : 'archived';
            setLifecycleState(nextState);
            setStatusOverride({ status: 'offline', propBaseline: device.status });
            setOffboardNotice(`✓ ${res.message}`);
            onRefreshFleet?.();
          } else {
            setShowOffboardCard(true);
            setOffboardNotice(`Error: ${res.error || 'Force archive rejected.'}`);
          }
        } catch (err: unknown) {
          setShowOffboardCard(true);
          setOffboardNotice(`Error: ${getErrorMessage(err, 'Force archive failed.')}`);
        }
      }
    });
  };

  const handleRequestPurgeFromArchive = () => {
    setConfirmModal({
      title: `Permanently Purge ${device.hostname}`,
      description: `Permanently delete ${device.hostname} from the Data Archive Vault? Its BitLocker recovery key and LAPS password history will be permanently erased and cannot be recovered.`,
      confirmLabel: 'Permanently Purge',
      variant: 'danger',
      onConfirm: async () => {
        try {
          const res = await purgeArchivedDevice(device.id);
          if (res.success) {
            onRefreshFleet?.();
            onBack();
          } else {
            setShowOffboardCard(true);
            setOffboardNotice(`Error: ${res.error || 'Permanent purge blocked.'}`);
          }
        } catch (err: unknown) {
          setShowOffboardCard(true);
          setOffboardNotice(`Error: ${getErrorMessage(err, 'Permanent purge failed.')}`);
        }
      }
    });
  };

  const handleElevateAgent = async () => {
    setElevatingAgent(true);
    setElevateNotice(null);
    try {
      const res = (await elevateRemoteAgent(device.id, {
        credentialSource: elevateSource,
        adminUsername: elevateSource === 'custom_admin' ? customUsername : undefined,
        adminPassword: elevateSource === 'custom_admin' ? customPassword : undefined,
        elevationAction: elevateAction === 'promote_permanent_service' ? 'promote_permanent_service' : 'elevate_temp_session'
      })) as {
        success: boolean;
        mfaRequired?: boolean;
        message?: string;
        newPrivilegeLevel?: string;
        privilege_level?: string;
        elevated?: boolean;
        error?: string;
      };
      if (res?.mfaRequired) {
        setShowElevateMfa(true);
        return;
      }
      if (res.success) {
        setCustomPassword('');
        const nextPriv = res.newPrivilegeLevel || res.privilege_level || (res.elevated ? 'elevated_admin' : 'pending');
        setElevateNotice(`✓ ${res.message || 'Elevation request processed.'} (Privilege: ${nextPriv})`);
        onRefreshFleet?.();
      } else {
        setCustomPassword('');
        setElevateNotice(`Elevation failed: ${res.error || res.message || 'Unknown error'}`);
      }
    } catch (err: unknown) {
      if (isMfaError(err)) {
        setShowElevateMfa(true);
      } else {
        setCustomPassword('');
        setElevateNotice(`Elevation failed: ${getErrorMessage(err, 'Unknown error')}`);
      }
    } finally {
      setElevatingAgent(false);
    }
  };

  const deviceWithWolProp = device as DeviceWithWolDetails;
  const activeWolOverride =
    wolDetailOverride !== null &&
    wolDetailOverride.propBaselineStatus === (device.wol_status ?? null) &&
    wolDetailOverride.propBaselineConfiguredAt === (device.wol_configured_at ?? null)
      ? wolDetailOverride.device
      : null;

  const effectiveDevice: DeviceWithWolDetails = activeWolOverride
    ? {
        ...device,
        wol_status: activeWolOverride.wol_status ?? device.wol_status,
        wol_configured_at: activeWolOverride.wol_configured_at ?? device.wol_configured_at,
        wol_supported: activeWolOverride.wol_supported ?? device.wol_supported,
        pending_wol_task_id: activeWolOverride.pending_wol_task_id ?? deviceWithWolProp.pending_wol_task_id,
        latest_wol_task: activeWolOverride.latest_wol_task ?? deviceWithWolProp.latest_wol_task
      }
    : deviceWithWolProp;

  const wolTaskMatchesPropBaseline =
    wolTaskState !== null &&
    wolTaskState.propBaselineStatus === (device.wol_status ?? null) &&
    wolTaskState.propBaselineConfiguredAt === (device.wol_configured_at ?? null);

  const rawPendingWolTaskId = wolTaskMatchesPropBaseline
    ? wolTaskState.pendingTaskId
    : (effectiveDevice.pending_wol_task_id ?? null);
  const pendingWolTaskId = isTerminalWolStatus(effectiveDevice) ? null : rawPendingWolTaskId;
  const wolTaskOutput =
    (wolTaskMatchesPropBaseline ? wolTaskState.output : null) ??
    formatLatestWolTaskOutput(effectiveDevice.latest_wol_task) ??
    null;

  // Hydrate WoL & ITFlow detail on mount and whenever parent device prop updates wol_status / wol_configured_at
  useEffect(() => {
    let cancelled = false;
    fetchDeviceDetail(device.id)
      .then((full) => {
        if (cancelled || !full) return;
        if (full.itflow) setItflowOverride(full.itflow);
        const fullWol = full as DeviceWithWolDetails;
        setWolDetailOverride({
          device: fullWol,
          propBaselineStatus: device.wol_status ?? null,
          propBaselineConfiguredAt: device.wol_configured_at ?? null
        });
        setWolTaskState({
          pendingTaskId: isTerminalWolStatus(fullWol) ? null : (fullWol.pending_wol_task_id ?? null),
          output: formatLatestWolTaskOutput(fullWol.latest_wol_task),
          propBaselineStatus: device.wol_status ?? null,
          propBaselineConfiguredAt: device.wol_configured_at ?? null
        });
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [device.id, device.wol_status, device.wol_configured_at]);

  const handleEnableWol = async () => {
    setEnablingWol(true);
    setWolNotice(
      deviceStatus === 'online'
        ? 'Configuring OS NIC properties, disabling Fast Startup, and triggering OEM BIOS WoL settings...'
        : 'Queueing persistent Wake-on-LAN enablement task for next endpoint check-in...'
    );
    try {
      const res = await enableDeviceWakeOnLan(device.id);
      const rawRes = res as unknown as {
        output?: string;
        dispatchedLive?: boolean;
        live?: boolean;
      };
      const nextOut = rawRes.output ? String(rawRes.output) : null;
      const nextPendingId = res.queued && res.taskId ? res.taskId : null;
      setWolTaskState({
        pendingTaskId: nextPendingId,
        output: nextOut,
        propBaselineStatus: device.wol_status ?? null,
        propBaselineConfiguredAt: device.wol_configured_at ?? null
      });
      if (res.wol_status) {
        setWolDetailOverride((prev) => ({
          device: {
            ...(prev?.device || deviceWithWolProp),
            wol_status: res.wol_status,
            pending_wol_task_id: nextPendingId
          },
          propBaselineStatus: device.wol_status ?? null,
          propBaselineConfiguredAt: device.wol_configured_at ?? null
        }));
      }

      if (res.queued && res.taskId) {
        if (rawRes.dispatchedLive || deviceStatus === 'online') {
          setWolNotice(
            `✓ Wake-on-LAN enablement dispatched to ${device.hostname} (Task ${res.taskId}). Running now — status will update shortly.`
          );
        } else {
          setWolNotice(
            `⏳ Wake-on-LAN enablement queued (Task ${res.taskId}). Will execute automatically when ${device.hostname} comes online.`
          );
        }
      } else if (res.success) {
        setWolNotice(
          `✓ Wake-on-LAN configured successfully. Network adapter wake packets enabled, fast startup disabled, and firmware wake settings updated${warranty?.manufacturer ? ` (${warranty.manufacturer})` : ''}.`
        );
      } else {
        setWolNotice(`Wake-on-LAN configuration failed: ${res.error || 'Unknown error'}`);
      }

      const fresh = await fetchDeviceDetail(device.id).catch(() => null);
      if (fresh) {
        const freshWol = fresh as DeviceWithWolDetails;
        setWolDetailOverride({
          device: freshWol,
          propBaselineStatus: device.wol_status ?? null,
          propBaselineConfiguredAt: device.wol_configured_at ?? null
        });
        setWolTaskState({
          pendingTaskId: isTerminalWolStatus(freshWol) ? null : (freshWol.pending_wol_task_id ?? nextPendingId),
          output: formatLatestWolTaskOutput(freshWol.latest_wol_task) ?? nextOut,
          propBaselineStatus: device.wol_status ?? null,
          propBaselineConfiguredAt: device.wol_configured_at ?? null
        });
      }
      onRefreshFleet?.();
    } catch {
      setWolNotice('Error dispatching Wake-on-LAN configuration task.');
    } finally {
      setEnablingWol(false);
    }
  };

  const handleCancelEnableWol = async (taskId: string) => {
    setCancellingWol(true);
    try {
      const res = await cancelEnableDeviceWakeOnLan(device.id, taskId);
      if (res.success) {
        setWolTaskState({
          pendingTaskId: null,
          output: null,
          propBaselineStatus: device.wol_status ?? null,
          propBaselineConfiguredAt: device.wol_configured_at ?? null
        });
        setWolDetailOverride((prev) => ({
          device: {
            ...(prev?.device || deviceWithWolProp),
            wol_status: res.wol_status || 'Not Configured',
            pending_wol_task_id: null
          },
          propBaselineStatus: device.wol_status ?? null,
          propBaselineConfiguredAt: device.wol_configured_at ?? null
        }));
        setWolNotice('✓ Cancelled queued Wake-on-LAN enablement task.');
        const fresh = await fetchDeviceDetail(device.id).catch(() => null);
        if (fresh) {
          const freshWol = fresh as DeviceWithWolDetails;
          setWolDetailOverride({
            device: freshWol,
            propBaselineStatus: device.wol_status ?? null,
            propBaselineConfiguredAt: device.wol_configured_at ?? null
          });
          setWolTaskState({
            pendingTaskId: isTerminalWolStatus(freshWol) ? null : (freshWol.pending_wol_task_id ?? null),
            output: formatLatestWolTaskOutput(freshWol.latest_wol_task),
            propBaselineStatus: device.wol_status ?? null,
            propBaselineConfiguredAt: device.wol_configured_at ?? null
          });
        }
        onRefreshFleet?.();
      } else {
        setWolNotice(`Failed to cancel queued WoL task: ${res.error || 'Unknown error'}`);
      }
    } catch (err: unknown) {
      setWolNotice(`Failed to cancel queued WoL task: ${getErrorMessage(err)}`);
    } finally {
      setCancellingWol(false);
    }
  };

  const handleProvisionAmt = async () => {
    setProvisioningAmt(true);
    setAmtNotice('Querying Intel management driver and initiating zero-touch hardware activation...');
    try {
      const res = await provisionDeviceAmt(device.id);
      if (res.success) {
        if (res.probeOnly || res.amt_provisioned === false) {
          setAmtNotice(
            res.message || 'Intel MEI hardware detected, but full Intel AMT activation is not yet completed on this host.'
          );
        } else {
          setAmtNotice(
            res.message || 'Intel vPro / AMT activated. Out-of-band power control, hardware KVM, and BIOS access are now unlocked.'
          );
        }
      } else {
        setAmtNotice(`vPro / AMT provisioning failed: ${res.error || 'Unknown error'}`);
      }
    } catch {
      setAmtNotice('Error communicating with Intel AMT provisioning service.');
    } finally {
      setProvisioningAmt(false);
    }
  };

  const handleTriggerOtaUpdate = async () => {
    try {
      const r = await triggerAgentOtaUpdate(device.id);
      setCompanionDeployNotice(
        r.success
          ? `OTA agent update (${r.version || 'latest'}) queued (${r.signed ? 'EV Signed' : 'Unsigned'}).`
          : `Error: ${r.error || 'Failed to queue OTA update.'}`
      );
    } catch (err: unknown) {
      setCompanionDeployNotice(`Error: ${getErrorMessage(err, 'Failed to queue OTA update.')}`);
    }
  };

  const handleSampleTelemetry = async (includeDetailedHardware = false) => {
    setSamplingTelemetry(true);
    setTelemetryNotice(null);
    try {
      const res = await sampleDeviceTelemetryNow(device.id, includeDetailedHardware);
      if (res.success && res.sampled) {
        if (res.device) {
          setLiveMetrics(liveMetricsFromDevice(res.device));
        }
        const activeRange = telemetryRangeRef.current;
        const [hist, hw] = await Promise.all([
          fetchDeviceTelemetryHistory(device.id, activeRange).catch(() => null),
          fetchDeviceHardwareDetails(device.id).catch(() => null)
        ]);
        if (hist) setTelemetryState({ key: `${device.id}:${activeRange}`, data: hist });
        if (hw) setHardwareState({ loaded: true, data: hw });
        setTelemetryNotice('✓ Live CPU, memory, disk, and network sample recorded.');
        onRefreshFleet?.();
      } else {
        setTelemetryNotice(
          res.reason || res.error || 'Live telemetry probe could not reach the endpoint agent right now.'
        );
      }
    } catch (err: unknown) {
      setTelemetryNotice(`Telemetry sampling failed: ${getErrorMessage(err, 'Request failed')}`);
    } finally {
      setSamplingTelemetry(false);
    }
  };

  const handleLiveRefresh = async () => {
    setRefreshingLiveTelemetry(true);
    setTelemetryNotice(null);
    setCompanionDeployNotice(null);
    try {
      const res = await refreshDeviceLiveTelemetry(device.id);
      if (res.success) {
        if (res.device) {
          setLiveMetrics(liveMetricsFromDevice(res.device));
        }
        if (res.hardware) {
          setHardwareState({ loaded: true, data: res.hardware });
        }
        if (res.extendedTelemetry) {
          setExtendedTelemetry(res.extendedTelemetry);
        }
        if (Array.isArray(res.software)) {
          setSoftwareItems(res.software);
        }
        const activeRange = telemetryRangeRef.current;
        const [hist, hwHist, netHist, freshDev] = await Promise.all([
          fetchDeviceTelemetryHistory(device.id, activeRange).catch(() => null),
          fetchHardwareHistory(device.id).catch(() => null),
          fetchNetworkHistory(device.id).catch(() => null),
          fetchDeviceDetail(device.id).catch(() => null)
        ]);
        if (hist) setTelemetryState({ key: `${device.id}:${activeRange}`, data: hist });
        if (hwHist) setHardwareHistory(hwHist);
        if (netHist) setNetworkHistory(netHist);
        if (freshDev) {
          const freshWol = freshDev as DeviceWithWolDetails;
          setWolDetailOverride({
            device: freshWol,
            propBaselineStatus: device.wol_status ?? null,
            propBaselineConfiguredAt: device.wol_configured_at ?? null
          });
          setWolTaskState({
            pendingTaskId: isTerminalWolStatus(freshWol) ? null : (freshWol.pending_wol_task_id ?? null),
            output: formatLatestWolTaskOutput(freshWol.latest_wol_task),
            propBaselineStatus: device.wol_status ?? null,
            propBaselineConfiguredAt: device.wol_configured_at ?? null
          });
        }
        setTelemetryNotice('✓ Live telemetry, hardware inventory, OEM/keys, and installed software refreshed.');
        onRefreshFleet?.();
      } else {
        setTelemetryNotice(`⚠ Live refresh failed: ${res.error || 'Endpoint agent did not respond in time.'}`);
      }
    } catch (err: unknown) {
      setTelemetryNotice(`⚠ Live refresh failed: ${getErrorMessage(err, 'Request failed')}`);
    } finally {
      setRefreshingLiveTelemetry(false);
    }
  };

  const handleScanOemUpdates = async () => {
    setScanningOem(true);
    setOemActionNotice(null);
    try {
      const res = (await scanDeviceOemDriverUpdates(device.id, {
        autoInstallTool: oemAutoInstallTool
      })) as OemDriverUpdatesPayload | null;
      if (res && res.success !== false) {
        setOemUpdateInfo(res as OemDriverUpdatesResponse);
        setOemActionNotice(res?.toolStatus?.message || `Scanned ${res?.platform || 'OEM'} updates.`);
      } else {
        setOemActionNotice(`⚠ ${res?.error || res?.toolStatus?.message || 'OEM driver scan failed.'}`);
      }
    } catch (err: unknown) {
      setOemActionNotice(`⚠ ${getErrorMessage(err, 'OEM driver scan failed.')}`);
    } finally {
      setScanningOem(false);
    }
  };

  const handleApplyOemUpdates = async () => {
    const updates = oemUpdateInfo?.updates ?? [];
    if (updates.length === 0) return;
    setApplyingOem(true);
    setOemActionNotice(null);
    try {
      const res = await applyDeviceOemDriverUpdates(device.id, {
        updateIds: updates.map((u) => u.id),
        includeBios: oemIncludeBios,
        autoInstallTool: oemAutoInstallTool
      });
      setOemActionNotice(
        res?.success
          ? `✓ Applied ${String(res?.platform || 'OEM').toUpperCase()} updates.`
          : `⚠ ${res?.error || res?.output || 'Update failed'}`
      );
    } catch (err: unknown) {
      setOemActionNotice(`⚠ ${getErrorMessage(err, 'Failed to apply OEM updates.')}`);
    } finally {
      setApplyingOem(false);
    }
  };

  const handleToggleMaintenance = async () => {
    const nextState = !isMaintenanceActive;
    try {
      const res = await toggleDeviceMaintenance(device.id, nextState, maintenanceDuration);
      if (res.success) {
        setMaintenanceOverride({
          active: res.active,
          until: res.maintenanceUntil,
          propBaselineActive: propMaintActive,
          propBaselineUntil: propMaintUntil
        });
        onRefreshFleet?.();
      }
    } catch {
      // Ignore transient toggle error
    }
  };

  const handleSyncItflow = async () => {
    setSyncingItflow(true);
    setItflowNotice(null);
    try {
      const res = await syncSingleDeviceToItflow(device.id);
      if (res.itflow) setItflowOverride(res.itflow);
      if (res.success) {
        setItflowNotice(`✓ Asset ${res.action || 'synced'} in ITFlow${res.assetId ? ` (Asset #${res.assetId})` : ''}.`);
      } else {
        setItflowNotice(`⚠ ${res.error || 'Failed to sync asset to ITFlow.'}`);
      }
    } catch (err: unknown) {
      setItflowNotice(`⚠ ${getErrorMessage(err, 'Failed to sync asset to ITFlow.')}`);
    } finally {
      setSyncingItflow(false);
    }
  };

  const handleLookupWarranty = async () => {
    setLoadingWarranty(true);
    setWarrantyNotice(null);
    try {
      const res = await triggerWarrantyLookup(device.id);
      if (res.success && res.warranty) {
        setWarranty(res.warranty);
        const notesLower = String(res.warranty.notes || '').toLowerCase();
        if (
          res.warranty.status === 'Unknown' ||
          notesLower.includes('not configured') ||
          notesLower.includes('no api')
        ) {
          setWarrantyNotice(
            res.warranty.notes ||
              'Vendor API returned no match or is not configured in Settings. You can enter warranty details manually.'
          );
        } else {
          setWarrantyNotice('✓ Warranty information synchronized.');
        }
      } else {
        setWarrantyNotice(res.error || 'Unable to look up warranty.');
      }
    } catch (err: unknown) {
      setWarrantyNotice(getErrorMessage(err, 'Unable to look up warranty.'));
    } finally {
      setLoadingWarranty(false);
    }
  };

  const handleOpenManualWarranty = () => {
    setWarrantyDraft({
      manufacturer: warranty?.manufacturer || device.manufacturer || '',
      serial_number: warranty?.serial_number || device.serial_number || '',
      purchase_date: warranty?.purchase_date && warranty.purchase_date !== 'Unknown' ? warranty.purchase_date : '',
      warranty_expiration:
        warranty?.warranty_expiration && warranty.warranty_expiration !== 'Unknown'
          ? warranty.warranty_expiration
          : '',
      service_level: warranty?.service_level && warranty.service_level !== 'Unknown' ? warranty.service_level : '',
      status: warranty?.status || 'Unknown',
      notes: warranty?.notes || ''
    });
    setEditingWarranty(true);
  };

  const handleSaveManualWarranty = async (e: React.FormEvent) => {
    e.preventDefault();
    setSavingWarranty(true);
    setWarrantyNotice(null);
    try {
      const res = await updateManualWarranty(device.id, {
        manufacturer: warrantyDraft.manufacturer.trim() || null,
        serial_number: warrantyDraft.serial_number.trim() || null,
        purchase_date: warrantyDraft.purchase_date.trim() || null,
        warranty_expiration: warrantyDraft.warranty_expiration.trim() || null,
        service_level: warrantyDraft.service_level.trim() || null,
        status: warrantyDraft.status || 'Unknown',
        notes: warrantyDraft.notes.trim() || null
      });
      if (res.success && res.warranty) {
        setWarranty(res.warranty);
        setEditingWarranty(false);
        setWarrantyNotice('✓ Manual warranty details saved.');
      } else {
        setWarrantyNotice(res.error || 'Failed to save warranty details.');
      }
    } catch (err: unknown) {
      setWarrantyNotice(getErrorMessage(err, 'Failed to save warranty details.'));
    } finally {
      setSavingWarranty(false);
    }
  };

  const handleSendChat = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!chatInput.trim() || sendingChat) return;
    const senderLabel = currentUser?.username || currentUser?.email || 'Technician';
    setSendingChat(true);
    setChatError(null);
    try {
      const res = await sendChatMessage(device.id, chatInput.trim(), senderLabel, 'technician');
      if (res.success) {
        setChatMessages((prev) => [
          ...prev,
          {
            id: res.id || `msg-${Date.now()}`,
            device_id: device.id,
            sender: senderLabel,
            sender_role: 'technician',
            message: chatInput.trim(),
            read_status: 1,
            created_at: res.timestamp || new Date().toISOString()
          }
        ]);
        setChatInput('');
      } else {
        setChatError('Failed to send chat message.');
      }
    } catch (err: unknown) {
      setChatError(getErrorMessage(err, 'Failed to send chat message.'));
    } finally {
      setSendingChat(false);
    }
  };

  const handleSendInteractiveNotice = async (payload: {
    bannerType: 'notice' | 'reboot_prompt';
    title: string;
    message: string;
    countdownSec: number;
    openUrlTarget: string;
  }) => {
    setSendingNotice(true);
    try {
      const r = await sendDeviceBannerNotice(device.id, payload);
      setShowSendNoticeModal(false);
      setCompanionDeployNotice(
        r.success
          ? `Interactive ${payload.bannerType} delivered (${r.dispatchedLive ? 'live WSS' : 'queued'}).`
          : `Error: ${r.error || 'Failed to dispatch notice.'}`
      );
      fetchDeviceBannerAcks(device.id)
        .then(setBannerAcks)
        .catch(() => {});
    } catch (err: unknown) {
      setShowSendNoticeModal(false);
      setCompanionDeployNotice(`Error: ${getErrorMessage(err, 'Failed to dispatch notice.')}`);
    } finally {
      setSendingNotice(false);
    }
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1.75rem' }} id="device-detail-view">
      <DeviceDetailHeader
        device={device}
        deviceStatus={deviceStatus}
        canMutate={canMutate}
        settings={settings}
        enabledModules={enabledModules}
        relayAssignments={relayAssignments}
        extendedTelemetry={extendedTelemetry}
        isMaintenanceActive={isMaintenanceActive}
        maintenanceUntil={maintenanceUntil}
        maintenanceDuration={maintenanceDuration}
        onChangeMaintenanceDuration={setMaintenanceDuration}
        currentRole={currentRole}
        isManualRole={isManualRole}
        savingRole={savingRole}
        onRoleChange={handleRoleChange}
        currentSiteName={currentSiteName}
        onBack={onBack}
        onOpenRemote={onOpenRemote}
        onOpenBgTools={onOpenBgTools}
        onOpenLaps={onOpenLaps}
        onOpenActionsModal={() => setShowActionsModal(true)}
        powerBusy={powerBusy}
        onTriggerPowerAction={({ action, scheduleAt }) => {
          const label = action === 'reboot' ? 'Reboot' : 'Shut Down';
          if (scheduleAt) {
            setPowerBusy(true);
            void triggerDevicePowerAction(device.id, { action, scheduleAt })
              .then((res) => {
                if (res.success) {
                  setTelemetryNotice(`Scheduled ${label} for ${new Date(scheduleAt).toLocaleString()}.`);
                } else {
                  setTelemetryNotice(res.error || `Failed to schedule ${label.toLowerCase()}.`);
                }
              })
              .catch((err: unknown) => {
                setTelemetryNotice(err instanceof Error ? err.message : `Failed to schedule ${label.toLowerCase()}.`);
              })
              .finally(() => setPowerBusy(false));
            return;
          }
          setConfirmModal({
            title: `${label} ${device.hostname}?`,
            description: `Send an immediate ${action} command to ${device.hostname}. Active user sessions and open applications may be closed.`,
            confirmLabel: `${label} Now`,
            variant: 'danger',
            onConfirm: async () => {
              setPowerBusy(true);
              try {
                const res = await triggerDevicePowerAction(device.id, { action });
                setTelemetryNotice(
                  res.success
                    ? `${label} command ${res.dispatched ? 'dispatched live' : 'queued'} for ${device.hostname}.`
                    : res.error || `Failed to send ${action} command.`
                );
              } finally {
                setPowerBusy(false);
              }
            }
          });
        }}
        onOpenQuarantine={onOpenQuarantine}
        cancellingWol={cancellingWol}
        pendingWolTaskId={pendingWolTaskId}
        provisioningAmt={provisioningAmt}
        refreshingLive={refreshingLiveTelemetry}
        onCancelEnableWol={handleCancelEnableWol}
        onProvisionAmt={handleProvisionAmt}
        onLiveRefresh={handleLiveRefresh}
        onOpenSendNoticeModal={() => setShowSendNoticeModal(true)}
        onTriggerOtaUpdate={handleTriggerOtaUpdate}
        showElevateCard={showElevateCard}
        onToggleElevateCard={() => setShowElevateCard((prev) => !prev)}
        onCloseElevateCard={() => setShowElevateCard(false)}
        elevateSource={elevateSource}
        onChangeElevateSource={setElevateSource}
        elevateAction={elevateAction}
        onChangeElevateAction={setElevateAction}
        customUsername={customUsername}
        onChangeCustomUsername={setCustomUsername}
        customPassword={customPassword}
        onChangeCustomPassword={setCustomPassword}
        elevatingAgent={elevatingAgent}
        elevateNotice={elevateNotice}
        onElevateAgent={handleElevateAgent}
        lifecycleState={lifecycleState}
        showOffboardCard={showOffboardCard}
        onToggleOffboardCard={() => setShowOffboardCard((prev) => !prev)}
        onCloseOffboardCard={() => setShowOffboardCard(false)}
        offboardReason={offboardReason}
        onChangeOffboardReason={setOffboardReason}
        offboardLapsOverride={offboardLapsOverride}
        onChangeOffboardLapsOverride={setOffboardLapsOverride}
        forceImmediateArchive={forceImmediateArchive}
        onChangeForceImmediateArchive={setForceImmediateArchive}
        offboardingInProgress={offboardingInProgress}
        offboardNotice={offboardNotice}
        onRequestOffboard={handleRequestOffboard}
        onRequestForceArchive={handleRequestForceArchive}
        onRequestPurgeFromArchive={handleRequestPurgeFromArchive}
        companionDeployNotice={companionDeployNotice}
        onDismissCompanionNotice={() => setCompanionDeployNotice(null)}
        wolNotice={wolNotice}
        onDismissWolNotice={() => setWolNotice(null)}
        wolChainResult={wolChainResult}
        onHideWolTrace={() => setWolChainResult(null)}
        amtNotice={amtNotice}
        onDismissAmtNotice={() => setAmtNotice(null)}
        onToggleMaintenance={handleToggleMaintenance}
      />

      {/* View Tabs */}
      <div className="tab-list">
        <button
          type="button"
          className={`tab-btn ${activeTab === 'overview' ? 'active' : ''}`}
          onClick={() => setActiveTab('overview')}
        >
          <Activity size={16} />
          <span>Overview</span>
        </button>
        <button
          type="button"
          className={`tab-btn ${activeTab === 'performance' ? 'active' : ''}`}
          onClick={() => setActiveTab('performance')}
        >
          <BarChart3 size={16} />
          <span>Performance &amp; Graphs</span>
        </button>
        <button
          type="button"
          className={`tab-btn ${activeTab === 'hardware' ? 'active' : ''}`}
          onClick={() => setActiveTab('hardware')}
        >
          <Server size={16} />
          <span>Hardware Specs</span>
        </button>
        <button
          type="button"
          className={`tab-btn ${activeTab === 'history' ? 'active' : ''}`}
          onClick={() => setActiveTab('history')}
        >
          <History size={16} />
          <span>Audit &amp; Drift History</span>
        </button>
        <button
          type="button"
          className={`tab-btn ${activeTab === 'software' ? 'active' : ''}`}
          onClick={() => setActiveTab('software')}
        >
          <Package size={16} />
          <span>Software</span>
        </button>
        <button
          type="button"
          className={`tab-btn ${activeTab === 'compliance' ? 'active' : ''}`}
          onClick={() => setActiveTab('compliance')}
        >
          <ShieldCheck size={16} />
          <span>Security &amp; Compliance</span>
        </button>
        <button
          type="button"
          className={`tab-btn ${activeTab === 'attributes' ? 'active' : ''}`}
          onClick={() => setActiveTab('attributes')}
        >
          <Award size={16} />
          <span>Attributes &amp; Custom Fields</span>
        </button>
        <button
          type="button"
          className={`tab-btn ${activeTab === 'chat' ? 'active' : ''}`}
          onClick={() => setActiveTab('chat')}
        >
          <MessageSquare size={16} />
          <span>Live End-User Chat</span>
        </button>
      </div>

      {activeTab === 'overview' && (
        <OverviewTab
          device={effectiveDevice}
          deviceStatus={deviceStatus}
          canMutate={canMutate}
          settings={settings}
          enabledModules={enabledModules}
          telemetryRange={telemetryRange}
          onChangeTelemetryRange={setTelemetryRange}
          telemetryHistory={telemetryHistory}
          hardwareDetails={hardwareDetails}
          extendedTelemetry={extendedTelemetry}
          liveCpu={liveCpu}
          liveRam={liveRam}
          liveRamTotal={liveRamTotal}
          liveDiskFree={liveDiskFree}
          liveDiskTotal={liveDiskTotal}
          liveNetRxMbps={liveNetRxMbps}
          liveNetTxMbps={liveNetTxMbps}
          liveNetMbps={liveNetMbps}
          samplingTelemetry={samplingTelemetry}
          onSampleTelemetry={() => handleSampleTelemetry(false)}
          onSelectTab={setActiveTab}
          onOpenTaskLog={onOpenTaskLog}
          pendingWolTaskId={pendingWolTaskId}
          wolTaskOutput={wolTaskOutput}
          enablingWol={enablingWol}
          cancellingWol={cancellingWol}
          onEnableWol={handleEnableWol}
          onCancelEnableWol={handleCancelEnableWol}
          warranty={warranty}
          loadingWarranty={loadingWarranty}
          warrantyNotice={warrantyNotice}
          editingWarranty={editingWarranty}
          savingWarranty={savingWarranty}
          warrantyDraft={warrantyDraft}
          onChangeWarrantyDraft={setWarrantyDraft}
          onCancelEditWarranty={() => setEditingWarranty(false)}
          onOpenManualWarranty={handleOpenManualWarranty}
          onLookupWarranty={handleLookupWarranty}
          onSaveManualWarranty={handleSaveManualWarranty}
          itflowInfo={itflowInfo}
          syncingItflow={syncingItflow}
          itflowNotice={itflowNotice}
          onSyncItflow={handleSyncItflow}
          isBitlockerRevealed={isBitlockerRevealed}
          revealedBitlockerKey={revealedBitlockerKey}
          revealedBitlockerVolumeKeys={revealedBitlockerVolumeKeys}
          bitlockerError={bitlockerError}
          onRequestBitlockerReveal={handleRequestBitlockerReveal}
          revealedOsKey={revealedOsKey}
          osKeyError={osKeyError}
          onRevealOsKey={handleRevealOsKey}
          runningSecAction={runningSecAction}
          enforcingDefender={enforcingDefender}
          securityActionOutput={securityActionOutput}
          onRunSecurityAction={handleRunSecurityAction}
          onEnforceDefenderPolicy={handleEnforceDefenderPolicy}
          backupJobs={backupJobs}
          runningBackup={runningBackup}
          onRunBackupSnapshot={handleRunBackupSnapshot}
          backupTargets={backupTargets}
          selectedBackupTargetId={selectedBackupTargetId}
          onChangeBackupTargetId={setSelectedBackupTargetId}
          resticIncludePaths={resticIncludePaths}
          onChangeResticIncludePaths={setResticIncludePaths}
          runningRestic={runningRestic}
          resticNotice={resticNotice}
          resticSnapshots={resticSnapshots}
          restoringSnapshotId={restoringSnapshotId}
          browsingSnapshotId={browsingSnapshotId}
          snapshotFiles={snapshotFiles}
          selectedRestoreFiles={selectedRestoreFiles}
          loadingSnapFiles={loadingSnapFiles}
          onRunResticBackup={handleRunResticBackup}
          onBrowseSnapshotFiles={handleBrowseSnapshotFiles}
          onToggleRestoreFile={(filePath, checked) =>
            setSelectedRestoreFiles((prev) =>
              checked ? Array.from(new Set([...prev, filePath])) : prev.filter((x) => x !== filePath)
            )
          }
          onRequestResticRestore={setResticRestoreReq}
          linkedDocs={linkedDocs}
          amtPowerBusy={amtPowerBusy}
          hasAmtMebx={hasAmtMebx}
          amtVaultedPendingSync={amtVaultedPendingSync}
          revealedAmtMebx={revealedAmtMebx}
          amtProvisionBusy={amtProvisionBusy}
          onAmtPower={handleAmtPower}
          onOpenRemote={onOpenRemote}
          onProvisionMebx={handleProvisionMebx}
          onRevealAmtMebx={handleRevealAmtMebx}
          notes={notes}
          newNoteContent={newNoteContent}
          onChangeNewNoteContent={setNewNoteContent}
          onAddNote={handleAddNote}
          onRequestDeleteNote={handleRequestDeleteNote}
          recordings={recordings}
          getRecordingDownloadUrl={getRecordingDownloadUrl}
        />
      )}

      <Suspense
        fallback={
          <div className="glass-card" style={{ padding: '2rem', textAlign: 'center', color: 'var(--text-muted)', fontSize: '0.85rem' }}>
            Loading tab...
          </div>
        }
      >
        {activeTab === 'performance' && (
          <PerformanceTab
            device={device}
            deviceStatus={deviceStatus}
            canMutate={canMutate}
            telemetryRange={telemetryRange}
            onChangeTelemetryRange={(r) => {
              setCustomTelemetryWindow(null);
              setTelemetryRange(r);
            }}
            customTelemetryWindow={customTelemetryWindow}
            onSelectCustomTelemetryWindow={(start, end) => setCustomTelemetryWindow({ start, end })}
            onResetTelemetryZoom={() => {
              setCustomTelemetryWindow(null);
              setTelemetryRange('24h');
            }}
            telemetryHistory={telemetryHistory}
            loadingTelemetry={loadingTelemetry}
            samplingTelemetry={samplingTelemetry}
            telemetryNotice={telemetryNotice}
            onSampleTelemetry={() => handleSampleTelemetry(false)}
            liveCpu={liveCpu}
            liveRam={liveRam}
            liveRamTotal={liveRamTotal}
            liveDiskFree={liveDiskFree}
            liveDiskTotal={liveDiskTotal}
            liveNetRxMbps={liveNetRxMbps}
            liveNetTxMbps={liveNetTxMbps}
            hardwareDetails={hardwareDetails}
          />
        )}

        {activeTab === 'hardware' && (
          <HardwareTab
            device={device}
            deviceStatus={deviceStatus}
            canMutate={canMutate}
            currentRole={currentRole}
            hardwareDetails={hardwareDetails}
            loadingHardware={loadingHardware}
            extendedTelemetry={extendedTelemetry}
            telemetryNotice={telemetryNotice}
            refreshingLive={refreshingLiveTelemetry}
            liveRam={liveRam}
            liveRamTotal={liveRamTotal}
            liveDiskFree={liveDiskFree}
            liveDiskTotal={liveDiskTotal}
            oemUpdateInfo={oemUpdateInfo}
            scanningOem={scanningOem}
            applyingOem={applyingOem}
            oemAutoInstallTool={oemAutoInstallTool}
            oemIncludeBios={oemIncludeBios}
            oemActionNotice={oemActionNotice}
            onLiveRefresh={handleLiveRefresh}
            onChangeOemAutoInstallTool={setOemAutoInstallTool}
            onChangeOemIncludeBios={setOemIncludeBios}
            onScanOemUpdates={handleScanOemUpdates}
            onApplyOemUpdates={handleApplyOemUpdates}
          />
        )}

        {activeTab === 'history' && (
          <HistoryTab
            device={device}
            hardwareDetails={hardwareDetails}
            hardwareHistory={hardwareHistory}
            networkHistory={networkHistory}
            warranty={warranty}
            canMutate={canMutate}
            ackingHistId={ackingHistId}
            onAckHardwareDrift={handleAckHardwareDrift}
            onNetworkHistoryUpdated={(updated) =>
              setNetworkHistory((prev) => prev.map((nh) => (nh.id === updated.id ? updated : nh)))
            }
          />
        )}

        {activeTab === 'software' && (
          <SoftwareTab
            deviceStatus={deviceStatus}
            canMutate={canMutate}
            softwareItems={softwareItems}
            cveStatus={cveStatus}
            checkingCves={requestingCveCheck || cveBusy}
            onCheckCves={handleCheckCves}
            refreshingLive={refreshingLiveTelemetry}
            onLiveRefresh={handleLiveRefresh}
            softActionMsg={softActionMsg}
            upgradingSoftId={upgradingSoftId}
            uninstallingSoftId={uninstallingSoftId}
            onUpgradeSoftware={handleUpgradeSoftware}
            onRequestUninstallSoftware={handleRequestUninstallSoftware}
          />
        )}

        {activeTab === 'compliance' && (
          <DeviceComplianceJitTab
            device={device}
            canMutate={canMutate}
            onDeviceDataChanged={onRefreshFleet}
          />
        )}

        {activeTab === 'attributes' && (
          <AttributesTab
            deviceId={device.id}
            customFields={customFields}
            fieldValues={fieldValues}
            onChangeFieldValue={(fieldId, value) =>
              setFieldValues((prev) => ({ ...prev, [fieldId]: value }))
            }
            revealedSecretFields={revealedSecretFields}
            onToggleRevealSecretField={handleToggleRevealSecretField}
            canMutate={canMutate}
            savingFields={savingFields}
            fieldsSavedNotice={fieldsSavedNotice}
            fieldsErrorNotice={fieldsErrorNotice}
            onSaveCustomFields={handleSaveCustomFields}
            currentRole={currentRole}
            isManualRole={isManualRole}
            savingRole={savingRole}
            onRoleChange={handleRoleChange}
            currentSiteId={currentSiteId}
            availableSites={availableSites}
            savingSite={savingSite}
            onSiteChange={handleSiteChange}
            siteRoleNotice={siteRoleNotice}
            rebootSchedule={currentRebootSchedule}
            rebootScheduleNextRunAt={currentRebootNextRunAt}
            rebootScheduleLastRunAt={currentRebootLastRunAt}
            rebootScheduleSummary={currentRebootSummary}
            savingRebootSchedule={savingRebootSchedule}
            rebootScheduleNotice={rebootScheduleNotice}
            onSaveRebootSchedule={handleSaveRebootSchedule}
          />
        )}

        {activeTab === 'chat' && (
          <ChatTab
            deviceId={device.id}
            currentUserName={currentUser?.username || currentUser?.email || 'Technician'}
            chatMessages={chatMessages}
            chatInput={chatInput}
            onChangeChatInput={setChatInput}
            sendingChat={sendingChat}
            canMutate={canMutate}
            chatError={chatError}
            onSendChat={handleSendChat}
            onMessageAppended={(msg) =>
              setChatMessages((prev) => (prev.some((m) => m.id === msg.id) ? prev : [...prev, msg]))
            }
            onRefreshMessages={() => {
              void fetchChatMessages(device.id)
                .then(setChatMessages)
                .catch(() => {});
            }}
          />
        )}
      </Suspense>

      {/* In-App Destructive Action Confirmation Modal */}
      <ConfirmActionModal
        isOpen={Boolean(confirmModal)}
        onClose={() => !confirmLoading && setConfirmModal(null)}
        onConfirm={handleConfirmModalAction}
        title={confirmModal?.title || ''}
        description={confirmModal?.description || ''}
        confirmLabel={confirmModal?.confirmLabel}
        variant={confirmModal?.variant || 'danger'}
        requireTypedText={confirmModal?.requireTypedText}
        typedPrompt={confirmModal?.typedPrompt}
        loading={confirmLoading}
      />

      <Suspense fallback={null}>
        {/* In-App Restic Snapshot Restore Destination Modal */}
        {resticRestoreReq && (
          <ResticRestoreModal
            request={resticRestoreReq}
            hostname={device.hostname}
            loading={Boolean(restoringSnapshotId)}
            onClose={() => !restoringSnapshotId && setResticRestoreReq(null)}
            onConfirm={handleConfirmResticRestore}
          />
        )}

        {/* Interactive Desktop Notice Modal */}
        {showSendNoticeModal && (
          <InteractiveNoticeModal
            isOpen={showSendNoticeModal}
            hostname={device.hostname}
            bannerAcks={bannerAcks}
            sending={sendingNotice}
            onClose={() => setShowSendNoticeModal(false)}
            onSend={handleSendInteractiveNotice}
          />
        )}
      </Suspense>

      <FloatingToastStack
        items={(() => {
          const inferTone = (msg: string): FloatingToastItem['tone'] => {
            const t = msg.trim();
            if (/^(failed|error|⚠|wol configuration failed)/i.test(t) || /\bfail(ed)?\b/i.test(t)) return 'error';
            if (/^✓/.test(t)) return 'success';
            if (/^⏳/.test(t)) return 'info';
            return 'info';
          };
          const out: FloatingToastItem[] = [];
          if (companionDeployNotice) {
            out.push({
              id: 'dev-companion',
              message: companionDeployNotice,
              tone: /fail|error/i.test(companionDeployNotice) ? 'error' : 'success',
              onDismiss: () => setCompanionDeployNotice(null)
            });
          }
          if (wolNotice) {
            out.push({
              id: 'dev-wol',
              message: wolNotice,
              tone: inferTone(wolNotice),
              actionLabel: pendingWolTaskId ? (cancellingWol ? 'Cancelling...' : 'Cancel Pending Task') : undefined,
              actionDisabled: cancellingWol,
              onAction: pendingWolTaskId ? () => void handleCancelEnableWol(pendingWolTaskId) : undefined,
              onDismiss: () => setWolNotice(null)
            });
          }
          if (amtNotice) {
            out.push({
              id: 'dev-amt',
              message: amtNotice,
              tone: /fail|error/i.test(amtNotice) ? 'error' : 'success',
              onDismiss: () => setAmtNotice(null)
            });
          }
          if (telemetryNotice) {
            out.push({
              id: 'dev-telemetry',
              message: telemetryNotice,
              tone: telemetryNotice.startsWith('✓') ? 'success' : 'warning',
              onDismiss: () => setTelemetryNotice(null)
            });
          }
          if (warrantyNotice) {
            out.push({
              id: 'dev-warranty',
              message: warrantyNotice,
              tone: warrantyNotice.startsWith('✓') ? 'success' : 'warning',
              onDismiss: () => setWarrantyNotice(null)
            });
          }
          if (itflowNotice) {
            out.push({
              id: 'dev-itflow',
              message: itflowNotice,
              tone: itflowNotice.startsWith('⚠') ? 'error' : 'success',
              onDismiss: () => setItflowNotice(null)
            });
          }
          if (resticNotice) {
            out.push({
              id: 'dev-restic',
              message: resticNotice,
              tone: resticNotice.startsWith('⚠') ? 'error' : 'success',
              onDismiss: () => setResticNotice(null)
            });
          }
          if (oemActionNotice) {
            out.push({
              id: 'dev-oem',
              message: oemActionNotice,
              tone: /fail|error|⚠/i.test(oemActionNotice) ? 'error' : 'info',
              onDismiss: () => setOemActionNotice(null)
            });
          }
          if (fieldsSavedNotice) {
            out.push({
              id: 'dev-fields-saved',
              message: 'Attributes saved successfully and synchronized across policy inheritance hierarchy.',
              tone: 'success',
              onDismiss: () => setFieldsSavedNotice(false)
            });
          }
          if (fieldsErrorNotice) {
            out.push({
              id: 'dev-fields-err',
              message: fieldsErrorNotice,
              tone: 'error',
              onDismiss: () => setFieldsErrorNotice(null)
            });
          }
          return out;
        })()}
      />

      <DeviceActionsModal
        isOpen={showActionsModal}
        onClose={() => setShowActionsModal(false)}
        device={effectiveDevice}
        deviceStatus={deviceStatus}
        enabledModules={enabledModules}
        wakingUp={wakingUp}
        enablingWol={enablingWol}
        onWakeOnLan={handleWakeOnLan}
        onEnableWol={handleEnableWol}
      />

      {/* Step-Up MFA Modals */}
      <MfaChallengeModal
        isOpen={showBitlockerMfa}
        onClose={() => setShowBitlockerMfa(false)}
        onSuccess={() => {
          setShowBitlockerMfa(false);
          void handleBitlockerMfaSuccess();
        }}
        title="Step-Up MFA: Reveal BitLocker Recovery Key"
        description={`Enter your 6-digit authenticator code to decrypt and view the BitLocker Drive Encryption volume key for ${device.hostname}.`}
        secretType="bitlocker_key"
        deviceId={device.id}
      />

      <MfaChallengeModal
        isOpen={showElevateMfa}
        onClose={() => {
          setShowElevateMfa(false);
          setCustomPassword('');
        }}
        onSuccess={() => {
          setShowElevateMfa(false);
          void handleElevateAgent();
        }}
        title="Step-Up MFA: Remote LAPS Self-Elevation"
        description={`Verify your TOTP authenticator or recovery code to inject vaulted LAPS credentials into ${device.hostname}.`}
        secretType="laps_password"
        deviceId={device.id}
      />

      <MfaChallengeModal
        isOpen={showSecretFieldMfa}
        onClose={() => {
          setShowSecretFieldMfa(false);
          setPendingSecretFieldId(null);
        }}
        onSuccess={() => {
          const targetField = pendingSecretFieldId;
          setShowSecretFieldMfa(false);
          setPendingSecretFieldId(null);
          if (targetField) {
            void handleToggleRevealSecretField(targetField);
          }
        }}
        title="Step-Up MFA: Reveal Encrypted Custom Attribute"
        description={`Verify your 6-digit authenticator or recovery code to decrypt this vaulted custom field on ${device.hostname}.`}
        secretType="custom_field_secret"
        deviceId={device.id}
      />

      <MfaChallengeModal
        isOpen={showOsKeyMfa}
        onClose={() => setShowOsKeyMfa(false)}
        onSuccess={() => {
          setShowOsKeyMfa(false);
          void handleRevealOsKey();
        }}
        title="Step-Up MFA: Reveal OS Product Key"
        description={`Verify your 6-digit authenticator code to decrypt the escrowed OS product/license key for ${device.hostname}.`}
        secretType="os_product_key"
        deviceId={device.id}
      />

      <MfaChallengeModal
        isOpen={showAmtMebxMfa}
        onClose={() => setShowAmtMebxMfa(false)}
        onSuccess={() => {
          setShowAmtMebxMfa(false);
          if (amtMebxMfaMode === 'provision') {
            void handleProvisionMebx();
          } else {
            void handleRevealAmtMebx();
          }
        }}
        title={
          amtMebxMfaMode === 'provision'
            ? 'Step-Up MFA: Generate Intel AMT MEBx Credential'
            : 'Step-Up MFA: Reveal Intel AMT MEBx Credential'
        }
        description={
          amtMebxMfaMode === 'provision'
            ? `Verify your 6-digit authenticator code to generate and vault a randomized MEBx administrator password for ${device.hostname}.`
            : `Verify your 6-digit authenticator code to decrypt the per-device MEBx administrator password for ${device.hostname}.`
        }
        secretType="amt_mebx_password"
        deviceId={device.id}
      />
    </div>
  );
};

export const DeviceDetailView: React.FC<DeviceDetailViewProps> = (props) => {
  return <DeviceDetailViewInner key={props.device.id} {...props} />;
};
