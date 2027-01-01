import type {
  AuthUser,
  CustomFieldDefinition,
  Device,
  DeviceBackupJob,
  DeviceHardwareDetails,
  DeviceItflowStatus,
  DeviceNote,
  DeviceRelayAssignments,
  DocumentationArticle,
  HardwareHistoryItem,
  NetworkHistoryItem,
  OemWarranty,
  QuickSupportSession,
  SessionRecording,
  Settings,
  SoftwareItem,
  TelemetryHistoryResponse,
  WakeOnLanResult
} from '../../types/index.js';
import type { OemDriverUpdatesResponse } from '../../services/api.js';
import type { EnabledModulesMap } from '../../utils/modules.js';

export type QuickSupportSessionStatus = QuickSupportSession['status'];

export type DeviceDetailTab =
  | 'overview'
  | 'performance'
  | 'hardware'
  | 'history'
  | 'software'
  | 'compliance'
  | 'attributes'
  | 'chat';

export type TelemetryRange = '1h' | '6h' | '24h' | '7d' | '30d' | '90d' | '180d' | '360d';

export type AmtPowerAction =
  | 'power_on'
  | 'hard_off'
  | 'graceful_off'
  | 'hard_reset'
  | 'power_cycle'
  | 'boot_bios'
  | 'boot_sol';

export type ElevationCredentialSource = 'laps' | 'custom_admin' | 'end_user_uac';
export type ElevationAction = 'elevate_session' | 'elevate_temp_session' | 'promote_permanent_service';

export interface ElevateRemoteAgentResult {
  success: boolean;
  promotedToPermanentService?: boolean;
  elevationAction?: string;
  elevated?: boolean;
  privilege_level?: string;
  newPrivilegeLevel?: string;
  mfaRequired?: boolean;
  message?: string;
  error?: string;
}
export type OffboardLapsOverride =
  | 'policy_default'
  | 'remove_account'
  | 'disable_account'
  | 'keep_account_rotate_final'
  | 'keep_account_as_is';

export type LifecycleState = 'active' | 'pending_offboard' | 'archived';

export interface DeviceDetailViewProps {
  device: Device;
  onBack: () => void;
  onOpenRemote: (device: Device, isGhost: boolean) => void;
  onOpenBgTools: (device: Device, initialTab?: string) => void;
  onOpenLaps: (device: Device) => void;
  onOpenQuarantine: (device: Device) => void;
  onOpenTaskLog?: () => void;
  currentUser?: AuthUser | null;
  settings?: Settings | null;
  enabledModules?: EnabledModulesMap;
  onRefreshFleet?: () => void;
}

export interface ExtendedTelemetryData {
  hasOsProductKey: boolean;
  smartDetails: Array<Record<string, unknown>>;
  avProducts: Array<Record<string, unknown>>;
  oemDrivers: Array<Record<string, unknown>>;
  pendingRebootReasons: string[];
}

export interface BackupStorageTargetItem {
  id: string;
  name?: string;
  target_type?: string;
  [key: string]: unknown;
}

export type ResticSnapshotItem = Record<string, unknown>;

export interface ResticSnapshotFileItem {
  path: string;
  name: string;
  type: string;
  size?: number;
  mtime?: string;
}

export interface BannerAckItem {
  id: string;
  device_id: string;
  notice_id: string;
  banner_type: string;
  action: string;
  snooze_minutes: number;
  acknowledged_by: string;
  created_at: string;
}

export interface OemDriverUpdatesPayload extends Partial<OemDriverUpdatesResponse> {
  error?: string;
}

export interface ConfirmModalConfig {
  title: string;
  description: string;
  confirmLabel?: string;
  variant?: 'danger' | 'warning';
  requireTypedText?: string;
  typedPrompt?: string;
  onConfirm: () => Promise<void> | void;
}

export interface ResticRestoreRequest {
  snapshotId: string;
  includePaths?: string[];
  defaultPath: string;
}

export interface WarrantyDraft {
  manufacturer: string;
  serial_number: string;
  purchase_date: string;
  warranty_expiration: string;
  service_level: string;
  status: string;
  notes: string;
}

export interface LiveMetricsSnapshot {
  cpu: number;
  ram: number;
  ramTotal: number;
  diskFree: number;
  diskTotal: number;
  netRxMbps: number;
  netTxMbps: number;
  netMbpsStr: string;
}

export interface DeviceSharedViewContext {
  device: Device;
  deviceStatus: Device['status'];
  canMutate: boolean;
  currentUser?: AuthUser | null;
  settings?: Settings | null;
  enabledModules: EnabledModulesMap;
  relayAssignments: DeviceRelayAssignments | null;
  warranty: OemWarranty | null;
  extendedTelemetry: ExtendedTelemetryData | null;
  hardwareDetails: DeviceHardwareDetails | null;
  telemetryHistory: TelemetryHistoryResponse | null;
  telemetryRange: TelemetryRange;
  customFields: CustomFieldDefinition[];
  softwareItems: SoftwareItem[];
  hardwareHistory: HardwareHistoryItem[];
  networkHistory: NetworkHistoryItem[];
  notes: DeviceNote[];
  recordings: SessionRecording[];
  backupJobs: DeviceBackupJob[];
  linkedDocs: DocumentationArticle[];
  itflowInfo: DeviceItflowStatus | null;
  wolChainResult: WakeOnLanResult | null;
}
