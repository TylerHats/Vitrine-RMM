import type {
  ActiveAuthSession,
  BackupPolicy,
  CustomFieldDefinition,
  CustomRole,
  LocalMeshCentralDetection,
  MeshServer,
  MaintenanceWindow,
  Policy,
  RbacUser,
  ScopedApiKey,
  Settings,
  SystemBackupItem,
  Tenant,
  UpdaterStatus
} from '../../types/index.js';
import type { fetchAmtStatus, fetchRelays } from '../../services/api.js';
import type { EnabledModulesMap } from '../../utils/modules.js';

export type SettingsSectionId =
  | 'all'
  | 'users'
  | 'modules'
  | 'branding'
  | 'agents'
  | 'security'
  | 'policies'
  | 'notifications'
  | 'updates';

export type ConcreteSettingsSectionId = Exclude<SettingsSectionId, 'all'>;

export interface SettingsTabDescriptor {
  id: SettingsSectionId;
  label: string;
}

export type SettingsResourceKey =
  | 'users'
  | 'activeSessions'
  | 'customRoles'
  | 'tenants'
  | 'relays'
  | 'amtStatus'
  | 'quicksupportPolicy'
  | 'localMesh'
  | 'meshServers'
  | 'mfaEnrollment'
  | 'apiKeys'
  | 'customFields'
  | 'maintenanceWindows'
  | 'backupPolicies'
  | 'systemBackups'
  | 'updaterStatus'
  | 'systemHealth';

export interface ConfirmModalRequest {
  title: string;
  description: string;
  confirmLabel?: string;
  cancelLabel?: string;
  variant?: 'danger' | 'warning';
  requireTypedText?: string;
  typedPrompt?: string;
  onConfirm: () => Promise<void> | void;
}

export interface PendingMfaAction {
  title: string;
  secretType: string;
  onVerified: () => void | Promise<void>;
}

export interface BackupStorageSummary {
  usedBytes: number;
  quotaMb: number;
  retentionCount: number;
  currentAppSchemaVersion: number;
}

export interface SystemHealthSnapshot {
  status: string;
  version: string;
  uptime: number;
  meshBridge: {
    connected: boolean;
    configured: boolean;
    activeTunnels: number;
  };
}

export interface MfaEnrollmentInfo {
  totpEnabled: boolean;
  confirmed?: boolean;
  secretRedacted?: boolean;
  secretBase32: string | null;
  otpAuthUri: string | null;
  qrSvg?: string | null;
  qrCodeSvg?: string | null;
  remainingRecoveryCodes: number;
}

export interface SchemaMismatchModalState {
  backup: SystemBackupItem;
  backupSchemaVersion: number;
  appSchemaVersion: number;
  warningMessage: string;
}

export type AmtStatusSnapshot = Awaited<ReturnType<typeof fetchAmtStatus>>;
export type RelayConfigSnapshot = Awaited<ReturnType<typeof fetchRelays>>;

export interface QuickSupportProfileDraft {
  brandName: string;
  iconUrl: string;
  themeMode: 'inherit' | 'system' | 'dark' | 'light';
  tooltip: string;
  enabled: boolean;
}

export interface AmtDraftState {
  fqdn: string;
  port: number;
  certPem: string;
  keyPem: string;
  hasKey: boolean;
  randomizeMebx: boolean;
  dirty: boolean;
}

export interface SettingsViewProps {
  settings: Settings;
  onUpdated: (s: Settings) => void;
  onOpenWizard: () => void;
  tenants?: Tenant[];
}

export type RefreshResourcesFn = (keys: SettingsResourceKey[]) => Promise<void>;
export type RequestConfirmFn = (req: ConfirmModalRequest) => void;
export type RequestMfaRetryFn = (action: PendingMfaAction) => void;
export type UpdateFormFieldFn = <K extends keyof Settings>(key: K, value: Settings[K]) => void;
export type UpdateFormFieldsFn = (patch: Partial<Settings>) => void;
export type ApplyPersistedPatchFn = (
  patch: Partial<Settings>,
  fullSettings?: Settings
) => void;

export interface UsersClientsTabProps {
  users: RbacUser[];
  tenants: Tenant[];
  customRoles: CustomRole[];
  availablePermissions: string[];
  activeSessions: ActiveAuthSession[];
  currentSessionPrefix: string | null;
  relayConfig: RelayConfigSnapshot | null;
  refreshResources: RefreshResourcesFn;
  requestConfirm: RequestConfirmFn;
  requestMfaRetry: RequestMfaRetryFn;
}

export interface FeatureModulesTabProps {
  enabledModules: EnabledModulesMap;
  setEnabledModules: React.Dispatch<React.SetStateAction<EnabledModulesMap>>;
  amtStatus: AmtStatusSnapshot | null;
  amtDraft: AmtDraftState;
  setAmtDraft: React.Dispatch<React.SetStateAction<AmtDraftState>>;
  applyPersistedPatch: ApplyPersistedPatchFn;
  refreshResources: RefreshResourcesFn;
  requestMfaRetry: RequestMfaRetryFn;
}

export interface BrandingPortalTabProps {
  formData: Settings;
  updateFormField: UpdateFormFieldFn;
  applyPersistedPatch: ApplyPersistedPatchFn;
  qsProfile: QuickSupportProfileDraft;
  setQsProfile: React.Dispatch<React.SetStateAction<QuickSupportProfileDraft>>;
  onBannerNotice: (message: string, isError: boolean) => void;
  requestMfaRetry: RequestMfaRetryFn;
  refreshResources: RefreshResourcesFn;
}

export interface AgentsSigningProxyTabProps {
  formData: Settings;
  dirtyFields: ReadonlySet<keyof Settings>;
  updateFormField: UpdateFormFieldFn;
  updateFormFields: UpdateFormFieldsFn;
  applyPersistedPatch: ApplyPersistedPatchFn;
  localMesh: LocalMeshCentralDetection | null;
  meshServers: MeshServer[];
  meshTokenHasSaved: boolean;
  savedMeshTokenValue?: string;
  refreshResources: RefreshResourcesFn;
  requestConfirm: RequestConfirmFn;
  requestMfaRetry: RequestMfaRetryFn;
}

export interface SecurityMfaApiTabProps {
  mfaInfo: MfaEnrollmentInfo | null;
  apiKeys: ScopedApiKey[];
  tenants: Tenant[];
  refreshResources: RefreshResourcesFn;
  requestConfirm: RequestConfirmFn;
  requestMfaRetry: RequestMfaRetryFn;
  onSettingsUpdated?: (updated: Settings) => void;
}

export interface PoliciesFieldsBackupTabProps {
  customFieldDefs: CustomFieldDefinition[];
  maintenanceWindows: MaintenanceWindow[];
  backupPolicies: BackupPolicy[];
  tenants: Tenant[];
  refreshResources: RefreshResourcesFn;
  requestConfirm: RequestConfirmFn;
}

export interface IntegrationsSmtpWarrantyTabProps {
  formData: Settings;
  dirtyFields: ReadonlySet<keyof Settings>;
  updateFormField: UpdateFormFieldFn;
  tenants?: Tenant[];
  requestMfaRetry?: RequestMfaRetryFn;
  onItflowSetupCompleted?: () => Promise<void> | void;
}

export interface UpdatesBackupsTabProps {
  formData: Settings;
  dirtyFields: ReadonlySet<keyof Settings>;
  updateFormField: UpdateFormFieldFn;
  applyPersistedPatch: ApplyPersistedPatchFn;
  updaterStatus: UpdaterStatus | null;
  systemHealth: SystemHealthSnapshot | null;
  tenants: Tenant[];
  backups: SystemBackupItem[];
  backupStorage: BackupStorageSummary;
  revealedBackupKey: string | null;
  setRevealedBackupKey: React.Dispatch<React.SetStateAction<string | null>>;
  onRevealBackupKey: () => Promise<void>;
  onDownloadBackupKeyKit: (passphrase: string) => void;
  refreshResources: RefreshResourcesFn;
  requestConfirm: RequestConfirmFn;
  requestMfaRetry: RequestMfaRetryFn;
}

export type QuickSupportPolicy = Policy;
