import React, { Suspense, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Copy,
  Download,
  KeyRound
} from 'lucide-react';
import type {
  ActiveAuthSession,
  BackupPolicy,
  CustomFieldDefinition,
  CustomRole,
  LocalMeshCentralDetection,
  MaintenanceWindow,
  MeshServer,
  RbacUser,
  ScopedApiKey,
  Settings,
  SystemBackupItem,
  Tenant,
  UpdaterStatus
} from '../types/index.js';
import {
  acknowledgeBackupRecoveryKey,
  fetchActiveSessions,
  fetchAmtStatus,
  fetchBackupPolicies,
  fetchCustomFields,
  fetchCustomRoles,
  fetchLocalMeshCentralStatus,
  fetchMaintenanceWindows,
  fetchMeshServers,
  fetchMfaEnrollment,
  fetchPolicies,
  fetchRelays,
  fetchScopedApiKeys,
  fetchSettings,
  fetchSystemBackups,
  fetchSystemHealth,
  fetchTenants,
  fetchUpdaterStatus,
  fetchUsers,
  revealBackupRecoveryKey,
  updateSettings
} from '../services/api.js';
import { copyToClipboard } from '../utils/clipboard.js';
import { resolveEnabledModules, type EnabledModulesMap } from '../utils/modules.js';
import { sanitizeSafeUrl } from '../utils/urlSafety.js';
import { ConfirmActionModal } from '../components/ConfirmActionModal.js';
import { ErrorBoundary } from '../components/ErrorBoundary.js';
import { MfaChallengeModal } from '../components/MfaChallengeModal.js';
import {
  ALL_SETTINGS_RESOURCES,
  SAVEABLE_SECTIONS,
  SETTINGS_TABS,
  TAB_REQUIRED_RESOURCES,
  getErrorMessage,
  isErrorMessage,
  normalizeInstallerDownloadRole,
  parseMeshTokenPair
} from './settings/helpers.js';
import type {
  AmtDraftState,
  AmtStatusSnapshot,
  BackupStorageSummary,
  ConfirmModalRequest,
  MfaEnrollmentInfo,
  PendingMfaAction,
  QuickSupportProfileDraft,
  RelayConfigSnapshot,
  SettingsResourceKey,
  SettingsSectionId,
  SettingsViewProps,
  SystemHealthSnapshot
} from './settings/types.js';
const UsersClientsTab = React.lazy(() => import('./settings/UsersClientsTab.js').then((m) => ({ default: m.UsersClientsTab })));
const FeatureModulesTab = React.lazy(() => import('./settings/FeatureModulesTab.js').then((m) => ({ default: m.FeatureModulesTab })));
const BrandingPortalTab = React.lazy(() => import('./settings/BrandingPortalTab.js').then((m) => ({ default: m.BrandingPortalTab })));
const AgentsSigningProxyTab = React.lazy(() => import('./settings/AgentsSigningProxyTab.js').then((m) => ({ default: m.AgentsSigningProxyTab })));
const SecurityMfaApiTab = React.lazy(() => import('./settings/SecurityMfaApiTab.js').then((m) => ({ default: m.SecurityMfaApiTab })));
const PoliciesFieldsBackupTab = React.lazy(() => import('./settings/PoliciesFieldsBackupTab.js').then((m) => ({ default: m.PoliciesFieldsBackupTab })));
const IntegrationsSmtpWarrantyTab = React.lazy(() => import('./settings/IntegrationsSmtpWarrantyTab.js').then((m) => ({ default: m.IntegrationsSmtpWarrantyTab })));
const UpdatesBackupsTab = React.lazy(() => import('./settings/UpdatesBackupsTab.js').then((m) => ({ default: m.UpdatesBackupsTab })));

export const SettingsView: React.FC<SettingsViewProps> = ({
  settings,
  onUpdated,
  onOpenWizard,
  tenants: propTenants
}) => {
  const [activeSection, setActiveSection] = useState<SettingsSectionId>('users');

  // Track user-edited form fields separately from server-synced settings so
  // auxiliary actions and scoped refreshes never clobber unsaved edits or
  // falsely mark untouched tabs dirty.
  const [formDraft, setFormDraft] = useState<Partial<Settings>>({});
  const [persistedOverlay, setPersistedOverlay] = useState<{
    forSettings: Settings;
    patch: Partial<Settings>;
  }>({ forSettings: settings, patch: {} });

  const formData = useMemo<Settings>(() => {
    const activeOverlay = persistedOverlay.forSettings === settings ? persistedOverlay.patch : {};
    return { ...settings, ...activeOverlay, ...formDraft };
  }, [settings, persistedOverlay, formDraft]);

  const dirtyFields = useMemo(
    () => new Set<keyof Settings>(Object.keys(formDraft) as Array<keyof Settings>),
    [formDraft]
  );
  const isDirty = dirtyFields.size > 0;

  const updateFormField = useCallback(<K extends keyof Settings>(key: K, value: Settings[K]) => {
    setFormDraft((prev) => ({ ...prev, [key]: value }));
  }, []);

  const updateFormFields = useCallback((patch: Partial<Settings>) => {
    setFormDraft((prev) => ({ ...prev, ...patch }));
  }, []);

  const applyPersistedPatch = useCallback(
    (patch: Partial<Settings>, fullSettings?: Settings) => {
      const patchedKeys = Object.keys(patch) as Array<keyof Settings>;
      setFormDraft((prev) => {
        if (patchedKeys.length === 0) return prev;
        const next = { ...prev };
        for (const k of patchedKeys) {
          delete next[k];
        }
        return next;
      });
      const nextSettings: Settings = fullSettings
        ? { ...fullSettings }
        : { ...settings, ...patch };
      setPersistedOverlay((prev) => ({
        forSettings: settings,
        patch: prev.forSettings === settings ? { ...prev.patch, ...patch } : { ...patch }
      }));
      onUpdated(nextSettings);
    },
    [onUpdated, settings]
  );

  const [saving, setSaving] = useState(false);
  const [saveBanner, setSaveBanner] = useState<string | null>(null);
  const [saveBannerIsError, setSaveBannerIsError] = useState(false);

  const saveBannerTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const topCopyTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      if (saveBannerTimerRef.current !== null) clearTimeout(saveBannerTimerRef.current);
      if (topCopyTimerRef.current !== null) clearTimeout(topCopyTimerRef.current);
    };
  }, []);

  const showTimedBanner = useCallback((message: string, isError: boolean) => {
    setSaveBannerIsError(isError);
    setSaveBanner(message);
    if (saveBannerTimerRef.current !== null) {
      clearTimeout(saveBannerTimerRef.current);
      saveBannerTimerRef.current = null;
    }
    if (!isError) {
      saveBannerTimerRef.current = setTimeout(() => {
        if (mountedRef.current) setSaveBanner(null);
      }, 4000);
    }
  }, []);

  // Scoped tab resource states
  const [users, setUsers] = useState<RbacUser[]>([]);
  const [tenants, setTenants] = useState<Tenant[]>(propTenants || []);
  const [customRoles, setCustomRoles] = useState<CustomRole[]>([]);
  const [availablePermissions, setAvailablePermissions] = useState<string[]>([]);
  const [activeSessions, setActiveSessions] = useState<ActiveAuthSession[]>([]);
  const [currentSessionPrefix, setCurrentSessionPrefix] = useState<string | null>(null);
  const [relayConfig, setRelayConfig] = useState<RelayConfigSnapshot | null>(null);

  const [enabledModules, setEnabledModules] = useState<EnabledModulesMap>(() =>
    resolveEnabledModules(settings?.enabled_modules || settings?.enabled_modules_json)
  );
  const [amtStatus, setAmtStatus] = useState<AmtStatusSnapshot | null>(null);
  const [amtDraft, setAmtDraft] = useState<AmtDraftState>(() => ({
    fqdn: settings?.amt_mps_fqdn || '',
    port: Number(settings?.amt_mps_port || 4433),
    certPem: settings?.amt_mps_tls_cert_pem || '',
    keyPem: '',
    hasKey: Boolean(settings?.has_amt_mps_tls_key),
    randomizeMebx: Boolean(settings?.amt_randomize_mebx_passwords),
    dirty: false
  }));

  const [qsProfile, setQsProfile] = useState<QuickSupportProfileDraft>({
    brandName: '',
    iconUrl: '',
    themeMode: 'inherit',
    tooltip: '',
    enabled: true
  });

  const [localMesh, setLocalMesh] = useState<LocalMeshCentralDetection | null>(null);
  const [meshServers, setMeshServers] = useState<MeshServer[]>([]);

  const [mfaInfo, setMfaInfo] = useState<MfaEnrollmentInfo | null>(null);
  const [apiKeys, setApiKeys] = useState<ScopedApiKey[]>([]);

  const [customFieldDefs, setCustomFieldDefs] = useState<CustomFieldDefinition[]>([]);
  const [maintenanceWindows, setMaintenanceWindows] = useState<MaintenanceWindow[]>([]);
  const [backupPolicies, setBackupPolicies] = useState<BackupPolicy[]>([]);

  const [backups, setBackups] = useState<SystemBackupItem[]>([]);
  const [backupStorage, setBackupStorage] = useState<BackupStorageSummary>({
    usedBytes: 0,
    quotaMb: 5120,
    retentionCount: 14,
    currentAppSchemaVersion: 16
  });
  const [updaterStatus, setUpdaterStatus] = useState<UpdaterStatus | null>(null);
  const [systemHealth, setSystemHealth] = useState<SystemHealthSnapshot | null>(null);

  const [revealedBackupKey, setRevealedBackupKey] = useState<string | null>(null);
  const [copiedTopBackupKey, setCopiedTopBackupKey] = useState(false);
  const [showBackupKeyMfa, setShowBackupKeyMfa] = useState(false);
  const [pendingMfaAction, setPendingMfaAction] = useState<PendingMfaAction | null>(null);
  const [confirmRequest, setConfirmRequest] = useState<ConfirmModalRequest | null>(null);
  const [confirmLoading, setConfirmLoading] = useState(false);

  const loadedResourcesRef = useRef<Set<SettingsResourceKey>>(new Set());
  const inFlightResourcesRef = useRef<Map<SettingsResourceKey, Promise<void>>>(new Map());

  const fetchSingleResource = useCallback(async (key: SettingsResourceKey) => {
    switch (key) {
      case 'users': {
        const list = await fetchUsers();
        if (mountedRef.current) setUsers(list);
        break;
      }
      case 'activeSessions': {
        const res = await fetchActiveSessions();
        if (!mountedRef.current) return;
        if (res.sessions) setActiveSessions(res.sessions);
        if (res.currentSessionPrefix !== undefined) {
          setCurrentSessionPrefix(res.currentSessionPrefix || null);
        }
        break;
      }
      case 'customRoles': {
        const res = await fetchCustomRoles();
        if (!mountedRef.current) return;
        if (res.roles) setCustomRoles(res.roles);
        if (res.availablePermissions) setAvailablePermissions(res.availablePermissions);
        break;
      }
      case 'tenants': {
        const list = await fetchTenants();
        if (mountedRef.current) setTenants(list);
        break;
      }
      case 'relays': {
        const res = await fetchRelays();
        if (mountedRef.current) setRelayConfig(res);
        break;
      }
      case 'amtStatus': {
        const amt = await fetchAmtStatus();
        if (!mountedRef.current) return;
        setAmtStatus(amt);
        if (amt?.prerequisites) {
          setAmtDraft((prev) =>
            prev.dirty
              ? prev
              : {
                  fqdn: prev.fqdn || amt.prerequisites.amt_mps_fqdn || '',
                  port: amt.prerequisites.amt_mps_port || 4433,
                  certPem: prev.certPem,
                  keyPem: '',
                  hasKey: Boolean(amt.prerequisites.hasKey),
                  randomizeMebx: Boolean(amt.prerequisites.amt_randomize_mebx_passwords),
                  dirty: false
                }
          );
        }
        break;
      }
      case 'quicksupportPolicy': {
        const list = await fetchPolicies();
        if (!mountedRef.current) return;
        const qs = list.find((p) => p.id === 'pol-quicksupport' || p.tier === 'quicksupport');
        if (qs) {
          const mode = qs.tray_theme_mode;
          setQsProfile({
            brandName: qs.tray_brand_name || '',
            iconUrl: qs.tray_icon_url || '',
            themeMode:
              mode === 'system' || mode === 'dark' || mode === 'light' ? mode : 'inherit',
            tooltip: qs.tray_tooltip || '',
            enabled: qs.tray_enabled !== 0 && qs.tray_enabled !== false
          });
        }
        break;
      }
      case 'localMesh': {
        const info = await fetchLocalMeshCentralStatus();
        if (mountedRef.current) setLocalMesh(info);
        break;
      }
      case 'meshServers': {
        const list = await fetchMeshServers();
        if (mountedRef.current) setMeshServers(list);
        break;
      }
      case 'mfaEnrollment': {
        const info = await fetchMfaEnrollment();
        if (mountedRef.current) setMfaInfo(info);
        break;
      }
      case 'apiKeys': {
        const list = await fetchScopedApiKeys();
        if (mountedRef.current) setApiKeys(list);
        break;
      }
      case 'customFields': {
        const list = await fetchCustomFields();
        if (mountedRef.current) setCustomFieldDefs(list);
        break;
      }
      case 'maintenanceWindows': {
        const list = await fetchMaintenanceWindows();
        if (mountedRef.current) setMaintenanceWindows(list);
        break;
      }
      case 'backupPolicies': {
        const list = await fetchBackupPolicies();
        if (mountedRef.current) setBackupPolicies(list);
        break;
      }
      case 'systemBackups': {
        const res = await fetchSystemBackups();
        if (!mountedRef.current) return;
        if (res.backups) setBackups(res.backups);
        if (res.storage) {
          setBackupStorage({
            usedBytes: res.storage.usedBytes,
            quotaMb: res.storage.maxStorageMb,
            retentionCount: res.storage.retentionCount,
            currentAppSchemaVersion: res.storage.targetSoftwareSchemaVersion
          });
        }
        break;
      }
      case 'updaterStatus': {
        const st = await fetchUpdaterStatus();
        if (mountedRef.current) setUpdaterStatus(st);
        break;
      }
      case 'systemHealth': {
        const health = await fetchSystemHealth();
        if (mountedRef.current) setSystemHealth(health);
        break;
      }
    }
  }, []);

  const loadSingleResource = useCallback(
    async (key: SettingsResourceKey, forceRefresh: boolean): Promise<void> => {
      if (!forceRefresh && loadedResourcesRef.current.has(key)) {
        return;
      }
      const existingInFlight = inFlightResourcesRef.current.get(key);
      if (existingInFlight) {
        await existingInFlight;
        if (!forceRefresh) return;
      }
      const job = fetchSingleResource(key)
        .then(() => {
          loadedResourcesRef.current.add(key);
        })
        .catch(() => {
          // Individual resource endpoints handle empty states gracefully
        })
        .finally(() => {
          if (inFlightResourcesRef.current.get(key) === job) {
            inFlightResourcesRef.current.delete(key);
          }
        });
      inFlightResourcesRef.current.set(key, job);
      await job;
    },
    [fetchSingleResource]
  );

  const loadResources = useCallback(
    async (keys: SettingsResourceKey[], forceRefresh: boolean): Promise<void> => {
      await Promise.all(keys.map((key) => loadSingleResource(key, forceRefresh)));
    },
    [loadSingleResource]
  );

  const refreshResources = useCallback(
    async (keys: SettingsResourceKey[]): Promise<void> => {
      // Only refresh keys that are needed or already loaded to avoid fetching unused tabs
      const targetKeys = keys.filter(
        (k) =>
          loadedResourcesRef.current.has(k) ||
          (activeSection === 'all'
            ? ALL_SETTINGS_RESOURCES.includes(k)
            : TAB_REQUIRED_RESOURCES[activeSection].includes(k))
      );
      if (targetKeys.length === 0) return;
      await loadResources(targetKeys, true);
    },
    [activeSection, loadResources]
  );

  useEffect(() => {
    const keys =
      activeSection === 'all' ? ALL_SETTINGS_RESOURCES : TAB_REQUIRED_RESOURCES[activeSection];
    if (keys.length === 0) return;
    void loadResources(keys, false);
  }, [activeSection, loadResources]);

  const performSave = async () => {
    setSaving(true);
    const normalizedPayload: Settings = {
      ...formData,
      installer_download_role: normalizeInstallerDownloadRole(formData.installer_download_role),
      smtp_port: Number(formData.smtp_port) || 587,
      backup_retention_count: Math.max(1, Number(formData.backup_retention_count) || 14),
      backup_max_storage_mb: Math.max(128, Number(formData.backup_max_storage_mb) || 5120),
      session_idle_timeout_min:
        formData.session_idle_timeout_min !== undefined
          ? Math.max(5, Number(formData.session_idle_timeout_min) || 30)
          : undefined
    };
    try {
      const res = await updateSettings(normalizedPayload);
      if (res.mfaRequired) {
        setPendingMfaAction({
          title: 'Step-Up MFA: Save Global RMM Configuration',
          secretType: 'system_settings',
          onVerified: () => performSave()
        });
        return;
      }
      if (res.success) {
        setFormDraft({});
        setPersistedOverlay({ forSettings: settings, patch: res.settings });
        onUpdated(res.settings);
        showTimedBanner(
          'Settings, White-Labeling, Vaulted Secrets & Compliance Policies saved successfully.',
          false
        );
      } else {
        showTimedBanner(`Error saving settings: ${res.error || 'Unknown error'}`, true);
      }
    } catch (err: unknown) {
      showTimedBanner(`Error saving settings: ${getErrorMessage(err)}`, true);
    } finally {
      setSaving(false);
    }
  };

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    if (formData.brand_logo_url && !sanitizeSafeUrl(formData.brand_logo_url)) {
      showTimedBanner('Error: Brand logo URL must start with https://, http://, or a relative /path.', true);
      return;
    }
    const qsPath = String(formData.quicksupport_url_path || '').trim();
    if (qsPath && (!qsPath.startsWith('/') || qsPath.startsWith('//'))) {
      showTimedBanner('Error: QuickSupport URL Path must be a valid single-slash route such as /remote.', true);
      return;
    }
    const smtpPortVal = formData.smtp_port;
    if (smtpPortVal !== undefined && String(smtpPortVal) !== '') {
      const p = Number(smtpPortVal);
      if (!Number.isInteger(p) || p < 1 || p > 65535) {
        showTimedBanner('Error: Outbound SMTP Port must be between 1 and 65535.', true);
        return;
      }
    }
    const smtpFrom = String(formData.smtp_from || '').trim();
    if (smtpFrom && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(smtpFrom)) {
      showTimedBanner('Error: Outbound SMTP From Address must be a valid email address.', true);
      return;
    }
    const retCount = formData.backup_retention_count;
    if (retCount !== undefined && String(retCount) !== '' && Number(retCount) < 1) {
      showTimedBanner('Error: Backup Retention Count must be at least 1.', true);
      return;
    }
    const quotaMb = formData.backup_max_storage_mb;
    if (quotaMb !== undefined && String(quotaMb) !== '' && Number(quotaMb) < 128) {
      showTimedBanner('Error: Local Backup Storage Quota must be at least 128 MB.', true);
      return;
    }
    await performSave();
  };

  const handleRevealBackupKey = async () => {
    try {
      const res = await revealBackupRecoveryKey();
      if (res.mfaRequired) {
        setShowBackupKeyMfa(true);
        return;
      }
      if (res.success && res.passphrase) {
        setRevealedBackupKey(res.passphrase);
        applyPersistedPatch({ backup_key_acknowledged: 1 });
      } else {
        showTimedBanner(`Unable to reveal recovery key: ${res.error || 'Unknown error'}`, true);
      }
    } catch (err: unknown) {
      showTimedBanner(`Unable to reveal recovery key: ${getErrorMessage(err, 'Connection error')}`, true);
    }
  };

  const handleAcknowledgeBackupKey = async () => {
    try {
      const res = await acknowledgeBackupRecoveryKey();
      if (res.success) {
        applyPersistedPatch({ backup_key_acknowledged: 1 });
        showTimedBanner('Backup Encryption Passphrase marked as escrowed offline.', false);
      } else if (res.error) {
        showTimedBanner(`Unable to mark recovery key escrowed: ${res.error}`, true);
      }
    } catch (err: unknown) {
      showTimedBanner(`Unable to mark recovery key escrowed: ${getErrorMessage(err, 'Connection error')}`, true);
    }
  };

  const handleItflowSetupCompleted = useCallback(async () => {
    try {
      const fresh = await fetchSettings();
      if (!mountedRef.current) return;
      applyPersistedPatch(
        {
          itflow_url: fresh.itflow_url,
          itflow_api_key: fresh.itflow_api_key,
          itflow_allow_self_signed: fresh.itflow_allow_self_signed
        },
        fresh
      );
      showTimedBanner('ITFlow setup completed and integration status refreshed.', false);
    } catch (err: unknown) {
      if (mountedRef.current) {
        showTimedBanner(
          `ITFlow setup saved, but settings refresh failed: ${getErrorMessage(err)}`,
          true
        );
      }
    }
  }, [applyPersistedPatch, showTimedBanner]);

  const handleDownloadBackupKeyKit = (passphrase: string) => {
    const content = [
      `${formData.brand_name || 'Vitrine RMM'} — Disaster Recovery Backup Encryption Key`,
      `Generated: ${new Date().toISOString()}`,
      '',
      'IMPORTANT: Store this passphrase in an external vault (1Password, Bitwarden, Keeper).',
      'Required to decrypt backup archives during server recovery or migration to a new host.',
      '',
      'Backup Encryption Passphrase:',
      passphrase
    ].join('\n');
    const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'vitrine-rmm-backup-encryption-key.txt';
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleConfirmModalAction = async () => {
    if (!confirmRequest || confirmLoading) return;
    setConfirmLoading(true);
    try {
      await confirmRequest.onConfirm();
    } finally {
      if (mountedRef.current) {
        setConfirmLoading(false);
        setConfirmRequest(null);
      }
    }
  };

  const showSection = (key: Exclude<SettingsSectionId, 'all'>) =>
    activeSection === 'all' || activeSection === key;

  const showStickySaveBar = SAVEABLE_SECTIONS.has(activeSection) || isDirty;
  const savedMeshTokenInfo = parseMeshTokenPair(settings.meshcentral_api_token);

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1.35rem' }} id="settings-view">
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '1rem' }}>
        <div>
          <h2 style={{ fontFamily: 'var(--font-heading)', fontSize: '1.5rem', fontWeight: 700, margin: 0 }}>
            System Settings &amp; Administration
          </h2>
          <span style={{ fontSize: '0.85rem', color: 'var(--text-muted)' }}>
            Organize users, built-in &amp; custom roles, white-labeling, remote engine links, code signing, SSO, and backups
          </span>
        </div>
        <button type="button" className="btn-glass btn-primary" onClick={onOpenWizard}>
          Launch Setup Wizard
        </button>
      </div>

      {/* Section Navigation Pills */}
      <div
        className="glass-card"
        style={{
          padding: '0.65rem 0.85rem',
          display: 'flex',
          flexWrap: 'wrap',
          gap: '0.45rem',
          alignItems: 'center',
          position: 'sticky',
          top: 'calc(var(--topbar-height) + 0.5rem)',
          zIndex: 15
        }}
      >
        {SETTINGS_TABS.map((tab) => (
          <button
            key={tab.id}
            type="button"
            className={`btn-glass ${activeSection === tab.id ? 'btn-primary' : ''}`}
            style={{
              padding: '0.35rem 0.78rem',
              fontSize: '0.76rem',
              fontWeight: activeSection === tab.id ? 700 : 500
            }}
            onClick={() => setActiveSection(tab.id)}
          >
            {tab.label}
          </button>
        ))}
      </div>

      {saveBanner && (
        <div
          className="glass-card"
          style={{
            padding: '0.85rem 1.25rem',
            background:
              saveBannerIsError || isErrorMessage(saveBanner)
                ? 'rgba(239, 68, 68, 0.14)'
                : 'rgba(16, 185, 129, 0.12)',
            borderColor:
              saveBannerIsError || isErrorMessage(saveBanner)
                ? 'rgba(239, 68, 68, 0.35)'
                : 'rgba(16, 185, 129, 0.35)',
            color: saveBannerIsError || isErrorMessage(saveBanner) ? 'var(--accent-danger)' : 'var(--accent-success)',
            fontSize: '0.85rem',
            fontWeight: 500
          }}
        >
          {saveBannerIsError || isErrorMessage(saveBanner) ? '⚠ ' : '✓ '}
          {saveBanner}
        </div>
      )}

      {(formData.backup_encryption_enabled ?? 1) !== 0 && !formData.backup_key_acknowledged && (
        <div
          className="glass-card"
          style={{
            padding: '1rem 1.25rem',
            background: 'rgba(245, 158, 11, 0.12)',
            borderColor: 'rgba(245, 158, 11, 0.45)',
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center',
            flexWrap: 'wrap',
            gap: '0.85rem'
          }}
          id="backup-key-reminder-banner"
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem', flex: 1, minWidth: '280px' }}>
            <AlertTriangle size={22} color="var(--accent-warning)" style={{ flexShrink: 0 }} />
            <div>
              <div style={{ fontWeight: 700, fontSize: '0.88rem', color: 'var(--accent-warning)' }}>
                Action Recommended: Escrow Your Disaster Recovery Backup Encryption Key
              </div>
              <div style={{ fontSize: '0.78rem', color: 'var(--text-muted)', marginTop: '0.15rem' }}>
                Encrypted server backup archives require your Backup Encryption Passphrase if you ever restore onto a new server. Verify with two-factor authentication to download your recovery kit, or set a custom passphrase in Backups below.
              </div>
            </div>
          </div>
          <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap' }}>
            <button
              type="button"
              className="btn-glass btn-primary"
              style={{ fontSize: '0.76rem', padding: '0.4rem 0.8rem' }}
              onClick={handleRevealBackupKey}
            >
              <KeyRound size={14} /> Reveal / Export Recovery Key (MFA)
            </button>
            <button
              type="button"
              className="btn-glass"
              style={{ fontSize: '0.76rem', padding: '0.4rem 0.75rem' }}
              onClick={handleAcknowledgeBackupKey}
            >
              <CheckCircle2 size={14} /> I Have Escrowed My Key
            </button>
          </div>
        </div>
      )}

      {revealedBackupKey && activeSection !== 'updates' && activeSection !== 'all' && (
        <div
          className="glass-card"
          style={{
            padding: '0.75rem 0.95rem',
            background: 'rgba(245, 158, 11, 0.1)',
            borderColor: 'rgba(245, 158, 11, 0.4)',
            display: 'flex',
            alignItems: 'center',
            gap: '0.5rem',
            flexWrap: 'wrap'
          }}
        >
          <span style={{ fontSize: '0.75rem', fontWeight: 700, color: 'var(--accent-warning)' }}>
            Recovery Passphrase:
          </span>
          <input
            type="text"
            readOnly
            className="glass-input"
            style={{ flex: 1, minWidth: '220px', fontFamily: 'var(--font-mono)', fontSize: '0.78rem', fontWeight: 700, color: 'var(--primary)' }}
            value={revealedBackupKey}
          />
          <button
            type="button"
            className="btn-glass"
            style={{ fontSize: '0.74rem', padding: '0.3rem 0.65rem' }}
            onClick={async () => {
              const ok = await copyToClipboard(revealedBackupKey);
              if (ok) {
                setCopiedTopBackupKey(true);
                if (topCopyTimerRef.current !== null) clearTimeout(topCopyTimerRef.current);
                topCopyTimerRef.current = setTimeout(() => setCopiedTopBackupKey(false), 2000);
              }
            }}
          >
            {copiedTopBackupKey ? <Check size={13} color="#10b981" /> : <Copy size={13} />}
            <span>{copiedTopBackupKey ? 'Copied' : 'Copy'}</span>
          </button>
          <button
            type="button"
            className="btn-glass btn-primary"
            style={{ fontSize: '0.74rem', padding: '0.3rem 0.7rem' }}
            onClick={() => handleDownloadBackupKeyKit(revealedBackupKey)}
          >
            <Download size={13} /> Download .txt Kit
          </button>
          <button
            type="button"
            className="btn-glass"
            style={{ fontSize: '0.74rem', padding: '0.3rem 0.6rem' }}
            onClick={() => setRevealedBackupKey(null)}
          >
            Hide
          </button>
        </div>
      )}

      <Suspense fallback={<div className="glass-card" style={{ padding: '2rem', textAlign: 'center', color: 'var(--text-muted)', fontSize: '0.85rem' }}>Loading settings section...</div>}>
      {showSection('users') && (
        <ErrorBoundary fallbackTitle="Users & Clients Section Error" compact>
          <UsersClientsTab
            users={users}
            tenants={tenants}
            customRoles={customRoles}
            availablePermissions={availablePermissions}
            activeSessions={activeSessions}
            currentSessionPrefix={currentSessionPrefix}
            relayConfig={relayConfig}
            refreshResources={refreshResources}
            requestConfirm={setConfirmRequest}
            requestMfaRetry={setPendingMfaAction}
          />
        </ErrorBoundary>
      )}

      {showSection('modules') && (
        <ErrorBoundary fallbackTitle="Feature Modules Section Error" compact>
          <FeatureModulesTab
            enabledModules={enabledModules}
            setEnabledModules={setEnabledModules}
            amtStatus={amtStatus}
            amtDraft={amtDraft}
            setAmtDraft={setAmtDraft}
            applyPersistedPatch={applyPersistedPatch}
            refreshResources={refreshResources}
            requestMfaRetry={setPendingMfaAction}
          />
        </ErrorBoundary>
      )}

      {showSection('branding') && (
        <ErrorBoundary fallbackTitle="Branding & Portal Section Error" compact>
          <BrandingPortalTab
            formData={formData}
            updateFormField={updateFormField}
            applyPersistedPatch={applyPersistedPatch}
            qsProfile={qsProfile}
            setQsProfile={setQsProfile}
            onBannerNotice={showTimedBanner}
            requestMfaRetry={setPendingMfaAction}
            refreshResources={refreshResources}
          />
        </ErrorBoundary>
      )}

      {showSection('agents') && (
        <ErrorBoundary fallbackTitle="Agents & Signing Section Error" compact>
          <AgentsSigningProxyTab
            formData={formData}
            dirtyFields={dirtyFields}
            updateFormField={updateFormField}
            updateFormFields={updateFormFields}
            applyPersistedPatch={applyPersistedPatch}
            localMesh={localMesh}
            meshServers={meshServers}
            meshTokenHasSaved={savedMeshTokenInfo.isMasked}
            savedMeshTokenValue={settings.meshcentral_api_token}
            refreshResources={refreshResources}
            requestConfirm={setConfirmRequest}
            requestMfaRetry={setPendingMfaAction}
          />
        </ErrorBoundary>
      )}

      {showSection('security') && (
        <ErrorBoundary fallbackTitle="MFA & API Keys Section Error" compact>
          <SecurityMfaApiTab
            mfaInfo={mfaInfo}
            apiKeys={apiKeys}
            tenants={tenants}
            refreshResources={refreshResources}
            requestConfirm={setConfirmRequest}
            requestMfaRetry={setPendingMfaAction}
            onSettingsUpdated={(updated) => {
              setPersistedOverlay({ forSettings: settings, patch: updated });
              onUpdated(updated);
            }}
          />
        </ErrorBoundary>
      )}

      {showSection('policies') && (
        <ErrorBoundary fallbackTitle="Fields & Policies Section Error" compact>
          <PoliciesFieldsBackupTab
            customFieldDefs={customFieldDefs}
            maintenanceWindows={maintenanceWindows}
            backupPolicies={backupPolicies}
            tenants={tenants}
            refreshResources={refreshResources}
            requestConfirm={setConfirmRequest}
          />
        </ErrorBoundary>
      )}

      {showSection('notifications') && (
        <ErrorBoundary fallbackTitle="Integrations & SMTP Section Error" compact>
          <IntegrationsSmtpWarrantyTab
            formData={formData}
            dirtyFields={dirtyFields}
            updateFormField={updateFormField}
            tenants={tenants}
            requestMfaRetry={setPendingMfaAction}
            onItflowSetupCompleted={handleItflowSetupCompleted}
          />
        </ErrorBoundary>
      )}

      {showSection('updates') && (
        <ErrorBoundary fallbackTitle="Updates & Backups Section Error" compact>
          <UpdatesBackupsTab
            formData={formData}
            dirtyFields={dirtyFields}
            updateFormField={updateFormField}
            applyPersistedPatch={applyPersistedPatch}
            updaterStatus={updaterStatus}
            systemHealth={systemHealth}
            tenants={tenants}
            backups={backups}
            backupStorage={backupStorage}
            revealedBackupKey={revealedBackupKey}
            setRevealedBackupKey={setRevealedBackupKey}
            onRevealBackupKey={handleRevealBackupKey}
            onDownloadBackupKeyKit={handleDownloadBackupKeyKit}
            refreshResources={refreshResources}
            requestConfirm={setConfirmRequest}
            requestMfaRetry={setPendingMfaAction}
          />
        </ErrorBoundary>
      )}
      </Suspense>

      {/* Sticky Save Bar */}
      {showStickySaveBar && (
        <form
          noValidate
          onSubmit={handleSave}
          className="glass-card"
          style={{
            position: 'sticky',
            bottom: '0.75rem',
            zIndex: 20,
            padding: '0.85rem 1.25rem',
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center',
            gap: '1rem',
            flexWrap: 'wrap',
            background: 'var(--surface-elevated)',
            backdropFilter: 'blur(16px)'
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.65rem', flexWrap: 'wrap' }}>
            {isDirty && (
              <span
                className="status-pill"
                style={{
                  fontSize: '0.7rem',
                  background: 'rgba(245, 158, 11, 0.16)',
                  color: 'var(--accent-warning)',
                  border: '1px solid rgba(245, 158, 11, 0.35)'
                }}
              >
                Unsaved changes ({dirtyFields.size})
              </span>
            )}
            <span style={{ fontSize: '0.8rem', color: 'var(--text-muted)' }}>
              {isDirty && !SAVEABLE_SECTIONS.has(activeSection)
                ? 'You have pending global configuration changes from another tab.'
                : 'Changes to branding, code signing, SSO, SMTP, PSA & updates apply upon saving.'}
            </span>
          </div>
          <div style={{ display: 'flex', gap: '0.55rem', alignItems: 'center' }}>
            {isDirty && (
              <button
                type="button"
                className="btn-glass"
                disabled={saving}
                onClick={() => setFormDraft({})}
              >
                Discard Edits
              </button>
            )}
            <button type="submit" className="btn-glass btn-primary" style={{ padding: '0.68rem 1.65rem' }} disabled={saving}>
              <CheckCircle2 size={16} /> {saving ? 'Saving Configuration...' : 'Save All Settings'}
            </button>
          </div>
        </form>
      )}

      <ConfirmActionModal
        isOpen={Boolean(confirmRequest)}
        onClose={() => {
          if (!confirmLoading) setConfirmRequest(null);
        }}
        onConfirm={handleConfirmModalAction}
        title={confirmRequest?.title || 'Confirm Action'}
        description={confirmRequest?.description || ''}
        confirmLabel={confirmRequest?.confirmLabel}
        cancelLabel={confirmRequest?.cancelLabel}
        variant={confirmRequest?.variant || 'danger'}
        requireTypedText={confirmRequest?.requireTypedText}
        typedPrompt={confirmRequest?.typedPrompt}
        loading={confirmLoading}
      />

      <MfaChallengeModal
        isOpen={showBackupKeyMfa}
        onClose={() => setShowBackupKeyMfa(false)}
        onSuccess={() => {
          setShowBackupKeyMfa(false);
          void handleRevealBackupKey();
        }}
        title="Verify Identity: Reveal Backup Encryption Key"
        description="Enter your 6-digit authenticator code or single-use recovery code to view and export the Backup Encryption Passphrase."
        secretType="backup_recovery_key"
      />

      <MfaChallengeModal
        isOpen={Boolean(pendingMfaAction)}
        onClose={() => setPendingMfaAction(null)}
        onSuccess={() => {
          const action = pendingMfaAction;
          setPendingMfaAction(null);
          if (action) void action.onVerified();
        }}
        title={pendingMfaAction?.title || 'Verify Your Identity'}
        description="Enter your 6-digit authenticator code or single-use recovery code to authorize this administrative setting change."
        secretType={pendingMfaAction?.secretType || 'admin_security_action'}
      />
    </div>
  );
};
