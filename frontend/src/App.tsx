import { useState, useEffect, useCallback, useRef, lazy, Suspense } from 'react';
import { Sparkles, X, ShieldCheck, RefreshCw, Monitor, BellRing, Search, Ticket, Maximize2, Smartphone } from 'lucide-react';
import { Sidebar } from './components/Sidebar.js';
import { TopNavbar } from './components/TopNavbar.js';
import { LoginView } from './components/LoginView.js';
import { FleetDashboard } from './views/FleetDashboard.js';
import { MfaChallengeModal } from './components/MfaChallengeModal.js';
import { MaintenanceOverlay } from './components/MaintenanceOverlay.js';
import { ErrorBoundary } from './components/ErrorBoundary.js';
import { isSuperAdmin as checkIsSuperAdmin, canMutateFleet } from './utils/permissions.js';
import { sanitizeSafeUrl } from './utils/urlSafety.js';
import { formatOsLabel, formatPrivilegeLevel, formatQuickSupportStatus } from './utils/displayFormatters.js';
import {
  clearPersistedUiState,
  readPersistedNavState,
  usePersistedTab,
  writePersistedNavState
} from './utils/uiPersistence.js';
import { SETTINGS_SECTION_IDS } from './views/settings/helpers.js';
import type { SettingsSectionId } from './views/settings/types.js';

const DevicesView = lazy(() =>
  import('./views/DevicesView.js').then((m) => ({ default: m.DevicesView }))
);
const DeviceDetailView = lazy(() =>
  import('./views/DeviceDetailView.js').then((m) => ({ default: m.DeviceDetailView }))
);
const AlertsCenterView = lazy(() =>
  import('./views/AlertsCenterView.js').then((m) => ({ default: m.AlertsCenterView }))
);
const DocumentationView = lazy(() =>
  import('./views/DocumentationView.js').then((m) => ({ default: m.DocumentationView }))
);
const AuditExplorerView = lazy(() =>
  import('./views/AuditExplorerView.js').then((m) => ({ default: m.AuditExplorerView }))
);
const PoliciesView = lazy(() =>
  import('./views/PoliciesView.js').then((m) => ({ default: m.PoliciesView }))
);
const PatchManagementView = lazy(() =>
  import('./views/PatchManagementView.js').then((m) => ({ default: m.PatchManagementView }))
);
const ScriptLibraryView = lazy(() =>
  import('./views/ScriptLibraryView.js').then((m) => ({ default: m.ScriptLibraryView }))
);
const SelfHealingView = lazy(() =>
  import('./views/SelfHealingView.js').then((m) => ({ default: m.SelfHealingView }))
);
const NetworkTopologyView = lazy(() =>
  import('./views/NetworkTopologyView.js').then((m) => ({ default: m.NetworkTopologyView }))
);
const VirtualizationView = lazy(() =>
  import('./views/VirtualizationView.js').then((m) => ({ default: m.VirtualizationView }))
);
const PsaSyncView = lazy(() =>
  import('./views/PsaSyncView.js').then((m) => ({ default: m.PsaSyncView }))
);
const BackupsView = lazy(() =>
  import('./views/BackupsView.js').then((m) => ({ default: m.BackupsView }))
);
const ShadowItView = lazy(() =>
  import('./views/ShadowItView.js').then((m) => ({ default: m.ShadowItView }))
);
const MigrationsHubView = lazy(() =>
  import('./views/MigrationsHubView.js').then((m) => ({ default: m.MigrationsHubView }))
);
const SessionRecordingsView = lazy(() =>
  import('./views/SessionRecordingsView.js').then((m) => ({ default: m.SessionRecordingsView }))
);
const TaskActivityView = lazy(() =>
  import('./views/TaskActivityView.js').then((m) => ({ default: m.TaskActivityView }))
);
const SettingsView = lazy(() =>
  import('./views/SettingsView.js').then((m) => ({ default: m.SettingsView }))
);
const GuestPortalView = lazy(() =>
  import('./views/GuestPortalView.js').then((m) => ({ default: m.GuestPortalView }))
);
const QuickSupportPortalView = lazy(() =>
  import('./views/QuickSupportPortalView.js').then((m) => ({ default: m.QuickSupportPortalView }))
);

const RemoteScreenModal = lazy(() =>
  import('./components/RemoteScreenModal.js').then((m) => ({ default: m.RemoteScreenModal }))
);
const BackgroundToolsModal = lazy(() =>
  import('./components/BackgroundToolsModal.js').then((m) => ({ default: m.BackgroundToolsModal }))
);
const LapsModal = lazy(() =>
  import('./components/LapsModal.js').then((m) => ({ default: m.LapsModal }))
);
const CyberIsolationModal = lazy(() =>
  import('./components/CyberIsolationModal.js').then((m) => ({ default: m.CyberIsolationModal }))
);
const OnboardingWizardModal = lazy(() =>
  import('./components/OnboardingWizardModal.js').then((m) => ({ default: m.OnboardingWizardModal }))
);
const QbrReportModal = lazy(() =>
  import('./components/QbrReportModal.js').then((m) => ({ default: m.QbrReportModal }))
);
const AgentInstallerModal = lazy(() =>
  import('./components/AgentInstallerModal.js').then((m) => ({ default: m.AgentInstallerModal }))
);
const GuestAccessModal = lazy(() =>
  import('./components/GuestAccessModal.js').then((m) => ({ default: m.GuestAccessModal }))
);

import {
  fetchAuthStatus,
  fetchPublicPortalConfig,
  fetchSystemUpdateProgress,
  logoutSession,
  fetchDevices,
  fetchDevice,
  fetchTenants,
  fetchSettings,
  fetchUpdaterStatus,
  fetchQuickSupportSessions,
  createQuickSupportSession,
  elevateRemoteAgent,
  type SystemUpdateProgress
} from './services/api.js';
import {
  Device,
  Tenant,
  Settings,
  UpdaterStatus,
  AuthUser,
  PublicPortalConfig,
  QuickSupportSession,
  DevicesPresetFilter
} from './types/index.js';

import './styles/theme.css';
import './styles/components.css';
import { resolveEnabledModules, type EnabledModulesMap } from './utils/modules.js';
import { SetPasswordFromLinkView, ForgotPasswordView } from './components/PasswordLinkView.js';
import { getPasswordLinkTokenFromUrl } from './utils/passwordLink.js';
import { formatSsoErrorCode } from './utils/ssoErrors.js';

function SsoStepUpPopupView() {
  const params = new URLSearchParams(window.location.search);
  const ssoError = params.get('sso_error');
  const isDone = params.get('sso_stepup') === 'done';
  const ok = !ssoError && isDone;
  const message = ok ? 'Verification complete. Closing this window...' : formatSsoErrorCode(ssoError);

  useEffect(() => {
    try {
      if (window.opener && !window.opener.closed) {
        window.opener.postMessage(
          {
            type: 'vitrine_sso_stepup',
            ok,
            errorCode: ssoError || (!isDone ? 'sso_failed' : null)
          },
          window.location.origin
        );
      }
    } catch {
      // Fallback: parent window polling /api/auth/status still completes verification.
    }
    const t = window.setTimeout(() => {
      try {
        window.close();
      } catch {
        // Browser may block script-initiated close if opened manually.
      }
    }, ok ? 80 : 350);
    return () => window.clearTimeout(t);
  }, [ok, isDone, ssoError]);

  return (
    <div
      style={{
        minHeight: '100vh',
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'center',
        background: 'var(--bg-canvas, #090e1a)',
        color: 'var(--text-main, #f1f5f9)',
        padding: '1.5rem',
        textAlign: 'center'
      }}
    >
      <div className="glass-card" style={{ maxWidth: '380px', width: '100%', padding: '1.5rem', display: 'flex', flexDirection: 'column', gap: '0.85rem', alignItems: 'center' }}>
        <ShieldCheck size={32} style={{ color: ok ? 'var(--accent-success, #10b981)' : 'var(--accent-danger, #ef4444)' }} />
        <h2 style={{ margin: 0, fontSize: '1.05rem', fontWeight: 600 }}>
          {ok ? 'Identity Verified' : 'Verification Failed'}
        </h2>
        <p style={{ margin: 0, fontSize: '0.84rem', color: 'var(--text-muted, #94a3b8)', lineHeight: 1.45 }}>
          {message}
        </p>
        <button type="button" className="btn-glass" onClick={() => window.close()}>
          Close Window
        </button>
      </div>
    </div>
  );
}

function parseHexRgb(hex: string): [number, number, number] | null {
  const clean = hex.trim().replace(/^#/, '');
  if (/^[0-9a-fA-F]{3}$/.test(clean)) {
    return [
      parseInt(clean[0] + clean[0], 16),
      parseInt(clean[1] + clean[1], 16),
      parseInt(clean[2] + clean[2], 16)
    ];
  }
  if (/^[0-9a-fA-F]{6}$/.test(clean)) {
    return [
      parseInt(clean.slice(0, 2), 16),
      parseInt(clean.slice(2, 4), 16),
      parseInt(clean.slice(4, 6), 16)
    ];
  }
  return null;
}

function relativeLuminance([r, g, b]: [number, number, number]): number {
  const chan = [r, g, b].map((c) => {
    const s = c / 255;
    return s <= 0.03928 ? s / 12.92 : Math.pow((s + 0.055) / 1.055, 2.4);
  });
  return 0.2126 * chan[0] + 0.7152 * chan[1] + 0.0722 * chan[2];
}

function clampPrimaryForTheme(rawColor: string, effectiveTheme: 'dark' | 'light'): string | null {
  const trimmed = rawColor.trim();
  if (!trimmed) return null;
  if (effectiveTheme === 'dark') return trimmed;
  if (trimmed.toLowerCase() === '#00f2fe') return '#0369a1';
  const rgb = parseHexRgb(trimmed);
  if (!rgb) return '#0369a1';
  if (relativeLuminance(rgb) <= 0.16) return trimmed;
  let [r, g, b] = rgb;
  if (Math.max(r, g, b) - Math.min(r, g, b) < 18) return '#0369a1';
  for (let i = 0; i < 12 && relativeLuminance([r, g, b]) > 0.16; i++) {
    r = Math.max(0, Math.round(r * 0.82));
    g = Math.max(0, Math.round(g * 0.82));
    b = Math.max(0, Math.round(b * 0.82));
  }
  const toHex = (n: number) => n.toString(16).padStart(2, '0');
  return `#${toHex(r)}${toHex(g)}${toHex(b)}`;
}

function resolveEffectiveTheme(
  themeOverride: 'dark' | 'light' | null,
  settingsMode?: string | null,
  publicMode?: string | null
): 'dark' | 'light' {
  const adminPolicyMode = settingsMode || publicMode || 'system';
  if (adminPolicyMode === 'light') return 'light';
  if (adminPolicyMode === 'dark') return 'dark';
  if (themeOverride === 'light') return 'light';
  if (themeOverride === 'dark') return 'dark';
  return typeof window !== 'undefined' && window.matchMedia('(prefers-color-scheme: light)').matches
    ? 'light'
    : 'dark';
}

function applyVisualSettings(
  sets: { primary_color?: string; glass_blur_level?: string } | null,
  effectiveTheme: 'dark' | 'light' = 'dark'
) {
  if (!sets) {
    if (effectiveTheme === 'light') {
      document.documentElement.style.removeProperty('--primary');
    }
    return;
  }
  if (sets.primary_color) {
    if (effectiveTheme === 'light' && sets.primary_color.trim().toLowerCase() === '#00f2fe') {
      document.documentElement.style.removeProperty('--primary');
    } else {
      const resolvedPrimary = clampPrimaryForTheme(sets.primary_color, effectiveTheme);
      if (resolvedPrimary) {
        document.documentElement.style.setProperty('--primary', resolvedPrimary);
      }
    }
  } else if (effectiveTheme === 'light') {
    document.documentElement.style.removeProperty('--primary');
  }
  if (sets.glass_blur_level) {
    const blurMap: Record<string, string> = {
      high: 'blur(20px) saturate(190%)',
      medium: 'blur(12px) saturate(160%)',
      low: 'blur(4px) saturate(120%)'
    };
    document.documentElement.style.setProperty(
      '--glass-blur',
      blurMap[sets.glass_blur_level] || blurMap.high
    );
  }
}

function serializeSignature(value: unknown): string | null {
  try {
    return JSON.stringify(value);
  } catch {
    return null;
  }
}

function computeDevicesSignature(devs: Device[]): string {
  if (!Array.isArray(devs) || devs.length === 0) return '0';
  let sig = String(devs.length);
  for (let i = 0; i < devs.length; i++) {
    const d = devs[i];
    sig += `;${d.id}|${d.hostname}|${d.status}|${d.ws_connected ? 1 : 0}|${d.last_seen}|${d.cpu_usage}|${d.ram_used_gb}|${d.ram_total_gb}|${d.disk_free_gb}|${d.disk_total_gb}|${d.net_rx_mbps ?? ''}|${d.net_tx_mbps ?? ''}|${d.uptime_seconds ?? ''}|${d.pending_reboot}|${d.quarantined}|${d.maintenance_active ? 1 : 0}|${d.maintenance_until ?? ''}|${d.lifecycle_state ?? ''}|${d.device_role}|${d.site_id}|${d.site_name ?? ''}|${d.tenant_id}|${d.tenant_name ?? ''}|${d.bitlocker_status}|${d.smart_status}|${d.ip_address}|${d.public_ip ?? ''}|${d.os_version}|${d.pending_patch_count ?? ''}|${d.software_count ?? ''}|${d.tags_json ?? ''}|${d.logged_in_user ?? ''}|${d.companion_installed ? 1 : 0}|${d.agent_privilege_mode ?? ''}|${d.cis_score_pct ?? ''}|${d.cis_last_scan_at ?? ''}|${d.hardware_details_json?.length ?? 0}`;
  }
  return sig;
}

function computeTenantsSignature(tens: Tenant[]): string {
  if (!Array.isArray(tens) || tens.length === 0) return '0';
  let sig = String(tens.length);
  for (let i = 0; i < tens.length; i++) {
    const t = tens[i];
    sig += `;${t.id}|${t.name}|${t.device_count}|${t.lifecycle_state ?? ''}|${t.sites?.length ?? 0}`;
  }
  return sig;
}

export function App() {
  if (new URLSearchParams(window.location.search).get('sso_stepup_popup') === '1') {
    return <SsoStepUpPopupView />;
  }
  return <MainConsoleApp />;
}

function MainConsoleApp() {
  const [authChecked, setAuthChecked] = useState(false);
  const [authMeta, setAuthMeta] = useState<{
    initialized: boolean;
    oidcEnabled: boolean;
    passkeysEnabled: boolean;
    isOnboarded: boolean;
    authMethod: 'password' | 'oidc' | 'passkey' | null;
    mfaEnrollmentOnly: boolean;
    enabledModules?: Record<string, boolean>;
  }>({
    initialized: true,
    oidcEnabled: false,
    passkeysEnabled: true,
    isOnboarded: true,
    authMethod: null,
    mfaEnrollmentOnly: false
  });
  const [currentUser, setCurrentUser] = useState<AuthUser | null>(null);
  const [passwordLink, setPasswordLink] = useState(() => getPasswordLinkTokenFromUrl());
  const [showForgotPassword, setShowForgotPassword] = useState(false);
  const [publicConfig, setPublicConfig] = useState<PublicPortalConfig | null>(null);
  const [globalMfaModal, setGlobalMfaModal] = useState<{ open: boolean; secretType: string }>({
    open: false,
    secretType: 'step_up_action'
  });

  const [initialNav] = useState(() => readPersistedNavState());
  const [currentView, setCurrentView] = useState(initialNav.view);
  const [settingsSection, setSettingsSection] = usePersistedTab<SettingsSectionId>(
    'settings',
    SETTINGS_SECTION_IDS,
    'users'
  );
  const pendingScrollYRef = useRef<number | null>(initialNav.scrollY > 0 ? initialNav.scrollY : null);
  const [themeOverride, setThemeOverride] = useState<'dark' | 'light' | null>(() => {
    try {
      const saved = localStorage.getItem('vitrine_theme_override');
      return saved === 'dark' || saved === 'light' ? saved : null;
    } catch {
      return null;
    }
  });
  const [theme, setTheme] = useState<'dark' | 'light'>('dark');

  const [devices, setDevices] = useState<Device[]>([]);
  const [devicesLoaded, setDevicesLoaded] = useState(false);
  const [popoutFallbackDevice, setPopoutFallbackDevice] = useState<Device | null>(null);
  const [tenants, setTenants] = useState<Tenant[]>([]);
  const [settings, setSettings] = useState<Settings | null>(null);
  const fleetSignatureRef = useRef<{
    devices: string | null;
    tenants: string | null;
    settings: string | null;
    updater: string | null;
  }>({
    devices: null,
    tenants: null,
    settings: null,
    updater: null
  });

  const [selectedTenantId, setSelectedTenantId] = useState(initialNav.selectedTenantId);
  const [searchQuery, setSearchQuery] = useState('');
  const [taskLogInitialSearch, setTaskLogInitialSearch] = useState('');
  const [selectedDeviceId, setSelectedDeviceId] = useState<string | null>(initialNav.selectedDeviceId);
  const [selectedDeviceFallback, setSelectedDeviceFallback] = useState<Device | null>(null);
  const [deviceDetailReturnView, setDeviceDetailReturnView] = useState<'dashboard' | 'devices'>(
    initialNav.deviceDetailReturnView
  );
  const [devicesPresetFilter, setDevicesPresetFilter] = useState<DevicesPresetFilter | null>(null);
  const [isMobileSidebarOpen, setIsMobileSidebarOpen] = useState(false);
  const [forceDesktopView, setForceDesktopView] = useState<boolean>(() => {
    try {
      return localStorage.getItem('vitrine_force_desktop') === '1';
    } catch {
      return false;
    }
  });
  const [mobileSearchOpen, setMobileSearchOpen] = useState(false);
  const [maintenanceProgress, setMaintenanceProgress] = useState<SystemUpdateProgress | null>(null);
  const shouldPollUnauthMaintRef = useRef(true);

  useEffect(() => {
    let active = true;
    const onMaint = (ev: Event) => {
      const detail = (ev as CustomEvent<SystemUpdateProgress>).detail;
      if (active && detail && detail.active) {
        setMaintenanceProgress(detail);
      }
    };
    window.addEventListener('vitrine:maintenance', onMaint);
    void fetchSystemUpdateProgress()
      .then((prog) => {
        if (active && prog?.active) {
          setMaintenanceProgress(prog);
        }
      })
      .catch(() => {
        // Ignore startup maintenance probe errors
      });
    const unauthPollId = window.setInterval(() => {
      if (!active || document.hidden || !shouldPollUnauthMaintRef.current) return;
      void fetchSystemUpdateProgress()
        .then((prog) => {
          if (active && prog?.active) {
            setMaintenanceProgress(prog);
          }
        })
        .catch(() => {
          // Ignore transient poll errors
        });
    }, 10_000);
    return () => {
      active = false;
      window.removeEventListener('vitrine:maintenance', onMaint);
      window.clearInterval(unauthPollId);
    };
  }, []);

  const toggleForceDesktopView = (force?: boolean) => {
    setForceDesktopView((prev) => {
      const next = typeof force === 'boolean' ? force : !prev;
      try {
        localStorage.setItem('vitrine_force_desktop', next ? '1' : '0');
      } catch {
        // Ignore storage errors
      }
      return next;
    });
  };

  const [remoteModal, setRemoteModal] = useState<{ open: boolean; device: Device | null; isGhost: boolean }>({
    open: false,
    device: null,
    isGhost: false
  });
  const [bgToolsModal, setBgToolsModal] = useState<{ open: boolean; device: Device | null; initialTab: string }>({
    open: false,
    device: null,
    initialTab: 'terminal'
  });
  const [lapsModal, setLapsModal] = useState<{ open: boolean; device: Device | null }>({
    open: false,
    device: null
  });
  const [quarantineModal, setQuarantineModal] = useState<{ open: boolean; device: Device | null }>({
    open: false,
    device: null
  });
  const [onboardingOpen, setOnboardingOpen] = useState(false);
  const hasAutoCheckedOobeRef = useRef(false);
  const [qbrOpen, setQbrOpen] = useState(false);
  const [installerModalOpen, setInstallerModalOpen] = useState(false);
  const [guestAccessModalOpen, setGuestAccessModalOpen] = useState(false);
  const [quickSupportQueueOpen, setQuickSupportQueueOpen] = useState(false);
  const [qsSessions, setQsSessions] = useState<QuickSupportSession[]>([]);
  const [qsSelectedSession, setQsSelectedSession] = useState<QuickSupportSession | null>(null);
  const [qsElevationAction, setQsElevationAction] = useState<'elevate_temp_session' | 'promote_permanent_service'>('elevate_temp_session');
  const [qsCredentialSource, setQsCredentialSource] = useState<'laps' | 'custom_admin' | 'end_user_uac'>('end_user_uac');
  const [qsAdminUsername, setQsAdminUsername] = useState('');
  const [qsAdminPassword, setQsAdminPassword] = useState('');
  const [qsElevatingDeviceId, setQsElevatingDeviceId] = useState<string | null>(null);
  const [qsElevationMfaOpen, setQsElevationMfaOpen] = useState(false);
  const [qsMessage, setQsMessage] = useState<string | null>(null);
  const [qsMessageIsError, setQsMessageIsError] = useState(false);

  const [updaterStatus, setUpdaterStatus] = useState<UpdaterStatus | null>(null);
  const [dismissedUpdateBanner, setDismissedUpdateBanner] = useState(false);
  const [locationTick, setLocationTick] = useState(0);

  useEffect(() => {
    const onPopState = () => setLocationTick((t) => t + 1);
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
  }, []);

  const navigatePath = (nextPath: string) => {
    window.history.pushState({}, '', nextPath);
    setLocationTick((t) => t + 1);
  };

  const urlParams = new URLSearchParams(window.location.search);
  const pathMatchGuest = window.location.pathname.match(/^\/guest\/([^/]+)/i);
  const guestGrantId = pathMatchGuest?.[1] || urlParams.get('grant') || urlParams.get('guest');
  const pathname = window.location.pathname.toLowerCase();
  const isGuestRoute = Boolean(guestGrantId) || pathname === '/guest' || pathname.startsWith('/guest/');
  const configuredQsPath = (publicConfig?.quicksupport_url_path || settings?.quicksupport_url_path || '/remote').toLowerCase();
  const isQuickSupportRoute =
    (locationTick >= 0 &&
      (pathname === '/remote' ||
        pathname === '/temporarysession' ||
        pathname === '/quicksupport' ||
        pathname === configuredQsPath ||
        urlParams.get('mode') === 'remote')) ||
    Boolean(
      publicConfig?.quicksupport_custom_domain &&
        window.location.hostname.toLowerCase() === publicConfig.quicksupport_custom_domain.toLowerCase()
    );

  useEffect(() => {
    shouldPollUnauthMaintRef.current = !currentUser || isGuestRoute || isQuickSupportRoute;
  }, [currentUser, isGuestRoute, isQuickSupportRoute]);

  // Dedicated Standalone Pop-Out Windows (/popout/terminal/:id, /popout/remote/:id, /popout/ghost/:id)
  const popoutMatch =
    typeof window !== 'undefined' && locationTick >= 0
      ? window.location.pathname.match(/^\/popout\/(terminal|remote|ghost)\/([^/]+)$/)
      : null;
  let popoutDeviceId: string | null = null;
  let popoutInvalidId = false;
  if (popoutMatch) {
    try {
      popoutDeviceId = decodeURIComponent(popoutMatch[2]);
    } catch {
      popoutInvalidId = true;
    }
  }
  const popoutMode = popoutMatch ? (popoutMatch[1] as 'terminal' | 'remote' | 'ghost') : null;

  const purgeSensitiveSessionState = useCallback(() => {
    setCurrentUser(null);
    setAuthMeta((prev) => ({ ...prev, authMethod: null, mfaEnrollmentOnly: false }));
    setDevices([]);
    setDevicesLoaded(false);
    setPopoutFallbackDevice(null);
    setTenants([]);
    setSettings(null);
    setUpdaterStatus(null);
    fleetSignatureRef.current = {
      devices: null,
      tenants: null,
      settings: null,
      updater: null
    };
    setSelectedDeviceId(null);
    setSelectedDeviceFallback(null);
    setSelectedTenantId('all');
    setSearchQuery('');
    setTaskLogInitialSearch('');
    setCurrentView('dashboard');
    setSettingsSection('users');
    pendingScrollYRef.current = null;
    clearPersistedUiState();
    setIsMobileSidebarOpen(false);
    hasAutoCheckedOobeRef.current = false;
    setDismissedUpdateBanner(false);
    setQsSessions([]);
    setQsSelectedSession(null);
    setQsAdminUsername('');
    setQsAdminPassword('');
    setQsElevatingDeviceId(null);
    setQsMessage(null);
    setQsMessageIsError(false);
    setRemoteModal({ open: false, device: null, isGhost: false });
    setBgToolsModal({ open: false, device: null, initialTab: 'terminal' });
    setLapsModal({ open: false, device: null });
    setQuarantineModal({ open: false, device: null });
    setOnboardingOpen(false);
    setQbrOpen(false);
    setInstallerModalOpen(false);
    setGuestAccessModalOpen(false);
    setQuickSupportQueueOpen(false);
    setQsElevationMfaOpen(false);
    setGlobalMfaModal({ open: false, secretType: 'step_up_action' });
  }, [setSettingsSection]);

  // Check public config & auth status on startup
  const refreshAuthAndPublic = useCallback(async () => {
    try {
      const [pub, auth] = await Promise.all([
        fetchPublicPortalConfig().catch(() => null),
        fetchAuthStatus().catch(() => ({
          initialized: true,
          authenticated: false,
          user: null,
          oidcEnabled: false,
          isOnboarded: true
        }))
      ]);
      if (pub) {
        setPublicConfig(pub);
      }
      const authTyped = auth as {
        oidcEnabled?: boolean;
        passkeysEnabled?: boolean;
        isOnboarded?: boolean;
        authMethod?: 'password' | 'oidc' | 'passkey' | null;
        mfaEnrollmentOnly?: boolean;
        enabled_modules?: Record<string, boolean>;
      };
      setAuthMeta({
        initialized: auth.initialized,
        oidcEnabled: Boolean(authTyped.oidcEnabled),
        passkeysEnabled: authTyped.passkeysEnabled !== false,
        isOnboarded: authTyped.isOnboarded !== undefined ? Boolean(authTyped.isOnboarded) : true,
        authMethod:
          authTyped.authMethod === 'oidc' || authTyped.authMethod === 'passkey' || authTyped.authMethod === 'password'
            ? authTyped.authMethod
            : null,
        mfaEnrollmentOnly: Boolean(authTyped.mfaEnrollmentOnly),
        enabledModules: authTyped.enabled_modules
      });
      setCurrentUser(auth.authenticated && auth.user ? auth.user : null);
    } finally {
      setAuthChecked(true);
    }
  }, []);

  useEffect(() => {
    void refreshAuthAndPublic();
    let mfaTimer: ReturnType<typeof setTimeout> | null = null;
    const onAuthExpired = () => {
      purgeSensitiveSessionState();
    };
    const onMfaRequired = (e: Event) => {
      const detail = (e as CustomEvent)?.detail;
      if (mfaTimer) clearTimeout(mfaTimer);
      mfaTimer = setTimeout(() => {
        if (!document.getElementById('mfa-challenge-modal')) {
          setGlobalMfaModal({
            open: true,
            secretType: detail?.action || detail?.secretType || 'step_up_action'
          });
        }
      }, 45);
    };
    window.addEventListener('vitrine:auth-expired', onAuthExpired);
    window.addEventListener('vitrine:mfa-required', onMfaRequired);
    return () => {
      if (mfaTimer) clearTimeout(mfaTimer);
      window.removeEventListener('vitrine:auth-expired', onAuthExpired);
      window.removeEventListener('vitrine:mfa-required', onMfaRequired);
    };
  }, [refreshAuthAndPublic, purgeSensitiveSessionState]);

  useEffect(() => {
    if (currentUser?.preferences) {
      try {
        const raw = currentUser.preferences as unknown as Record<string, unknown>;
        const safePrefs: Record<string, string | number | boolean> = {};
        const allowedKeys = [
          'remoteQuality',
          'remoteFps',
          'remoteCodec',
          'remoteLockFps',
          'remoteMaxWidth',
          'theme',
          'themeMode',
          'density',
          'defaultView',
          'showRemoteCursor'
        ];
        for (const k of allowedKeys) {
          const v = raw[k];
          if (typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean') {
            safePrefs[k] = v;
          }
        }
        localStorage.setItem('vitrine_user_preferences', JSON.stringify(safePrefs));
      } catch {
        // Ignore storage errors
      }
    }
  }, [currentUser?.preferences]);

  useEffect(() => {
    const mediaQuery = window.matchMedia('(prefers-color-scheme: light)');
    const applyResolvedTheme = () => {
      const resolved = resolveEffectiveTheme(themeOverride, settings?.theme_mode, publicConfig?.theme_mode);
      setTheme(resolved);
      document.documentElement.setAttribute('data-theme', resolved);
      applyVisualSettings(settings || publicConfig, resolved);
    };
    applyResolvedTheme();
    mediaQuery.addEventListener('change', applyResolvedTheme);
    return () => mediaQuery.removeEventListener('change', applyResolvedTheme);
  }, [themeOverride, settings, publicConfig]);

  useEffect(() => {
    const brand = settings?.brand_name || publicConfig?.brand_name || 'Vitrine RMM';
    document.title = brand;
    const rawLogoUrl = settings?.brand_logo_url || publicConfig?.brand_logo_url;
    const safeLogoUrl = sanitizeSafeUrl(rawLogoUrl);
    if (safeLogoUrl) {
      const link = document.querySelector<HTMLLinkElement>("link[rel~='icon']");
      if (link) link.href = safeLogoUrl;
    }
  }, [settings?.brand_name, settings?.brand_logo_url, publicConfig?.brand_name, publicConfig?.brand_logo_url]);

  const isStrongNonTotpSession = authMeta.authMethod === 'oidc' || authMeta.authMethod === 'passkey';
  const needsInitialMfaConfirm = Boolean(
    currentUser &&
      !isStrongNonTotpSession &&
      (authMeta.mfaEnrollmentOnly || (currentUser.totp_enabled && currentUser.totp_confirmed === false))
  );

  const fleetFetchInFlightRef = useRef(false);
  const lastUpdaterFetchAtRef = useRef(0);

  const loadUpdaterStatus = useCallback(async (force = false) => {
    if (isGuestRoute || isQuickSupportRoute || !currentUser || needsInitialMfaConfirm || !checkIsSuperAdmin(currentUser)) {
      return;
    }
    const now = Date.now();
    if (!force && now - lastUpdaterFetchAtRef.current < 300_000) return;
    lastUpdaterFetchAtRef.current = now;
    try {
      const upd = await fetchUpdaterStatus();
      if (upd) {
        const nextUpdaterSig = serializeSignature(upd);
        if (nextUpdaterSig === null || fleetSignatureRef.current.updater !== nextUpdaterSig) {
          fleetSignatureRef.current.updater = nextUpdaterSig;
          setUpdaterStatus(upd);
        }
      }
    } catch {
      // Ignore transient updater status errors
    }
  }, [isGuestRoute, isQuickSupportRoute, currentUser, needsInitialMfaConfirm]);

  const loadFleetData = useCallback(async (isBackgroundRefresh = false) => {
    if (isGuestRoute || isQuickSupportRoute || !currentUser || needsInitialMfaConfirm) return;
    if (isBackgroundRefresh && fleetFetchInFlightRef.current) return;
    fleetFetchInFlightRef.current = true;
    const canReadSettings = currentUser.role !== 'client_admin' && currentUser.role !== 'auditor';
    try {
      const [devs, tens, sets] = await Promise.all([
        fetchDevices(),
        fetchTenants(),
        canReadSettings ? fetchSettings().catch(() => null) : Promise.resolve(null)
      ]);
      const nextDevicesSig = computeDevicesSignature(devs);
      if (!isBackgroundRefresh || fleetSignatureRef.current.devices !== nextDevicesSig) {
        fleetSignatureRef.current.devices = nextDevicesSig;
        setDevices(devs);
      }
      const nextTenantsSig = computeTenantsSignature(tens);
      if (!isBackgroundRefresh || fleetSignatureRef.current.tenants !== nextTenantsSig) {
        fleetSignatureRef.current.tenants = nextTenantsSig;
        setTenants(tens);
      }
      if (sets) {
        const nextSettingsSig = serializeSignature(sets);
        if (!isBackgroundRefresh || nextSettingsSig === null || fleetSignatureRef.current.settings !== nextSettingsSig) {
          fleetSignatureRef.current.settings = nextSettingsSig;
          setSettings(sets);
        }
        if (
          !hasAutoCheckedOobeRef.current &&
          checkIsSuperAdmin(currentUser) &&
          sets.oobe_completed === 0 &&
          sets.is_onboarded === 0
        ) {
          hasAutoCheckedOobeRef.current = true;
          setOnboardingOpen(true);
        }
      }
    } catch (err) {
      console.error('Error loading fleet data:', err);
    } finally {
      fleetFetchInFlightRef.current = false;
      setDevicesLoaded((prev) => (prev ? prev : true));
    }
  }, [isGuestRoute, isQuickSupportRoute, currentUser, needsInitialMfaConfirm]);

  const loadData = useCallback(() => loadFleetData(false), [loadFleetData]);

  useEffect(() => {
    if (!currentUser || needsInitialMfaConfirm || isGuestRoute || isQuickSupportRoute) return;
    let cancelled = false;
    const canReadSettings = currentUser.role !== 'client_admin' && currentUser.role !== 'auditor';
    const initLoad = async () => {
      if (popoutMode) {
        try {
          if (popoutDeviceId) {
            const [dev, sets] = await Promise.all([
              fetchDevice(popoutDeviceId).catch(() => null),
              canReadSettings ? fetchSettings().catch(() => null) : Promise.resolve(null)
            ]);
            if (!cancelled) {
              if (dev) setPopoutFallbackDevice(dev);
              if (sets) setSettings(sets);
            }
          }
        } finally {
          if (!cancelled) setDevicesLoaded(true);
        }
        return;
      }
      await loadData();
      if (!cancelled) {
        void loadUpdaterStatus(true);
      }
    };
    void initLoad();
    if (popoutMode) {
      return () => {
        cancelled = true;
      };
    }
    const interval = setInterval(() => {
      if (!document.hidden) {
        void loadFleetData(true);
      }
    }, 15000);
    const updaterInterval = setInterval(() => {
      if (!document.hidden) {
        void loadUpdaterStatus(false);
      }
    }, 300_000);
    const onVisibilityChange = () => {
      if (!document.hidden) {
        void loadFleetData(true);
      }
    };
    document.addEventListener('visibilitychange', onVisibilityChange);
    return () => {
      cancelled = true;
      clearInterval(interval);
      clearInterval(updaterInterval);
      document.removeEventListener('visibilitychange', onVisibilityChange);
    };
  }, [loadData, loadFleetData, loadUpdaterStatus, currentUser, needsInitialMfaConfirm, isGuestRoute, isQuickSupportRoute, popoutMode, popoutDeviceId]);

  const activeDeviceForDetail = selectedDeviceId
    ? devices.find((d) => d.id === selectedDeviceId) ||
      (selectedDeviceFallback?.id === selectedDeviceId ? selectedDeviceFallback : null)
    : null;
  const enabledModules: EnabledModulesMap = resolveEnabledModules(
    settings?.enabled_modules || authMeta.enabledModules || publicConfig?.enabled_modules
  );
  const viewModuleMap: Record<string, keyof EnabledModulesMap> = {
    documentation: 'documentation',
    topology: 'network_topology',
    virtualization: 'virtualization',
    backups: 'backups',
    'shadow-it': 'shadow_it',
    psa: 'psa_ticketing'
  };
  const activeModKey = viewModuleMap[currentView];
  const isSuperAdminView = currentView === 'settings' || currentView === 'migrations';
  const isNonClientAdminView =
    currentView === 'audit' ||
    currentView === 'policies' ||
    currentView === 'scripts' ||
    currentView === 'self-healing' ||
    currentView === 'topology' ||
    currentView === 'virtualization' ||
    currentView === 'recordings' ||
    currentView === 'psa' ||
    currentView === 'backups' ||
    currentView === 'shadow-it';
  const deviceDetailMissingAfterLoad =
    currentView === 'device-detail' && (!selectedDeviceId || (devicesLoaded && !activeDeviceForDetail));
  const effectiveView =
    authChecked &&
    currentUser &&
    ((activeModKey && !enabledModules[activeModKey]) ||
      deviceDetailMissingAfterLoad ||
      (isSuperAdminView && !checkIsSuperAdmin(currentUser)) ||
      (isNonClientAdminView && currentUser.role === 'client_admin'))
      ? 'dashboard'
      : currentView;

  const canPersistUi =
    authChecked &&
    Boolean(currentUser) &&
    !needsInitialMfaConfirm &&
    !isGuestRoute &&
    !isQuickSupportRoute &&
    !popoutMode;

  useEffect(() => {
    if (!canPersistUi) return;
    writePersistedNavState({
      view: currentView,
      selectedDeviceId,
      deviceDetailReturnView,
      selectedTenantId
    });
  }, [canPersistUi, currentView, selectedDeviceId, deviceDetailReturnView, selectedTenantId]);

  useEffect(() => {
    if (!canPersistUi) return;
    let timer: ReturnType<typeof setTimeout> | null = null;
    const persistScroll = () => {
      if (pendingScrollYRef.current !== null) return;
      writePersistedNavState({ scrollY: Math.max(0, Math.round(window.scrollY)) });
    };
    const onScroll = () => {
      if (pendingScrollYRef.current !== null) return;
      if (timer !== null) clearTimeout(timer);
      timer = setTimeout(() => {
        timer = null;
        persistScroll();
      }, 120);
    };
    window.addEventListener('scroll', onScroll, { passive: true });
    window.addEventListener('pagehide', persistScroll);
    return () => {
      if (timer !== null) clearTimeout(timer);
      window.removeEventListener('scroll', onScroll);
      window.removeEventListener('pagehide', persistScroll);
    };
  }, [canPersistUi]);

  const waitingForDeviceDetail = effectiveView === 'device-detail' && !activeDeviceForDetail;

  useEffect(() => {
    if (!canPersistUi || waitingForDeviceDetail) return;
    const targetY = pendingScrollYRef.current;
    if (targetY === null) return;

    const prevScrollRestoration =
      'scrollRestoration' in window.history ? window.history.scrollRestoration : undefined;
    if ('scrollRestoration' in window.history) {
      window.history.scrollRestoration = 'manual';
    }

    let cleanedUp = false;
    let rafId: number | null = null;
    let fallbackTimer: ReturnType<typeof setTimeout> | null = null;
    let observer: ResizeObserver | null = null;

    const cleanup = () => {
      if (cleanedUp) return;
      cleanedUp = true;
      if (rafId !== null) cancelAnimationFrame(rafId);
      if (fallbackTimer !== null) clearTimeout(fallbackTimer);
      observer?.disconnect();
      window.removeEventListener('wheel', cancelRestore);
      window.removeEventListener('touchstart', cancelRestore);
      window.removeEventListener('pointerdown', cancelRestore);
      window.removeEventListener('keydown', onKeyCancel);
      if (prevScrollRestoration !== undefined && 'scrollRestoration' in window.history) {
        window.history.scrollRestoration = prevScrollRestoration;
      }
    };

    const cancelRestore = () => {
      pendingScrollYRef.current = null;
      cleanup();
    };

    const onKeyCancel = (e: KeyboardEvent) => {
      if (
        e.key === 'ArrowUp' ||
        e.key === 'ArrowDown' ||
        e.key === 'PageUp' ||
        e.key === 'PageDown' ||
        e.key === 'Home' ||
        e.key === 'End' ||
        e.key === ' '
      ) {
        cancelRestore();
      }
    };

    const tryRestore = () => {
      if (cleanedUp || pendingScrollYRef.current === null) return;
      const maxScroll = Math.max(0, document.documentElement.scrollHeight - window.innerHeight);
      if (maxScroll >= targetY - 2) {
        window.scrollTo(0, targetY);
        pendingScrollYRef.current = null;
        cleanup();
      }
    };

    window.addEventListener('wheel', cancelRestore, { passive: true });
    window.addEventListener('touchstart', cancelRestore, { passive: true });
    window.addEventListener('pointerdown', cancelRestore, { passive: true });
    window.addEventListener('keydown', onKeyCancel);

    if (typeof ResizeObserver !== 'undefined' && document.body) {
      observer = new ResizeObserver(tryRestore);
      observer.observe(document.body);
    }

    rafId = requestAnimationFrame(tryRestore);
    fallbackTimer = setTimeout(() => {
      if (!cleanedUp && pendingScrollYRef.current !== null) {
        const maxScroll = Math.max(0, document.documentElement.scrollHeight - window.innerHeight);
        window.scrollTo(0, Math.min(targetY, maxScroll));
        pendingScrollYRef.current = null;
      }
      cleanup();
    }, 2500);

    return cleanup;
  }, [canPersistUi, waitingForDeviceDetail]);

  const navigateToView = useCallback(
    (nextView: string, opts?: { clearDevice?: boolean; forceScrollTop?: boolean }) => {
      pendingScrollYRef.current = null;
      const shouldClearDevice = opts?.clearDevice !== false;
      const changed = nextView !== currentView || (shouldClearDevice && selectedDeviceId !== null);
      if (shouldClearDevice) {
        setSelectedDeviceId(null);
      }
      setCurrentView(nextView);
      if (changed || opts?.forceScrollTop) {
        writePersistedNavState({ scrollY: 0 });
        window.scrollTo(0, 0);
      }
      if (nextView === 'settings') {
        void loadUpdaterStatus(true);
      }
    },
    [currentView, selectedDeviceId, loadUpdaterStatus]
  );
  const loadQuickSupportQueue = async () => {
    try {
      const list = await fetchQuickSupportSessions();
      setQsSessions(list);
    } catch {
      setQsSessions([]);
    }
  };

  const [qsStarting, setQsStarting] = useState(false);
  const handleStartTechQuickSupport = async () => {
    setQsStarting(true);
    setQsMessage(null);
    setQsMessageIsError(false);
    try {
      const res = await createQuickSupportSession({ client_name: 'Waiting for client' });
      if (!res.success || !res.session) {
        setQsMessageIsError(true);
        setQsMessage(res.error || 'Could not start a QuickSupport session.');
        return;
      }
      setQsMessage(
        `Session code ${res.session.session_code}. Ask the client to open ${window.location.origin}${configuredQsPath} and enter this code. It expires in 2 hours.`
      );
      await loadQuickSupportQueue();
    } catch (err: unknown) {
      setQsMessageIsError(true);
      setQsMessage(err instanceof Error ? err.message : 'Could not start a QuickSupport session.');
    } finally {
      setQsStarting(false);
    }
  };

  const handleOpenQuickSupportQueue = () => {
    setQsMessage(null);
    setQsMessageIsError(false);
    setQsSelectedSession(null);
    setQuickSupportQueueOpen(true);
    loadQuickSupportQueue();
  };

  const openQuickSupportElevation = (
    session: QuickSupportSession,
    action: 'elevate_temp_session' | 'promote_permanent_service'
  ) => {
    setQsSelectedSession(session);
    setQsElevationAction(action);
    setQsCredentialSource(session.device_id ? 'laps' : 'end_user_uac');
    setQsAdminUsername('');
    setQsAdminPassword('');
    setQsMessage(null);
    setQsMessageIsError(false);
  };

  const handleElevateQuickSupport = async (
    overrideSession?: QuickSupportSession,
    overrideAction?: 'elevate_temp_session' | 'promote_permanent_service'
  ) => {
    const activeQs = overrideSession || qsSelectedSession;
    if (!activeQs) return;
    const targetId = activeQs.device_id || activeQs.id;
    const action = overrideAction || qsElevationAction;
    const effectiveCredentialSource =
      !activeQs.device_id && qsCredentialSource === 'laps' ? 'end_user_uac' : qsCredentialSource;

    setQsElevatingDeviceId(targetId);
    setQsMessage(null);
    setQsMessageIsError(false);
    try {
      const res = await elevateRemoteAgent(targetId, {
        credentialSource: effectiveCredentialSource,
        elevationAction: action,
        adminUsername: effectiveCredentialSource === 'custom_admin' ? qsAdminUsername.trim() : undefined,
        adminPassword: effectiveCredentialSource === 'custom_admin' ? qsAdminPassword : undefined
      });
      if (res.mfaRequired) {
        setQsElevationMfaOpen(true);
        return;
      }
      if (res.success) {
        setQsAdminPassword('');
        setQsMessageIsError(false);
        setQsMessage(res.message || 'Remote elevation command dispatched.');
        setQsSelectedSession(null);
        loadQuickSupportQueue();
        loadData();
      } else {
        setQsAdminPassword('');
        setQsMessageIsError(true);
        setQsMessage(res.error || 'Elevation failed.');
      }
    } catch (err: unknown) {
      setQsAdminPassword('');
      setQsMessageIsError(true);
      setQsMessage(err instanceof Error ? err.message : 'Elevation failed.');
    } finally {
      setQsElevatingDeviceId(null);
    }
  };

  const maintenanceOverlayEl = maintenanceProgress?.active ? (
    <MaintenanceOverlay
      initialProgress={maintenanceProgress}
      onDismiss={() => setMaintenanceProgress(null)}
    />
  ) : null;

  if (isGuestRoute) {
    return (
      <>
        <ErrorBoundary fallbackTitle="Guest Portal Error">
          <Suspense
            fallback={
              <div style={{ minHeight: '100vh', display: 'flex', alignItems: 'center', justifyContent: 'center', background: 'var(--surface-base)', color: 'var(--text-main)' }}>
                Loading Guest Portal...
              </div>
            }
          >
            <GuestPortalView grantId={guestGrantId || ''} brandName={publicConfig?.brand_name} />
          </Suspense>
        </ErrorBoundary>
        {maintenanceOverlayEl}
      </>
    );
  }

  if (isQuickSupportRoute) {
    return (
      <>
        <ErrorBoundary fallbackTitle="QuickSupport Portal Error">
          <Suspense
            fallback={
              <div style={{ minHeight: '100vh', display: 'flex', alignItems: 'center', justifyContent: 'center', background: 'var(--surface-base)', color: 'var(--text-main)' }}>
                Loading QuickSupport Portal...
              </div>
            }
          >
            <QuickSupportPortalView />
          </Suspense>
        </ErrorBoundary>
        {maintenanceOverlayEl}
      </>
    );
  }

  if (!authChecked) {
    return (
      <>
        <div style={{ minHeight: '100vh', display: 'flex', alignItems: 'center', justifyContent: 'center', background: 'var(--surface-base)', color: 'var(--text-main)' }}>
          <div style={{ textAlign: 'center' }}>
            <div className="pulse-dot" style={{ margin: '0 auto 1rem', width: '14px', height: '14px' }} />
            <div style={{ fontSize: '0.9rem', opacity: 0.85 }}>
              Loading {publicConfig?.brand_name || 'Vitrine RMM'}...
            </div>
          </div>
        </div>
        {maintenanceOverlayEl}
      </>
    );
  }

  const handleLogout = async () => {
    let redirectedToIdp = false;
    try {
      const res = (await logoutSession()) as { success: boolean; endSessionUrl?: string | null };
      // SSO sign-outs continue at the identity provider so its session ends too.
      const safeEndSessionUrl = sanitizeSafeUrl(res?.endSessionUrl);
      if (safeEndSessionUrl && /^https?:\/\//i.test(safeEndSessionUrl)) {
        redirectedToIdp = true;
        purgeSensitiveSessionState();
        window.location.assign(safeEndSessionUrl);
        return;
      }
    } catch {
      // Ignore network errors during logout cleanup
    } finally {
      if (!redirectedToIdp) {
        purgeSensitiveSessionState();
        await refreshAuthAndPublic();
      }
    }
  };

  if (!currentUser && passwordLink) {
    return (
      <>
        <SetPasswordFromLinkView
          token={passwordLink.token}
          kind={passwordLink.kind}
          brandName={publicConfig?.brand_name || 'Vitrine RMM'}
          onDone={() => setPasswordLink(null)}
        />
        {maintenanceOverlayEl}
      </>
    );
  }
  if (!currentUser && showForgotPassword) {
    return (
      <>
        <ForgotPasswordView onBack={() => setShowForgotPassword(false)} />
        {maintenanceOverlayEl}
      </>
    );
  }

  if (!currentUser || needsInitialMfaConfirm) {
    return (
      <>
        <LoginView
        onForgotPassword={() => setShowForgotPassword(true)}
        authStatus={{
          initialized: authMeta.initialized,
          authenticated: Boolean(currentUser),
          user: currentUser,
          mfaVerified: false,
          mfaVerifiedUntil: null,
          isOnboarded: authMeta.isOnboarded || Boolean(settings?.is_onboarded),
          oidcEnabled: authMeta.oidcEnabled,
          passkeysEnabled: authMeta.passkeysEnabled,
          branding: {
            brand_name: settings?.brand_name || publicConfig?.brand_name || 'Vitrine RMM',
            brand_logo_url: settings?.brand_logo_url || publicConfig?.brand_logo_url || '/branding/logo.png',
            primary_color: settings?.primary_color || publicConfig?.primary_color || '#00f2fe',
            theme_mode: settings?.theme_mode || publicConfig?.theme_mode || 'system'
          }
        }}
        pendingMfaUser={needsInitialMfaConfirm ? currentUser : null}
        onSignOutPendingMfa={handleLogout}
        onAuthenticated={(user, triggerOobe, method) => {
          const resolvedMethod = method || 'password';
          const isStrongMethod = resolvedMethod === 'oidc' || resolvedMethod === 'passkey';
          setAuthMeta((prev) => ({
            ...prev,
            initialized: true,
            authMethod: resolvedMethod,
            mfaEnrollmentOnly: isStrongMethod ? false : Boolean(user.totp_enabled && user.totp_confirmed === false)
          }));
          setCurrentUser(user);
          if (triggerOobe && checkIsSuperAdmin(user) && (isStrongMethod || user.totp_confirmed !== false)) {
            setOnboardingOpen(true);
          }
        }}
        onOpenQuickSupport={() => navigatePath(configuredQsPath || '/remote')}
      />
        {maintenanceOverlayEl}
      </>
    );
  }

  const toggleTheme = () => {
    const nextTheme = theme === 'dark' ? 'light' : 'dark';
    setThemeOverride(nextTheme);
    setTheme(nextTheme);
    document.documentElement.setAttribute('data-theme', nextTheme);
    applyVisualSettings(settings || publicConfig, nextTheme);
    try {
      localStorage.setItem('vitrine_theme_override', nextTheme);
    } catch {
      // Ignore storage error
    }
  };

  const handleDeviceSelect = (dev: Device) => {
    pendingScrollYRef.current = null;
    writePersistedNavState({ scrollY: 0 });
    window.scrollTo(0, 0);
    setDeviceDetailReturnView(currentView === 'dashboard' ? 'dashboard' : 'devices');
    setSelectedDeviceId(dev.id);
    setSelectedDeviceFallback(dev);
    setCurrentView('device-detail');
  };

  const handleNavigateToDevices = (preset?: DevicesPresetFilter) => {
    pendingScrollYRef.current = null;
    writePersistedNavState({ scrollY: 0 });
    window.scrollTo(0, 0);
    if (preset) {
      setDevicesPresetFilter(preset);
    }
    setSelectedDeviceId(null);
    setCurrentView('devices');
  };

  const handleDeviceQuarantineUpdated = (quarantined: boolean) => {
    if (quarantineModal.device) {
      setDevices((prev) =>
        prev.map((d) =>
          d.id === quarantineModal.device!.id
            ? {
                ...d,
                quarantined: quarantined ? 1 : 0,
                status: quarantined ? 'isolated' : d.status === 'isolated' ? 'online' : d.status
              }
            : d
        )
      );
    }
    loadData();
  };

  const handleSettingsUpdated = (s: Settings) => {
    setSettings(s);
    const nextOverride =
      s.theme_mode === 'dark' || s.theme_mode === 'light' ? null : themeOverride;
    if (s.theme_mode === 'dark' || s.theme_mode === 'light') {
      setThemeOverride(null);
      try {
        localStorage.removeItem('vitrine_theme_override');
      } catch {
        // Ignore storage errors
      }
    }
    const effTheme = resolveEffectiveTheme(nextOverride, s.theme_mode, publicConfig?.theme_mode);
    setTheme(effTheme);
    document.documentElement.setAttribute('data-theme', effTheme);
    applyVisualSettings(s, effTheme);
    setPublicConfig((prev) => ({
      brand_name: s.brand_name || prev?.brand_name || 'Vitrine RMM',
      brand_logo_url: s.brand_logo_url || prev?.brand_logo_url || '/branding/logo.png',
      primary_color: s.primary_color || prev?.primary_color || '#00f2fe',
      glass_blur_level: s.glass_blur_level || prev?.glass_blur_level || 'high',
      theme_mode: (s.theme_mode || prev?.theme_mode || 'system') as 'system' | 'dark' | 'light',
      quicksupport_enabled:
        s.quicksupport_enabled !== undefined
          ? Boolean(s.quicksupport_enabled)
          : (prev?.quicksupport_enabled ?? true),
      quicksupport_url_path: s.quicksupport_url_path || prev?.quicksupport_url_path || '/remote',
      quicksupport_custom_domain: s.quicksupport_custom_domain ?? prev?.quicksupport_custom_domain ?? '',
      quicksupport_require_tech_code:
        s.quicksupport_require_tech_code !== undefined
          ? Boolean(s.quicksupport_require_tech_code)
          : prev?.quicksupport_require_tech_code,
      quicksupport_brand_name: s.brand_name || prev?.quicksupport_brand_name,
      quicksupport_icon_url: s.brand_logo_url || prev?.quicksupport_icon_url,
      quicksupport_theme_mode: (s.tray_theme_mode || s.theme_mode || prev?.quicksupport_theme_mode) as
        | 'system'
        | 'dark'
        | 'light'
        | undefined,
      code_signing_enabled: Boolean(s.code_signing_enabled),
      enabled_modules: s.enabled_modules || prev?.enabled_modules
    }));
    const hasOidcConfig = Boolean(String(s.oidc_issuer_url || '').trim() && String(s.oidc_client_id || '').trim());
    setAuthMeta((prev) => ({
      ...prev,
      isOnboarded: Boolean(s.is_onboarded || s.oobe_completed || prev.isOnboarded),
      oidcEnabled: Boolean(hasOidcConfig && Boolean(s.oidc_enabled)),
      enabledModules: s.enabled_modules || prev.enabledModules
    }));
    void refreshAuthAndPublic();
    loadData();
  };

  if (popoutMode && currentUser) {
    const popDevice =
      (popoutDeviceId ? devices.find((d) => d.id === popoutDeviceId) || popoutFallbackDevice : null) || null;
    if (popoutInvalidId || !popDevice) {
      const showNotFound = popoutInvalidId || devicesLoaded;
      return (
        <div className="app-shell" data-theme={theme} style={{ display: 'flex', alignItems: 'center', justifyContent: 'center', minHeight: '100vh', flexDirection: 'column', gap: '1rem' }}>
          <div style={{ color: showNotFound ? 'var(--accent-danger)' : 'var(--text-main)', fontSize: '1.1rem', fontWeight: 600 }}>
            {popoutInvalidId
              ? 'Invalid popout session URL.'
              : showNotFound
                ? `Endpoint "${popoutDeviceId || 'unknown'}" not found or archived.`
                : `Loading endpoint session (${popoutDeviceId})...`}
          </div>
          <button type="button" className="btn-glass" onClick={() => window.close()}>
            Close Window
          </button>
        </div>
      );
    }
    return (
      <div className="app-shell" data-theme={theme}>
        <ErrorBoundary fallbackTitle="Standalone Session Error">
          <Suspense fallback={null}>
            {popoutMode === 'terminal' ? (
              <BackgroundToolsModal
                device={popDevice}
                initialTab="terminal"
                isStandalonePopout
                onClose={() => window.close()}
              />
            ) : (
              <RemoteScreenModal
                device={popDevice}
                isGhostSession={popoutMode === 'ghost'}
                isStandalonePopout
                onClose={() => window.close()}
              />
            )}
          </Suspense>
        </ErrorBoundary>
      </div>
    );
  }

  return (
    <div className={`app-shell ${forceDesktopView ? 'force-desktop-view' : ''}`} data-theme={theme}>
      <Sidebar
        currentView={effectiveView}
        onSelectView={(v) => {
          if (v === 'tasks') setTaskLogInitialSearch('');
          navigateToView(v);
          setIsMobileSidebarOpen(false);
        }}
        theme={theme}
        onToggleTheme={toggleTheme}
        brandName={settings?.brand_name || publicConfig?.brand_name || 'Vitrine RMM'}
        brandLogoUrl={settings?.brand_logo_url || publicConfig?.brand_logo_url}
        onOpenQbr={() => setQbrOpen(true)}
        isMobileOpen={isMobileSidebarOpen}
        onCloseMobile={() => setIsMobileSidebarOpen(false)}
        currentUser={currentUser}
        appVersion={updaterStatus?.installedVersion}
        enabledModules={enabledModules}
      />

      <div className="main-wrapper">
        <TopNavbar
          searchQuery={searchQuery}
          onSearchChange={setSearchQuery}
          tenants={tenants}
          selectedTenantId={selectedTenantId}
          onTenantChange={setSelectedTenantId}
          onDownloadInstaller={() => setInstallerModalOpen(true)}
          onOpenGuestAccess={() => setGuestAccessModalOpen(true)}
          onOpenQuickSupportQueue={handleOpenQuickSupportQueue}
          onToggleMobileSidebar={() => setIsMobileSidebarOpen(!isMobileSidebarOpen)}
          devices={devices}
          onSelectDevice={handleDeviceSelect}
          onSelectView={(v) => {
            if (v === 'tasks') setTaskLogInitialSearch('');
            navigateToView(v);
          }}
          onNavigateDevices={handleNavigateToDevices}
          currentUser={currentUser}
          onLogout={handleLogout}
          onPreferencesSaved={(prefs) => {
            setCurrentUser((prev) => (prev ? { ...prev, preferences: prefs } : prev));
            setThemeOverride(prefs.themeMode === 'system' ? null : prefs.themeMode);
          }}
          enabledModules={enabledModules}
        />

        <main className="content-container">
          {updaterStatus?.updateAvailable &&
            checkIsSuperAdmin(currentUser) &&
            !dismissedUpdateBanner &&
            (settings?.update_notify_webui ?? 1) !== 0 && (
              <div
                style={{
                  marginBottom: '1.25rem',
                  padding: '0.75rem 1.25rem',
                  borderRadius: '10px',
                  background: 'rgba(0, 242, 254, 0.12)',
                  border: '1px solid rgba(0, 242, 254, 0.38)',
                  display: 'flex',
                  justifyContent: 'space-between',
                  alignItems: 'center',
                  flexWrap: 'wrap',
                  gap: '0.75rem',
                  fontSize: '0.83rem'
                }}
              >
                <div>
                  <strong style={{ color: 'var(--primary)' }}>
                    System Update Available:
                  </strong>{' '}
                  <span>
                    Version{' '}
                    <strong>
                      {updaterStatus.channel === 'stable'
                        ? updaterStatus.latestStable.version
                        : 'Preview Release'}
                    </strong>{' '}
                    is ready to install (automatic pre-update backup and rollback included).
                  </span>
                </div>
                <div style={{ display: 'flex', gap: '0.5rem' }}>
                  <button
                    type="button"
                    className="btn-glass btn-primary"
                    style={{ padding: '0.3rem 0.75rem', fontSize: '0.76rem' }}
                    onClick={() => {
                      setSettingsSection('updates');
                      navigateToView('settings', { forceScrollTop: true });
                    }}
                  >
                    Review Release Notes &amp; Update
                  </button>
                  <button
                    type="button"
                    className="btn-glass"
                    style={{ padding: '0.3rem 0.6rem', fontSize: '0.75rem' }}
                    onClick={() => setDismissedUpdateBanner(true)}
                  >
                    Dismiss
                  </button>
                </div>
              </div>
            )}

          {effectiveView === 'dashboard' && (
            <FleetDashboard
              devices={devices}
              tenants={tenants}
              selectedTenantId={selectedTenantId}
              onSelectDevice={handleDeviceSelect}
              onNavigateDevices={handleNavigateToDevices}
              onOpenInstaller={() => setInstallerModalOpen(true)}
              currentUser={currentUser}
            />
          )}

          <ErrorBoundary fallbackTitle="Module Rendering Error" onReset={() => navigateToView('dashboard', { forceScrollTop: true })}>
            <Suspense
              fallback={
                <div className="glass-card" style={{ padding: '2.5rem', textAlign: 'center', color: 'var(--text-muted)', fontSize: '0.88rem' }}>
                  Loading module...
                </div>
              }
            >
              {effectiveView === 'devices' && (
                <DevicesView
                  devices={devices}
                  tenants={tenants}
                  searchQuery={searchQuery}
                  selectedTenantId={selectedTenantId}
                  onTenantChange={setSelectedTenantId}
                  presetFilter={devicesPresetFilter}
                  onConsumePreset={() => setDevicesPresetFilter(null)}
                  onOpenRemote={(device, isGhost) => setRemoteModal({ open: true, device, isGhost })}
                  onOpenBgTools={(device, initialTab) =>
                    setBgToolsModal({ open: true, device, initialTab: initialTab || 'terminal' })
                  }
                  onOpenLaps={(device) => setLapsModal({ open: true, device })}
                  onOpenQuarantine={(device) => setQuarantineModal({ open: true, device })}
                  onSelectDevice={handleDeviceSelect}
                  onOpenInstaller={() => setInstallerModalOpen(true)}
                  onRefreshFleet={loadData}
                  currentUser={currentUser}
                />
              )}

              {effectiveView === 'device-detail' && !activeDeviceForDetail && !devicesLoaded && (
                <div className="glass-card" style={{ padding: '2.5rem', textAlign: 'center', color: 'var(--text-muted)', fontSize: '0.88rem' }}>
                  Loading endpoint details...
                </div>
              )}

              {effectiveView === 'device-detail' && activeDeviceForDetail && (
                <DeviceDetailView
                  key={activeDeviceForDetail.id}
                  device={activeDeviceForDetail}
                  onBack={() => navigateToView(deviceDetailReturnView, { forceScrollTop: true })}
                  onOpenRemote={(device, isGhost) => setRemoteModal({ open: true, device, isGhost })}
                  onOpenBgTools={(device, initialTab) =>
                    setBgToolsModal({ open: true, device, initialTab: initialTab || 'terminal' })
                  }
                  onOpenLaps={(device) => setLapsModal({ open: true, device })}
                  onOpenQuarantine={(device) => setQuarantineModal({ open: true, device })}
                  onOpenTaskLog={() => {
                    setTaskLogInitialSearch(activeDeviceForDetail.hostname);
                    navigateToView('tasks', { forceScrollTop: true });
                  }}
                  currentUser={currentUser}
                  settings={settings}
                  enabledModules={enabledModules}
                  onRefreshFleet={loadData}
                />
              )}

              {effectiveView === 'alerts' && (
                <AlertsCenterView
                  tenants={tenants}
                  selectedTenantId={selectedTenantId}
                  currentUser={currentUser}
                />
              )}
              {effectiveView === 'documentation' && enabledModules.documentation && (
                <DocumentationView
                  tenants={tenants}
                  devices={devices}
                  selectedTenantId={selectedTenantId}
                  currentUser={currentUser}
                />
              )}
              {effectiveView === 'audit' && currentUser.role !== 'client_admin' && <AuditExplorerView />}
              {effectiveView === 'policies' && currentUser.role !== 'client_admin' && (
                <PoliciesView devices={devices} tenants={tenants} currentUser={currentUser} enabledModules={enabledModules} />
              )}
              {effectiveView === 'patching' && (
                <PatchManagementView
                  settings={settings}
                  selectedTenantId={selectedTenantId}
                  onSettingsUpdated={handleSettingsUpdated}
                  currentUser={currentUser}
                />
              )}
              {effectiveView === 'scripts' && currentUser.role !== 'client_admin' && (
                <ScriptLibraryView devices={devices} selectedTenantId={selectedTenantId} currentUser={currentUser} />
              )}
              {effectiveView === 'self-healing' && currentUser.role !== 'client_admin' && (
                <SelfHealingView selectedTenantId={selectedTenantId} currentUser={currentUser} />
              )}
              {effectiveView === 'tasks' && (
                <TaskActivityView
                  key={taskLogInitialSearch || 'all'}
                  selectedTenantId={selectedTenantId}
                  initialSearch={taskLogInitialSearch}
                  onSelectDevice={(deviceId) => {
                    const dev = devices.find((d) => d.id === deviceId);
                    if (dev) handleDeviceSelect(dev);
                  }}
                />
              )}
              {effectiveView === 'topology' && enabledModules.network_topology && currentUser.role !== 'client_admin' && (
                <NetworkTopologyView selectedTenantId={selectedTenantId} currentUser={currentUser} />
              )}
              {effectiveView === 'virtualization' && enabledModules.virtualization && currentUser.role !== 'client_admin' && (
                <VirtualizationView selectedTenantId={selectedTenantId} currentUser={currentUser} />
              )}
              {effectiveView === 'recordings' && currentUser.role !== 'client_admin' && (
                <SessionRecordingsView
                  tenants={tenants}
                  devices={devices}
                  selectedTenantId={selectedTenantId}
                  currentUser={currentUser}
                  onSelectDevice={handleDeviceSelect}
                />
              )}
              {effectiveView === 'psa' && enabledModules.psa_ticketing && currentUser.role !== 'client_admin' && (
                <PsaSyncView tenants={tenants} devices={devices} selectedTenantId={selectedTenantId} currentUser={currentUser} />
              )}
              {effectiveView === 'backups' && enabledModules.backups && currentUser.role !== 'client_admin' && (
                <BackupsView devices={devices} selectedTenantId={selectedTenantId} currentUser={currentUser} />
              )}
              {effectiveView === 'shadow-it' && enabledModules.shadow_it && currentUser.role !== 'client_admin' && (
                <ShadowItView selectedTenantId={selectedTenantId} currentUser={currentUser} />
              )}
              {effectiveView === 'migrations' && checkIsSuperAdmin(currentUser) && (
                <MigrationsHubView
                  tenants={tenants}
                  selectedTenantId={selectedTenantId}
                  currentUser={currentUser}
                  onFleetChanged={() => void loadFleetData(true)}
                />
              )}
              {effectiveView === 'settings' && checkIsSuperAdmin(currentUser) && (
                <SettingsView
                  settings={settings || ({} as Settings)}
                  onUpdated={handleSettingsUpdated}
                  tenants={tenants}
                  activeSection={settingsSection}
                  onSelectSection={setSettingsSection}
                />
              )}
            </Suspense>
          </ErrorBoundary>
        </main>
      </div>

      <ErrorBoundary fallbackTitle="Modal Error">
        <Suspense fallback={null}>
        {remoteModal.open && remoteModal.device && (
          <RemoteScreenModal
            device={devices.find((d) => d.id === remoteModal.device!.id) || remoteModal.device}
            isGhostSession={remoteModal.isGhost}
            onClose={() => setRemoteModal({ open: false, device: null, isGhost: false })}
          />
        )}

        {bgToolsModal.open && bgToolsModal.device && (
          <BackgroundToolsModal
            device={devices.find((d) => d.id === bgToolsModal.device!.id) || bgToolsModal.device}
            initialTab={bgToolsModal.initialTab}
            onClose={() => setBgToolsModal({ open: false, device: null, initialTab: 'terminal' })}
          />
        )}

        {lapsModal.open && lapsModal.device && (
          <LapsModal
            device={devices.find((d) => d.id === lapsModal.device!.id) || lapsModal.device}
            currentUser={currentUser}
            onClose={() => setLapsModal({ open: false, device: null })}
          />
        )}

        {quarantineModal.open && quarantineModal.device && (
          <CyberIsolationModal
            device={devices.find((d) => d.id === quarantineModal.device!.id) || quarantineModal.device}
            onClose={() => setQuarantineModal({ open: false, device: null })}
            onUpdated={handleDeviceQuarantineUpdated}
          />
        )}

        {onboardingOpen && checkIsSuperAdmin(currentUser) && (
          <OnboardingWizardModal
            settings={settings || ({} as Settings)}
            adminEmail={currentUser?.email || ''}
            onClose={() => setOnboardingOpen(false)}
            onSaved={(updated) => {
              setAuthMeta((prev) => ({ ...prev, isOnboarded: true }));
              handleSettingsUpdated(updated);
            }}
          />
        )}

        {qbrOpen && (
          <QbrReportModal
            brandLogoUrl={settings?.brand_logo_url}
            tenants={tenants}
            initialTenantId={selectedTenantId}
            onClose={() => setQbrOpen(false)}
          />
        )}

        {installerModalOpen && (
          <AgentInstallerModal
            tenants={tenants}
            selectedTenantId={selectedTenantId}
            settings={settings}
            currentUser={currentUser}
            onOpenQuickSupportPortal={() => navigatePath(configuredQsPath || '/remote')}
            onClose={() => setInstallerModalOpen(false)}
          />
        )}

        {guestAccessModalOpen && (
          <GuestAccessModal
            devices={devices}
            onClose={() => setGuestAccessModalOpen(false)}
          />
        )}
        </Suspense>
      </ErrorBoundary>

      {quickSupportQueueOpen && (
        <div
          className="modal-backdrop"
          style={{ zIndex: 1050 }}
          onClick={() => setQuickSupportQueueOpen(false)}
          onKeyDown={(e) => {
            if (e.key === 'Escape') setQuickSupportQueueOpen(false);
          }}
        >
          <div
            className="glass-modal glass-modal-md"
            role="dialog"
            aria-modal="true"
            aria-label="QuickSupport Sessions"
            style={{ maxWidth: '720px' }}
            onClick={(e) => e.stopPropagation()}
          >
            <div className="modal-header">
              <div className="modal-title">
                <Sparkles size={18} style={{ color: 'var(--primary)' }} />
                <span>QuickSupport Sessions</span>
              </div>
              <div style={{ display: 'flex', gap: '0.5rem' }}>
                <button className="btn-glass" onClick={loadQuickSupportQueue} style={{ fontSize: '0.75rem' }}>
                  <RefreshCw size={13} /> Refresh
                </button>
                <button className="btn-glass" onClick={() => navigatePath(configuredQsPath || '/remote')} style={{ fontSize: '0.75rem' }}>
                  Open Public Portal
                </button>
                <button className="btn-glass btn-icon" onClick={() => setQuickSupportQueueOpen(false)}>
                  <X size={18} />
                </button>
              </div>
            </div>
            <div className="modal-body" style={{ display: 'flex', flexDirection: 'column', gap: '0.9rem' }}>
              {qsMessage && (
                <div
                  style={{
                    padding: '0.7rem 0.9rem',
                    borderRadius: '8px',
                    background: qsMessageIsError ? 'rgba(239, 68, 68, 0.14)' : 'rgba(16, 185, 129, 0.14)',
                    border: `1px solid ${qsMessageIsError ? 'rgba(239, 68, 68, 0.35)' : 'rgba(16, 185, 129, 0.35)'}`,
                    color: qsMessageIsError ? 'var(--accent-danger)' : 'var(--accent-success)',
                    fontSize: '0.8rem'
                  }}
                >
                  {qsMessage}
                </div>
              )}

              {qsSelectedSession && canMutateFleet(currentUser) && (
                <div
                  className="glass-card"
                  style={{
                    padding: '1rem',
                    border: '1px solid rgba(0, 242, 254, 0.35)',
                    background: 'rgba(0, 242, 254, 0.06)',
                    display: 'flex',
                    flexDirection: 'column',
                    gap: '0.75rem'
                  }}
                >
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                    <div style={{ fontWeight: 700, fontSize: '0.88rem', color: 'var(--primary)' }}>
                      {qsElevationAction === 'promote_permanent_service'
                        ? `Promote QuickSupport Session ${qsSelectedSession.session_code} to Permanent Service`
                        : `Self-Elevate QuickSupport Session ${qsSelectedSession.session_code}`}
                    </div>
                    <button
                      type="button"
                      className="btn-glass btn-icon"
                      onClick={() => setQsSelectedSession(null)}
                    >
                      <X size={15} />
                    </button>
                  </div>

                  <div className="form-group" style={{ margin: 0 }}>
                    <label className="form-label" style={{ fontSize: '0.75rem' }}>
                      Elevation Credential Source
                    </label>
                    <select
                      className="glass-select"
                      value={!qsSelectedSession.device_id && qsCredentialSource === 'laps' ? 'end_user_uac' : qsCredentialSource}
                      onChange={(e) =>
                        setQsCredentialSource(e.target.value as 'laps' | 'custom_admin' | 'end_user_uac')
                      }
                    >
                      {Boolean(qsSelectedSession.device_id) && (
                        <option value="laps">Use Stored Local Admin (LAPS)</option>
                      )}
                      <option value="end_user_uac">Prompt End User for Admin Permission</option>
                      <option value="custom_admin">Enter Administrator Credentials</option>
                    </select>
                  </div>

                  {qsCredentialSource === 'custom_admin' && (
                    <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '0.65rem' }}>
                      <input
                        type="text"
                        className="glass-input"
                        placeholder="Administrator or DOMAIN\Admin"
                        value={qsAdminUsername}
                        onChange={(e) => setQsAdminUsername(e.target.value)}
                      />
                      <input
                        type="password"
                        className="glass-input"
                        placeholder="Admin Password"
                        value={qsAdminPassword}
                        onChange={(e) => setQsAdminPassword(e.target.value)}
                      />
                    </div>
                  )}

                  <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem' }}>
                    <button type="button" className="btn-glass" onClick={() => setQsSelectedSession(null)}>
                      Cancel
                    </button>
                    <button
                      type="button"
                      className="btn-glass btn-primary"
                      disabled={
                        qsElevatingDeviceId === (qsSelectedSession.device_id || qsSelectedSession.id) ||
                        (qsCredentialSource === 'custom_admin' && (!qsAdminUsername.trim() || !qsAdminPassword))
                      }
                      onClick={() => handleElevateQuickSupport()}
                    >
                      <ShieldCheck size={14} />{' '}
                      {qsElevationAction === 'promote_permanent_service'
                        ? 'Promote to Managed Agent'
                        : 'Elevate Session'}
                    </button>
                  </div>
                </div>
              )}

              <div style={{ display: 'flex', justifyContent: 'flex-end', marginBottom: '0.75rem' }}>
                <button
                  type="button"
                  className="btn-glass btn-primary"
                  disabled={qsStarting}
                  onClick={() => void handleStartTechQuickSupport()}
                  id="qs-start-session-btn"
                >
                  {qsStarting ? 'Starting…' : 'Start a session'}
                </button>
              </div>

              {qsSessions.length === 0 ? (
                <div style={{ textAlign: 'center', padding: '2rem', color: 'var(--text-muted)', fontSize: '0.85rem' }}>
                  No QuickSupport sessions are waiting. Select Start a session to get a code, then have the client
                  enter it at <code>{window.location.origin}{configuredQsPath}</code>.
                </div>
              ) : (
                qsSessions.map((qs) => (
                  <div key={qs.id} className="glass-card" style={{ padding: '1rem', display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.75rem' }}>
                    <div>
                      <div style={{ fontWeight: 700, fontSize: '0.95rem', display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                        <span style={{ fontFamily: 'var(--font-mono)', color: 'var(--primary)' }}>{qs.session_code}</span>
                        <span>• {qs.client_name}</span>
                        <span className="status-pill status-online" style={{ fontSize: '0.68rem' }}>
                          {formatQuickSupportStatus(qs.status)}
                        </span>
                      </div>
                      <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)', marginTop: '0.2rem' }}>
                        OS: {formatOsLabel(qs.platform)} • Privilege: <strong>{formatPrivilegeLevel(qs.privilege_level)}</strong> • Expires {new Date(qs.expires_at).toLocaleTimeString()}
                      </div>
                    </div>
                    {canMutateFleet(currentUser) && (() => {
                      const targetId = qs.device_id || qs.id;
                      return (
                        <div style={{ display: 'flex', gap: '0.45rem' }}>
                          <button
                            className="btn-glass"
                            style={{ fontSize: '0.75rem' }}
                            disabled={qsElevatingDeviceId === targetId}
                            onClick={() => openQuickSupportElevation(qs, 'elevate_temp_session')}
                          >
                            <ShieldCheck size={13} /> Self-Elevate
                          </button>
                          <button
                            className="btn-glass btn-primary"
                            style={{ fontSize: '0.75rem' }}
                            disabled={qsElevatingDeviceId === targetId}
                            onClick={() => openQuickSupportElevation(qs, 'promote_permanent_service')}
                          >
                            Promote to Service
                          </button>
                        </div>
                      );
                    })()}
                  </div>
                ))
              )}
            </div>
          </div>
        </div>
      )}

      <MfaChallengeModal
        isOpen={qsElevationMfaOpen}
        onClose={() => {
          setQsElevationMfaOpen(false);
          setQsAdminPassword('');
        }}
        onSuccess={() => {
          setQsElevationMfaOpen(false);
          handleElevateQuickSupport();
        }}
        secretType="LAPS Remote Self-Elevation"
      />

      <MfaChallengeModal
        isOpen={globalMfaModal.open}
        onClose={() => setGlobalMfaModal({ open: false, secretType: 'step_up_action' })}
        onSuccess={() => setGlobalMfaModal({ open: false, secretType: 'step_up_action' })}
        title="Verify Your Identity"
        description="Enter the 6-digit code from your authenticator app or a recovery code to continue, then retry your action."
        secretType={globalMfaModal.secretType}
      />

      {mobileSearchOpen && (
        <div
          className="modal-backdrop"
          onClick={() => setMobileSearchOpen(false)}
          onKeyDown={(e) => {
            if (e.key === 'Escape') setMobileSearchOpen(false);
          }}
        >
          <div
            className="glass-modal"
            role="dialog"
            aria-modal="true"
            aria-label="Search Fleet"
            style={{ maxWidth: '460px', padding: '1rem' }}
            onClick={(e) => e.stopPropagation()}
          >
            <div style={{ display: 'flex', gap: '0.5rem', alignItems: 'center' }}>
              <Search size={16} color="var(--primary)" />
              <input
                autoFocus
                type="text"
                className="glass-input"
                placeholder="Search devices, IPs, serials..."
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter') {
                    setMobileSearchOpen(false);
                    navigateToView('devices');
                  }
                }}
              />
              <button
                type="button"
                className="btn-glass btn-primary"
                onClick={() => {
                  setMobileSearchOpen(false);
                  navigateToView('devices');
                }}
              >
                Go
              </button>
            </div>
          </div>
        </div>
      )}

      {!forceDesktopView && (
        <nav className="mobile-bottom-nav no-print" id="mobile-bottom-nav" aria-label="Mobile Quick Navigation">
          <button
            type="button"
            className={`mobile-bottom-item ${effectiveView === 'devices' || effectiveView === 'device-detail' ? 'active' : ''}`}
            onClick={() => navigateToView('devices')}
          >
            <Monitor size={18} />
            <span>Devices</span>
          </button>
          <button
            type="button"
            className={`mobile-bottom-item ${effectiveView === 'alerts' ? 'active' : ''}`}
            onClick={() => navigateToView('alerts')}
          >
            <BellRing size={18} />
            <span>Alerts</span>
          </button>
          <button
            type="button"
            className="mobile-bottom-item"
            onClick={() => {
              const desktopInput = document.getElementById('global-search-input') as HTMLInputElement | null;
              if (desktopInput && desktopInput.offsetParent !== null) {
                desktopInput.focus();
              } else {
                setMobileSearchOpen(true);
              }
            }}
          >
            <Search size={18} />
            <span>Search</span>
          </button>
          {enabledModules.psa_ticketing && currentUser.role !== 'client_admin' && (
            <button
              type="button"
              className={`mobile-bottom-item ${effectiveView === 'psa' ? 'active' : ''}`}
              onClick={() => navigateToView('psa')}
            >
              <Ticket size={18} />
              <span>Tickets</span>
            </button>
          )}
          <button
            type="button"
            className="mobile-bottom-item"
            id="mobile-switch-desktop-btn"
            onClick={() => toggleForceDesktopView(true)}
            title="Switch to Full Desktop View"
          >
            <Maximize2 size={18} />
            <span>Desktop</span>
          </button>
        </nav>
      )}

      {forceDesktopView && (
        <button
          type="button"
          className="btn-glass btn-primary no-print"
          id="restore-mobile-view-btn"
          onClick={() => toggleForceDesktopView(false)}
          style={{
            position: 'fixed',
            top: '4.6rem',
            left: '1rem',
            zIndex: 90,
            boxShadow: '0 8px 25px rgba(0, 0, 0, 0.5)',
            fontSize: '0.78rem'
          }}
        >
          <Smartphone size={14} /> Mobile View
        </button>
      )}

      {maintenanceOverlayEl}
    </div>
  );
}
export default App;
