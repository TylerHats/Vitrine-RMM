import React, { useState, useEffect, useRef } from 'react';
import { createPortal } from 'react-dom';
import {
  Search,
  Download,
  Bell,
  User,
  Menu,
  AlertTriangle,
  AlertCircle,
  CheckCircle,
  Info,
  RefreshCw,
  X,
  UserCheck,
  Monitor,
  LogOut,
  LifeBuoy,
  Network,
  Server,
  Ticket,
  BookOpen,
  Building2,
  MapPin,
  ShieldAlert
} from 'lucide-react';
import { Tenant, AppNotification, Device, AuthUser, GlobalSearchHit, GlobalSearchResponse, DevicesPresetFilter } from '../types/index.js';
import { formatDeviceStatus } from '../utils/displayFormatters.js';
import {
  fetchNotifications,
  markNotificationRead,
  executeNotificationAction,
  executeDeepGlobalSearch,
  fetchDevice,
  fetchApprovalRequests
} from '../services/api.js';
import { canMutateFleet, isSuperAdmin } from '../utils/permissions.js';
import { DEFAULT_ENABLED_MODULES, type EnabledModulesMap } from '../utils/modules.js';
import { MfaChallengeModal } from './MfaChallengeModal.js';
import { UserPreferencesModal } from './UserPreferencesModal.js';
import type { UserPreferences } from '../types/index.js';

interface TopNavbarProps {
  searchQuery: string;
  onSearchChange: (q: string) => void;
  tenants: Tenant[];
  selectedTenantId: string;
  onTenantChange: (id: string) => void;
  onDownloadInstaller: () => void;
  onOpenGuestAccess?: () => void;
  onOpenQuickSupportQueue?: () => void;
  onToggleMobileSidebar: () => void;
  devices?: Device[];
  onSelectDevice?: (device: Device) => void;
  onSelectView?: (view: string) => void;
  onNavigateDevices?: (preset?: DevicesPresetFilter) => void;
  currentUser?: AuthUser | null;
  onLogout?: () => void;
  onPreferencesSaved?: (prefs: UserPreferences) => void;
  enabledModules?: EnabledModulesMap;
}

const ROLE_LABELS: Record<string, string> = {
  msp_super_admin: 'MSP Super Admin',
  super_admin: 'Super Admin',
  admin: 'Administrator',
  senior_tech: 'Senior Technician',
  technician: 'Technician',
  support_tech: 'Support Technician',
  client_admin: 'Client Portal Admin',
  auditor: 'Read-Only Auditor'
};

export const TopNavbar: React.FC<TopNavbarProps> = ({
  searchQuery,
  onSearchChange,
  tenants,
  selectedTenantId,
  onTenantChange,
  onDownloadInstaller,
  onOpenGuestAccess,
  onOpenQuickSupportQueue,
  onToggleMobileSidebar,
  devices = [],
  onSelectDevice,
  onSelectView,
  onNavigateDevices,
  currentUser,
  onLogout,
  onPreferencesSaved,
  enabledModules = DEFAULT_ENABLED_MODULES
}) => {
  const [prefsOpen, setPrefsOpen] = useState(false);
  const [notifications, setNotifications] = useState<AppNotification[]>([]);
  const [isOpen, setIsOpen] = useState(false);
  const [actingId, setActingId] = useState<string | null>(null);
  const [notifError, setNotifError] = useState<string | null>(null);
  const [pendingMfaAction, setPendingMfaAction] = useState<{
    notifId: string;
    actionKey: string;
    tenantId?: string;
  } | null>(null);
  const [searchFocused, setSearchFocused] = useState(false);
  const [remoteSearchResult, setRemoteSearchResult] = useState<GlobalSearchResponse | null>(null);
  const [settledSearchKey, setSettledSearchKey] = useState<string | null>(null);
  const [pendingApprovalsCount, setPendingApprovalsCount] = useState(0);
  const notifRef = useRef<HTMLDivElement>(null);
  const searchInputRef = useRef<HTMLInputElement>(null);
  const searchWrapperRef = useRef<HTMLDivElement>(null);

  const isClientAdmin = currentUser?.role === 'client_admin';
  const canMutate = canMutateFleet(currentUser);
  const isEligibleApprover = isSuperAdmin(currentUser);
  const visiblePendingApprovalsCount = isEligibleApprover ? pendingApprovalsCount : 0;

  const loadNotifications = async () => {
    try {
      const data = await fetchNotifications();
      if (Array.isArray(data)) {
        setNotifications(data);
      }
    } catch {
      // Non-fatal during polling
    }
  };

  useEffect(() => {
    let active = true;
    let inFlight = false;
    const poll = async () => {
      if (inFlight) return;
      inFlight = true;
      try {
        const [data, approvalsRes] = await Promise.all([
          fetchNotifications().catch(() => null),
          isEligibleApprover ? fetchApprovalRequests('pending').catch(() => null) : Promise.resolve(null)
        ]);
        if (active && Array.isArray(data)) {
          setNotifications(data);
        }
        if (active && approvalsRes) {
          setPendingApprovalsCount(approvalsRes.canApprove === false ? 0 : approvalsRes.pendingCount);
        }
      } catch {
        // Non-fatal during polling
      } finally {
        inFlight = false;
      }
    };
    void poll();
    const interval = setInterval(() => {
      if (!document.hidden) void poll();
    }, 30000);
    return () => {
      active = false;
      clearInterval(interval);
    };
  }, [isEligibleApprover]);

  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        searchInputRef.current?.focus();
        setSearchFocused(true);
      } else if (e.key === 'Escape') {
        setSearchFocused(false);
        setIsOpen(false);
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, []);

  useEffect(() => {
    const handleClickOutside = (e: MouseEvent) => {
      if (notifRef.current && !notifRef.current.contains(e.target as Node)) {
        setIsOpen(false);
      }
      if (searchWrapperRef.current && !searchWrapperRef.current.contains(e.target as Node)) {
        setSearchFocused(false);
      }
    };
    document.addEventListener('mousedown', handleClickOutside);
    return () => document.removeEventListener('mousedown', handleClickOutside);
  }, []);

  const unreadCount = notifications.filter((n) => !n.is_read).length;

  const handleMarkAsRead = async (id: string) => {
    await markNotificationRead(id);
    setNotifications((prev) => prev.map((n) => (n.id === id ? { ...n, is_read: 1 } : n)));
  };

  const handleNotificationAction = async (notifId: string, actionKey: string, tenantId?: string) => {
    setActingId(notifId);
    setNotifError(null);
    try {
      const res = (await executeNotificationAction(notifId, actionKey, tenantId)) as {
        success?: boolean;
        mfaRequired?: boolean;
        approvalRequired?: boolean;
        message?: string;
        error?: string;
      };
      if (res.mfaRequired) {
        setPendingMfaAction({ notifId, actionKey, tenantId });
        return;
      }
      if (res.approvalRequired) {
        setNotifError(`⏳ ${res.message || 'Action submitted for Dual-Control approval.'}`);
        return;
      }
      if (!res.success) {
        setNotifError(res.error || 'Failed to execute notification action.');
        return;
      }
      await loadNotifications();
    } catch (err: unknown) {
      setNotifError(err instanceof Error ? err.message : 'Failed to execute notification action.');
    } finally {
      setActingId(null);
    }
  };

  const tenantNameById = new Map(tenants.map((t) => [t.id, t.name]));
  const trimmedSearchQuery = searchQuery.trim();
  const activeSearchKey = `${trimmedSearchQuery}:${selectedTenantId}`;
  const searchingServer = Boolean(trimmedSearchQuery) && settledSearchKey !== activeSearchKey;

  useEffect(() => {
    if (!trimmedSearchQuery) {
      return;
    }
    let cancelled = false;
    const timer = window.setTimeout(async () => {
      try {
        const res = await executeDeepGlobalSearch(trimmedSearchQuery, selectedTenantId, 40);
        if (!cancelled) setRemoteSearchResult(res);
      } catch {
        if (!cancelled) setRemoteSearchResult(null);
      } finally {
        if (!cancelled) setSettledSearchKey(activeSearchKey);
      }
    }, 150);
    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  }, [trimmedSearchQuery, selectedTenantId, activeSearchKey]);

  const computeLocalSearchHits = (): { exact: GlobalSearchHit[]; similar: GlobalSearchHit[] } => {
    const q = searchQuery.trim().toLowerCase();
    if (!q) return { exact: [], similar: [] };
    const exact: GlobalSearchHit[] = [];
    const similar: GlobalSearchHit[] = [];
    const scoped = devices.filter((d) => selectedTenantId === 'all' || d.tenant_id === selectedTenantId);
    for (const d of scoped) {
      const tName = tenantNameById.get(d.tenant_id) || d.tenant_name || 'Unassigned';
      const checks: Array<{ field: string; val?: string | null }> = [
        { field: 'Hostname', val: d.hostname },
        { field: 'Serial Number', val: d.serial_number },
        { field: 'Logged-In User', val: d.logged_in_user },
        { field: 'Private IP', val: d.ip_address },
        { field: 'Public IP', val: d.public_ip },
        { field: 'MAC Address', val: d.mac_address },
        {
          field: 'Tags',
          val: (() => {
            const tags = (d as Device & { tags?: string[] | string }).tags;
            return Array.isArray(tags) ? tags.join(', ') : tags;
          })()
        },
        { field: 'Model', val: d.model },
        { field: 'Manufacturer', val: d.manufacturer },
        { field: 'OS Version', val: d.os_version },
        { field: 'BIOS', val: d.bios_version },
        { field: 'Role', val: d.device_role },
        { field: 'Client', val: tName },
        { field: 'Site', val: d.site_name }
      ];
      let matched: { exact: boolean; field: string; value: string } | null = null;
      for (const c of checks) {
        if (!c.val) continue;
        const raw = String(c.val).trim();
        const lower = raw.toLowerCase();
        if (lower === q) {
          matched = { exact: true, field: c.field, value: raw };
          break;
        }
        if (!matched && lower.includes(q)) {
          matched = { exact: false, field: c.field, value: raw };
        }
      }
      if (matched) {
        const hit: GlobalSearchHit = {
          kind: 'device',
          id: d.id,
          title: d.hostname,
          subtitle: `${tName}${d.site_name ? ` / ${d.site_name}` : ''} • ${d.ip_address || 'No IP'}${d.logged_in_user ? ` • ${d.logged_in_user}` : ''}`,
          status: d.status,
          os_type: d.os_type,
          ip_address: d.ip_address,
          tenant_id: d.tenant_id,
          matchedField: matched.field,
          matchedValue: matched.value,
          matchType: matched.exact ? 'exact' : 'contains',
          score: matched.exact ? 1000 : 500
        };
        if (matched.exact) exact.push(hit);
        else similar.push(hit);
      }
    }
    return { exact, similar };
  };

  const serverReady =
    Boolean(trimmedSearchQuery) &&
    remoteSearchResult &&
    remoteSearchResult.query.toLowerCase() === trimmedSearchQuery.toLowerCase();
  const localFallback = computeLocalSearchHits();
  const exactHits = serverReady ? remoteSearchResult!.exactMatches : localFallback.exact;
  const similarHits = serverReady ? remoteSearchResult!.similarMatches : localFallback.similar;

  const handleSelectSearchHit = async (hit: GlobalSearchHit) => {
    setSearchFocused(false);
    if (hit.kind === 'device') {
      const existing = devices.find((d) => d.id === hit.id);
      if (existing && onSelectDevice) {
        onSelectDevice(existing);
      } else if (onSelectDevice) {
        try {
          const fullDevice = await fetchDevice(hit.id);
          onSelectDevice(fullDevice);
        } catch {
          onSelectDevice({
            id: hit.id,
            hostname: hit.title,
            tenant_id: hit.tenant_id || '',
            status: (hit.status as Device['status']) || 'online'
          } as Device);
        }
      }
      return;
    }
    if (hit.kind === 'site') {
      if (hit.tenant_id) onTenantChange(hit.tenant_id);
      if (onNavigateDevices) {
        onNavigateDevices({ tenantId: hit.tenant_id, siteId: hit.id });
      } else {
        onSearchChange(hit.title);
        onSelectView?.('devices');
      }
      return;
    }
    if (hit.kind === 'tenant') {
      onTenantChange(hit.id);
      if (onNavigateDevices) {
        onNavigateDevices({ tenantId: hit.id });
      } else {
        onSelectView?.('devices');
      }
      return;
    }
    if (hit.kind === 'appliance') onSelectView?.('topology');
    else if (hit.kind === 'vm') onSelectView?.('virtualization');
    else if (hit.kind === 'ticket') onSelectView?.('psa');
    else if (hit.kind === 'doc') onSelectView?.('documentation');
  };

  const renderHitIcon = (kind: GlobalSearchHit['kind']) => {
    if (kind === 'tenant') return <Building2 size={14} style={{ color: 'var(--primary)' }} />;
    if (kind === 'site') return <MapPin size={14} style={{ color: 'var(--primary)' }} />;
    if (kind === 'appliance') return <Network size={14} style={{ color: 'var(--secondary)' }} />;
    if (kind === 'vm') return <Server size={14} style={{ color: 'var(--accent-success)' }} />;
    if (kind === 'ticket') return <Ticket size={14} style={{ color: 'var(--accent-warning)' }} />;
    if (kind === 'doc') return <BookOpen size={14} style={{ color: 'var(--primary)' }} />;
    return <Monitor size={14} style={{ color: 'var(--primary)' }} />;
  };

  const renderHitRow = (hit: GlobalSearchHit) => (
    <button
      key={`${hit.kind}-${hit.id}`}
      type="button"
      onClick={() => handleSelectSearchHit(hit)}
      style={{
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'space-between',
        gap: '0.6rem',
        padding: '0.5rem 0.7rem',
        background: 'var(--glass-bg)',
        border: '1px solid var(--glass-border)',
        borderRadius: '6px',
        color: 'var(--text-main)',
        cursor: 'pointer',
        textAlign: 'left'
      }}
    >
      <div style={{ display: 'flex', alignItems: 'center', gap: '0.55rem', minWidth: 0, flex: 1 }}>
        {renderHitIcon(hit.kind)}
        <div style={{ minWidth: 0, flex: 1 }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', flexWrap: 'wrap' }}>
            <span style={{ fontSize: '0.82rem', fontWeight: 600 }}>{hit.title}</span>
            <span
              style={{
                fontSize: '0.65rem',
                padding: '0.1rem 0.4rem',
                borderRadius: '4px',
                background: hit.matchType === 'exact' ? 'rgba(16, 185, 129, 0.16)' : 'rgba(56, 189, 248, 0.14)',
                color: hit.matchType === 'exact' ? 'var(--accent-success)' : 'var(--primary)',
                border: `1px solid ${hit.matchType === 'exact' ? 'rgba(16, 185, 129, 0.3)' : 'rgba(56, 189, 248, 0.28)'}`
              }}
            >
              {hit.matchedField}: {hit.matchedValue}
            </span>
          </div>
          <div style={{ fontSize: '0.7rem', color: 'var(--text-dim)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
            {hit.subtitle}
          </div>
        </div>
      </div>
      {hit.status && (
        <span
          className={`status-pill status-${hit.status === 'online' || hit.status === 'Running' ? 'online' : hit.status === 'isolated' ? 'isolated' : 'offline'}`}
          style={{ fontSize: '0.66rem', flexShrink: 0 }}
        >
          {formatDeviceStatus(hit.status)}
        </span>
      )}
    </button>
  );

  return (
    <header className="topbar" id="app-topbar">
      <div className="topbar-left">
        <button
          type="button"
          className="mobile-menu-btn btn-glass"
          onClick={onToggleMobileSidebar}
          id="mobile-menu-toggle-btn"
          aria-label="Toggle Navigation Menu"
        >
          <Menu size={20} />
        </button>

        <div className="topbar-search" ref={searchWrapperRef} style={{ position: 'relative' }}>
          <Search size={16} />
          <input
            ref={searchInputRef}
            type="text"
            placeholder="Search fleet... (Ctrl+K)"
            aria-label="Quick search endpoints by name, IP, serial, or role"
            value={searchQuery}
            onFocus={() => setSearchFocused(true)}
            onChange={(e) => {
              onSearchChange(e.target.value);
              setSearchFocused(true);
            }}
            id="global-search-input"
          />
          {searchQuery && (
            <button
              type="button"
              className="topbar-search-clear"
              onClick={() => onSearchChange('')}
              aria-label="Clear search"
              title="Clear search"
            >
              <X size={14} />
            </button>
          )}

          {searchFocused && searchQuery.trim().length > 0 && (
            <div
              style={{
                position: 'absolute',
                top: 'calc(100% + 8px)',
                left: 0,
                right: 0,
                minWidth: '420px',
                maxHeight: '460px',
                overflowY: 'auto',
                background: 'var(--surface-base)',
                border: '1px solid var(--glass-border-highlight)',
                borderRadius: '10px',
                boxShadow: 'var(--glass-shadow)',
                zIndex: 1100,
                padding: '0.55rem',
                display: 'flex',
                flexDirection: 'column',
                gap: '0.35rem'
              }}
              id="global-search-dropdown"
            >
              <div
                style={{
                  fontSize: '0.68rem',
                  color: 'var(--text-dim)',
                  padding: '0.2rem 0.45rem',
                  display: 'flex',
                  justifyContent: 'space-between',
                  textTransform: 'uppercase',
                  letterSpacing: '0.05em'
                }}
              >
                <span>Search Results ({exactHits.length + similarHits.length})</span>
                {searchingServer && <span style={{ color: 'var(--primary)' }}>Searching devices, software &amp; attributes...</span>}
              </div>

              {exactHits.length === 0 && similarHits.length === 0 ? (
                <div style={{ padding: '0.65rem', fontSize: '0.8rem', color: 'var(--text-dim)' }}>
                  No matching endpoints, users, serials, software, or entities for &ldquo;{searchQuery}&rdquo;
                </div>
              ) : (
                <>
                  {exactHits.length > 0 && (
                    <div style={{ display: 'flex', flexDirection: 'column', gap: '0.25rem' }}>
                      <div style={{ fontSize: '0.66rem', fontWeight: 700, color: 'var(--accent-success)', padding: '0.15rem 0.45rem', textTransform: 'uppercase' }}>
                        Exact Matches ({exactHits.length})
                      </div>
                      {exactHits.slice(0, 12).map(renderHitRow)}
                    </div>
                  )}

                  {similarHits.length > 0 && (
                    <div style={{ display: 'flex', flexDirection: 'column', gap: '0.25rem', marginTop: exactHits.length > 0 ? '0.25rem' : 0 }}>
                      <div style={{ fontSize: '0.66rem', fontWeight: 700, color: 'var(--primary)', padding: '0.15rem 0.45rem', textTransform: 'uppercase' }}>
                        Similar &amp; Partial Matches ({similarHits.length})
                      </div>
                      {similarHits.slice(0, 20).map(renderHitRow)}
                    </div>
                  )}
                </>
              )}

              {onSelectView && (
                <button
                  type="button"
                  onClick={() => {
                    onSelectView('devices');
                    setSearchFocused(false);
                  }}
                  style={{
                    marginTop: '0.25rem',
                    padding: '0.45rem 0.75rem',
                    background: 'rgba(0, 242, 254, 0.1)',
                    border: '1px solid rgba(0, 242, 254, 0.25)',
                    borderRadius: '6px',
                    color: 'var(--primary)',
                    fontSize: '0.75rem',
                    cursor: 'pointer',
                    textAlign: 'center'
                  }}
                >
                  View all matching endpoints in Devices →
                </button>
              )}
            </div>
          )}
        </div>

        {!isClientAdmin && (
          <select
            className="glass-select topbar-tenant-select"
            style={{ flex: '0 1 200px', minWidth: '145px', maxWidth: '200px', padding: '0.45rem 0.75rem' }}
            value={selectedTenantId}
            onChange={(e) => onTenantChange(e.target.value)}
            id="tenant-filter-select"
          >
            <option value="all">All Clients</option>
            {tenants.map((t) => (
              <option key={t.id} value={t.id}>
                {t.name} ({t.device_count} devices)
              </option>
            ))}
          </select>
        )}
      </div>

      <div className="topbar-right">
        <div
          className="mesh-status-indicator"
          title="All core services operational"
        >
          <div className="pulse-dot" />
          <span>System Healthy</span>
        </div>

        {canMutate && (
          <>
            <button
              type="button"
              className="btn-glass"
              onClick={onDownloadInstaller}
              title="Generate or download an agent installer"
              id="btn-gen-installer"
            >
              <Download size={15} />
              <span>Agent Installer</span>
            </button>

            {onOpenQuickSupportQueue && (
              <button
                type="button"
                className="btn-glass"
                onClick={onOpenQuickSupportQueue}
                title="View on-demand QuickSupport queue & elevate sessions"
                id="btn-quicksupport-queue"
              >
                <LifeBuoy size={15} />
                <span>QuickSupport</span>
              </button>
            )}

            {onOpenGuestAccess && enabledModules.guest_access && (
              <button
                type="button"
                className="btn-glass"
                onClick={onOpenGuestAccess}
                title="Manage Vendor / Guest Temporary Access Passes"
                id="btn-vendor-access"
              >
                <UserCheck size={15} />
                <span>Vendor Access</span>
              </button>
            )}
          </>
        )}

        {visiblePendingApprovalsCount > 0 && (
          <button
            type="button"
            id="btn-pending-approvals"
            className="status-pill status-reboot"
            onClick={() => onSelectView?.('settings')}
            title={`${visiblePendingApprovalsCount} pending Dual-Control approval request${visiblePendingApprovalsCount === 1 ? '' : 's'} — click to review in Settings → MFA & API Keys`}
            style={{
              cursor: 'pointer',
              fontSize: '0.73rem',
              padding: '0.32rem 0.68rem',
              gap: '0.35rem',
              whiteSpace: 'nowrap'
            }}
          >
            <ShieldAlert size={13} />
            <span>
              {visiblePendingApprovalsCount} Pending Approval{visiblePendingApprovalsCount === 1 ? '' : 's'}
            </span>
          </button>
        )}

        {/* Notification Bell */}
        <div style={{ position: 'relative' }} ref={notifRef}>
          <button
            type="button"
            className="btn-glass btn-icon"
            title="System & Alert Notifications"
            id="btn-alerts"
            onClick={() => setIsOpen(!isOpen)}
            style={{ position: 'relative' }}
          >
            <Bell size={16} />
            {unreadCount > 0 && (
              <span
                style={{
                  position: 'absolute',
                  top: '-4px',
                  right: '-4px',
                  background: 'linear-gradient(135deg, #f59e0b, #ef4444)',
                  color: '#fff',
                  fontSize: '0.65rem',
                  fontWeight: 700,
                  width: '18px',
                  height: '18px',
                  borderRadius: '50%',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'center',
                  boxShadow: '0 0 8px rgba(239, 68, 68, 0.6)'
                }}
              >
                {unreadCount}
              </span>
            )}
          </button>

          {isOpen && (
            <div
              style={{
                position: 'absolute',
                top: 'calc(100% + 10px)',
                right: 0,
                width: 'min(410px, calc(100vw - 1.5rem))',
                maxHeight: '500px',
                background: 'var(--surface-base)',
                border: '1px solid var(--glass-border-highlight)',
                borderRadius: '12px',
                boxShadow: 'var(--glass-shadow)',
                zIndex: 1000,
                display: 'flex',
                flexDirection: 'column',
                overflow: 'hidden'
              }}
              id="notifications-dropdown-menu"
            >
              <div
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  padding: '0.9rem 1.15rem',
                  borderBottom: '1px solid var(--glass-border)'
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                  <Bell size={16} color="var(--primary)" />
                  <span style={{ fontWeight: 600, fontSize: '0.92rem' }}>Notifications</span>
                </div>
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem' }}>
                  {unreadCount > 0 && (
                    <button
                      type="button"
                      onClick={async () => {
                        await markNotificationRead('all');
                        setNotifications((prev) => prev.map((n) => ({ ...n, is_read: 1 })));
                      }}
                      style={{
                        background: 'none',
                        border: 'none',
                        color: 'var(--primary)',
                        fontSize: '0.75rem',
                        cursor: 'pointer'
                      }}
                    >
                      Mark all read
                    </button>
                  )}
                  <button
                    type="button"
                    onClick={() => setIsOpen(false)}
                    style={{ background: 'none', border: 'none', color: 'var(--text-dim)', cursor: 'pointer' }}
                  >
                    <X size={16} />
                  </button>
                </div>
              </div>

              <div
                style={{
                  overflowY: 'auto',
                  padding: '0.75rem 1rem',
                  display: 'flex',
                  flexDirection: 'column',
                  gap: '0.65rem'
                }}
              >
                {notifError && (
                  <div
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      gap: '0.5rem',
                      padding: '0.6rem 0.8rem',
                      borderRadius: '8px',
                      background: 'rgba(239, 68, 68, 0.15)',
                      border: '1px solid rgba(239, 68, 68, 0.35)',
                      color: 'var(--accent-danger)',
                      fontSize: '0.76rem'
                    }}
                  >
                    <AlertCircle size={14} style={{ flexShrink: 0 }} />
                    <span>{notifError}</span>
                  </div>
                )}
                {notifications.length === 0 ? (
                  <div style={{ textAlign: 'center', padding: '2rem 1rem', color: 'var(--text-dim)' }}>
                    <CheckCircle size={30} style={{ margin: '0 auto 0.5rem', color: 'var(--accent-success)' }} />
                    <p style={{ margin: 0, fontSize: '0.84rem' }}>All caught up! No active alerts.</p>
                  </div>
                ) : (
                  notifications.map((notif) => {
                    let parsedActions: Array<{
                      action: string;
                      label: string;
                      tenantId?: string;
                      danger?: boolean;
                    }> = [];
                    if (notif.actions_json) {
                      try {
                        parsedActions = JSON.parse(notif.actions_json);
                      } catch {
                        parsedActions = [];
                      }
                    }

                    const isDanger =
                      notif.severity === 'danger' ||
                      notif.severity === 'error' ||
                      notif.severity === 'critical';
                    const severityColor = isDanger
                      ? 'var(--accent-danger)'
                      : notif.severity === 'warning'
                        ? 'var(--accent-warning)'
                        : 'var(--primary)';

                    return (
                      <div
                        key={notif.id}
                        style={{
                          background: notif.is_read ? 'transparent' : 'var(--glass-bg)',
                          border: '1px solid var(--glass-border)',
                          borderLeft: `3px solid ${severityColor}`,
                          borderRadius: '8px',
                          padding: '0.8rem',
                          display: 'flex',
                          flexDirection: 'column',
                          gap: '0.4rem'
                        }}
                      >
                        <div style={{ display: 'flex', alignItems: 'flex-start', justifyContent: 'space-between', gap: '0.5rem' }}>
                          <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem' }}>
                            {notif.type.includes('sync') ? (
                              <RefreshCw size={14} color={severityColor} />
                            ) : isDanger ? (
                              <AlertTriangle size={14} color={severityColor} />
                            ) : (
                              <Info size={14} color={severityColor} />
                            )}
                            <span style={{ fontWeight: 600, fontSize: '0.83rem' }}>{notif.title}</span>
                          </div>
                          {!notif.is_read && (
                            <button
                              type="button"
                              onClick={() => handleMarkAsRead(notif.id)}
                              title="Mark as read"
                              style={{ background: 'none', border: 'none', color: 'var(--text-dim)', cursor: 'pointer' }}
                            >
                              <CheckCircle size={14} />
                            </button>
                          )}
                        </div>

                        <p style={{ margin: 0, fontSize: '0.77rem', color: 'var(--text-muted)', lineHeight: 1.4 }}>
                          {notif.message}
                        </p>

                        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginTop: '0.15rem' }}>
                          <span style={{ fontSize: '0.68rem', color: 'var(--text-dim)' }}>
                            {new Date(notif.created_at).toLocaleString()}
                          </span>
                          {canMutate && parsedActions.length > 0 && (
                            <div style={{ display: 'flex', gap: '0.35rem', flexWrap: 'wrap' }}>
                              {parsedActions.map((act, idx) => (
                                <button
                                  key={idx}
                                  type="button"
                                  disabled={actingId === notif.id}
                                  onClick={() => handleNotificationAction(notif.id, act.action, act.tenantId)}
                                  className={act.danger ? 'btn-glass btn-danger' : 'btn-glass'}
                                  style={{ fontSize: '0.7rem', padding: '0.2rem 0.5rem' }}
                                >
                                  {actingId === notif.id ? 'Processing...' : act.label}
                                </button>
                              ))}
                            </div>
                          )}
                        </div>
                      </div>
                    );
                  })
                )}
              </div>
            </div>
          )}
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem', marginLeft: '0.25rem' }}>
          <button
            type="button"
            onClick={() => setPrefsOpen(true)}
            title="Profile Preferences (Theme & Remote Desktop Defaults)"
            style={{
              display: 'flex',
              alignItems: 'center',
              gap: '0.5rem',
              background: 'transparent',
              border: 'none',
              padding: '0.15rem 0.35rem',
              borderRadius: '8px',
              cursor: 'pointer',
              color: 'inherit',
              textAlign: 'left'
            }}
          >
            <div
              className="topbar-user-avatar"
              style={{
                width: '32px',
                height: '32px',
                borderRadius: '50%',
                background: 'linear-gradient(135deg, var(--primary) 0%, #7f00ff 100%)',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                color: '#fff'
              }}
            >
              <User size={16} />
            </div>
            <div className="topbar-user-meta" style={{ display: 'flex', flexDirection: 'column' }}>
              <span style={{ fontSize: '0.82rem', fontWeight: 600 }}>
                {currentUser?.username || 'Authenticated User'}
              </span>
              <span style={{ fontSize: '0.68rem', color: 'var(--text-dim)' }}>
                {ROLE_LABELS[currentUser?.role || ''] || currentUser?.role || 'Technician'}
              </span>
            </div>
          </button>
          {onLogout && (
            <button
              type="button"
              className="btn-glass btn-icon"
              onClick={onLogout}
              title="Sign Out"
              id="logout-btn"
            >
              <LogOut size={15} />
            </button>
          )}
        </div>
      </div>

      {typeof document !== 'undefined' &&
        createPortal(
          <MfaChallengeModal
            isOpen={Boolean(pendingMfaAction)}
            onClose={() => setPendingMfaAction(null)}
            onSuccess={() => {
              const actionToRun = pendingMfaAction;
              setPendingMfaAction(null);
              if (actionToRun) {
                handleNotificationAction(actionToRun.notifId, actionToRun.actionKey, actionToRun.tenantId);
              }
            }}
            title="Verify Your Identity"
            description="Enter the 6-digit code from your authenticator app or a recovery code to authorize this action."
            secretType="notification_action"
          />,
          document.body
        )}

      {typeof document !== 'undefined' &&
        prefsOpen &&
        createPortal(
          <UserPreferencesModal
            isOpen={prefsOpen}
            onClose={() => setPrefsOpen(false)}
            username={currentUser?.username}
            initialPreferences={currentUser?.preferences}
            onSaved={(prefs) => {
              onPreferencesSaved?.(prefs);
            }}
          />,
          document.body
        )}
    </header>
  );
};
