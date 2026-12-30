import React from 'react';
import {
  LayoutDashboard,
  Monitor,
  ShieldCheck,
  RefreshCw,
  Code2,
  HeartPulse,
  ListChecks,
  Network,
  Server,
  Ticket,
  Settings,
  Sun,
  Moon,
  Sparkles,
  FileText,
  BellRing,
  BookOpen,
  ScrollText,
  Video,
  HardDrive,
  ShieldAlert,
  ArrowRightLeft
} from 'lucide-react';
import { AuthUser } from '../types/index.js';
import { isSuperAdmin as checkIsSuperAdmin } from '../utils/permissions.js';
import { sanitizeSafeUrl } from '../utils/urlSafety.js';
import { DEFAULT_ENABLED_MODULES, type EnabledModulesMap, type FeatureModuleKey } from '../utils/modules.js';

interface SidebarProps {
  currentView: string;
  onSelectView: (view: string) => void;
  theme: string;
  onToggleTheme: () => void;
  brandName: string;
  brandLogoUrl?: string;
  onOpenOnboarding: () => void;
  onOpenQbr: () => void;
  isMobileOpen?: boolean;
  onCloseMobile?: () => void;
  currentUser?: AuthUser | null;
  appVersion?: string;
  enabledModules?: EnabledModulesMap;
}

export const Sidebar: React.FC<SidebarProps> = ({
  currentView,
  onSelectView,
  theme,
  onToggleTheme,
  brandName,
  brandLogoUrl,
  onOpenOnboarding,
  onOpenQbr,
  isMobileOpen = false,
  onCloseMobile,
  currentUser,
  appVersion,
  enabledModules = DEFAULT_ENABLED_MODULES
}) => {
  const isClientAdmin = currentUser?.role === 'client_admin';
  const isAuditor = currentUser?.role === 'auditor';
  const isSuperAdmin = Boolean(currentUser && checkIsSuperAdmin(currentUser));

  const coreNavItems = [
    { id: 'dashboard', label: 'Fleet Dashboard', icon: LayoutDashboard, allowClient: true, allowAuditor: true },
    { id: 'devices', label: 'Devices', icon: Monitor, allowClient: true, allowAuditor: true },
    { id: 'alerts', label: 'Alerts & Incidents', icon: BellRing, allowClient: true, allowAuditor: true },
    { id: 'policies', label: 'Policies', icon: ShieldCheck, allowClient: false, allowAuditor: true },
    { id: 'patching', label: 'Patch & Software', icon: RefreshCw, allowClient: true, allowAuditor: true },
    { id: 'scripts', label: 'Scripts & Schedules', icon: Code2, allowClient: false, allowAuditor: false },
    { id: 'self-healing', label: 'Self-Healing', icon: HeartPulse, allowClient: false, allowAuditor: false },
    { id: 'tasks', label: 'Task Log', icon: ListChecks, allowClient: true, allowAuditor: true },
    { id: 'recordings', label: 'Session Recordings', icon: Video, allowClient: false, allowAuditor: false }
  ].filter((item) => (!isClientAdmin || item.allowClient) && (!isAuditor || item.allowAuditor));

  const infraNavItems: Array<{
    id: string;
    label: string;
    icon: typeof BookOpen;
    allowClient: boolean;
    allowAuditor?: boolean;
    moduleKey?: FeatureModuleKey;
  }> = [
    { id: 'documentation', label: 'Documentation', icon: BookOpen, allowClient: true, allowAuditor: true, moduleKey: 'documentation' as const },
    { id: 'topology', label: 'Network & Topology', icon: Network, allowClient: false, allowAuditor: true, moduleKey: 'network_topology' as const },
    { id: 'virtualization', label: 'Hypervisors & VMs', icon: Server, allowClient: false, allowAuditor: true, moduleKey: 'virtualization' as const },
    { id: 'backups', label: 'Endpoint Backups', icon: HardDrive, allowClient: false, allowAuditor: false, moduleKey: 'backups' as const },
    { id: 'shadow-it', label: 'Shadow IT', icon: ShieldAlert, allowClient: false, allowAuditor: true, moduleKey: 'shadow_it' as const },
    { id: 'psa', label: 'Tickets & Time', icon: Ticket, allowClient: false, allowAuditor: false, moduleKey: 'psa_ticketing' as const },
    { id: 'audit', label: 'Audit Logs', icon: ScrollText, allowClient: false, allowAuditor: true },
    ...(isSuperAdmin ? [{ id: 'migrations', label: 'Agent Migrations', icon: ArrowRightLeft, allowClient: false, allowAuditor: false }] : []),
    ...(isSuperAdmin ? [{ id: 'settings', label: 'Settings', icon: Settings, allowClient: false, allowAuditor: false }] : [])
  ].filter((item) => {
    if (isClientAdmin && !item.allowClient) return false;
    if (isAuditor && item.allowAuditor === false) return false;
    if (item.moduleKey && !enabledModules[item.moduleKey]) return false;
    return true;
  });

  const handleNavClick = (id: string) => {
    onSelectView(id);
    if (onCloseMobile) onCloseMobile();
  };

  return (
    <>
      <div
        className={`sidebar-overlay ${isMobileOpen ? 'mobile-open' : ''}`}
        onClick={onCloseMobile}
        id="sidebar-mobile-overlay"
      />
      <aside className={`sidebar ${isMobileOpen ? 'mobile-open' : ''}`} id="app-sidebar">
        <div className="sidebar-header">
          <img
            src={sanitizeSafeUrl(brandLogoUrl) || '/branding/logo.png'}
            alt={`${brandName || 'Vitrine RMM'} Logo`}
            className="brand-logo-img"
          />
          <div className="brand-meta">
            <span className="brand-title" title={brandName || 'Vitrine RMM'}>
              {brandName || 'Vitrine RMM'}
            </span>
            {appVersion && <span className="brand-badge">v{appVersion}</span>}
          </div>
        </div>

        <nav className="sidebar-nav">
          <div className="nav-section-title">Core Fleet</div>
          {coreNavItems.map((item) => {
            const Icon = item.icon;
            const isActive = currentView === item.id;
            return (
              <button
                key={item.id}
                type="button"
                className={`nav-item ${isActive ? 'active' : ''}`}
                onClick={() => handleNavClick(item.id)}
                id={`nav-${item.id}`}
              >
                <Icon size={18} />
                <span>{item.label}</span>
              </button>
            );
          })}

          {infraNavItems.length > 0 && (
            <>
              <div className="nav-section-title">Infrastructure &amp; Integrations</div>
              {infraNavItems.map((item) => {
                const Icon = item.icon;
                const isActive = currentView === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    className={`nav-item ${isActive ? 'active' : ''}`}
                    onClick={() => handleNavClick(item.id)}
                    id={`nav-${item.id}`}
                  >
                    <Icon size={18} />
                    <span>{item.label}</span>
                  </button>
                );
              })}
            </>
          )}

          <div className="nav-section-title">Reports &amp; Tools</div>
          <button
            type="button"
            className="nav-item"
            onClick={() => {
              onOpenQbr();
              if (onCloseMobile) onCloseMobile();
            }}
            id="nav-qbr-report"
          >
            <FileText size={18} />
            <span>Quarterly Client Report</span>
          </button>

          {isSuperAdmin && (
            <button
              type="button"
              className="nav-item"
              onClick={() => {
                onOpenOnboarding();
                if (onCloseMobile) onCloseMobile();
              }}
              id="nav-setup-wizard"
            >
              <Sparkles size={18} style={{ color: 'var(--primary)' }} />
              <span>Setup Wizard</span>
            </button>
          )}
        </nav>

        <div className="sidebar-footer">
          <button
            type="button"
            className="btn-glass btn-icon"
            onClick={onToggleTheme}
            title={`Switch to ${theme === 'dark' ? 'Light' : 'Dark'} Mode`}
            id="theme-toggle-btn"
          >
            {theme === 'dark' ? <Sun size={17} /> : <Moon size={17} />}
          </button>
          <div style={{ fontSize: '0.73rem', color: 'var(--text-dim)', textAlign: 'right' }}>
            System Status
            <br />
            <span style={{ color: 'var(--accent-success)', fontWeight: 600 }}>
              ● Online
            </span>
          </div>
        </div>
      </aside>
    </>
  );
};
