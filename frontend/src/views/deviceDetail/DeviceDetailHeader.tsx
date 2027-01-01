import React, { useEffect, useRef, useState } from 'react';
import {
  Archive,
  ArrowLeft,
  Bell,
  ChevronDown,
  Clock,
  Cpu,
  Download,
  EyeOff,
  KeyRound,
  Monitor,
  Network,
  Play,
  Power,
  RotateCw,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Trash2
} from 'lucide-react';
import type {
  Device,
  DeviceRelayAssignments,
  Settings,
  WakeOnLanResult
} from '../../types/index.js';
import { isIntelAmtEligible, isTemporaryOrNonServiceAgent } from '../../utils/deviceHelpers.js';
import type { EnabledModulesMap } from '../../utils/modules.js';
import type {
  ElevationAction,
  ElevationCredentialSource,
  ExtendedTelemetryData,
  LifecycleState,
  OffboardLapsOverride
} from './types.js';
import { formatUpper } from './helpers.js';

interface DeviceDetailHeaderProps {
  device: Device;
  deviceStatus: Device['status'];
  canMutate: boolean;
  settings?: Settings | null;
  enabledModules: EnabledModulesMap;
  relayAssignments: DeviceRelayAssignments | null;
  extendedTelemetry: ExtendedTelemetryData | null;
  isMaintenanceActive: boolean;
  maintenanceUntil: string | null;
  maintenanceDuration: number;
  onChangeMaintenanceDuration: (minutes: number) => void;
  currentRole: string;
  isManualRole: boolean;
  savingRole: boolean;
  onRoleChange: (val: string) => void;
  currentSiteName?: string;
  onBack: () => void;
  onOpenRemote: (device: Device, isGhost: boolean) => void;
  onOpenBgTools: (device: Device, initialTab?: string) => void;
  onOpenLaps: (device: Device) => void;
  onOpenActionsModal: () => void;
  onOpenQuarantine: (device: Device) => void;
  cancellingWol?: boolean;
  pendingWolTaskId?: string | null;
  provisioningAmt: boolean;
  refreshingLive: boolean;
  onCancelEnableWol?: (taskId: string) => void;
  onProvisionAmt: () => void;
  onLiveRefresh: () => void;
  onOpenSendNoticeModal: () => void;
  onTriggerOtaUpdate: () => void;
  showElevateCard: boolean;
  onToggleElevateCard: () => void;
  onCloseElevateCard: () => void;
  elevateSource: ElevationCredentialSource;
  onChangeElevateSource: (source: ElevationCredentialSource) => void;
  elevateAction: ElevationAction;
  onChangeElevateAction: (action: ElevationAction) => void;
  customUsername: string;
  onChangeCustomUsername: (val: string) => void;
  customPassword: string;
  onChangeCustomPassword: (val: string) => void;
  elevatingAgent: boolean;
  elevateNotice: string | null;
  onElevateAgent: () => void;
  lifecycleState: LifecycleState;
  showOffboardCard: boolean;
  onToggleOffboardCard: () => void;
  onCloseOffboardCard: () => void;
  offboardReason: string;
  onChangeOffboardReason: (val: string) => void;
  offboardLapsOverride: OffboardLapsOverride;
  onChangeOffboardLapsOverride: (val: OffboardLapsOverride) => void;
  forceImmediateArchive: boolean;
  onChangeForceImmediateArchive: (val: boolean) => void;
  offboardingInProgress: boolean;
  offboardNotice: string | null;
  onRequestOffboard: () => void;
  onRequestForceArchive: () => void;
  onRequestPurgeFromArchive: () => void;
  companionDeployNotice: string | null;
  onDismissCompanionNotice: () => void;
  wolNotice: string | null;
  onDismissWolNotice: () => void;
  wolChainResult: WakeOnLanResult | null;
  onHideWolTrace: () => void;
  amtNotice: string | null;
  onDismissAmtNotice: () => void;
  onToggleMaintenance: () => void;
  onTriggerPowerAction?: (payload: { action: 'reboot' | 'shutdown'; scheduleAt?: string | null }) => void;
  powerBusy?: boolean;
}

export const DeviceDetailHeader: React.FC<DeviceDetailHeaderProps> = ({
  device,
  deviceStatus,
  canMutate,
  settings,
  enabledModules,
  relayAssignments,
  extendedTelemetry,
  isMaintenanceActive,
  maintenanceUntil,
  maintenanceDuration,
  onChangeMaintenanceDuration,
  currentRole,
  isManualRole,
  onBack,
  currentSiteName,
  onOpenRemote,
  onOpenBgTools,
  onOpenLaps,
  onOpenActionsModal,
  onOpenQuarantine,
  provisioningAmt,
  refreshingLive,
  onProvisionAmt,
  onLiveRefresh,
  onOpenSendNoticeModal,
  onTriggerOtaUpdate,
  showElevateCard,
  onToggleElevateCard,
  onCloseElevateCard,
  elevateSource,
  onChangeElevateSource,
  elevateAction,
  onChangeElevateAction,
  customUsername,
  onChangeCustomUsername,
  customPassword,
  onChangeCustomPassword,
  elevatingAgent,
  elevateNotice,
  onElevateAgent,
  lifecycleState,
  showOffboardCard,
  onToggleOffboardCard,
  onCloseOffboardCard,
  offboardReason,
  onChangeOffboardReason,
  offboardLapsOverride,
  onChangeOffboardLapsOverride,
  forceImmediateArchive,
  onChangeForceImmediateArchive,
  offboardingInProgress,
  offboardNotice,
  onRequestOffboard,
  onRequestForceArchive,
  onRequestPurgeFromArchive,
  wolChainResult,
  onHideWolTrace,
  onToggleMaintenance,
  onTriggerPowerAction,
  powerBusy = false
}) => {
  const [showMoreActions, setShowMoreActions] = useState(false);
  const moreActionsRef = useRef<HTMLDivElement | null>(null);
  const [showPowerMenu, setShowPowerMenu] = useState(false);
  const powerMenuRef = useRef<HTMLDivElement | null>(null);
  const [schedPowerAction, setSchedPowerAction] = useState<'reboot' | 'shutdown'>('reboot');
  const [schedPowerAt, setSchedPowerAt] = useState('');

  useEffect(() => {
    if (!showMoreActions && !showPowerMenu) return;
    const onDocClick = (e: MouseEvent) => {
      if (showMoreActions && moreActionsRef.current && !moreActionsRef.current.contains(e.target as Node)) {
        setShowMoreActions(false);
      }
      if (showPowerMenu && powerMenuRef.current && !powerMenuRef.current.contains(e.target as Node)) {
        setShowPowerMenu(false);
      }
    };
    document.addEventListener('mousedown', onDocClick);
    return () => document.removeEventListener('mousedown', onDocClick);
  }, [showMoreActions, showPowerMenu]);

  return (
    <>
      {/* Header */}
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '1rem' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '1rem' }}>
          <button type="button" className="btn-glass btn-icon" onClick={onBack} title="Back to Fleet Dashboard">
            <ArrowLeft size={18} />
          </button>
          <div>
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.65rem', flexWrap: 'wrap' }}>
              <h2 style={{ fontFamily: 'var(--font-heading)', fontSize: '1.6rem', fontWeight: 700, margin: 0 }}>
                {device.hostname}
              </h2>
              <span
                className={`status-pill ${
                  device.quarantined
                    ? 'status-isolated'
                    : isMaintenanceActive
                      ? 'status-reboot'
                      : deviceStatus === 'offline'
                        ? 'status-offline'
                        : 'status-online'
                }`}
              >
                {device.quarantined ? 'Quarantined' : isMaintenanceActive ? 'Maintenance Active' : deviceStatus}
              </span>
              {relayAssignments?.isAssigned && (
                <span
                  className="status-pill"
                  style={{
                    background: 'rgba(56, 189, 248, 0.14)',
                    color: 'var(--primary)',
                    border: '1px solid rgba(56, 189, 248, 0.35)',
                    fontSize: '0.72rem'
                  }}
                  title={`Active Relay Role(s): ${relayAssignments.summaryLabel}. Reassign in Settings before offboarding.`}
                >
                  Active Relay ({relayAssignments.bindings.length})
                </span>
              )}
              {enabledModules.intel_amt && Boolean(device.intel_amt_enabled) && (
                <span
                  className="status-pill"
                  style={{
                    background: 'rgba(16, 185, 129, 0.15)',
                    color: 'var(--accent-success)',
                    border: '1px solid rgba(16, 185, 129, 0.35)',
                    fontSize: '0.72rem'
                  }}
                  title="Intel Active Management Technology (vPro AMT) is provisioned on this platform"
                >
                  ⚡ vPro / AMT Ready
                </span>
              )}
              {enabledModules.intel_amt && deviceStatus === 'offline' && Boolean(device.intel_amt_reachable) && (
                <span
                  className="status-pill"
                  style={{
                    background: 'rgba(245, 158, 11, 0.2)',
                    color: 'var(--accent-warning)',
                    border: '1px solid rgba(245, 158, 11, 0.4)',
                    fontSize: '0.72rem',
                    animation: 'pulse 2s infinite'
                  }}
                  title="OS Agent offline, but Out-Of-Band Management Controller is reachable via same-subnet peer relays"
                >
                  ⚡ OOB / Peer Reachable
                </span>
              )}
              {(Boolean(device.pending_reboot) || (extendedTelemetry?.pendingRebootReasons?.length || 0) > 0) && (
                <span
                  className="status-pill status-reboot"
                  style={{ fontSize: '0.72rem' }}
                  title={(extendedTelemetry?.pendingRebootReasons || []).join(' | ') || 'OS pending reboot'}
                >
                  ↻ Reboot Required
                  {extendedTelemetry?.pendingRebootReasons?.length
                    ? ` (${extendedTelemetry.pendingRebootReasons[0]})`
                    : ''}
                </span>
              )}
              {device.cis_score_pct !== null && device.cis_score_pct !== undefined && (
                <span
                  className={`status-pill ${
                    device.cis_score_pct >= 80
                      ? 'status-online'
                      : device.cis_score_pct >= 50
                        ? 'status-reboot'
                        : 'status-critical'
                  }`}
                  style={{ fontSize: '0.72rem' }}
                  title={device.cis_benchmark_id ? `CIS Benchmark: ${device.cis_benchmark_id}` : 'CIS Level 1 Score'}
                >
                  <ShieldCheck size={12} style={{ marginRight: '3px' }} />
                  CIS L1: {device.cis_score_pct}%
                </span>
              )}
            </div>

            <div
              style={{
                display: 'flex',
                alignItems: 'center',
                gap: '0.5rem',
                flexWrap: 'wrap',
                fontSize: '0.85rem',
                color: 'var(--text-muted)'
              }}
            >
              <span>
                {device.tenant_name || 'Unassigned Client'} • {currentSiteName || device.site_name || 'Unassigned Site'} • IP:{' '}
                {device.ip_address}
              </span>
              <span
                className="status-pill"
                title={
                  isManualRole
                    ? 'Manually assigned role — change Site or Role in the Attributes & Fields tab'
                    : 'Auto-detected device role — change Site or Role in the Attributes & Fields tab'
                }
                style={{
                  fontSize: '0.7rem',
                  padding: '0.12rem 0.5rem',
                  background: 'rgba(56, 189, 248, 0.1)',
                  border: '1px solid rgba(56, 189, 248, 0.28)',
                  color: 'var(--text-main)'
                }}
              >
                {currentRole}
              </span>
            </div>
          </div>
        </div>

        {/* Quick Action Toolbar (compact rounded-square icon buttons) */}
        {canMutate && (
          <div style={{ display: 'flex', gap: '0.45rem', flexWrap: 'wrap', alignItems: 'center' }}>
            <button
              type="button"
              className="btn-glass btn-primary"
              onClick={() => onOpenRemote(device, false)}
              title="Remote Desktop"
              aria-label="Remote Desktop"
              style={{ width: '38px', height: '38px', padding: 0, borderRadius: '10px', justifyContent: 'center' }}
            >
              <Monitor size={17} />
            </button>
            <button
              type="button"
              className="btn-glass"
              onClick={() => onOpenRemote(device, true)}
              title="Ghost Session"
              aria-label="Ghost Session"
              style={{ width: '38px', height: '38px', padding: 0, borderRadius: '10px', justifyContent: 'center' }}
            >
              <EyeOff size={17} color="var(--secondary)" />
            </button>
            <button
              type="button"
              className="btn-glass"
              onClick={() => onOpenBgTools(device, 'terminal')}
              title="Shell / Terminal"
              aria-label="Shell / Terminal"
              style={{ width: '38px', height: '38px', padding: 0, borderRadius: '10px', justifyContent: 'center' }}
            >
              <Terminal size={17} />
            </button>
            <button
              type="button"
              className="btn-glass"
              onClick={() => onOpenLaps(device)}
              title="LAPS Vault"
              aria-label="LAPS Vault"
              style={{ width: '38px', height: '38px', padding: 0, borderRadius: '10px', justifyContent: 'center' }}
            >
              <KeyRound size={17} color="var(--accent-warning)" />
            </button>
            <button
              type="button"
              className="btn-glass"
              onClick={onOpenActionsModal}
              title="Run Actions, Power & Scripts"
              aria-label="Run Actions, Power & Scripts"
              id="btn-device-actions-modal"
              style={{
                width: '38px',
                height: '38px',
                padding: 0,
                borderRadius: '10px',
                justifyContent: 'center',
                background: 'rgba(16, 185, 129, 0.14)',
                border: '1px solid rgba(16, 185, 129, 0.42)',
                color: 'var(--accent-success)'
              }}
            >
              <Play size={16} />
            </button>
            {onTriggerPowerAction && (
              <div ref={powerMenuRef} style={{ position: 'relative' }}>
                <button
                  type="button"
                  className="btn-glass"
                  onClick={() => setShowPowerMenu((v) => !v)}
                  disabled={powerBusy}
                  title="Power Actions (Reboot / Shut Down / Schedule)"
                  aria-label="Power Actions"
                  id="btn-device-power-menu"
                  style={{
                    width: '38px',
                    height: '38px',
                    padding: 0,
                    borderRadius: '10px',
                    justifyContent: 'center',
                    background: showPowerMenu ? 'rgba(239, 68, 68, 0.22)' : 'rgba(239, 68, 68, 0.1)',
                    border: '1px solid rgba(239, 68, 68, 0.38)',
                    color: '#f87171'
                  }}
                >
                  <Power size={16} />
                </button>
                {showPowerMenu && (
                  <div
                    className="glass-card"
                    style={{
                      position: 'absolute',
                      top: 'calc(100% + 6px)',
                      right: 0,
                      width: '268px',
                      padding: '0.75rem',
                      zIndex: 80,
                      display: 'flex',
                      flexDirection: 'column',
                      gap: '0.5rem',
                      background: 'var(--surface-elevated)',
                      border: '1px solid var(--glass-border-highlight)',
                      boxShadow: '0 16px 36px rgba(0, 0, 0, 0.55)'
                    }}
                  >
                    <div style={{ fontSize: '0.73rem', fontWeight: 700, color: 'var(--text-dim)', textTransform: 'uppercase', letterSpacing: '0.04em' }}>
                      Immediate Power
                    </div>
                    <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '0.4rem' }}>
                      <button
                        type="button"
                        className="btn-glass"
                        style={{ fontSize: '0.74rem', padding: '0.35rem 0.5rem', justifyContent: 'center', color: 'var(--accent-warning)', borderColor: 'rgba(245, 158, 11, 0.35)' }}
                        disabled={powerBusy}
                        onClick={() => {
                          setShowPowerMenu(false);
                          onTriggerPowerAction({ action: 'reboot' });
                        }}
                      >
                        <RotateCw size={12} /> Reboot Now
                      </button>
                      <button
                        type="button"
                        className="btn-glass"
                        style={{ fontSize: '0.74rem', padding: '0.35rem 0.5rem', justifyContent: 'center', color: '#f87171', borderColor: 'rgba(239, 68, 68, 0.35)' }}
                        disabled={powerBusy}
                        onClick={() => {
                          setShowPowerMenu(false);
                          onTriggerPowerAction({ action: 'shutdown' });
                        }}
                      >
                        <Power size={12} /> Shut Down
                      </button>
                    </div>
                    <div style={{ borderTop: '1px solid var(--glass-border)', paddingTop: '0.5rem', display: 'flex', flexDirection: 'column', gap: '0.4rem' }}>
                      <div style={{ fontSize: '0.73rem', fontWeight: 700, color: 'var(--text-dim)', textTransform: 'uppercase', letterSpacing: '0.04em' }}>
                        Schedule Power Action
                      </div>
                      <select
                        className="glass-select"
                        value={schedPowerAction}
                        onChange={(e) => setSchedPowerAction(e.target.value as 'reboot' | 'shutdown')}
                        style={{ fontSize: '0.74rem', padding: '0.28rem 0.5rem' }}
                      >
                        <option value="reboot">Schedule Reboot</option>
                        <option value="shutdown">Schedule Shut Down</option>
                      </select>
                      <input
                        type="datetime-local"
                        className="glass-input"
                        value={schedPowerAt}
                        onChange={(e) => setSchedPowerAt(e.target.value)}
                        style={{ fontSize: '0.74rem', padding: '0.28rem 0.5rem' }}
                      />
                      <button
                        type="button"
                        className="btn-glass btn-primary"
                        disabled={!schedPowerAt || powerBusy}
                        style={{ fontSize: '0.74rem', padding: '0.35rem 0.55rem', justifyContent: 'center' }}
                        onClick={() => {
                          const iso = new Date(schedPowerAt).toISOString();
                          setShowPowerMenu(false);
                          setSchedPowerAt('');
                          onTriggerPowerAction({ action: schedPowerAction, scheduleAt: iso });
                        }}
                      >
                        <Clock size={12} /> Schedule {schedPowerAction === 'reboot' ? 'Reboot' : 'Shut Down'}
                      </button>
                    </div>
                  </div>
                )}
              </div>
            )}
            {isTemporaryOrNonServiceAgent(device) && (
              <button
                type="button"
                className="btn-glass"
                style={{
                  background: showElevateCard ? 'rgba(245, 158, 11, 0.22)' : 'rgba(245, 158, 11, 0.1)',
                  color: 'var(--accent-warning)',
                  border: '1px solid rgba(245, 158, 11, 0.4)'
                }}
                onClick={onToggleElevateCard}
                title="Remotely self-elevate a non-admin QuickSupport agent or promote it to a permanent signed service"
              >
                <ShieldCheck size={15} /> Elevate / Promote Agent
              </button>
            )}
            {Boolean(device.quarantined) && (
              <button type="button" className="btn-glass btn-primary" onClick={() => onOpenQuarantine(device)}>
                <ShieldAlert size={15} /> Restore Network
              </button>
            )}
            <div ref={moreActionsRef} style={{ position: 'relative' }}>
              <button
                type="button"
                className="btn-glass"
                onClick={() => setShowMoreActions((prev) => !prev)}
                aria-expanded={showMoreActions}
              >
                <span>More Actions</span>
                <ChevronDown
                  size={14}
                  style={{
                    transform: showMoreActions ? 'rotate(180deg)' : 'none',
                    transition: 'transform 0.15s'
                  }}
                />
              </button>
              {showMoreActions && (
                <div
                  className="glass-card"
                  style={{
                    position: 'absolute',
                    right: 0,
                    top: 'calc(100% + 0.45rem)',
                    minWidth: '235px',
                    padding: '0.45rem',
                    zIndex: 40,
                    display: 'flex',
                    flexDirection: 'column',
                    gap: '0.25rem',
                    background: 'var(--surface-elevated)',
                    border: '1px solid var(--border-glass)',
                    boxShadow: '0 16px 36px rgba(15, 23, 42, 0.28)'
                  }}
                >
                  {/* Maintenance Mode Control */}
                  <div
                    style={{
                      padding: '0.4rem 0.55rem',
                      borderRadius: '8px',
                      background: 'var(--surface-panel-muted)',
                      border: '1px solid var(--glass-border)',
                      display: 'flex',
                      flexDirection: 'column',
                      gap: '0.35rem',
                      marginBottom: '0.2rem'
                    }}
                  >
                    <div style={{ display: 'flex', alignItems: 'center', gap: '0.35rem', fontSize: '0.73rem', fontWeight: 600, color: isMaintenanceActive ? 'var(--accent-warning)' : 'var(--text-main)' }}>
                      <Clock size={13} color="var(--accent-warning)" />
                      <span>{isMaintenanceActive ? 'Maintenance Active' : 'Maintenance Mode'}</span>
                    </div>
                    {!isMaintenanceActive && (
                      <select
                        className="glass-select"
                        aria-label="Maintenance mode duration"
                        value={maintenanceDuration}
                        onChange={(e) => onChangeMaintenanceDuration(parseInt(e.target.value, 10))}
                        style={{ fontSize: '0.74rem', padding: '0.22rem 0.45rem', minHeight: 'auto' }}
                      >
                        <option value={30}>30 Minutes</option>
                        <option value={60}>1 Hour</option>
                        <option value={240}>4 Hours</option>
                        <option value={1440}>24 Hours</option>
                      </select>
                    )}
                    <button
                      type="button"
                      className={`btn-glass ${isMaintenanceActive ? 'btn-danger' : 'btn-primary'}`}
                      style={{ width: '100%', justifyContent: 'center', fontSize: '0.74rem', padding: '0.26rem 0.5rem' }}
                      onClick={() => {
                        setShowMoreActions(false);
                        onToggleMaintenance();
                      }}
                    >
                      {isMaintenanceActive
                        ? 'Cancel Maintenance Window'
                        : `Engage Maintenance (${maintenanceDuration}m)`}
                    </button>
                  </div>
                  <div style={{ height: '1px', background: 'var(--border-glass)', margin: '0.2rem 0.4rem' }} />
                  {enabledModules.intel_amt && deviceStatus === 'online' && isIntelAmtEligible(device) && (
                    <button
                      type="button"
                      className="btn-glass"
                      style={{
                        justifyContent: 'flex-start',
                        width: '100%',
                        fontSize: '0.8rem',
                        border: 'none',
                        color: device.intel_amt_enabled ? 'var(--accent-success)' : 'var(--secondary)'
                      }}
                      onClick={() => {
                        setShowMoreActions(false);
                        onProvisionAmt();
                      }}
                      disabled={provisioningAmt}
                    >
                      <Cpu size={14} />{' '}
                      {provisioningAmt ? 'Provisioning...' : device.intel_amt_enabled ? '⚡ vPro Provisioned' : 'Auto-Provision vPro'}
                    </button>
                  )}
                  {deviceStatus === 'online' && (
                    <button
                      type="button"
                      className="btn-glass"
                      style={{ justifyContent: 'flex-start', width: '100%', fontSize: '0.8rem', border: 'none' }}
                      onClick={() => {
                        setShowMoreActions(false);
                        onLiveRefresh();
                      }}
                      disabled={refreshingLive}
                    >
                      <RotateCw size={14} className={refreshingLive ? 'spin' : ''} />{' '}
                      {refreshingLive ? 'Refreshing Telemetry & Inventory...' : 'Refresh Live Telemetry & Inventory'}
                    </button>
                  )}
                  {deviceStatus === 'online' && (
                    <button
                      type="button"
                      className="btn-glass"
                      style={{ justifyContent: 'flex-start', width: '100%', fontSize: '0.8rem', border: 'none', color: 'var(--secondary)' }}
                      onClick={() => {
                        setShowMoreActions(false);
                        onOpenSendNoticeModal();
                      }}
                    >
                      <Bell size={14} /> Send Interactive Notice / Reboot
                    </button>
                  )}
                  {deviceStatus === 'online' && (
                    <button
                      type="button"
                      className="btn-glass"
                      style={{ justifyContent: 'flex-start', width: '100%', fontSize: '0.8rem', border: 'none', color: 'var(--primary)' }}
                      onClick={() => {
                        setShowMoreActions(false);
                        onTriggerOtaUpdate();
                      }}
                    >
                      <Download size={14} /> Push Agent OTA Update
                    </button>
                  )}
                  <div style={{ height: '1px', background: 'var(--border-glass)', margin: '0.25rem 0.4rem' }} />
                  {!device.quarantined && (
                    <button
                      type="button"
                      className="btn-glass"
                      style={{ justifyContent: 'flex-start', width: '100%', fontSize: '0.8rem', border: 'none', color: 'var(--accent-danger)' }}
                      onClick={() => {
                        setShowMoreActions(false);
                        onOpenQuarantine(device);
                      }}
                    >
                      <ShieldAlert size={14} /> Quarantine Endpoint
                    </button>
                  )}
                  <button
                    type="button"
                    className="btn-glass"
                    style={{ justifyContent: 'flex-start', width: '100%', fontSize: '0.8rem', border: 'none', color: 'var(--accent-danger)' }}
                    onClick={() => {
                      setShowMoreActions(false);
                      onToggleOffboardCard();
                    }}
                  >
                    <Archive size={14} /> {lifecycleState === 'archived' ? 'Archived Vault Controls' : 'Offboard Endpoint'}
                  </button>
                </div>
              )}
            </div>
          </div>
        )}
      </div>

      {/* Offboarding, Data Archive Vault, Auto-Resurrection & Quiet Offboard Engine Card */}
      {(showOffboardCard || lifecycleState !== 'active' || offboardNotice) && (
        <div
          className="glass-card"
          style={{
            border: `1px solid ${lifecycleState === 'archived' ? 'rgba(56, 189, 248, 0.45)' : 'rgba(239, 68, 68, 0.45)'}`,
            background: 'var(--glass-bg)'
          }}
        >
          <div
            style={{
              display: 'flex',
              justifyContent: 'space-between',
              alignItems: 'center',
              marginBottom: '0.75rem',
              flexWrap: 'wrap',
              gap: '0.5rem'
            }}
          >
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem', flexWrap: 'wrap' }}>
              <Archive size={18} color={lifecycleState === 'archived' ? 'var(--primary)' : 'var(--accent-danger)'} />
              <strong style={{ fontSize: '0.95rem', color: 'var(--text-main)' }}>
                Endpoint Offboarding &amp; Data Archive Vault — {device.hostname}
              </strong>
              <span
                className={`status-pill ${
                  lifecycleState === 'archived'
                    ? 'status-offline'
                    : lifecycleState === 'pending_offboard'
                      ? 'status-reboot'
                      : 'status-online'
                }`}
                style={{ fontSize: '0.7rem' }}
              >
                Lifecycle: {formatUpper(lifecycleState, 'ACTIVE')}
              </span>
            </div>
            <div style={{ display: 'flex', gap: '0.45rem', flexWrap: 'wrap' }}>
              {canMutate && lifecycleState === 'pending_offboard' && (
                <button
                  type="button"
                  className="btn-glass"
                  style={{ fontSize: '0.74rem', borderColor: 'rgba(245, 158, 11, 0.45)', color: 'var(--accent-warning)' }}
                  onClick={onRequestForceArchive}
                >
                  Force Move to Archive Now
                </button>
              )}
              {canMutate && lifecycleState === 'archived' && (
                <button
                  type="button"
                  className="btn-glass btn-danger"
                  style={{ fontSize: '0.74rem' }}
                  onClick={onRequestPurgeFromArchive}
                >
                  <Trash2 size={13} /> Permanently Purge from Archive
                </button>
              )}
              {showOffboardCard && (
                <button
                  type="button"
                  className="btn-glass"
                  style={{ padding: '0.2rem 0.55rem', fontSize: '0.72rem' }}
                  onClick={onCloseOffboardCard}
                >
                  Close
                </button>
              )}
            </div>
          </div>

          <p style={{ fontSize: '0.79rem', color: 'var(--text-muted)', marginBottom: '0.85rem', lineHeight: 1.5 }}>
            Offboarded endpoints are retained in the <strong>Data Archive Vault</strong> so you never lose escrowed{' '}
            <strong>BitLocker recovery keys</strong> or <strong>LAPS password history</strong> months later. Online agents
            immediately revert policy changes, execute the configured LAPS local admin rule, and cleanly uninstall software.
            Offline agents queue in <code>pending_offboard</code> (or can be force-archived immediately). If an archived PC wakes
            up or re-installs while its parent client is active, it automatically returns to life!
          </p>

          {canMutate && lifecycleState === 'active' && (
            <div className="grid-3" style={{ gap: '0.85rem', alignItems: 'end' }}>
              <div>
                <label className="form-label">Offboard Reason / Audit Note</label>
                <input
                  className="form-input"
                  value={offboardReason}
                  onChange={(e) => onChangeOffboardReason(e.target.value)}
                  placeholder="e.g. Laptop retired / employee offboarded"
                />
              </div>
              <div>
                <label className="form-label">Managed Local Admin Account Action</label>
                <select
                  className="form-select"
                  value={offboardLapsOverride}
                  onChange={(e) => onChangeOffboardLapsOverride(e.target.value as OffboardLapsOverride)}
                >
                  <option value="policy_default">Use 4-Tier Policy Default (Global/Client/Site/Role)</option>
                  <option value="keep_account_rotate_final">Keep Account &amp; Rotate Final Random Password into Archive</option>
                  <option value="disable_account">Disable Managed Local Admin Account on Endpoint</option>
                  <option value="remove_account">Remove / Delete Managed Local Admin Account from OS</option>
                  <option value="keep_account_as_is">Keep Managed Local Admin Account Untouched</option>
                </select>
              </div>
              <div style={{ display: 'flex', flexDirection: 'column', gap: '0.45rem' }}>
                <label style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', fontSize: '0.76rem', cursor: 'pointer', color: 'var(--text-main)' }}>
                  <input
                    type="checkbox"
                    checked={forceImmediateArchive}
                    onChange={(e) => onChangeForceImmediateArchive(e.target.checked)}
                  />
                  <span>Force immediate move to Archive even if offline</span>
                </label>
                <button
                  type="button"
                  className="btn-glass btn-danger"
                  style={{ width: '100%', justifyContent: 'center' }}
                  disabled={offboardingInProgress}
                  onClick={onRequestOffboard}
                >
                  <Archive size={15} />
                  <span>{offboardingInProgress ? 'Executing Offboard Runbook...' : 'Execute Clean Offboard'}</span>
                </button>
              </div>
            </div>
          )}

          {offboardNotice && (() => {
            const isOffboardErr = /error|fail/i.test(offboardNotice);
            return (
              <div
                style={{
                  marginTop: '0.85rem',
                  padding: '0.65rem 0.9rem',
                  borderRadius: '8px',
                  background: isOffboardErr ? 'rgba(239, 68, 68, 0.14)' : 'rgba(56, 189, 248, 0.14)',
                  border: `1px solid ${isOffboardErr ? 'rgba(239, 68, 68, 0.35)' : 'rgba(56, 189, 248, 0.35)'}`,
                  fontSize: '0.8rem',
                  color: isOffboardErr ? 'var(--accent-danger)' : 'var(--text-main)'
                }}
              >
                {offboardNotice}
              </div>
            );
          })()}
        </div>
      )}

      {/* Remote Elevation & Permanent Agent Promotion Card */}
      {showElevateCard && isTemporaryOrNonServiceAgent(device) && (
        <div className="glass-card" style={{ border: '1px solid rgba(245, 158, 11, 0.45)', background: 'var(--glass-bg)' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '0.75rem', flexWrap: 'wrap', gap: '0.5rem' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem' }}>
              <KeyRound size={18} color="var(--accent-warning)" />
              <strong style={{ fontSize: '0.95rem', color: 'var(--text-main)' }}>
                Elevate Session &amp; Install Permanent Agent — {device.hostname}
              </strong>
              <span className="status-pill status-online" style={{ fontSize: '0.7rem' }}>
                Current Privilege: {device.agent_privilege_mode || 'SYSTEM / Administrator'}
              </span>
            </div>
            <button
              type="button"
              className="btn-glass"
              style={{ padding: '0.2rem 0.55rem', fontSize: '0.72rem' }}
              onClick={onCloseElevateCard}
            >
              Close
            </button>
          </div>
          <p style={{ fontSize: '0.8rem', color: 'var(--text-muted)', marginBottom: '0.85rem' }}>
            Remotely elevate a non-admin QuickSupport / standard-user session using vaulted LAPS credentials or technician-supplied credentials, or promote a temporary session into a permanently installed signed service.
          </p>
          <div className="grid-3" style={{ gap: '0.85rem', alignItems: 'end' }}>
            <div>
              <label className="form-label">Credential Source</label>
              <select
                className="form-select"
                value={elevateSource}
                onChange={(e) => onChangeElevateSource(e.target.value as ElevationCredentialSource)}
              >
                <option value="laps">1-Click Vaulted LAPS Admin ({device.laps_account || 'VitrineLocalAdmin'})</option>
                <option value="custom_admin">Custom Local / Domain Admin Credentials</option>
                <option value="end_user_uac">Trigger End-User UAC Consent Prompt</option>
              </select>
            </div>
            <div>
              <label className="form-label">Target Elevation Action</label>
              <select
                className="form-select"
                value={elevateAction}
                onChange={(e) => onChangeElevateAction(e.target.value as ElevationAction)}
              >
                <option value="elevate_temp_session">Elevate Temporary Session Only (Auto-clean on disconnect)</option>
                <option value="promote_permanent_service">Promote &amp; Install Permanent Signed Service</option>
              </select>
            </div>
            <div>
              <button
                type="button"
                className="btn-glass btn-primary"
                style={{ width: '100%', justifyContent: 'center' }}
                disabled={elevatingAgent}
                onClick={onElevateAgent}
              >
                <KeyRound size={15} />
                <span>{elevatingAgent ? 'Injecting Encrypted Elevation Token...' : 'Execute Remote Self-Elevation'}</span>
              </button>
            </div>
          </div>
          {elevateSource === 'custom_admin' && (
            <div className="grid-2" style={{ gap: '0.85rem', marginTop: '0.75rem' }}>
              <div>
                <label className="form-label">Admin Username</label>
                <input
                  className="form-input"
                  value={customUsername}
                  onChange={(e) => onChangeCustomUsername(e.target.value)}
                  placeholder=".\Administrator or DOMAIN\Admin"
                />
              </div>
              <div>
                <label className="form-label">Admin Password</label>
                <input
                  type="password"
                  className="form-input"
                  value={customPassword}
                  onChange={(e) => onChangeCustomPassword(e.target.value)}
                  placeholder="••••••••••••"
                />
              </div>
            </div>
          )}
          {elevateNotice && (() => {
            const isElevateErr = /fail|error/i.test(elevateNotice);
            return (
              <div
                style={{
                  marginTop: '0.85rem',
                  padding: '0.65rem 0.9rem',
                  borderRadius: '8px',
                  background: isElevateErr ? 'rgba(239, 68, 68, 0.14)' : 'rgba(16, 185, 129, 0.14)',
                  border: `1px solid ${isElevateErr ? 'rgba(239, 68, 68, 0.35)' : 'rgba(16, 185, 129, 0.35)'}`,
                  fontSize: '0.8rem',
                  color: isElevateErr ? 'var(--accent-danger)' : 'var(--text-main)'
                }}
              >
                {elevateNotice}
              </div>
            );
          })()}
        </div>
      )}

      {/* Wake-on-LAN & Out-of-Band Reachability Trace Card */}
      {wolChainResult?.stages && (
        <div className="glass-card" style={{ border: '1px solid rgba(56, 189, 248, 0.35)', background: 'var(--glass-bg)' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '0.85rem', flexWrap: 'wrap', gap: '0.5rem' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem' }}>
              <Network size={18} color="var(--primary)" />
              <strong style={{ fontSize: '0.95rem', color: 'var(--text-main)' }}>
                Wake-on-LAN &amp; Out-of-Band Reachability Trace — {wolChainResult.targetHostname} (
                {wolChainResult.targetIp || device.ip_address || 'endpoint'})
              </strong>
              <span
                className={`status-pill ${wolChainResult.verifiedOnline ? 'status-online' : 'status-reboot'}`}
                style={{ fontSize: '0.7rem' }}
              >
                {wolChainResult.verifiedOnline
                  ? wolChainResult.bootTarget || 'Verified Online'
                  : 'Wake Dispatched (Awaiting Check-In)'}
              </span>
            </div>
            <button
              type="button"
              className="btn-glass"
              style={{ padding: '0.2rem 0.6rem', fontSize: '0.72rem' }}
              onClick={onHideWolTrace}
            >
              Hide Trace
            </button>
          </div>
          <div style={{ display: 'flex', flexDirection: 'column', gap: '0.55rem' }}>
            {wolChainResult.stages.map((st) => (
              <div
                key={st.tier}
                style={{
                  padding: '0.65rem 0.9rem',
                  borderRadius: '8px',
                  background: 'var(--surface-panel-muted)',
                  borderLeft: `3px solid ${
                    st.status === 'success' ? 'var(--accent-success)' : st.status === 'escalated' ? 'var(--accent-warning)' : 'var(--text-dim)'
                  }`,
                  display: 'flex',
                  flexDirection: 'column',
                  gap: '0.25rem'
                }}
              >
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.5rem' }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                    <span style={{ fontWeight: 700, fontSize: '0.82rem', color: 'var(--text-main)' }}>{st.name}</span>
                    <span
                      className="status-pill"
                      style={{ fontSize: '0.68rem', background: 'rgba(56, 189, 248, 0.14)', color: 'var(--primary)' }}
                    >
                      {st.protocol}
                    </span>
                  </div>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '0.65rem', fontSize: '0.74rem' }}>
                    <span style={{ color: 'var(--text-dim)' }}>
                      Relay: <strong style={{ color: 'var(--text-main)' }}>{st.relayHost}</strong>
                    </span>
                    <span style={{ color: 'var(--accent-success)', fontWeight: 600 }}>{st.latencyMs} ms</span>
                    <span
                      className={`status-pill ${st.status === 'success' ? 'status-online' : 'status-reboot'}`}
                      style={{ fontSize: '0.68rem' }}
                    >
                      {formatUpper(st.status, 'UNKNOWN')}
                    </span>
                  </div>
                </div>
                <div style={{ fontSize: '0.78rem', color: 'var(--text-muted)' }}>{st.detail}</div>
              </div>
            ))}
          </div>
        </div>
      )}

      {isMaintenanceActive && (
        <div
          style={{
            padding: '0.85rem 1.25rem',
            background: 'rgba(245, 158, 11, 0.15)',
            border: '1px solid rgba(245, 158, 11, 0.35)',
            borderRadius: '10px',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            color: 'var(--accent-warning)',
            fontSize: '0.85rem'
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.65rem' }}>
            <Clock size={18} />
            <span>
              <strong>Maintenance Mode Active:</strong> Condition watchdogs &amp; automated ticketing are suppressed until{' '}
              <strong>{maintenanceUntil ? new Date(maintenanceUntil).toLocaleTimeString() : 'manually cleared'}</strong>{' '}
              (Auto-clear limit: {settings?.maintenance_auto_clear_hours ?? 24}h online).
            </span>
          </div>
          {canMutate && (
            <button
              type="button"
              className="btn-glass"
              style={{
                padding: '0.25rem 0.75rem',
                fontSize: '0.75rem',
                background: 'rgba(245, 158, 11, 0.16)',
                borderColor: 'rgba(245, 158, 11, 0.45)',
                color: 'var(--accent-warning)',
                fontWeight: 600
              }}
              onClick={onToggleMaintenance}
            >
              End Maintenance
            </button>
          )}
        </div>
      )}
    </>
  );
};
