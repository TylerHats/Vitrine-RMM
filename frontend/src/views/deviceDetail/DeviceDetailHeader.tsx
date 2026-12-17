import React, { useEffect, useRef, useState } from 'react';
import {
  Archive,
  ArrowLeft,
  Bell,
  CheckCircle2,
  ChevronDown,
  Clock,
  Cpu,
  Download,
  EyeOff,
  KeyRound,
  Monitor,
  Network,
  Power,
  RotateCw,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Trash2,
  Zap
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
  enableLabDemo: boolean;
  settings?: Settings | null;
  enabledModules: EnabledModulesMap;
  relayAssignments: DeviceRelayAssignments | null;
  extendedTelemetry: ExtendedTelemetryData | null;
  isMaintenanceActive: boolean;
  maintenanceUntil: string | null;
  currentRole: string;
  isManualRole: boolean;
  savingRole: boolean;
  onRoleChange: (val: string) => void;
  onBack: () => void;
  onOpenRemote: (device: Device, isGhost: boolean) => void;
  onOpenBgTools: (device: Device, initialTab?: string) => void;
  onOpenLaps: (device: Device) => void;
  onOpenQuarantine: (device: Device) => void;
  wakingUp: boolean;
  enablingWol: boolean;
  provisioningAmt: boolean;
  syncingHardware: boolean;
  deployingCompanion: boolean;
  onWakeOnLan: (bootTarget?: 'normal' | 'bios_uefi' | 'pxe') => void;
  onEnableWol: () => void;
  onProvisionAmt: () => void;
  onSyncHardware: () => void;
  onDeployCompanion: () => void;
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
  onSimulateWakeOrCheckIn: () => void;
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
}

const DEVICE_ROLE_OPTIONS = [
  'Desktop',
  'Laptop',
  'Server',
  'Domain Controller',
  'Hypervisor',
  'Virtual Machine',
  'Virtual Server',
  'Workstation',
  'QuickSupport'
] as const;

export const DeviceDetailHeader: React.FC<DeviceDetailHeaderProps> = ({
  device,
  deviceStatus,
  canMutate,
  enableLabDemo,
  settings,
  enabledModules,
  relayAssignments,
  extendedTelemetry,
  isMaintenanceActive,
  maintenanceUntil,
  currentRole,
  isManualRole,
  savingRole,
  onRoleChange,
  onBack,
  onOpenRemote,
  onOpenBgTools,
  onOpenLaps,
  onOpenQuarantine,
  wakingUp,
  enablingWol,
  provisioningAmt,
  syncingHardware,
  deployingCompanion,
  onWakeOnLan,
  onEnableWol,
  onProvisionAmt,
  onSyncHardware,
  onDeployCompanion,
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
  onSimulateWakeOrCheckIn,
  onRequestPurgeFromArchive,
  companionDeployNotice,
  onDismissCompanionNotice,
  wolNotice,
  onDismissWolNotice,
  wolChainResult,
  onHideWolTrace,
  amtNotice,
  onDismissAmtNotice,
  onToggleMaintenance
}) => {
  const [showMoreActions, setShowMoreActions] = useState(false);
  const moreActionsRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (!showMoreActions) return;
    const onDocClick = (e: MouseEvent) => {
      if (moreActionsRef.current && !moreActionsRef.current.contains(e.target as Node)) {
        setShowMoreActions(false);
      }
    };
    document.addEventListener('mousedown', onDocClick);
    return () => document.removeEventListener('mousedown', onDocClick);
  }, [showMoreActions]);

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
                {device.tenant_name || 'Unassigned Client'} • {device.site_name || 'Unassigned Site'} • IP:{' '}
                {device.ip_address} • Role:
              </span>
              {canMutate ? (
                <select
                  className="glass-select"
                  value={currentRole}
                  disabled={savingRole}
                  onChange={(e) => onRoleChange(e.target.value)}
                  title={
                    isManualRole
                      ? 'Manually assigned role (select Re-detect Auto to revert)'
                      : 'Auto-detected device role'
                  }
                  style={{ fontSize: '0.76rem', padding: '0.18rem 0.45rem', minHeight: 'auto', width: 'auto' }}
                >
                  {!(DEVICE_ROLE_OPTIONS as readonly string[]).includes(currentRole) && (
                    <option value={currentRole}>{currentRole}</option>
                  )}
                  {DEVICE_ROLE_OPTIONS.map((roleOpt) => (
                    <option key={roleOpt} value={roleOpt}>
                      {roleOpt}
                    </option>
                  ))}
                  <option value="auto">Auto-Detect (Reset)</option>
                </select>
              ) : (
                <span style={{ fontWeight: 600, color: 'var(--text-main)' }}>{currentRole}</span>
              )}
            </div>
          </div>
        </div>

        {/* Quick Action Toolbar */}
        {canMutate && (
          <div style={{ display: 'flex', gap: '0.6rem', flexWrap: 'wrap', alignItems: 'center' }}>
            {deviceStatus === 'offline' && (
              <button
                type="button"
                className="btn-glass"
                style={{
                  background: 'rgba(56, 189, 248, 0.16)',
                  color: 'var(--primary)',
                  border: '1px solid rgba(56, 189, 248, 0.4)'
                }}
                onClick={() => onWakeOnLan('normal')}
                disabled={wakingUp}
                title="Send Wake-on-LAN / peer-relayed wake signal and verify endpoint reachability"
              >
                <Zap size={15} /> {wakingUp ? 'Waking Device...' : 'Wake Device'}
              </button>
            )}

            <button type="button" className="btn-glass btn-primary" onClick={() => onOpenRemote(device, false)}>
              <Monitor size={15} /> Remote Desktop
            </button>
            <button type="button" className="btn-glass" onClick={() => onOpenRemote(device, true)}>
              <EyeOff size={15} color="var(--secondary)" /> Ghost Session
            </button>
            <button type="button" className="btn-glass" onClick={() => onOpenBgTools(device, 'terminal')}>
              <Terminal size={15} /> Shell
            </button>
            <button type="button" className="btn-glass" onClick={() => onOpenLaps(device)}>
              <KeyRound size={15} color="var(--accent-warning)" /> LAPS Vault
            </button>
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
            {deviceStatus === 'online' && !device.companion_installed && Boolean(device.mesh_node_id) && (
              <button
                type="button"
                className="btn-glass"
                style={{
                  background: 'rgba(16, 185, 129, 0.12)',
                  color: 'var(--accent-success)',
                  border: '1px solid rgba(16, 185, 129, 0.35)'
                }}
                onClick={onDeployCompanion}
                disabled={deployingCompanion}
                title="Deploy or repair the companion agent & branded tray on this endpoint"
              >
                <Download size={15} /> {deployingCompanion ? 'Deploying Companion...' : 'Deploy Companion Tray'}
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
                  {deviceStatus === 'online' && (
                    <button
                      type="button"
                      className="btn-glass"
                      style={{ justifyContent: 'flex-start', width: '100%', fontSize: '0.8rem', border: 'none' }}
                      onClick={() => {
                        setShowMoreActions(false);
                        onWakeOnLan('normal');
                      }}
                      disabled={wakingUp}
                    >
                      <Zap size={14} color="var(--primary)" /> {wakingUp ? 'Waking Device...' : 'Test Wake Reachability'}
                    </button>
                  )}
                  {deviceStatus === 'online' && (
                    <button
                      type="button"
                      className="btn-glass"
                      style={{ justifyContent: 'flex-start', width: '100%', fontSize: '0.8rem', border: 'none' }}
                      onClick={() => {
                        setShowMoreActions(false);
                        onEnableWol();
                      }}
                      disabled={enablingWol}
                    >
                      <Zap size={14} color="var(--primary)" /> {enablingWol ? 'Configuring WoL...' : 'Enable WoL (OS & BIOS)'}
                    </button>
                  )}
                  {enabledModules.intel_amt && Boolean(device.intel_amt_enabled) && isIntelAmtEligible(device) && (
                    <button
                      type="button"
                      className="btn-glass"
                      style={{ justifyContent: 'flex-start', width: '100%', fontSize: '0.8rem', border: 'none', color: 'var(--accent-warning)' }}
                      onClick={() => {
                        setShowMoreActions(false);
                        onWakeOnLan('bios_uefi');
                      }}
                      disabled={wakingUp}
                    >
                      <Power size={14} /> Peer-Relayed AMT Boot
                    </button>
                  )}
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
                  {Boolean(device.mesh_node_id) && (
                    <button
                      type="button"
                      className="btn-glass"
                      style={{ justifyContent: 'flex-start', width: '100%', fontSize: '0.8rem', border: 'none' }}
                      onClick={() => {
                        setShowMoreActions(false);
                        onSyncHardware();
                      }}
                      disabled={syncingHardware}
                    >
                      <RotateCw size={14} className={syncingHardware ? 'spin' : ''} />{' '}
                      {syncingHardware ? 'Syncing Inventory...' : 'Sync Hardware Inventory'}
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
                  <button
                    type="button"
                    className="btn-glass"
                    style={{ justifyContent: 'flex-start', width: '100%', fontSize: '0.8rem', border: 'none' }}
                    onClick={() => {
                      setShowMoreActions(false);
                      window.open(
                        `/popout/terminal/${encodeURIComponent(device.id)}`,
                        '_blank',
                        'noopener,noreferrer,width=1280,height=820'
                      );
                    }}
                  >
                    <Terminal size={14} /> Pop Out Dedicated Terminal
                  </button>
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
              {enableLabDemo && canMutate && lifecycleState !== 'active' && (
                <button
                  type="button"
                  className="btn-glass"
                  style={{ fontSize: '0.74rem', borderColor: 'rgba(56, 189, 248, 0.45)', color: 'var(--primary)' }}
                  onClick={onSimulateWakeOrCheckIn}
                  title="Lab demo: simulate this endpoint waking up or re-installing"
                >
                  <Zap size={13} /> Simulate Wake / Re-Install Check-In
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

      {companionDeployNotice && (() => {
        const isCompErr = /fail|error/i.test(companionDeployNotice);
        return (
          <div
            style={{
              padding: '0.85rem 1.25rem',
              background: isCompErr ? 'rgba(239, 68, 68, 0.12)' : 'rgba(16, 185, 129, 0.12)',
              border: `1px solid ${isCompErr ? 'rgba(239, 68, 68, 0.35)' : 'rgba(16, 185, 129, 0.35)'}`,
              borderRadius: '10px',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              color: isCompErr ? 'var(--accent-danger)' : 'var(--accent-success)',
              fontSize: '0.82rem'
            }}
          >
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.65rem' }}>
              <CheckCircle2 size={18} />
              <span>{companionDeployNotice}</span>
            </div>
            <button
              type="button"
              className="btn-glass"
              style={{ padding: '0.2rem 0.5rem', fontSize: '0.72rem' }}
              onClick={onDismissCompanionNotice}
            >
              Dismiss
            </button>
          </div>
        );
      })()}

      {/* WoL Status Notice */}
      {wolNotice && (() => {
        const isWolErr = /^(failed|error|wol configuration failed)/i.test(wolNotice.trim());
        return (
          <div
            style={{
              padding: '0.85rem 1.25rem',
              background: isWolErr ? 'rgba(239, 68, 68, 0.12)' : 'rgba(56, 189, 248, 0.12)',
              border: `1px solid ${isWolErr ? 'rgba(239, 68, 68, 0.35)' : 'rgba(56, 189, 248, 0.35)'}`,
              borderRadius: '10px',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              color: isWolErr ? 'var(--accent-danger)' : 'var(--primary)',
              fontSize: '0.82rem'
            }}
          >
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.65rem' }}>
              <Zap size={18} />
              <span>{wolNotice}</span>
            </div>
            <button
              type="button"
              className="btn-glass"
              style={{ padding: '0.2rem 0.5rem', fontSize: '0.72rem' }}
              onClick={onDismissWolNotice}
            >
              Dismiss
            </button>
          </div>
        );
      })()}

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

      {amtNotice && (() => {
        const isAmtErr = /fail|error/i.test(amtNotice);
        return (
          <div
            style={{
              padding: '0.85rem 1.25rem',
              background: isAmtErr ? 'rgba(239, 68, 68, 0.12)' : 'rgba(16, 185, 129, 0.12)',
              border: `1px solid ${isAmtErr ? 'rgba(239, 68, 68, 0.35)' : 'rgba(16, 185, 129, 0.35)'}`,
              borderRadius: '10px',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              color: isAmtErr ? 'var(--accent-danger)' : 'var(--accent-success)',
              fontSize: '0.82rem'
            }}
          >
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.65rem' }}>
              <Cpu size={18} />
              <span>{amtNotice}</span>
            </div>
            <button
              type="button"
              className="btn-glass"
              style={{ padding: '0.2rem 0.5rem', fontSize: '0.72rem' }}
              onClick={onDismissAmtNotice}
            >
              Dismiss
            </button>
          </div>
        );
      })()}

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
