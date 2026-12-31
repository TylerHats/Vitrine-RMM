import React, { useEffect, useRef, useState } from 'react';
import {
  Activity,
  Award,
  BarChart3,
  Check,
  Clock,
  Copy,
  Cpu,
  Download,
  ExternalLink,
  Eye,
  FileText,
  HardDrive,
  KeyRound,
  Lock,
  Monitor,
  Power,
  Plus,
  RotateCw,
  Save,
  Server,
  ShieldCheck,
  Trash2,
  Video
} from 'lucide-react';
import type {
  Device,
  DeviceBackupJob,
  DeviceHardwareDetails,
  DeviceItflowStatus,
  DeviceNote,
  DocumentationArticle,
  OemWarranty,
  SessionRecording,
  Settings,
  TelemetryHistoryResponse
} from '../../types/index.js';
import { TelemetryChartCard } from '../../components/TelemetryCharts.js';
import { DeviceTasksOverviewCard } from '../../components/DeviceTasksOverviewCard.js';
import { copyToClipboard } from '../../utils/clipboard.js';
import { formatWarrantyStatus, sanitizeExternalUrl } from '../../utils/displayFormatters.js';
import {
  openWarrantyPortalWithClipboard,
  resolveDeviceWarrantyPortal
} from '../../utils/oemWarrantyPortal.js';
import { isIntelAmtEligible } from '../../utils/deviceHelpers.js';
import type { EnabledModulesMap } from '../../utils/modules.js';
import type {
  AmtPowerAction,
  BackupStorageTargetItem,
  DeviceDetailTab,
  ExtendedTelemetryData,
  ResticRestoreRequest,
  ResticSnapshotFileItem,
  ResticSnapshotItem,
  TelemetryRange,
  WarrantyDraft
} from './types.js';
import { formatFixed, formatUpper, formatUptime, readBool, readStr } from './helpers.js';

interface OverviewTabProps {
  device: Device;
  deviceStatus: Device['status'];
  canMutate: boolean;
  settings?: Settings | null;
  enabledModules: EnabledModulesMap;
  telemetryRange: TelemetryRange;
  onChangeTelemetryRange: (range: TelemetryRange) => void;
  telemetryHistory: TelemetryHistoryResponse | null;
  hardwareDetails: DeviceHardwareDetails | null;
  extendedTelemetry: ExtendedTelemetryData | null;
  liveCpu: number;
  liveRam: number;
  liveRamTotal: number;
  liveDiskFree: number;
  liveDiskTotal: number;
  liveNetRxMbps: number;
  liveNetTxMbps: number;
  liveNetMbps: string;
  samplingTelemetry: boolean;
  onSampleTelemetry: () => void;
  onSelectTab: (tab: DeviceDetailTab) => void;
  onOpenTaskLog?: () => void;
  pendingWolTaskId?: string | null;
  wolTaskOutput?: string | null;
  enablingWol?: boolean;
  cancellingWol?: boolean;
  onEnableWol?: () => void;
  onCancelEnableWol?: (taskId: string) => void;
  warranty: OemWarranty | null;
  loadingWarranty: boolean;
  warrantyNotice: string | null;
  editingWarranty: boolean;
  savingWarranty: boolean;
  warrantyDraft: WarrantyDraft;
  onChangeWarrantyDraft: (draft: WarrantyDraft) => void;
  onCancelEditWarranty: () => void;
  onOpenManualWarranty: () => void;
  onLookupWarranty: () => void;
  onSaveManualWarranty: (e: React.FormEvent) => void;
  isMaintenanceActive: boolean;
  maintenanceDuration: number;
  onChangeMaintenanceDuration: (minutes: number) => void;
  onToggleMaintenance: () => void;
  itflowInfo: DeviceItflowStatus | null;
  syncingItflow: boolean;
  itflowNotice: string | null;
  onSyncItflow: () => void;
  isBitlockerRevealed: boolean;
  revealedBitlockerKey: string | null;
  bitlockerError: string | null;
  onRequestBitlockerReveal: () => void;
  revealedOsKey: string | null;
  osKeyError: string | null;
  onRevealOsKey: () => void;
  runningSecAction: string | null;
  enforcingDefender: boolean;
  securityActionOutput: string | null;
  onRunSecurityAction: (
    action: 'av_quick_scan' | 'av_full_scan' | 'av_update_signatures' | 'verify_encryption' | 'enable_encryption'
  ) => void;
  onEnforceDefenderPolicy: () => void;
  backupJobs: DeviceBackupJob[];
  runningBackup: boolean;
  onRunBackupSnapshot: () => void;
  backupTargets: BackupStorageTargetItem[];
  selectedBackupTargetId: string;
  onChangeBackupTargetId: (id: string) => void;
  resticIncludePaths: string;
  onChangeResticIncludePaths: (val: string) => void;
  runningRestic: boolean;
  resticNotice: string | null;
  resticSnapshots: ResticSnapshotItem[];
  restoringSnapshotId: string | null;
  browsingSnapshotId: string | null;
  snapshotFiles: ResticSnapshotFileItem[];
  selectedRestoreFiles: string[];
  loadingSnapFiles: boolean;
  onRunResticBackup: () => void;
  onBrowseSnapshotFiles: (snapshotId: string) => void;
  onToggleRestoreFile: (filePath: string, checked: boolean) => void;
  onRequestResticRestore: (request: ResticRestoreRequest) => void;
  linkedDocs: DocumentationArticle[];
  amtPowerBusy: string | null;
  hasAmtMebx: boolean;
  amtVaultedPendingSync: boolean;
  revealedAmtMebx: string | null;
  amtProvisionBusy: boolean;
  onAmtPower: (action: AmtPowerAction) => void;
  onOpenRemote: (device: Device, isGhost: boolean) => void;
  onProvisionMebx: () => void;
  onRevealAmtMebx: () => void;
  notes: DeviceNote[];
  newNoteContent: string;
  onChangeNewNoteContent: (val: string) => void;
  onAddNote: (e: React.FormEvent) => void;
  onRequestDeleteNote: (note: DeviceNote) => void;
  recordings: SessionRecording[];
  getRecordingDownloadUrl: (recordingId: string, disposition?: 'attachment' | 'inline') => string;
}

const TELEMETRY_RANGES: readonly TelemetryRange[] = ['1h', '6h', '24h', '7d', '30d'];

const AMT_POWER_BUTTONS: ReadonlyArray<{ id: AmtPowerAction; label: string }> = [
  { id: 'power_on', label: 'Power On' },
  { id: 'graceful_off', label: 'Graceful Shutdown' },
  { id: 'hard_reset', label: 'Hard Reset' },
  { id: 'power_cycle', label: 'Power Cycle' },
  { id: 'hard_off', label: 'Hard Power Off' },
  { id: 'boot_bios', label: 'Boot to BIOS Setup' },
  { id: 'boot_sol', label: 'Boot to Serial Console' }
];

export const OverviewTab: React.FC<OverviewTabProps> = ({
  device,
  deviceStatus,
  canMutate,
  enabledModules,
  telemetryRange,
  onChangeTelemetryRange,
  telemetryHistory,
  hardwareDetails,
  extendedTelemetry,
  liveCpu,
  liveRam,
  liveRamTotal,
  liveDiskFree,
  liveDiskTotal,
  liveNetRxMbps,
  liveNetTxMbps,
  liveNetMbps,
  samplingTelemetry,
  onSampleTelemetry,
  onSelectTab,
  onOpenTaskLog,
  pendingWolTaskId,
  wolTaskOutput,
  enablingWol,
  cancellingWol,
  onEnableWol,
  onCancelEnableWol,
  warranty,
  loadingWarranty,
  warrantyNotice,
  editingWarranty,
  savingWarranty,
  warrantyDraft,
  onChangeWarrantyDraft,
  onCancelEditWarranty,
  onOpenManualWarranty,
  onLookupWarranty,
  onSaveManualWarranty,
  isMaintenanceActive,
  maintenanceDuration,
  onChangeMaintenanceDuration,
  onToggleMaintenance,
  itflowInfo,
  syncingItflow,
  itflowNotice,
  onSyncItflow,
  isBitlockerRevealed,
  revealedBitlockerKey,
  bitlockerError,
  onRequestBitlockerReveal,
  revealedOsKey,
  osKeyError,
  onRevealOsKey,
  runningSecAction,
  enforcingDefender,
  securityActionOutput,
  onRunSecurityAction,
  onEnforceDefenderPolicy,
  backupJobs,
  runningBackup,
  onRunBackupSnapshot,
  backupTargets,
  selectedBackupTargetId,
  onChangeBackupTargetId,
  resticIncludePaths,
  onChangeResticIncludePaths,
  runningRestic,
  resticNotice,
  resticSnapshots,
  restoringSnapshotId,
  browsingSnapshotId,
  snapshotFiles,
  selectedRestoreFiles,
  loadingSnapFiles,
  onRunResticBackup,
  onBrowseSnapshotFiles,
  onToggleRestoreFile,
  onRequestResticRestore,
  linkedDocs,
  amtPowerBusy,
  hasAmtMebx,
  amtVaultedPendingSync,
  revealedAmtMebx,
  amtProvisionBusy,
  onAmtPower,
  onOpenRemote,
  onProvisionMebx,
  onRevealAmtMebx,
  notes,
  newNoteContent,
  onChangeNewNoteContent,
  onAddNote,
  onRequestDeleteNote,
  recordings,
  getRecordingDownloadUrl
}) => {
  const [bitlockerCopied, setBitlockerCopied] = useState(false);
  const [playingRecId, setPlayingRecId] = useState<string | null>(null);
  const [portalFeedback, setPortalFeedback] = useState<string | null>(null);
  const copyTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const portalTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) {
        clearTimeout(copyTimerRef.current);
      }
      if (portalTimerRef.current !== null) {
        clearTimeout(portalTimerRef.current);
      }
    };
  }, []);

  const resolvedPortal = resolveDeviceWarrantyPortal(device, warranty, hardwareDetails);

  const handleOpenWarrantyPortal = async () => {
    if (!resolvedPortal) return;
    const { copied } = await openWarrantyPortalWithClipboard(resolvedPortal);
    if (copied && resolvedPortal.serialInjected) {
      setPortalFeedback(`Copied S/N ${resolvedPortal.serial} & opened ${resolvedPortal.shortName} lookup (pre-filled)`);
    } else if (copied && resolvedPortal.serial) {
      setPortalFeedback(`Copied S/N ${resolvedPortal.serial} to clipboard & opened ${resolvedPortal.shortName} lookup`);
    } else if (resolvedPortal.serialInjected && resolvedPortal.serial) {
      setPortalFeedback(`Opened ${resolvedPortal.shortName} lookup with S/N ${resolvedPortal.serial}`);
    } else {
      setPortalFeedback(`Opened ${resolvedPortal.shortName} warranty lookup`);
    }
    if (portalTimerRef.current !== null) {
      clearTimeout(portalTimerRef.current);
    }
    portalTimerRef.current = setTimeout(() => {
      setPortalFeedback(null);
      portalTimerRef.current = null;
    }, 4000);
  };

  const renderWarrantyPortalAction = () => {
    if (!resolvedPortal) return null;
    return (
      <div style={{ display: 'flex', flexDirection: 'column', gap: '0.3rem' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', flexWrap: 'wrap' }}>
          <button
            type="button"
            className="btn-glass"
            onClick={handleOpenWarrantyPortal}
            style={{
              fontSize: '0.74rem',
              padding: '0.28rem 0.65rem',
              display: 'inline-flex',
              alignItems: 'center',
              gap: '0.35rem'
            }}
          >
            <ExternalLink size={12} /> Open {resolvedPortal.shortName} Warranty Lookup
            {resolvedPortal.serial && (
              <span style={{ opacity: 0.75, fontSize: '0.68rem' }}>
                {resolvedPortal.serialInjected ? '(Pre-fills & Copies S/N)' : '(Copies S/N)'}
              </span>
            )}
          </button>
          {(resolvedPortal.detectedVia === 'serial' || resolvedPortal.detectedVia === 'hardware') && (
            <span style={{ fontSize: '0.7rem', color: 'var(--text-dim)' }}>
              Auto-detected as {resolvedPortal.shortName} from{' '}
              {resolvedPortal.detectedVia === 'serial' ? 'serial number' : 'hardware metadata'}
            </span>
          )}
        </div>
        {portalFeedback && (
          <div style={{ fontSize: '0.72rem', color: 'var(--accent-success)' }}>
            ✓ {portalFeedback}
          </div>
        )}
      </div>
    );
  };

  const safeCpu = Number(liveCpu ?? 0);
  const safeRam = Number(liveRam ?? 0);
  const safeRamTotal = Number(liveRamTotal ?? 0);
  const safeDiskFree = Number(liveDiskFree ?? 0);
  const safeDiskTotal = Number(liveDiskTotal ?? 0);
  const safeNetRx = Number(liveNetRxMbps ?? 0);
  const safeNetTx = Number(liveNetTxMbps ?? 0);
  const defaultRestoreDir = device.os_type === 'windows' ? 'C:\\VitrineRestore' : '/tmp/vitrine-restore';
  const safeItflowUrl = sanitizeExternalUrl(itflowInfo?.assetUrl);

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1.75rem' }}>
      {/* Hardware Lifecycle & Telemetry Cards */}
      <div className="metrics-grid">
        <div className="glass-card">
          <div className="metric-header">
            <span className="metric-title">PROCESSOR LOAD</span>
            <div className="metric-icon-wrap">
              <Cpu size={18} />
            </div>
          </div>
          <div className="metric-value">
            {deviceStatus === 'offline' && safeCpu <= 0 ? 'Offline' : `${formatFixed(safeCpu, 1)}%`}
          </div>
          <div className="metric-subtext">
            {device.cpu_model} ({device.cpu_cores} Cores • {liveNetMbps} Mbps)
          </div>
        </div>

        <div className="glass-card">
          <div className="metric-header">
            <span className="metric-title">PHYSICAL RAM</span>
            <div className="metric-icon-wrap">
              <Activity size={18} />
            </div>
          </div>
          <div
            className="metric-value"
            style={safeRam <= 0 ? { fontSize: '1.35rem', color: 'var(--text-muted)' } : undefined}
          >
            {safeRam > 0
              ? `${formatFixed(safeRam, 1)} GB`
              : deviceStatus === 'online'
                ? samplingTelemetry
                  ? 'Sampling…'
                  : 'Pending'
                : 'Offline'}
          </div>
          <div className="metric-subtext">
            {safeRamTotal > 0
              ? safeRam > 0
                ? `${Math.round((safeRam / safeRamTotal) * 100)}% of ${formatFixed(safeRamTotal, 1)} GB Total Installed`
                : `of ${formatFixed(safeRamTotal, 1)} GB Total Installed`
              : 'Awaiting hardware inventory'}
          </div>
        </div>

        <div className="glass-card">
          <div className="metric-header">
            <span className="metric-title">SYSTEM STORAGE</span>
            <div className="metric-icon-wrap">
              <HardDrive size={18} />
            </div>
          </div>
          <div className="metric-value">{safeDiskTotal > 0 ? `${formatFixed(safeDiskFree, 0)} GB` : 'Not reported'}</div>
          <div className="metric-subtext">
            {safeDiskTotal > 0 ? `Free of ${formatFixed(safeDiskTotal, 0)} GB` : 'Waiting for the agent to report disk size'} (
            {device.smart_status && device.smart_status !== 'Unknown' ? `SMART ${device.smart_status}` : 'SMART not checked'} •{' '}
            {device.bitlocker_status && device.bitlocker_status !== 'Unknown' ? device.bitlocker_status : 'Encryption unknown'})
          </div>
        </div>

        <div className="glass-card">
          <div className="metric-header">
            <span className="metric-title">POWER &amp; REACHABILITY</span>
            <div className="metric-icon-wrap" style={{ background: 'rgba(16, 185, 129, 0.1)', color: 'var(--accent-success)' }}>
              <Power size={18} />
            </div>
          </div>
          {(() => {
            const amt = isIntelAmtEligible(device) && device.intel_amt_enabled;
            const hasMac = Boolean(device.mac_address && device.mac_address.trim() && !/^0{1,2}([:-]0{1,2}){5}$/.test(device.mac_address.trim()));
            const wolStatusRaw = String(device.wol_status || '').trim();
            const wolStatusNorm = wolStatusRaw.toLowerCase();

            // Check terminal / non-pending statuses BEFORE pendingWolTaskId so stale state never overrides configured/failed
            const isWolConfigured =
              wolStatusNorm === 'configured' ||
              (wolStatusNorm.startsWith('enabled') && Boolean(device.wol_configured_at)) ||
              (wolStatusNorm !== 'pending' &&
                !wolStatusNorm.includes('pending') &&
                wolStatusNorm !== 'queued' &&
                !wolStatusNorm.startsWith('failed') &&
                wolStatusNorm !== 'not configured' &&
                wolStatusNorm !== 'unavailable' &&
                Boolean(device.wol_configured_at));
            const isWolFailed = !isWolConfigured && wolStatusNorm.startsWith('failed');
            const isWolUnavailable = !isWolConfigured && !isWolFailed && (!hasMac || wolStatusNorm === 'unavailable');
            const isWolNotConfiguredExplicit = wolStatusNorm === 'not configured';
            const isWolPending =
              !isWolConfigured &&
              !isWolFailed &&
              !isWolUnavailable &&
              !isWolNotConfiguredExplicit &&
              (wolStatusNorm === 'pending' ||
                wolStatusNorm.includes('pending') ||
                wolStatusNorm === 'queued' ||
                Boolean(pendingWolTaskId));

            const headline = amt
              ? device.intel_amt_reachable
                ? 'vPro Online (OOB)'
                : 'Intel vPro Ready'
              : isWolConfigured
                ? 'Wake-on-LAN Configured'
                : isWolFailed
                  ? 'Wake-on-LAN Configuration Failed'
                  : isWolUnavailable
                    ? 'Wake-on-LAN Unavailable'
                    : isWolPending
                      ? 'Wake-on-LAN Enablement Queued (Pending)'
                      : 'Wake-on-LAN Available — Not Configured';

            const headlineColor = amt && device.intel_amt_reachable
              ? 'var(--accent-success)'
              : isWolConfigured
                ? 'var(--accent-success)'
                : isWolPending
                  ? 'var(--accent-warning)'
                  : isWolFailed
                    ? 'var(--accent-danger)'
                    : 'var(--text-main)';

            const subtext = amt
              ? 'Hardware-level remote power cycling & KVM'
              : isWolConfigured
                ? `NIC wake packets & OS power settings configured${device.wol_configured_at ? ` (${new Date(device.wol_configured_at).toLocaleString()})` : ''}.`
                : isWolFailed
                  ? `Last enablement attempt reported: ${wolStatusRaw}. Retry configuration when online.`
                  : isWolUnavailable
                    ? 'No network card (MAC) address has been reported for this device.'
                    : isWolPending
                      ? 'Waiting for endpoint check-in to configure OS NIC & BIOS wake settings (persisted in task queue).'
                      : 'NIC reported, but Wake-on-LAN has not been configured on the OS/BIOS yet.';

            const canCancelPendingWol =
              isWolPending &&
              (wolStatusNorm === 'pending' || wolStatusNorm.includes('pending') || wolStatusNorm === 'queued') &&
              Boolean(pendingWolTaskId) &&
              Boolean(onCancelEnableWol);

            return (
              <>
                <div className="metric-value" style={{ fontSize: '1.15rem', lineHeight: 1.25, color: headlineColor }}>
                  {headline}
                </div>
                <div className="metric-subtext">{subtext}</div>
                {wolTaskOutput && (
                  <pre
                    style={{
                      margin: '0.45rem 0 0',
                      padding: '0.4rem 0.55rem',
                      borderRadius: '6px',
                      background: 'var(--surface-panel-muted)',
                      border: '1px solid var(--glass-border)',
                      fontSize: '0.68rem',
                      color: 'var(--text-muted)',
                      whiteSpace: 'pre-wrap',
                      maxHeight: '72px',
                      overflowY: 'auto'
                    }}
                  >
                    {wolTaskOutput}
                  </pre>
                )}
                {!amt && canMutate && hasMac && (
                  <div style={{ display: 'flex', gap: '0.4rem', flexWrap: 'wrap', marginTop: '0.55rem' }}>
                    {canCancelPendingWol && pendingWolTaskId && onCancelEnableWol ? (
                      <button
                        type="button"
                        className="btn-glass btn-danger"
                        style={{ fontSize: '0.7rem', padding: '0.2rem 0.55rem' }}
                        disabled={cancellingWol}
                        onClick={() => onCancelEnableWol(pendingWolTaskId)}
                      >
                        {cancellingWol ? 'Cancelling...' : 'Cancel Pending WoL'}
                      </button>
                    ) : (
                      onEnableWol && (
                        <button
                          type="button"
                          className="btn-glass"
                          style={{ fontSize: '0.7rem', padding: '0.2rem 0.55rem' }}
                          disabled={enablingWol}
                          onClick={onEnableWol}
                        >
                          {enablingWol ? 'Queueing...' : isWolConfigured ? 'Re-Verify WoL' : 'Enable / Queue WoL'}
                        </button>
                      )
                    )}
                  </div>
                )}
              </>
            );
          })()}
        </div>
      </div>

      {/* Device Tasks & Activity Overview */}
      <DeviceTasksOverviewCard
        deviceId={device.id}
        hostname={device.hostname}
        onOpenFullTaskLog={onOpenTaskLog}
      />

      {/* Telemetry & Hardware Quick Preview */}
      <div className="glass-card" style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
        <div
          style={{
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center',
            flexWrap: 'wrap',
            gap: '0.65rem'
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem' }}>
            <BarChart3 size={18} color="var(--primary)" />
            <div>
              <h3 style={{ fontSize: '1rem', fontWeight: 600, margin: 0 }}>
                Recent Resource Utilization ({formatUpper(telemetryRange)})
              </h3>
              <span style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>
                Network: {formatFixed(safeNetRx, 2)} Mbps ↓ / {formatFixed(safeNetTx, 2)} Mbps ↑ • Uptime:{' '}
                {formatUptime(hardwareDetails?.os?.uptimeSeconds ?? device.uptime_seconds)}
              </span>
            </div>
          </div>
          <div style={{ display: 'flex', gap: '0.4rem', flexWrap: 'wrap', alignItems: 'center' }}>
            {TELEMETRY_RANGES.map((r) => (
              <button
                key={r}
                type="button"
                className={`btn-glass ${telemetryRange === r ? 'btn-primary' : ''}`}
                style={{ fontSize: '0.7rem', padding: '0.22rem 0.5rem' }}
                onClick={() => onChangeTelemetryRange(r)}
              >
                {formatUpper(r)}
              </button>
            ))}
            {canMutate && deviceStatus === 'online' && (
              <button
                type="button"
                className="btn-glass"
                style={{ fontSize: '0.75rem' }}
                onClick={onSampleTelemetry}
                disabled={samplingTelemetry}
              >
                <RotateCw size={13} className={samplingTelemetry ? 'spin' : ''} />{' '}
                {samplingTelemetry ? 'Sampling...' : 'Sample Now'}
              </button>
            )}
            <button
              type="button"
              className="btn-glass"
              style={{ fontSize: '0.75rem' }}
              onClick={() => onSelectTab('performance')}
            >
              <BarChart3 size={13} /> All Usage Graphs
            </button>
            <button
              type="button"
              className="btn-glass"
              style={{ fontSize: '0.75rem' }}
              onClick={() => onSelectTab('hardware')}
            >
              <Server size={13} /> Full Hardware Specs
            </button>
          </div>
        </div>
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(340px, 1fr))', gap: '1rem' }}>
          <TelemetryChartCard
            title="CPU Load"
            unit="%"
            range={telemetryRange}
            primaryLabel="CPU %"
            primaryColor="var(--primary)"
            maxY={100}
            height={150}
            points={(telemetryHistory?.points || []).map((p) => ({
              timestamp: p.recorded_at,
              primary: Number(p.cpu_usage ?? 0)
            }))}
            currentText={`${formatFixed(safeCpu, 1)}%`}
            peakText={`${formatFixed(telemetryHistory?.summary?.cpu?.max, 1)}%`}
            emptyMessage="No telemetry samples recorded yet."
          />
          <TelemetryChartCard
            title="Memory Usage"
            unit=" GB"
            range={telemetryRange}
            primaryLabel="RAM Used"
            primaryColor="var(--secondary)"
            maxY={Math.max(safeRamTotal || 1, 1)}
            height={150}
            points={(telemetryHistory?.points || []).map((p) => ({
              timestamp: p.recorded_at,
              primary: Number(p.ram_used_gb ?? 0)
            }))}
            currentText={
              safeRam > 0 ? `${formatFixed(safeRam, 1)} / ${formatFixed(safeRamTotal, 1)} GB` : 'Pending sample'
            }
            peakText={`${formatFixed(telemetryHistory?.summary?.ramUsedGb?.max, 1)} GB`}
            formatValue={(v) => `${formatFixed(v, 1)} GB`}
            emptyMessage="No memory samples recorded yet."
          />
        </div>
      </div>

      {/* OEM Warranty Lifecycle & Maintenance Toolbar */}
      <div style={{ display: 'grid', gridTemplateColumns: '1.4fr 1fr', gap: '1.5rem' }}>
        {/* Warranty Lifecycle Card */}
        <div className="glass-card">
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '1.25rem' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.65rem' }}>
              <Award size={20} color="var(--primary)" />
              <h3 style={{ fontSize: '1.1rem', fontWeight: 600 }}>OEM Hardware Lifecycle &amp; Warranty</h3>
            </div>
            {canMutate && (
              <div style={{ display: 'flex', gap: '0.45rem', flexWrap: 'wrap' }}>
                <button
                  type="button"
                  className="btn-glass"
                  onClick={() => (editingWarranty ? onCancelEditWarranty() : onOpenManualWarranty())}
                  style={{ fontSize: '0.78rem' }}
                >
                  {editingWarranty ? 'Cancel' : 'Edit Manually'}
                </button>
                <button
                  type="button"
                  className="btn-glass"
                  onClick={onLookupWarranty}
                  disabled={loadingWarranty}
                  style={{ fontSize: '0.78rem' }}
                >
                  <RotateCw size={13} className={loadingWarranty ? 'spin' : ''} />{' '}
                  {loadingWarranty ? 'Checking OEM...' : 'Refresh OEM'}
                </button>
              </div>
            )}
          </div>

          {warrantyNotice && (
            <div
              style={{
                marginBottom: '0.85rem',
                padding: '0.55rem 0.85rem',
                borderRadius: '6px',
                fontSize: '0.78rem',
                background: warrantyNotice.startsWith('✓') ? 'rgba(16, 185, 129, 0.12)' : 'rgba(245, 158, 11, 0.12)',
                border: `1px solid ${
                  warrantyNotice.startsWith('✓') ? 'rgba(16, 185, 129, 0.35)' : 'rgba(245, 158, 11, 0.35)'
                }`,
                color: warrantyNotice.startsWith('✓') ? 'var(--accent-success)' : 'var(--accent-warning)'
              }}
            >
              {warrantyNotice}
            </div>
          )}

          {editingWarranty ? (
            <form
              onSubmit={onSaveManualWarranty}
              style={{ display: 'flex', flexDirection: 'column', gap: '0.75rem', fontSize: '0.82rem' }}
            >
              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '0.75rem' }}>
                <div>
                  <label style={{ fontSize: '0.72rem', color: 'var(--text-dim)', display: 'block', marginBottom: '0.2rem' }}>
                    Manufacturer
                  </label>
                  <input
                    type="text"
                    className="glass-input"
                    placeholder="e.g. Dell, Lenovo, HP"
                    value={warrantyDraft.manufacturer}
                    onChange={(e) => onChangeWarrantyDraft({ ...warrantyDraft, manufacturer: e.target.value })}
                  />
                </div>
                <div>
                  <label style={{ fontSize: '0.72rem', color: 'var(--text-dim)', display: 'block', marginBottom: '0.2rem' }}>
                    Serial / Service Tag
                  </label>
                  <input
                    type="text"
                    className="glass-input"
                    placeholder="Serial number or service tag"
                    value={warrantyDraft.serial_number}
                    onChange={(e) => onChangeWarrantyDraft({ ...warrantyDraft, serial_number: e.target.value })}
                  />
                </div>
              </div>
              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 1fr', gap: '0.75rem' }}>
                <div>
                  <label style={{ fontSize: '0.72rem', color: 'var(--text-dim)', display: 'block', marginBottom: '0.2rem' }}>
                    Status
                  </label>
                  <select
                    className="glass-select"
                    value={warrantyDraft.status}
                    onChange={(e) => onChangeWarrantyDraft({ ...warrantyDraft, status: e.target.value })}
                  >
                    <option value="Active">Active</option>
                    <option value="Expiring Soon">Expiring Soon</option>
                    <option value="Expired">Expired</option>
                    <option value="Unknown">Unknown</option>
                  </select>
                </div>
                <div>
                  <label style={{ fontSize: '0.72rem', color: 'var(--text-dim)', display: 'block', marginBottom: '0.2rem' }}>
                    Purchase Date
                  </label>
                  <input
                    type="date"
                    className="glass-input"
                    value={warrantyDraft.purchase_date}
                    onChange={(e) => onChangeWarrantyDraft({ ...warrantyDraft, purchase_date: e.target.value })}
                  />
                </div>
                <div>
                  <label style={{ fontSize: '0.72rem', color: 'var(--text-dim)', display: 'block', marginBottom: '0.2rem' }}>
                    Expiration Date
                  </label>
                  <input
                    type="date"
                    className="glass-input"
                    value={warrantyDraft.warranty_expiration}
                    onChange={(e) =>
                      onChangeWarrantyDraft({ ...warrantyDraft, warranty_expiration: e.target.value })
                    }
                  />
                </div>
              </div>
              <div>
                <label style={{ fontSize: '0.72rem', color: 'var(--text-dim)', display: 'block', marginBottom: '0.2rem' }}>
                  Service Level / Support Tier
                </label>
                <input
                  type="text"
                  className="glass-input"
                  placeholder="e.g. ProSupport Plus Next Business Day"
                  value={warrantyDraft.service_level}
                  onChange={(e) => onChangeWarrantyDraft({ ...warrantyDraft, service_level: e.target.value })}
                />
              </div>
              <div>
                <label style={{ fontSize: '0.72rem', color: 'var(--text-dim)', display: 'block', marginBottom: '0.2rem' }}>
                  Notes
                </label>
                <input
                  type="text"
                  className="glass-input"
                  placeholder="Optional contract or coverage notes"
                  value={warrantyDraft.notes}
                  onChange={(e) => onChangeWarrantyDraft({ ...warrantyDraft, notes: e.target.value })}
                />
              </div>
              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem' }}>
                <button type="button" className="btn-glass" onClick={onCancelEditWarranty}>
                  Cancel
                </button>
                <button type="submit" className="btn-glass btn-primary" disabled={savingWarranty}>
                  <Save size={13} /> {savingWarranty ? 'Saving...' : 'Save Warranty'}
                </button>
              </div>
            </form>
          ) : warranty ? (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem', fontSize: '0.85rem' }}>
              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '1rem' }}>
                <div>
                  <span style={{ color: 'var(--text-dim)', fontSize: '0.75rem' }}>MANUFACTURER</span>
                  <div style={{ fontWeight: 600 }}>{warranty.manufacturer || device.manufacturer || 'Unknown'}</div>
                </div>
                <div>
                  <span style={{ color: 'var(--text-dim)', fontSize: '0.75rem' }}>SERIAL / SERVICE TAG</span>
                  <div style={{ fontFamily: 'var(--font-mono)', fontWeight: 600, color: 'var(--primary)' }}>
                    {warranty.serial_number || device.serial_number || 'Unknown'}
                  </div>
                </div>
              </div>

              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '1rem' }}>
                <div>
                  <span style={{ color: 'var(--text-dim)', fontSize: '0.75rem' }}>ENTITLEMENT STATUS</span>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', flexWrap: 'wrap', marginTop: '0.15rem' }}>
                    <span
                      className={`status-pill ${
                        warranty.status === 'Active'
                          ? 'status-online'
                          : warranty.status === 'Unknown' || !warranty.status
                            ? 'status-offline'
                            : 'status-reboot'
                      }`}
                    >
                      {formatWarrantyStatus(warranty.status)}
                    </span>
                    <span style={{ fontSize: '0.72rem', color: 'var(--text-dim)' }}>
                      {warranty.source === 'manual'
                        ? 'Manual Entry'
                        : warranty.source === 'vendor_api' ||
                            (warranty.provider && warranty.provider !== 'unconfigured')
                          ? 'Vendor API'
                          : 'Unconfigured'}
                    </span>
                  </div>
                </div>
                <div>
                  <span style={{ color: 'var(--text-dim)', fontSize: '0.75rem' }}>EXPIRATION DATE</span>
                  <div style={{ fontWeight: 600 }}>{warranty.warranty_expiration || 'Unknown'}</div>
                </div>
              </div>

              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '1rem' }}>
                <div>
                  <span style={{ color: 'var(--text-dim)', fontSize: '0.75rem' }}>PURCHASE / SHIP DATE</span>
                  <div style={{ fontWeight: 600 }}>{warranty.purchase_date || 'Unknown'}</div>
                </div>
                <div>
                  <span style={{ color: 'var(--text-dim)', fontSize: '0.75rem' }}>ENROLLED INTO VITRINE</span>
                  <div style={{ fontWeight: 600, color: 'var(--primary)' }}>
                    {device.enrolled_at
                      ? new Date(device.enrolled_at).toLocaleDateString([], {
                          year: 'numeric',
                          month: 'short',
                          day: 'numeric',
                          hour: '2-digit',
                          minute: '2-digit'
                        })
                      : 'Initial Discovery'}
                  </div>
                </div>
              </div>

              <div>
                <span style={{ color: 'var(--text-dim)', fontSize: '0.75rem' }}>SERVICE LEVEL AGREEMENT</span>
                <div
                  style={{
                    background: 'var(--surface-panel-muted)',
                    padding: '0.5rem 0.75rem',
                    borderRadius: '6px',
                    fontSize: '0.8rem',
                    marginTop: '0.2rem'
                  }}
                >
                  {warranty.service_level || 'Unknown'}
                </div>
              </div>
              {warranty.notes && <div style={{ fontSize: '0.75rem', color: 'var(--text-dim)' }}>{warranty.notes}</div>}
              {renderWarrantyPortalAction()}
            </div>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem', fontSize: '0.85rem' }}>
              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '1rem' }}>
                <div>
                  <span style={{ color: 'var(--text-dim)', fontSize: '0.75rem' }}>MANUFACTURER</span>
                  <div style={{ fontWeight: 600 }}>
                    {device.manufacturer || resolvedPortal?.displayName || 'Unknown'}
                  </div>
                </div>
                <div>
                  <span style={{ color: 'var(--text-dim)', fontSize: '0.75rem' }}>SERIAL / SERVICE TAG</span>
                  <div style={{ fontFamily: 'var(--font-mono)', fontWeight: 600, color: 'var(--primary)' }}>
                    {resolvedPortal?.serial || device.serial_number || 'Unknown'}
                  </div>
                </div>
              </div>
              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '1rem' }}>
                <div>
                  <span style={{ color: 'var(--text-dim)', fontSize: '0.75rem' }}>ENROLLED INTO VITRINE</span>
                  <div style={{ fontWeight: 600, color: 'var(--primary)' }}>
                    {device.enrolled_at
                      ? new Date(device.enrolled_at).toLocaleDateString([], {
                          year: 'numeric',
                          month: 'short',
                          day: 'numeric',
                          hour: '2-digit',
                          minute: '2-digit'
                        })
                      : 'Initial Discovery'}
                  </div>
                </div>
                <div>
                  <span style={{ color: 'var(--text-dim)', fontSize: '0.75rem' }}>LAST CHECK-IN</span>
                  <div style={{ fontWeight: 600 }}>{device.last_seen || 'Unknown'}</div>
                </div>
              </div>
              {renderWarrantyPortalAction()}
              <div style={{ color: 'var(--text-dim)', fontSize: '0.82rem' }}>
                No warranty details recorded yet. Click <strong>Refresh OEM</strong> to query vendor APIs or{' '}
                <strong>Edit Manually</strong> to enter coverage dates.
              </div>
            </div>
          )}
        </div>

        {/* Maintenance Mode Scheduler */}
        <div className="glass-card">
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.65rem', marginBottom: '1.25rem' }}>
            <Clock size={20} color="var(--accent-warning)" />
            <h3 style={{ fontSize: '1.1rem', fontWeight: 600 }}>Maintenance &amp; Mute Window</h3>
          </div>

          <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem', fontSize: '0.85rem' }}>
            <p style={{ fontSize: '0.8rem', color: 'var(--text-muted)', lineHeight: 1.5 }}>
              Temporarily mute condition watchdogs and ticketing alerts while performing maintenance or manual driver installs.
            </p>

            <div className="form-group">
              <label className="form-label">Duration Preset</label>
              <select
                className="glass-select"
                value={maintenanceDuration}
                onChange={(e) => onChangeMaintenanceDuration(parseInt(e.target.value, 10))}
                disabled={isMaintenanceActive || !canMutate}
              >
                <option value={30}>30 Minutes</option>
                <option value={60}>1 Hour</option>
                <option value={240}>4 Hours</option>
                <option value={1440}>24 Hours (Full Day)</option>
              </select>
            </div>

            {canMutate && (
              <button
                type="button"
                className={`btn-glass ${isMaintenanceActive ? 'btn-danger' : 'btn-primary'}`}
                onClick={onToggleMaintenance}
                style={{ width: '100%', justifyContent: 'center' }}
              >
                <Clock size={15} />
                <span>
                  {isMaintenanceActive
                    ? 'Cancel Active Maintenance Window'
                    : `Engage Maintenance (${maintenanceDuration}m)`}
                </span>
              </button>
            )}
          </div>
        </div>
      </div>

      {/* ITFlow Asset Synchronization Card */}
      <div className="glass-card" id="device-itflow-sync-card">
        <div
          style={{
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center',
            flexWrap: 'wrap',
            gap: '0.85rem',
            marginBottom: '1rem'
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.65rem', flexWrap: 'wrap' }}>
            <Server size={20} color="var(--primary)" />
            <h3 style={{ fontSize: '1.1rem', fontWeight: 600 }}>ITFlow Asset Sync</h3>
            {itflowInfo ? (
              !itflowInfo.enabled ? (
                <span className="status-pill status-reboot">Integration Disabled</span>
              ) : !itflowInfo.mappingEnabled ? (
                <span className="status-pill status-reboot">Client Sync Disabled</span>
              ) : itflowInfo.lastError ? (
                <span className="status-pill status-offline">Sync Error</span>
              ) : itflowInfo.itflowAssetId ? (
                <span className="status-pill status-online">Synced (#{itflowInfo.itflowAssetId})</span>
              ) : (
                <span className="status-pill status-reboot">Pending Initial Sync</span>
              )
            ) : (
              <span className="status-pill status-reboot">Checking...</span>
            )}
          </div>
          <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap' }}>
            {safeItflowUrl && (
              <a
                href={safeItflowUrl}
                target="_blank"
                rel="noreferrer"
                className="btn-glass"
                style={{ fontSize: '0.78rem', textDecoration: 'none' }}
              >
                <ExternalLink size={13} /> Open in ITFlow
              </a>
            )}
            {canMutate && (
              <button
                type="button"
                className="btn-glass btn-primary"
                disabled={syncingItflow || !itflowInfo?.enabled || !itflowInfo?.mappingEnabled}
                onClick={onSyncItflow}
                style={{ fontSize: '0.78rem' }}
              >
                <RotateCw size={13} className={syncingItflow ? 'spin' : ''} />
                <span>{syncingItflow ? 'Syncing Asset...' : 'Sync Asset to ITFlow'}</span>
              </button>
            )}
          </div>
        </div>

        {itflowNotice && (
          <div
            style={{
              marginBottom: '0.85rem',
              padding: '0.55rem 0.8rem',
              borderRadius: '8px',
              fontSize: '0.8rem',
              background: itflowNotice.startsWith('⚠') ? 'rgba(239, 68, 68, 0.14)' : 'rgba(16, 185, 129, 0.12)',
              color: itflowNotice.startsWith('⚠') ? 'var(--accent-danger)' : 'var(--accent-success)',
              border: `1px solid ${
                itflowNotice.startsWith('⚠') ? 'rgba(239, 68, 68, 0.3)' : 'rgba(16, 185, 129, 0.3)'
              }`
            }}
          >
            {itflowNotice}
          </div>
        )}

        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))', gap: '1rem', fontSize: '0.84rem' }}>
          <div>
            <span style={{ color: 'var(--text-dim)', fontSize: '0.74rem' }}>TARGET ITFLOW CLIENT</span>
            <div style={{ fontWeight: 600 }}>
              {itflowInfo?.itflowClientName
                ? `${itflowInfo.itflowClientName} (#${itflowInfo.itflowClientId})`
                : itflowInfo?.itflowClientId
                  ? `Client #${itflowInfo.itflowClientId}`
                  : 'Unmapped'}
            </div>
          </div>
          <div>
            <span style={{ color: 'var(--text-dim)', fontSize: '0.74rem' }}>ITFLOW ASSET ID</span>
            <div style={{ fontFamily: 'var(--font-mono)', fontWeight: 600, color: 'var(--primary)' }}>
              {itflowInfo?.itflowAssetId ? `#${itflowInfo.itflowAssetId}` : 'Not created yet'}
            </div>
          </div>
          <div>
            <span style={{ color: 'var(--text-dim)', fontSize: '0.74rem' }}>LAST SYNCED TO ITFLOW</span>
            <div style={{ fontWeight: 600 }}>
              {itflowInfo?.lastSyncedAt ? new Date(itflowInfo.lastSyncedAt).toLocaleString() : 'Never'}
            </div>
          </div>
        </div>

        {itflowInfo?.lastError && (
          <div
            style={{
              marginTop: '0.85rem',
              padding: '0.55rem 0.8rem',
              borderRadius: '8px',
              fontSize: '0.78rem',
              background: 'rgba(239, 68, 68, 0.12)',
              color: 'var(--accent-danger)',
              border: '1px solid rgba(239, 68, 68, 0.3)'
            }}
          >
            Last sync error: {itflowInfo.lastError}
          </div>
        )}
      </div>

      {/* Security & Cryptographic Identity */}
      <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '1.5rem' }}>
        <div className="glass-card">
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.65rem', marginBottom: '1.25rem' }}>
            <Lock size={20} color="var(--primary)" />
            <h3 style={{ fontSize: '1.1rem', fontWeight: 600 }}>
              {device.os_type === 'macos'
                ? 'Volume Encryption & FileVault PRK'
                : device.os_type === 'linux'
                  ? 'Volume Encryption & LUKS Vault'
                  : 'Volume Encryption & BitLocker Key'}
            </h3>
          </div>

          <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem', fontSize: '0.85rem' }}>
            <div>
              <span style={{ color: 'var(--text-dim)', fontSize: '0.75rem' }}>ENCRYPTION STATUS</span>
              <div style={{ fontWeight: 600, color: device.bitlocker_status?.includes('Encrypted') ? 'var(--accent-success)' : 'var(--accent-warning)' }}>
                {device.bitlocker_status || 'Not Reported'}
              </div>
            </div>

            <div>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '0.25rem' }}>
                <span style={{ color: 'var(--text-dim)', fontSize: '0.75rem' }}>ESCROWED RECOVERY KEY</span>
                {!isBitlockerRevealed ? (
                  canMutate ? (
                    <button
                      type="button"
                      className="btn-glass"
                      style={{
                        padding: '0.2rem 0.5rem',
                        fontSize: '0.72rem',
                        display: 'flex',
                        alignItems: 'center',
                        gap: '0.35rem',
                        color: 'var(--primary)'
                      }}
                      onClick={onRequestBitlockerReveal}
                    >
                      <Eye size={12} /> Reveal Key (MFA)
                    </button>
                  ) : null
                ) : revealedBitlockerKey ? (
                  <button
                    type="button"
                    className="btn-glass"
                    style={{
                      padding: '0.2rem 0.5rem',
                      fontSize: '0.72rem',
                      display: 'flex',
                      alignItems: 'center',
                      gap: '0.35rem'
                    }}
                    onClick={async () => {
                      await copyToClipboard(revealedBitlockerKey);
                      setBitlockerCopied(true);
                      if (copyTimerRef.current !== null) {
                        clearTimeout(copyTimerRef.current);
                      }
                      copyTimerRef.current = setTimeout(() => setBitlockerCopied(false), 2000);
                    }}
                  >
                    {bitlockerCopied ? <Check size={12} color="var(--accent-success)" /> : <Copy size={12} />}
                    <span>{bitlockerCopied ? 'Copied Key!' : 'Copy Key'}</span>
                  </button>
                ) : null}
              </div>
              <div
                style={{
                  fontFamily: 'var(--font-mono)',
                  background: 'var(--surface-panel-muted)',
                  border: '1px solid var(--glass-border)',
                  padding: '0.55rem 0.75rem',
                  borderRadius: '6px',
                  fontSize: '0.82rem',
                  letterSpacing: isBitlockerRevealed ? '0.04em' : '0.2em',
                  color: isBitlockerRevealed ? 'var(--primary)' : 'var(--text-dim)',
                  wordBreak: 'break-all'
                }}
              >
                {isBitlockerRevealed
                  ? revealedBitlockerKey || 'No BitLocker recovery key escrowed'
                  : device.has_bitlocker_key
                    ? '••••••••-••••-••••-••••-••••••••••••'
                    : 'Not Escrowed'}
              </div>
              {bitlockerError && (
                <div style={{ marginTop: '0.4rem', fontSize: '0.76rem', color: 'var(--accent-danger)' }}>{bitlockerError}</div>
              )}
            </div>

            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '1rem' }}>
              <div>
                <span style={{ color: 'var(--text-dim)', fontSize: '0.75rem' }}>TPM HARDWARE CHIP</span>
                <div style={{ fontWeight: 600 }}>{device.tpm_version || 'Not Reported'}</div>
              </div>
              <div>
                <span style={{ color: 'var(--text-dim)', fontSize: '0.75rem' }}>BIOS FIRMWARE</span>
                <div style={{ fontWeight: 600 }}>{device.bios_version}</div>
              </div>
            </div>

            <div style={{ paddingTop: '0.4rem', borderTop: '1px solid var(--glass-border)' }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '0.25rem' }}>
                <span style={{ color: 'var(--text-dim)', fontSize: '0.75rem' }}>OS LICENSE / PRODUCT KEY (MFA VAULT)</span>
                {!revealedOsKey && canMutate && (
                  <button
                    type="button"
                    className="btn-glass"
                    style={{ padding: '0.2rem 0.5rem', fontSize: '0.72rem', color: 'var(--primary)' }}
                    onClick={onRevealOsKey}
                  >
                    <KeyRound size={12} /> Reveal OS Key (MFA)
                  </button>
                )}
              </div>
              <div
                style={{
                  fontFamily: 'var(--font-mono)',
                  fontSize: '0.8rem',
                  padding: '0.45rem 0.7rem',
                  borderRadius: '6px',
                  background: 'var(--surface-panel-muted)',
                  border: '1px solid var(--glass-border)'
                }}
              >
                {revealedOsKey
                  ? revealedOsKey
                  : extendedTelemetry?.hasOsProductKey
                    ? 'XXXXX-XXXXX-XXXXX-XXXXX-XXXXX'
                    : 'Not Captured Yet'}
              </div>
              {osKeyError && <div style={{ fontSize: '0.74rem', color: 'var(--accent-danger)', marginTop: '0.25rem' }}>{osKeyError}</div>}
            </div>
          </div>
        </div>

        <div className="glass-card">
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.65rem', marginBottom: '1.25rem' }}>
            <ShieldCheck size={20} color="var(--accent-success)" />
            <h3 style={{ fontSize: '1.1rem', fontWeight: 600 }}>Endpoint Detection &amp; Response (EDR)</h3>
          </div>

          <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem', fontSize: '0.85rem' }}>
            <div>
              <span style={{ color: 'var(--text-dim)', fontSize: '0.75rem' }}>ACTIVE EDR ENGINE</span>
              <div style={{ fontWeight: 600 }}>{device.edr_name}</div>
            </div>

            <div>
              <span style={{ color: 'var(--text-dim)', fontSize: '0.75rem' }}>SENSOR DEFINITIONS</span>
              <div style={{ fontWeight: 600, color: 'var(--accent-success)' }}>{device.edr_status}</div>
            </div>

            {(extendedTelemetry?.avProducts || []).length > 0 && (
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.4rem' }}>
                {extendedTelemetry!.avProducts.map((av, idx) => {
                  const avName = readStr(av, 'name', 'displayName') || 'AV Engine';
                  const avEnabled = readBool(av, 'enabled');
                  return (
                    <span key={idx} className="status-pill status-online" style={{ fontSize: '0.69rem' }}>
                      {avName} {avEnabled === false ? '(Disabled)' : '(Active)'}
                    </span>
                  );
                })}
              </div>
            )}

            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '1rem' }}>
              <div>
                <span style={{ color: 'var(--text-dim)', fontSize: '0.75rem' }}>HARDWARE SERIAL</span>
                <div style={{ fontFamily: 'var(--font-mono)' }}>{device.serial_number}</div>
              </div>
              <div>
                <span style={{ color: 'var(--text-dim)', fontSize: '0.75rem' }}>MAC ADDRESS</span>
                <div style={{ fontFamily: 'var(--font-mono)' }}>{device.mac_address}</div>
              </div>
            </div>

            {canMutate && (
              <div style={{ display: 'flex', gap: '0.45rem', flexWrap: 'wrap', paddingTop: '0.4rem', borderTop: '1px solid var(--glass-border)' }}>
                <button
                  type="button"
                  className="btn-glass"
                  style={{ fontSize: '0.72rem', padding: '0.25rem 0.55rem' }}
                  disabled={Boolean(runningSecAction)}
                  onClick={() => onRunSecurityAction('av_quick_scan')}
                >
                  {runningSecAction === 'av_quick_scan' ? 'Scanning...' : 'AV Quick Scan'}
                </button>
                <button
                  type="button"
                  className="btn-glass"
                  style={{ fontSize: '0.72rem', padding: '0.25rem 0.55rem' }}
                  disabled={Boolean(runningSecAction)}
                  onClick={() => onRunSecurityAction('av_update_signatures')}
                >
                  {runningSecAction === 'av_update_signatures' ? 'Updating...' : 'Update Signatures'}
                </button>
                <button
                  type="button"
                  className="btn-glass"
                  style={{ fontSize: '0.72rem', padding: '0.25rem 0.55rem' }}
                  disabled={Boolean(runningSecAction)}
                  onClick={() => onRunSecurityAction('verify_encryption')}
                >
                  {runningSecAction === 'verify_encryption' ? 'Checking...' : 'Verify Encryption'}
                </button>
                {device.os_type === 'windows' && (
                  <button
                    type="button"
                    className="btn-glass btn-primary"
                    style={{ fontSize: '0.72rem', padding: '0.25rem 0.55rem' }}
                    disabled={enforcingDefender}
                    onClick={onEnforceDefenderPolicy}
                  >
                    {enforcingDefender ? 'Applying...' : 'Enforce Defender Policy'}
                  </button>
                )}
              </div>
            )}
            {securityActionOutput && (
              <pre
                style={{
                  margin: 0,
                  padding: '0.5rem 0.7rem',
                  borderRadius: '6px',
                  background: 'var(--surface-code-bg)',
                  fontSize: '0.72rem',
                  color: 'var(--accent-success)',
                  whiteSpace: 'pre-wrap',
                  maxHeight: '110px',
                  overflowY: 'auto'
                }}
              >
                {securityActionOutput}
              </pre>
            )}
          </div>
        </div>
      </div>

      {/* Endpoint Backup Snapshots & Linked Client Runbooks (Module-Gated) */}
      {(enabledModules.backups || enabledModules.documentation) && (
        <div
          style={{
            display: 'grid',
            gridTemplateColumns: enabledModules.backups && enabledModules.documentation ? '1fr 1fr' : '1fr',
            gap: '1.5rem'
          }}
        >
          {enabledModules.backups && (
            <div className="glass-card" style={{ display: 'flex', flexDirection: 'column', gap: '0.85rem' }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem' }}>
                  <HardDrive size={18} color="var(--primary)" />
                  <h3 style={{ fontSize: '1.05rem', fontWeight: 600, margin: 0 }}>
                    Endpoint Backup Snapshots ({backupJobs.length})
                  </h3>
                </div>
                {canMutate && (
                  <button
                    type="button"
                    className="btn-glass btn-primary"
                    style={{ fontSize: '0.75rem', padding: '0.28rem 0.65rem' }}
                    disabled={runningBackup}
                    onClick={onRunBackupSnapshot}
                  >
                    <RotateCw size={12} className={runningBackup ? 'spin' : ''} />{' '}
                    {runningBackup ? 'Snapshotting...' : 'Run Backup Now'}
                  </button>
                )}
              </div>
              <div style={{ display: 'flex', flexDirection: 'column', gap: '0.45rem', maxHeight: '165px', overflowY: 'auto' }}>
                {backupJobs.length === 0 ? (
                  <div style={{ fontSize: '0.8rem', color: 'var(--text-dim)' }}>
                    No endpoint backup snapshots recorded yet. Trigger a VSS / restic / Time Machine snapshot above.
                  </div>
                ) : (
                  backupJobs.map((bj) => (
                    <div
                      key={bj.id}
                      style={{
                        padding: '0.55rem 0.75rem',
                        borderRadius: '8px',
                        background: 'var(--surface-panel-muted)',
                        border: '1px solid var(--glass-border)',
                        fontSize: '0.76rem',
                        display: 'flex',
                        justifyContent: 'space-between',
                        alignItems: 'center'
                      }}
                    >
                      <div>
                        <strong>{bj.snapshot_id || bj.id}</strong>
                        <div style={{ fontSize: '0.7rem', color: 'var(--text-dim)' }}>
                          {bj.started_at ? new Date(bj.started_at).toLocaleString() : 'Completed'}
                        </div>
                      </div>
                      <span
                        className={`status-pill ${bj.status === 'completed' ? 'status-online' : 'status-reboot'}`}
                        style={{ fontSize: '0.68rem' }}
                      >
                        {bj.status}
                      </span>
                    </div>
                  ))
                )}
              </div>

              <div style={{ borderTop: '1px solid var(--glass-border)', paddingTop: '0.75rem', display: 'flex', flexDirection: 'column', gap: '0.5rem' }}>
                <div style={{ fontSize: '0.78rem', fontWeight: 600 }}>Encrypted File Backup &amp; Snapshot Restore</div>
                {backupTargets.length === 0 ? (
                  <div style={{ fontSize: '0.74rem', color: 'var(--text-dim)' }}>
                    Configure a storage target in <strong>Backups</strong> to run encrypted file backups.
                  </div>
                ) : (
                  <div style={{ display: 'flex', gap: '0.45rem', flexWrap: 'wrap', alignItems: 'center' }}>
                    <select
                      className="glass-select"
                      style={{ flex: 1, minWidth: '140px', padding: '0.3rem 0.5rem', fontSize: '0.74rem' }}
                      value={selectedBackupTargetId}
                      onChange={(e) => onChangeBackupTargetId(e.target.value)}
                    >
                      {backupTargets.map((bt) => (
                        <option key={bt.id} value={bt.id}>
                          {bt.name || bt.id} ({formatUpper(bt.target_type, 'TARGET')})
                        </option>
                      ))}
                    </select>
                    <input
                      type="text"
                      className="glass-input"
                      style={{ flex: 1.4, minWidth: '150px', padding: '0.3rem 0.5rem', fontSize: '0.74rem' }}
                      placeholder="Paths (comma-sep, optional)"
                      value={resticIncludePaths}
                      onChange={(e) => onChangeResticIncludePaths(e.target.value)}
                    />
                    {canMutate && (
                      <button
                        type="button"
                        className="btn-glass"
                        style={{ fontSize: '0.74rem', padding: '0.3rem 0.6rem' }}
                        disabled={runningRestic}
                        onClick={onRunResticBackup}
                      >
                        {runningRestic ? 'Backing Up...' : 'Run Backup'}
                      </button>
                    )}
                  </div>
                )}
                {resticNotice && (
                  <div style={{ fontSize: '0.74rem', color: resticNotice.startsWith('✓') ? 'var(--accent-success)' : 'var(--accent-danger)' }}>
                    {resticNotice}
                  </div>
                )}
                {resticSnapshots.length > 0 && (
                  <div style={{ display: 'flex', flexDirection: 'column', gap: '0.35rem', maxHeight: '115px', overflowY: 'auto' }}>
                    {resticSnapshots.slice(0, 6).map((snap, idx) => {
                      const sid = readStr(snap, 'short_id', 'id') || `snap-${idx}`;
                      const snapTime = readStr(snap, 'time');
                      const rawPaths = snap.paths;
                      const snapPaths = Array.isArray(rawPaths) ? rawPaths.map(String).join(', ') : '';
                      return (
                        <div
                          key={sid}
                          style={{
                            display: 'flex',
                            justifyContent: 'space-between',
                            alignItems: 'center',
                            padding: '0.35rem 0.55rem',
                            borderRadius: '6px',
                            background: 'var(--surface-panel-muted)',
                            fontSize: '0.72rem'
                          }}
                        >
                          <span>
                            <code>{sid}</code> • {snapTime ? new Date(snapTime).toLocaleString() : ''} {snapPaths}
                          </span>
                          {canMutate && (
                            <div style={{ display: 'flex', gap: '0.35rem' }}>
                              <button
                                type="button"
                                className="btn-glass"
                                style={{ padding: '0.15rem 0.45rem', fontSize: '0.68rem' }}
                                disabled={loadingSnapFiles}
                                onClick={() => onBrowseSnapshotFiles(sid)}
                              >
                                Browse Files
                              </button>
                              <button
                                type="button"
                                className="btn-glass"
                                style={{ padding: '0.15rem 0.45rem', fontSize: '0.68rem' }}
                                disabled={restoringSnapshotId === sid}
                                onClick={() =>
                                  onRequestResticRestore({
                                    snapshotId: sid,
                                    defaultPath: defaultRestoreDir
                                  })
                                }
                              >
                                {restoringSnapshotId === sid ? 'Restoring...' : 'Restore'}
                              </button>
                            </div>
                          )}
                        </div>
                      );
                    })}
                    {browsingSnapshotId && (
                      <div
                        style={{
                          marginTop: '0.35rem',
                          padding: '0.5rem',
                          borderRadius: '6px',
                          background: 'var(--surface-panel-muted)',
                          border: '1px solid var(--glass-border)',
                          display: 'flex',
                          flexDirection: 'column',
                          gap: '0.35rem'
                        }}
                      >
                        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                          <span style={{ fontSize: '0.7rem', fontWeight: 600 }}>
                            Snapshot <code>{browsingSnapshotId}</code> Files
                          </span>
                          {canMutate && (
                            <button
                              type="button"
                              className="btn-glass btn-primary"
                              style={{ padding: '0.15rem 0.45rem', fontSize: '0.68rem' }}
                              disabled={selectedRestoreFiles.length === 0 || restoringSnapshotId === browsingSnapshotId}
                              onClick={() =>
                                onRequestResticRestore({
                                  snapshotId: browsingSnapshotId,
                                  includePaths: selectedRestoreFiles,
                                  defaultPath: defaultRestoreDir
                                })
                              }
                            >
                              Restore Selected ({selectedRestoreFiles.length})
                            </button>
                          )}
                        </div>
                        <div style={{ maxHeight: '110px', overflowY: 'auto', display: 'flex', flexDirection: 'column', gap: '0.2rem' }}>
                          {snapshotFiles.slice(0, 60).map((f) => (
                            <label
                              key={f.path}
                              style={{ display: 'flex', alignItems: 'center', gap: '0.35rem', fontSize: '0.68rem', cursor: 'pointer' }}
                            >
                              <input
                                type="checkbox"
                                checked={selectedRestoreFiles.includes(f.path)}
                                onChange={(e) => onToggleRestoreFile(f.path, e.target.checked)}
                              />
                              <code>{f.path}</code>
                            </label>
                          ))}
                        </div>
                      </div>
                    )}
                  </div>
                )}
              </div>
            </div>
          )}

          {enabledModules.documentation && (
            <div className="glass-card" style={{ display: 'flex', flexDirection: 'column', gap: '0.85rem' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem' }}>
                <FileText size={18} color="var(--accent-warning)" />
                <h3 style={{ fontSize: '1.05rem', fontWeight: 600, margin: 0 }}>
                  Client Documentation &amp; SOP Runbooks ({linkedDocs.length})
                </h3>
              </div>
              <div style={{ display: 'flex', flexDirection: 'column', gap: '0.45rem', maxHeight: '165px', overflowY: 'auto' }}>
                {linkedDocs.length === 0 ? (
                  <div style={{ fontSize: '0.8rem', color: 'var(--text-dim)' }}>
                    No client or global SOP runbooks published yet. Author articles in MSP Documentation.
                  </div>
                ) : (
                  linkedDocs.slice(0, 6).map((doc) => (
                    <div
                      key={doc.id}
                      style={{
                        padding: '0.55rem 0.75rem',
                        borderRadius: '8px',
                        background: 'var(--surface-panel-muted)',
                        border: '1px solid var(--glass-border)',
                        fontSize: '0.76rem'
                      }}
                    >
                      <div style={{ fontWeight: 600 }}>
                        {doc.is_pinned ? '📌 ' : ''}
                        {doc.title} <span style={{ color: 'var(--text-dim)', fontWeight: 400 }}>({doc.category})</span>
                      </div>
                      <div
                        style={{
                          fontSize: '0.71rem',
                          color: 'var(--text-muted)',
                          marginTop: '0.15rem',
                          overflow: 'hidden',
                          textOverflow: 'ellipsis',
                          whiteSpace: 'nowrap'
                        }}
                      >
                        {doc.content_markdown}
                      </div>
                    </div>
                  ))
                )}
              </div>
            </div>
          )}
        </div>
      )}

      {/* Intel AMT / vPro Hardware Out-of-Band Control Card (Module-Gated) */}
      {enabledModules.intel_amt && isIntelAmtEligible(device) && (
        <div className="glass-card" id="device-intel-amt-card" style={{ display: 'flex', flexDirection: 'column', gap: '0.9rem' }}>
          <div
            style={{
              display: 'flex',
              justifyContent: 'space-between',
              alignItems: 'center',
              flexWrap: 'wrap',
              gap: '0.6rem'
            }}
          >
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem' }}>
              <Cpu size={19} color="var(--primary)" />
              <div>
                <h3 style={{ fontSize: '1.05rem', fontWeight: 600, margin: 0 }}>
                  Intel AMT / vPro Hardware Out-of-Band Management
                </h3>
                <span style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>
                  Out-of-Band Hardware Power Control, Pre-Boot BIOS Access &amp; Hardware Credentials
                </span>
              </div>
            </div>
            <div style={{ display: 'flex', gap: '0.4rem', flexWrap: 'wrap', alignItems: 'center' }}>
              {amtVaultedPendingSync && (
                <span
                  className="status-pill status-reboot"
                  style={{ fontSize: '0.7rem' }}
                  title="MEBx credential is vaulted in Vitrine; pending out-of-band sync to Intel MEBx firmware"
                >
                  Vaulted (Pending MEBx Sync)
                </span>
              )}
              <span
                className={`status-pill ${device.intel_amt_reachable ? 'status-online' : 'status-reboot'}`}
                style={{ fontSize: '0.72rem' }}
              >
                {device.intel_amt_reachable
                  ? 'Out-of-Band Connected'
                  : device.amt_provisioned
                    ? 'Provisioned (Offline)'
                    : 'Not Provisioned'}
              </span>
            </div>
          </div>

          {canMutate && (
            <div style={{ display: 'flex', gap: '0.45rem', flexWrap: 'wrap', alignItems: 'center' }}>
              {AMT_POWER_BUTTONS.map((act) => (
                <button
                  key={act.id}
                  type="button"
                  className={`btn-glass ${act.id === 'hard_off' ? 'btn-danger' : ''}`}
                  style={{ fontSize: '0.74rem', padding: '0.28rem 0.6rem' }}
                  disabled={Boolean(amtPowerBusy)}
                  onClick={() => onAmtPower(act.id)}
                >
                  <Power size={12} /> {amtPowerBusy === act.id ? 'Dispatching...' : act.label}
                </button>
              ))}
              <button
                type="button"
                className="btn-glass btn-primary"
                style={{ fontSize: '0.74rem', padding: '0.28rem 0.6rem' }}
                onClick={() => onOpenRemote(device, false)}
              >
                <Monitor size={12} /> Hardware KVM / Serial Console
              </button>
            </div>
          )}

          <div
            style={{
              display: 'flex',
              gap: '0.65rem',
              flexWrap: 'wrap',
              alignItems: 'center',
              paddingTop: '0.5rem',
              borderTop: '1px solid var(--glass-border)'
            }}
          >
            <span style={{ fontSize: '0.76rem', color: 'var(--text-dim)' }}>
              Hardware Admin Credential:{' '}
              <code style={{ color: 'var(--primary)' }}>
                {revealedAmtMebx ? revealedAmtMebx : hasAmtMebx ? '••••••••••••••••' : 'Not Provisioned'}
              </code>
            </span>
            {canMutate && (
              <>
                <button
                  type="button"
                  className="btn-glass"
                  style={{ fontSize: '0.73rem', padding: '0.22rem 0.55rem' }}
                  disabled={amtProvisionBusy}
                  onClick={onProvisionMebx}
                >
                  <KeyRound size={12} />{' '}
                  {amtProvisionBusy ? 'Generating...' : hasAmtMebx ? 'Rotate Password' : 'Generate Password'}
                </button>
                {hasAmtMebx && !revealedAmtMebx && (
                  <button
                    type="button"
                    className="btn-glass"
                    style={{ fontSize: '0.73rem', padding: '0.22rem 0.55rem', color: 'var(--primary)' }}
                    onClick={onRevealAmtMebx}
                  >
                    <Eye size={12} /> Reveal Password
                  </button>
                )}
              </>
            )}
          </div>
        </div>
      )}

      {/* Technician Runbook Notes & Session Recordings */}
      <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '1.5rem' }}>
        {/* Technician Runbook Notes */}
        <div className="glass-card" style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.65rem' }}>
            <FileText size={20} color="var(--primary)" />
            <h3 style={{ fontSize: '1.1rem', fontWeight: 600, margin: 0 }}>
              Technician Runbook Notes ({notes.length})
            </h3>
          </div>

          {canMutate && (
            <form onSubmit={onAddNote} style={{ display: 'flex', gap: '0.5rem' }}>
              <input
                type="text"
                className="glass-input"
                style={{ fontSize: '0.8rem' }}
                placeholder="Add pinned runbook note or escalation instructions..."
                value={newNoteContent}
                onChange={(e) => onChangeNewNoteContent(e.target.value)}
              />
              <button type="submit" className="btn-glass btn-primary" style={{ fontSize: '0.8rem' }}>
                <Plus size={14} /> Add
              </button>
            </form>
          )}

          <div style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem', maxHeight: '180px', overflowY: 'auto' }}>
            {notes.map((n) => (
              <div
                key={n.id}
                style={{
                  padding: '0.65rem 0.85rem',
                  background: 'rgba(255,255,255,0.03)',
                  border: '1px solid var(--glass-border)',
                  borderRadius: '8px',
                  fontSize: '0.8rem',
                  display: 'flex',
                  justifyContent: 'space-between',
                  alignItems: 'flex-start',
                  gap: '0.5rem'
                }}
              >
                <div>
                  <div style={{ color: 'var(--text-main)', lineHeight: 1.4 }}>{n.content}</div>
                  <div style={{ fontSize: '0.7rem', color: 'var(--text-dim)', marginTop: '0.2rem' }}>
                    {n.author} • {new Date(n.created_at).toLocaleString()}
                  </div>
                </div>
                {canMutate && (
                  <button
                    type="button"
                    className="btn-glass btn-icon"
                    onClick={() => onRequestDeleteNote(n)}
                    title="Delete Note"
                  >
                    <Trash2 size={12} color="var(--accent-danger)" />
                  </button>
                )}
              </div>
            ))}
          </div>
        </div>

        {/* Session Recordings Audit Vault */}
        <div className="glass-card" style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.65rem' }}>
            <Video size={20} color="var(--secondary)" />
            <h3 style={{ fontSize: '1.1rem', fontWeight: 600, margin: 0 }}>
              Recorded Compliance Sessions ({recordings.length})
            </h3>
          </div>

          <div style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem', maxHeight: '220px', overflowY: 'auto' }}>
            {recordings.length === 0 ? (
              <div style={{ fontSize: '0.8rem', color: 'var(--text-dim)' }}>
                No compliance session recordings archived for this endpoint yet.
              </div>
            ) : (
              recordings.map((rec) => (
                <div
                  key={rec.id}
                  style={{
                    padding: '0.65rem 0.85rem',
                    background: 'var(--surface-panel-muted)',
                    border: '1px solid var(--glass-border)',
                    borderRadius: '8px',
                    fontSize: '0.78rem',
                    display: 'flex',
                    justifyContent: 'space-between',
                    alignItems: 'center',
                    gap: '0.5rem'
                  }}
                >
                  <div>
                    <div style={{ fontWeight: 600, color: 'var(--text-main)' }}>
                      {rec.is_ghost_session ? 'Ghost Desktop' : 'Remote KVM'} • {rec.technician}
                    </div>
                    <div style={{ fontSize: '0.7rem', color: 'var(--text-dim)' }}>
                      {new Date(rec.created_at).toLocaleString()} • {rec.duration_sec}s • {rec.file_size_mb} MB
                    </div>
                  </div>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '0.4rem' }}>
                    {(rec.has_video || rec.mime_type?.startsWith('video/')) && (
                      <button
                        type="button"
                        className="btn-glass"
                        style={{ padding: '0.2rem 0.5rem', fontSize: '0.7rem' }}
                        onClick={() => setPlayingRecId(playingRecId === rec.id ? null : rec.id)}
                      >
                        {playingRecId === rec.id ? 'Hide Video' : '▶ Play WebM'}
                      </button>
                    )}
                    <span className="status-pill status-online" style={{ fontSize: '0.68rem' }}>
                      {rec.has_video ? 'WebM Video' : 'Archived'}
                    </span>
                    <a
                      href={getRecordingDownloadUrl(rec.id)}
                      download
                      className="btn-glass"
                      style={{ padding: '0.2rem 0.45rem', fontSize: '0.7rem', textDecoration: 'none' }}
                      title="Download Compliance Session Recording"
                    >
                      <Download size={12} />
                    </a>
                  </div>
                </div>
              ))
            )}
            {playingRecId && (
              <div style={{ marginTop: '0.5rem', borderRadius: '8px', overflow: 'hidden', border: '1px solid var(--glass-border)', background: '#000' }}>
                <video
                  key={playingRecId}
                  controls
                  autoPlay
                  src={getRecordingDownloadUrl(playingRecId, 'inline')}
                  style={{ width: '100%', maxHeight: '260px', display: 'block' }}
                />
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
};
