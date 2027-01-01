import React, { useEffect, useRef, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  BellRing,
  Check,
  CloudUpload,
  Copy,
  Database,
  Download,
  GitBranch,
  KeyRound,
  Lock,
  RefreshCw,
  RotateCcw,
  ShieldCheck,
  Trash2,
  Upload
} from 'lucide-react';
import type { Settings, SystemBackupItem } from '../../types/index.js';
import {
  createSystemBackup,
  deleteSystemBackup,
  executeSystemUpdate,
  fetchOffsiteVaultObjects,
  getBackupDownloadUrl,
  notifyAdminsOfUpdate,
  pullOffsiteVaultObject,
  resignAgentArtifacts,
  restoreSystemBackup,
  rollbackSystemUpdate,
  setUpdaterChannel,
  syncOffsiteBackups,
  uploadSystemBackup
} from '../../services/api.js';
import { copyToClipboard } from '../../utils/clipboard.js';
import {
  extractApiError,
  formatSafeLocaleDate,
  formatServerUptime,
  getErrorMessage,
  isErrorMessage
} from './helpers.js';
import { AgentCompatibilityWarningModal } from './AgentCompatibilityWarningModal.js';
import { AgentSlotsSection } from './AgentSlotsSection.js';
import { renderSafeMarkdown } from '../../components/SafeMarkdown.js';
import { AgentUpdatesSection } from './AgentUpdatesSection.js';
import { SectionHeader } from './SectionHeader.js';
import type { SchemaMismatchModalState, UpdatesBackupsTabProps } from './types.js';

export const UpdatesBackupsTab: React.FC<UpdatesBackupsTabProps> = ({
  formData,
  dirtyFields,
  updateFormField,
  applyPersistedPatch,
  updaterStatus,
  systemHealth,
  tenants,
  backups,
  backupStorage,
  revealedBackupKey,
  setRevealedBackupKey,
  onRevealBackupKey,
  onDownloadBackupKeyKit,
  refreshResources,
  requestConfirm,
  requestMfaRetry
}) => {
  const backupFileInputRef = useRef<HTMLInputElement | null>(null);
  const copyBackupTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  const [installingUpdate, setInstallingUpdate] = useState(false);
  const [checkingUpdates, setCheckingUpdates] = useState(false);
  const [resigningAgents, setResigningAgents] = useState(false);
  const [rollingBack, setRollingBack] = useState(false);
  const [updaterNotice, setUpdaterNotice] = useState<string | null>(null);
  const [channelGuardrailError, setChannelGuardrailError] = useState<string | null>(null);
  const [serverPreflightWarningOpen, setServerPreflightWarningOpen] = useState(false);
  const [agentFleetRefreshNonce, setAgentFleetRefreshNonce] = useState(0);

  const [creatingBackup, setCreatingBackup] = useState(false);
  const [uploadingBackup, setUploadingBackup] = useState(false);
  const [syncingOffsite, setSyncingOffsite] = useState(false);
  const [browsingOffsite, setBrowsingOffsite] = useState(false);
  const [offsiteObjects, setOffsiteObjects] = useState<Array<{ key: string; sizeBytes: number; lastModified: string }> | null>(null);
  const [backupNotice, setBackupNotice] = useState<string | null>(null);
  const [copiedBackupKey, setCopiedBackupKey] = useState(false);
  const [schemaMismatchModal, setSchemaMismatchModal] = useState<SchemaMismatchModalState | null>(null);
  const [restoringBackupId, setRestoringBackupId] = useState<string | null>(null);

  useEffect(() => {
    return () => {
      if (copyBackupTimerRef.current !== null) {
        clearTimeout(copyBackupTimerRef.current);
      }
    };
  }, []);

  const handleCheckUpdatesNow = async () => {
    setCheckingUpdates(true);
    setUpdaterNotice(null);
    try {
      await refreshResources(['updaterStatus']);
    } finally {
      setCheckingUpdates(false);
    }
  };

  const handleSwitchChannel = async (targetChannel: 'stable' | 'alpha') => {
    setChannelGuardrailError(null);
    try {
      const res = (await setUpdaterChannel(targetChannel)) as {
        success?: boolean;
        mfaRequired?: boolean;
        approvalRequired?: boolean;
        message?: string;
        blockedByCommitGuard?: boolean;
        error?: string;
      };
      if (res.mfaRequired) {
        requestMfaRetry({
          title: 'Step-Up MFA: Change Update Channel',
          secretType: 'system_settings',
          onVerified: () => handleSwitchChannel(targetChannel)
        });
        return;
      }
      if (res.approvalRequired) {
        setUpdaterNotice(`⏳ ${res.message || 'Channel switch submitted for Dual-Control approval.'}`);
        return;
      }
      if (!res.success || res.blockedByCommitGuard) {
        setChannelGuardrailError(
          res.error ||
            'Cannot switch from Alpha to Stable until Stable commit is newer than current Alpha commit.'
        );
      } else {
        applyPersistedPatch({ update_channel: targetChannel });
        await refreshResources(['updaterStatus']);
      }
    } catch (err: unknown) {
      setChannelGuardrailError(getErrorMessage(err, 'Channel switch blocked by commit history guardrail.'));
    }
  };

  const executeLiveUpdate = async () => {
    setInstallingUpdate(true);
    setUpdaterNotice(null);
    const dispatchOverlay = (active: boolean, label: string, percent: number) => {
      window.dispatchEvent(
        new CustomEvent('vitrine:maintenance', {
          detail: {
            active,
            operation: 'update',
            phase: active ? 'preflight' : 'completed',
            label,
            percent,
            startedAt: new Date().toISOString(),
            updatedAt: new Date().toISOString(),
            targetVersion:
              updaterStatus?.channel === 'stable'
                ? updaterStatus.latestStable?.version || null
                : updaterStatus?.latestAlpha?.sha || null,
            actor: null,
            restarting: false,
            logs: [],
            error: null
          }
        })
      );
    };
    try {
      const res = await executeSystemUpdate();
      if (res.mfaRequired) {
        requestMfaRetry({
          title: 'Step-Up MFA: Execute Live Server Update',
          secretType: 'system_update',
          onVerified: () => {
            dispatchOverlay(true, 'Starting verified server update...', 5);
            void executeLiveUpdate();
          }
        });
        return;
      }
      if (res.dockerManaged) {
        setUpdaterNotice(
          `ℹ️ Container deployment detected: ${res.instructions || 'Pull the latest container image on the Docker host to update.'}`
        );
      } else if (res.rolledBack) {
        setUpdaterNotice(
          `⚠️ Update failed and automatically rolled back from backup (${res.preUpdateBackupId}): ${res.errorLog || res.error}`
        );
      } else if (res.approvalRequired) {
        setUpdaterNotice(`⏳ ${res.message || 'System update queued for Dual-Control approval.'}`);
      } else if (res.success) {
        setUpdaterNotice(
          `✓ Updated cleanly from v${res.fromVersion} to v${res.toVersion}. Pre-update backup: ${res.preUpdateBackupId || 'verified'}`
        );
      } else {
        setUpdaterNotice(`Update did not run: ${res.error || 'Already up to date'}`);
      }
      await refreshResources(['updaterStatus', 'systemBackups', 'systemHealth']);
    } catch (err: unknown) {
      setUpdaterNotice(`Update error: ${getErrorMessage(err)}`);
    } finally {
      setInstallingUpdate(false);
    }
  };

  const handleInstallUpdate = () => {
    if ((updaterStatus?.serverPreflight?.atRiskCount || 0) > 0) {
      setServerPreflightWarningOpen(true);
      return;
    }
    const targetVersion =
      updaterStatus?.channel === 'stable'
        ? updaterStatus.latestStable?.version || 'latest'
        : updaterStatus?.latestAlpha?.sha || 'HEAD';
    requestConfirm({
      title: 'Execute Live Server Update',
      description: `Install target update (${targetVersion}) now? Vitrine will create an automated pre-update backup (if enabled), apply updates, and restart services with health-check rollback protection.`,
      confirmLabel: 'Install Update',
      variant: 'warning',
      onConfirm: () => {
        window.dispatchEvent(
          new CustomEvent('vitrine:maintenance', {
            detail: {
              active: true,
              operation: 'update',
              phase: 'preflight',
              label: 'Starting live server update...',
              percent: 5,
              startedAt: new Date().toISOString(),
              updatedAt: new Date().toISOString(),
              targetVersion,
              actor: null,
              restarting: false,
              logs: [],
              error: null
            }
          })
        );
        void executeLiveUpdate();
      }
    });
  };

  const handleNotifyAdminsOfUpdate = async () => {
    setUpdaterNotice(null);
    try {
      const res = await notifyAdminsOfUpdate();
      if (res.success) {
        setUpdaterNotice(
          `✓ Dispatched update alert for ${res.targetLabel} (WebUI: ${res.notifCreated ? 'Sent' : 'Skipped'}, Email: ${res.emailDispatched ? 'Sent' : 'Skipped'}, PSA Ticket: ${res.ticketCreated || 'None'}).`
        );
      } else {
        setUpdaterNotice('Failed to dispatch update alert.');
      }
    } catch (err: unknown) {
      setUpdaterNotice(`Failed to dispatch update alert: ${getErrorMessage(err)}`);
    }
  };

  const handleResignAgents = async () => {
    setResigningAgents(true);
    setUpdaterNotice(null);
    try {
      const res = await resignAgentArtifacts();
      if (res.success) {
        const count = res.availablePlatforms ? Object.keys(res.availablePlatforms).length : 0;
        const warnText = res.warnings && res.warnings.length > 0 ? ` (${res.warnings.join('; ')})` : '';
        setUpdaterNotice(
          `✓ Rebuilt & re-signed agent artifacts (${res.resignedTemplates ?? 0} Windows template(s) signed, ${count} OTA platform artifacts ready).${warnText}`
        );
      } else {
        setUpdaterNotice(`Agent rebuild/re-sign failed: ${res.error || 'Unknown error'}`);
      }
    } catch (err: unknown) {
      setUpdaterNotice(`Agent rebuild/re-sign error: ${getErrorMessage(err)}`);
    } finally {
      setResigningAgents(false);
    }
  };

  const executeManualRollback = async () => {
    setRollingBack(true);
    setUpdaterNotice(null);
    try {
      const res = (await rollbackSystemUpdate()) as {
        success?: boolean;
        mfaRequired?: boolean;
        approvalRequired?: boolean;
        message?: string;
        rolledBackToCommit?: string;
        backupRestored?: boolean;
        backupId?: string;
        error?: string;
      };
      if (res.mfaRequired) {
        requestMfaRetry({
          title: 'Step-Up MFA: Roll Back Server Update',
          secretType: 'system_rollback',
          onVerified: () => {
            window.dispatchEvent(
              new CustomEvent('vitrine:maintenance', {
                detail: {
                  active: true,
                  operation: 'rollback',
                  phase: 'preflight',
                  label: 'Starting verified server rollback...',
                  percent: 8,
                  startedAt: new Date().toISOString(),
                  updatedAt: new Date().toISOString(),
                  targetVersion: updaterStatus?.lastCompletedUpdate?.from_version || null,
                  actor: null,
                  restarting: false,
                  logs: [],
                  error: null
                }
              })
            );
            void executeManualRollback();
          }
        });
        return;
      }
      if (res.approvalRequired) {
        setUpdaterNotice(`⏳ ${res.message || 'Server rollback submitted for Dual-Control approval.'}`);
        return;
      }
      if (res.success) {
        setUpdaterNotice(
          `✓ Rolled back code to ${res.rolledBackToCommit || 'previous commit'}${res.backupRestored ? ` and restored backup ${res.backupId}` : ''}.`
        );
        await refreshResources(['updaterStatus', 'systemBackups', 'systemHealth']);
      } else {
        setUpdaterNotice(`Rollback failed: ${res.error || 'Unable to execute rollback'}`);
      }
    } catch (err: unknown) {
      setUpdaterNotice(`Rollback error: ${getErrorMessage(err)}`);
    } finally {
      setRollingBack(false);
    }
  };

  const handleRollbackLastUpdate = () => {
    const prev = updaterStatus?.lastCompletedUpdate;
    requestConfirm({
      title: 'Roll Back Last Server Update',
      description: `Roll back from v${updaterStatus?.installedVersion || '3.8.1'} (${updaterStatus?.installedCommit || 'HEAD'}) to ${prev?.from_version ? `v${prev.from_version} ` : ''}(${prev?.from_commit || 'previous commit'})${prev?.backup_id ? ` and restore backup ${prev.backup_id}` : ''}?`,
      confirmLabel: 'Execute Rollback',
      variant: 'danger',
      onConfirm: () => {
        window.dispatchEvent(
          new CustomEvent('vitrine:maintenance', {
            detail: {
              active: true,
              operation: 'rollback',
              phase: 'preflight',
              label: 'Starting server rollback...',
              percent: 8,
              startedAt: new Date().toISOString(),
              updatedAt: new Date().toISOString(),
              targetVersion: prev?.from_version || prev?.from_commit || null,
              actor: null,
              restarting: false,
              logs: [],
              error: null
            }
          })
        );
        void executeManualRollback();
      }
    });
  };

  const handleCreateBackup = async () => {
    setCreatingBackup(true);
    setBackupNotice(null);
    try {
      const res = await createSystemBackup({
        triggerType: 'manual',
        notes: 'On-Demand Full System Backup (Database, Credential Vault, Branding, and Settings)'
      });
      if (res.success) {
        setBackupNotice('✓ Encrypted backup archive created and verified.');
        await refreshResources(['systemBackups']);
      } else {
        setBackupNotice(`Failed to create backup: ${res.error || 'Unknown error'}`);
      }
    } catch (err: unknown) {
      setBackupNotice(`Failed to create backup: ${getErrorMessage(err)}`);
    } finally {
      setCreatingBackup(false);
    }
  };

  const handleBackupFileSelect = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setUploadingBackup(true);
    setBackupNotice(null);
    try {
      const base64Data = await new Promise<string>((resolve, reject) => {
        const reader = new FileReader();
        reader.onload = () => {
          const str = String(reader.result || '');
          const commaIdx = str.indexOf(',');
          resolve(commaIdx >= 0 ? str.slice(commaIdx + 1) : str);
        };
        reader.onerror = () => reject(new Error('Failed to read backup archive file'));
        reader.readAsDataURL(file);
      });
      const res = await uploadSystemBackup({
        filename: file.name,
        base64Data,
        passphrase:
          formData.backup_encryption_passphrase && !formData.backup_encryption_passphrase.includes('••••')
            ? formData.backup_encryption_passphrase
            : undefined,
        notes: `Uploaded via Settings (${file.name})`
      });
      if (res.success) {
        setBackupNotice(`✓ Uploaded backup "${res.filename || file.name}" verified and ready.`);
        await refreshResources(['systemBackups']);
      } else {
        setBackupNotice(`Upload rejected: ${res.error || 'Invalid or corrupted backup archive'}`);
      }
    } catch (err: unknown) {
      setBackupNotice(`Upload rejected: ${getErrorMessage(err)}`);
    } finally {
      setUploadingBackup(false);
      if (backupFileInputRef.current) backupFileInputRef.current.value = '';
    }
  };

  const executeRestore = async (
    backupId: string,
    resolutionOption?: 'auto_migrate' | 'upgrade_software_to_match' | 'compatibility_safe_import' | 'cancel'
  ) => {
    if (resolutionOption === 'cancel') {
      setSchemaMismatchModal(null);
      return;
    }
    setRestoringBackupId(backupId);
    try {
      const customPassphrase =
        formData.backup_encryption_passphrase &&
        formData.backup_encryption_passphrase.trim() !== '' &&
        formData.backup_encryption_passphrase !== '••••••••••••' &&
        !formData.backup_encryption_passphrase.includes('••••')
          ? formData.backup_encryption_passphrase
          : undefined;
      const res = (await restoreSystemBackup(backupId, resolutionOption, customPassphrase)) as {
        success?: boolean;
        mfaRequired?: boolean;
        approvalRequired?: boolean;
        requiresResolution?: boolean;
        compatibility?: { backupSchemaVersion: number; targetSoftwareSchemaVersion: number; message: string };
        message?: string;
        error?: string;
      };
      if (res.mfaRequired) {
        requestMfaRetry({
          title: 'Step-Up MFA: Full System Backup Restoration',
          secretType: 'system_backup_restore',
          onVerified: () => executeRestore(backupId, resolutionOption)
        });
        return;
      }
      if (res.approvalRequired) {
        setBackupNotice(`⏳ ${res.message || 'Backup restore submitted for Dual-Control approval.'}`);
        return;
      }
      if (res.requiresResolution && res.compatibility) {
        const b = backups.find((item) => item.id === backupId);
        if (b) {
          setSchemaMismatchModal({
            backup: b,
            backupSchemaVersion: res.compatibility.backupSchemaVersion,
            appSchemaVersion: res.compatibility.targetSoftwareSchemaVersion,
            warningMessage: res.compatibility.message
          });
        }
        return;
      }
      if (res.success) {
        setBackupNotice(`✓ ${res.message}`);
        setSchemaMismatchModal(null);
        await refreshResources(['systemBackups']);
      } else {
        setBackupNotice(`Restore blocked: ${res.error || res.message}`);
      }
    } catch (err: unknown) {
      setBackupNotice(`Restore error: ${getErrorMessage(err)}`);
    } finally {
      setRestoringBackupId(null);
    }
  };

  const promptTypedRestore = (
    backup: SystemBackupItem,
    resolutionOption?: 'auto_migrate' | 'upgrade_software_to_match' | 'compatibility_safe_import'
  ) => {
    setSchemaMismatchModal(null);
    requestConfirm({
      title: `Restore System Backup "${backup.filename}"`,
      description: `Restoring backup "${backup.filename}" (v${backup.app_version}, schema v${backup.db_schema_version}) will replace the active database, credential vault, and configuration. A pre-restore safety snapshot will be taken first.`,
      confirmLabel: 'Restore System Backup',
      variant: 'danger',
      requireTypedText: 'RESTORE',
      typedPrompt: 'Type RESTORE to confirm full system database restoration',
      onConfirm: () => executeRestore(backup.id, resolutionOption)
    });
  };

  const handleInitiateRestore = (backup: SystemBackupItem) => {
    if (backup.db_schema_version > backupStorage.currentAppSchemaVersion) {
      setSchemaMismatchModal({
        backup,
        backupSchemaVersion: backup.db_schema_version,
        appSchemaVersion: backupStorage.currentAppSchemaVersion,
        warningMessage:
          backup.compatibility?.message ||
          `This backup archive was created by a newer version of Vitrine${backup.app_version ? ` (v${backup.app_version})` : ''}. Choose how you want to proceed before restoring.`
      });
      return;
    }
    promptTypedRestore(
      backup,
      backup.db_schema_version < backupStorage.currentAppSchemaVersion ? 'auto_migrate' : undefined
    );
  };

  const handleSyncOffsiteVault = async () => {
    setSyncingOffsite(true);
    setBackupNotice(null);
    try {
      const res = await syncOffsiteBackups();
      setBackupNotice(res.success ? `✓ ${res.message}` : `Offsite replication failed: ${res.error || res.message}`);
      await refreshResources(['systemBackups']);
    } catch (err: unknown) {
      setBackupNotice(`Offsite replication failed: ${getErrorMessage(err)}`);
    } finally {
      setSyncingOffsite(false);
    }
  };

  const handleBrowseOffsiteVault = async () => {
    setBrowsingOffsite(true);
    setBackupNotice(null);
    try {
      const res = await fetchOffsiteVaultObjects();
      if (res.success) {
        setOffsiteObjects(res.objects || []);
      } else {
        setBackupNotice(`Offsite browse failed: ${res.error || 'Verify S3/SMB vault settings'}`);
      }
    } catch (err: unknown) {
      setBackupNotice(`Offsite browse failed: ${getErrorMessage(err)}`);
    } finally {
      setBrowsingOffsite(false);
    }
  };

  const handlePullOffsiteObject = async (key: string) => {
    setBackupNotice(null);
    try {
      const res = await pullOffsiteVaultObject(
        key,
        formData.backup_encryption_passphrase && !formData.backup_encryption_passphrase.includes('••••')
          ? formData.backup_encryption_passphrase
          : undefined
      );
      if (res.success) {
        setBackupNotice(`✓ Pulled "${key}" from Offsite Vault and registered in local restore table.`);
        await refreshResources(['systemBackups']);
      } else {
        setBackupNotice(`Failed to pull offsite archive: ${res.error || 'Unknown error'}`);
      }
    } catch (err: unknown) {
      setBackupNotice(`Failed to pull offsite archive: ${getErrorMessage(err)}`);
    }
  };

  return (
    <>
      <SectionHeader
        title="8. System Updates & Disaster Recovery Backups"
        subtitle="Choose update release channels, configure automated encrypted backups, and restore or export recovery snapshots."
        accentColor="var(--accent-success)"
      />

      {/* Self-Update Engine */}
      <div className="glass-card" id="self-updater-card">
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '1rem', flexWrap: 'wrap', gap: '0.75rem' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.65rem' }}>
            <GitBranch size={20} color="var(--primary)" />
            <div>
              <h3 style={{ fontSize: '1.1rem', fontWeight: 600, margin: 0 }}>
                Control Plane (Server &amp; Web UI) Self-Update Engine &amp; Watchdog Auto-Rollback
              </h3>
              <p style={{ fontSize: '0.78rem', color: 'var(--text-muted)', margin: '0.2rem 0 0 0' }}>
                Installed Version:{' '}
                <strong>
                  {(() => {
                    const rawBase = String(updaterStatus?.installedVersion || formData.installed_version || '3.8.1').replace(/^v/i, '');
                    const instCommit = String(updaterStatus?.installedCommit || formData.installed_commit || '').trim();
                    const activeCh = updaterStatus?.channel || formData.update_channel;
                    if (activeCh === 'alpha' && /^[0-9a-f]{7,40}$/i.test(instCommit)) {
                      const m = rawBase.match(/^(\d+)\.(\d+)\.(\d+)/);
                      const nextVer = m ? `${m[1]}.${m[2]}.${Number(m[3]) + 1}` : rawBase;
                      return `v${nextVer}-alpha.${instCommit.slice(0, 7)}`;
                    }
                    return `v${rawBase}`;
                  })()}
                </strong>{' '}
                • Revision:{' '}
                <code>{updaterStatus?.installedCommit || formData.installed_commit || 'release'}</code> • Data Format:{' '}
                <code>v{backupStorage.currentAppSchemaVersion}</code> • Mode:{' '}
                <strong>
                  {updaterStatus
                    ? updaterStatus.deploymentMode === 'docker'
                      ? 'Docker Container'
                      : 'Bare-Metal Systemd'
                    : 'Loading...'}
                </strong>
              </p>
            </div>
          </div>

          <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap' }}>
            <button
              type="button"
              className="btn-glass"
              style={{ fontSize: '0.78rem' }}
              disabled={checkingUpdates}
              onClick={() => void handleCheckUpdatesNow()}
            >
              <RefreshCw size={13} className={checkingUpdates ? 'spin' : ''} />
              <span>{checkingUpdates ? 'Checking...' : 'Check for Updates'}</span>
            </button>
            <button
              type="button"
              className={`btn-glass ${(updaterStatus?.channel || formData.update_channel) === 'stable' ? 'btn-primary' : ''}`}
              style={{ fontSize: '0.78rem' }}
              onClick={() => handleSwitchChannel('stable')}
            >
              Stable Channel (GitHub Releases)
            </button>
            <button
              type="button"
              className={`btn-glass ${(updaterStatus?.channel || formData.update_channel) === 'alpha' ? 'btn-primary' : ''}`}
              style={{ fontSize: '0.78rem' }}
              onClick={() => handleSwitchChannel('alpha')}
            >
              Alpha Channel (Latest Commits)
            </button>
          </div>
        </div>

        {channelGuardrailError && (
          <div style={{ marginBottom: '1rem', padding: '0.75rem 1rem', borderRadius: '8px', background: 'rgba(245, 158, 11, 0.14)', border: '1px solid rgba(245, 158, 11, 0.45)', fontSize: '0.8rem', color: 'var(--text-main)' }}>
            <strong>⚠️ Alpha-to-Stable Guardrail Active:</strong> {channelGuardrailError}
          </div>
        )}

        {updaterStatus && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: '0.9rem' }}>
            {updaterStatus.deploymentMode === 'docker' && (
              <div style={{ padding: '0.75rem 1rem', borderRadius: '8px', background: 'rgba(56, 189, 248, 0.1)', border: '1px solid rgba(56, 189, 248, 0.35)', fontSize: '0.78rem', color: 'var(--text-main)' }}>
                <strong>🐳 Docker Container Mode:</strong> Persistent data in <code>/app/data</code> automatically upgrades its SQLite schema on container boot.{' '}
                {updaterStatus.dockerImageRef ? (
                  <>
                    Pull <code>{updaterStatus.dockerImageRef}</code> on the host to upgrade the control plane container.
                  </>
                ) : (
                  <>
                    The Alpha channel tracks <code>main</code> commits and has no pre-built <code>:alpha</code> Docker image tag — run{' '}
                    <code>{updaterStatus.dockerPullInstructions || 'docker compose build && docker compose up -d'}</code> from source on the host, or switch to Stable to pull a release image.
                  </>
                )}{' '}
                <strong>Endpoint agent binaries</strong> (Windows, Linux, macOS) live in persistent storage (<code>/app/data/agent-slots/</code>), so you can update, upload, or roll back agents directly in the{' '}
                <em>Agent Binary Slots</em> section below without rebuilding the container.
              </div>
            )}

            {updaterStatus.channel === 'stable' ? (
              <div style={{ padding: '0.9rem 1.1rem', borderRadius: '8px', background: 'var(--glass-bg)', border: '1px solid var(--glass-border)' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '0.45rem', flexWrap: 'wrap', gap: '0.5rem' }}>
                  <strong style={{ fontSize: '0.88rem', color: 'var(--primary)' }}>
                    Latest Stable Release: {updaterStatus.latestStable?.title || 'Unknown'} (Tag <code>{updaterStatus.latestStable?.tag || '—'}</code> • Commit{' '}
                    <code>{updaterStatus.latestStable?.commitSha || '—'}</code>)
                  </strong>
                  <span className="status-pill status-online" style={{ fontSize: '0.7rem' }}>
                    {updaterStatus.updateAvailable ? 'Update Available' : 'Up to Date'}
                  </span>
                </div>
                <div
                  style={{
                    margin: 0,
                    maxHeight: '260px',
                    overflowY: 'auto',
                    padding: '0.65rem 0.85rem',
                    borderRadius: '6px',
                    background: 'rgba(148, 163, 184, 0.06)',
                    border: '1px solid var(--glass-border)'
                  }}
                >
                  {renderSafeMarkdown(
                    updaterStatus.latestStable?.releaseNotes || 'No release notes available.',
                    { compact: true }
                  )}
                </div>
              </div>
            ) : (
              <div style={{ padding: '0.9rem 1.1rem', borderRadius: '8px', background: 'var(--glass-bg)', border: '1px solid var(--glass-border)' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '0.5rem', flexWrap: 'wrap', gap: '0.5rem' }}>
                  <strong style={{ fontSize: '0.86rem', color: 'var(--secondary)' }}>
                    {(() => {
                      const base = String(updaterStatus.installedVersion || '0.0.0').replace(/^v/i, '');
                      const m = base.match(/^(\d+)\.(\d+)\.(\d+)/);
                      const nextVer = m ? `${m[1]}.${m[2]}.${Number(m[3]) + 1}` : base;
                      const latestSha = (updaterStatus.latestAlpha?.sha || 'HEAD').slice(0, 7);
                      const instSha = (updaterStatus.installedCommit || 'HEAD').slice(0, 7);
                      return (
                        <>
                          Alpha Channel — <code>main</code> target <code>v{nextVer}-alpha.{latestSha}</code> (Installed:{' '}
                          <code>v{nextVer}-alpha.{instSha}</code>)
                        </>
                      );
                    })()}
                  </strong>
                  <span
                    className="status-pill"
                    style={{
                      fontSize: '0.7rem',
                      background: !updaterStatus.updateAvailable ? 'rgba(16, 185, 129, 0.16)' : 'rgba(192, 132, 252, 0.16)',
                      color: !updaterStatus.updateAvailable ? 'var(--accent-success)' : 'var(--secondary)',
                      border: `1px solid ${!updaterStatus.updateAvailable ? 'rgba(16, 185, 129, 0.38)' : 'rgba(192, 132, 252, 0.38)'}`
                    }}
                  >
                    {updaterStatus.stableMatchesAlpha && !updaterStatus.updateAvailable
                      ? 'Matches Latest Stable Commit — Up to Date'
                      : updaterStatus.updateAvailable
                        ? 'Alpha Commits Available'
                        : 'Up to Date'}
                  </span>
                </div>
                <div style={{ display: 'flex', flexDirection: 'column', gap: '0.4rem' }}>
                  {(updaterStatus.pendingAlphaCommits || []).length === 0 ? (
                    <div style={{ fontSize: '0.76rem', color: 'var(--text-dim)' }}>
                      {updaterStatus.stableMatchesAlpha
                        ? 'Installed stable release commit matches the latest commit on main.'
                        : 'No newer commits pending on main branch.'}
                    </div>
                  ) : (
                    (updaterStatus.pendingAlphaCommits || []).map((c) => (
                      <div key={c.sha} style={{ fontSize: '0.76rem', display: 'flex', justifyContent: 'space-between', gap: '0.75rem', padding: '0.35rem 0.5rem', background: 'rgba(148, 163, 184, 0.06)', borderRadius: '6px' }}>
                        <span>
                          <code style={{ color: 'var(--primary)', marginRight: '0.5rem' }}>{c.sha}</code>
                          {c.message}
                        </span>
                        <span style={{ color: 'var(--text-dim)', whiteSpace: 'nowrap' }}>{c.author}</span>
                      </div>
                    ))
                  )}
                </div>
              </div>
            )}

            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: '0.65rem' }}>
              <label style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', fontSize: '0.8rem', cursor: 'pointer' }}>
                <input
                  type="checkbox"
                  checked={(formData.update_auto_backup ?? 1) !== 0}
                  onChange={(e) => updateFormField('update_auto_backup', e.target.checked ? 1 : 0)}
                />
                <span>Auto Pre-Update Full Backup (Unified Backup Engine)</span>
              </label>
              <label style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', fontSize: '0.8rem', cursor: 'pointer' }}>
                <input
                  type="checkbox"
                  checked={(formData.update_auto_rollback ?? 1) !== 0}
                  onChange={(e) => updateFormField('update_auto_rollback', e.target.checked ? 1 : 0)}
                />
                <span>Auto-Rollback Watchdog on Health Check Failure</span>
              </label>
              <label style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', fontSize: '0.8rem', cursor: 'pointer' }}>
                <input
                  type="checkbox"
                  checked={(formData.update_auto_push_agents ?? 1) !== 0}
                  onChange={(e) => updateFormField('update_auto_push_agents', e.target.checked ? 1 : 0)}
                />
                <span>Auto-Push Endpoint Agent Updates After Server Upgrade</span>
              </label>
              <label style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', fontSize: '0.8rem', cursor: 'pointer' }}>
                <input
                  type="checkbox"
                  checked={(formData.update_notify_webui ?? 1) !== 0}
                  onChange={(e) => updateFormField('update_notify_webui', e.target.checked ? 1 : 0)}
                />
                <span>Notify Admins in Web UI &amp; at Login</span>
              </label>
              <label style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', fontSize: '0.8rem', cursor: 'pointer' }}>
                <input
                  type="checkbox"
                  checked={Boolean(formData.update_notify_email)}
                  onChange={(e) => updateFormField('update_notify_email', e.target.checked ? 1 : 0)}
                />
                <span>Send Email Alert on New Update</span>
              </label>
              <label style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', cursor: 'pointer', fontSize: '0.8rem' }}>
                <input
                  type="checkbox"
                  checked={Boolean(formData.update_create_psa_ticket)}
                  onChange={(e) => updateFormField('update_create_psa_ticket', e.target.checked ? 1 : 0)}
                />
                <span>Auto-Create PSA Change Ticket on Update</span>
              </label>
            </div>

            <div style={{ display: 'flex', gap: '0.65rem', flexWrap: 'wrap', alignItems: 'center' }}>
              <button
                type="button"
                className="btn-glass btn-primary"
                disabled={installingUpdate || !updaterStatus.updateAvailable || updaterStatus.deploymentMode === 'docker'}
                onClick={handleInstallUpdate}
              >
                <RefreshCw size={14} className={installingUpdate ? 'spin' : ''} />
                <span>
                  {installingUpdate
                    ? 'Running Pre-Update Backup & Installing...'
                    : updaterStatus.deploymentMode === 'docker'
                      ? 'Managed via Docker Image Pull'
                      : !updaterStatus.updateAvailable
                        ? `Up to Date (v${updaterStatus.installedVersion})`
                        : `Install Target Update (${
                            updaterStatus.channel === 'stable'
                              ? updaterStatus.latestStable?.version || 'latest'
                              : (() => {
                                  const base = String(updaterStatus.installedVersion || '0.0.0').replace(/^v/i, '');
                                  const m = base.match(/^(\d+)\.(\d+)\.(\d+)/);
                                  const nextVer = m ? `${m[1]}.${m[2]}.${Number(m[3]) + 1}` : base;
                                  return `v${nextVer}-alpha.${(updaterStatus.latestAlpha?.sha || 'HEAD').slice(0, 7)}`;
                                })()
                          })`}
                </span>
              </button>
              <button
                type="button"
                className="btn-glass"
                style={{ fontSize: '0.78rem' }}
                disabled={resigningAgents}
                onClick={handleResignAgents}
              >
                <ShieldCheck size={14} /> {resigningAgents ? 'Rebuilding & Re-Signing...' : 'Rebuild & Re-Sign Agent Binaries'}
              </button>
              {updaterStatus.canRollback && updaterStatus.deploymentMode === 'bare_metal' && (
                <button
                  type="button"
                  className="btn-glass"
                  style={{ fontSize: '0.78rem', borderColor: 'rgba(245, 158, 11, 0.45)', color: 'var(--accent-warning)' }}
                  disabled={rollingBack}
                  onClick={handleRollbackLastUpdate}
                >
                  <RotateCcw size={14} /> {rollingBack ? 'Rolling Back...' : 'Roll Back Last Update'}
                </button>
              )}
              <button
                type="button"
                className="btn-glass"
                style={{ fontSize: '0.78rem' }}
                onClick={handleNotifyAdminsOfUpdate}
              >
                <BellRing size={14} /> Notify Admins &amp; Dispatch Change Alert
              </button>
              {systemHealth && (
                <span style={{ fontSize: '0.74rem', color: 'var(--text-muted)', display: 'inline-flex', alignItems: 'center', gap: '0.35rem' }}>
                  <Activity size={13} color="var(--accent-success)" />
                  Server Status: {systemHealth.status === 'ok' || systemHealth.status === 'healthy' ? 'Healthy' : systemHealth.status} • Uptime{' '}
                  {formatServerUptime(systemHealth.uptime)}
                </span>
              )}
            </div>

            {updaterStatus.upstreamError && (() => {
              const err = updaterStatus.upstreamError;
              const resetTime =
                err.resetAt && !Number.isNaN(Date.parse(err.resetAt))
                  ? new Date(err.resetAt).toLocaleTimeString()
                  : null;
              const isRateLimit = err.kind === 'rate_limit';
              return (
                <div
                  style={{
                    padding: '0.65rem 0.9rem',
                    borderRadius: '8px',
                    background: 'rgba(245, 158, 11, 0.12)',
                    border: '1px solid rgba(245, 158, 11, 0.35)',
                    fontSize: '0.77rem',
                    color: 'var(--accent-warning)',
                    display: 'flex',
                    alignItems: 'flex-start',
                    gap: '0.45rem',
                    lineHeight: 1.4
                  }}
                >
                  <AlertTriangle size={14} style={{ flexShrink: 0, marginTop: '2px' }} />
                  <div>
                    <strong>{isRateLimit ? 'GitHub API rate limit reached' : 'Unable to refresh GitHub release catalog'}</strong>
                    <div style={{ marginTop: '0.12rem', opacity: 0.92 }}>
                      {isRateLimit ? (
                        <>
                          {resetTime ? `Resets around ${resetTime}. ` : 'Please wait for the rate-limit window to reset. '}
                          {!err.authenticated && (
                            <>
                              Set <code>VITRINE_GITHUB_TOKEN</code> on the server to increase the limit from 60 to 5,000 req/hr.
                            </>
                          )}
                        </>
                      ) : (
                        err.message
                      )}
                    </div>
                  </div>
                </div>
              );
            })()}

            {updaterNotice && (
              <div
                style={{
                  padding: '0.75rem 1rem',
                  borderRadius: '8px',
                  background: isErrorMessage(updaterNotice) ? 'rgba(239, 68, 68, 0.14)' : 'rgba(16, 185, 129, 0.12)',
                  border: `1px solid ${isErrorMessage(updaterNotice) ? 'rgba(239, 68, 68, 0.35)' : 'rgba(16, 185, 129, 0.35)'}`,
                  fontSize: '0.8rem',
                  color: isErrorMessage(updaterNotice) ? 'var(--accent-danger)' : 'var(--accent-success)'
                }}
              >
                {updaterNotice}
              </div>
            )}
          </div>
        )}
      </div>

      <AgentCompatibilityWarningModal
        open={serverPreflightWarningOpen}
        title="Control Plane Update — Agent Compatibility Warning"
        actionSummary={`Updating the Vitrine Control Plane (${
          updaterStatus?.channel === 'stable'
            ? updaterStatus?.latestStable?.version || 'latest stable'
            : updaterStatus?.latestAlpha?.sha || 'HEAD'
        }) may leave endpoints below the minimum supported agent version unable to auto-update or maintain compatibility.`}
        confirmLabel="Install Server Update Anyway"
        preflight={updaterStatus?.serverPreflight ?? null}
        onCancel={() => setServerPreflightWarningOpen(false)}
        onConfirm={() => {
          setServerPreflightWarningOpen(false);
          const targetVersion =
            updaterStatus?.channel === 'stable'
              ? updaterStatus?.latestStable?.version || 'latest'
              : updaterStatus?.latestAlpha?.sha || 'HEAD';
          requestConfirm({
            title: 'Execute Live Server Update',
            description: `Install target update (${targetVersion}) now? Vitrine will create an automated pre-update backup (if enabled), apply updates, and restart services with health-check rollback protection.`,
            confirmLabel: 'Install Update',
            variant: 'warning',
            onConfirm: () => executeLiveUpdate()
          });
        }}
      />

      {/* Per-OS Endpoint Agent Binary Slots */}
      <AgentSlotsSection
        requestConfirm={requestConfirm}
        requestMfaRetry={requestMfaRetry}
        onSlotsChanged={() => {
          setAgentFleetRefreshNonce((n) => n + 1);
          void refreshResources(['updaterStatus']);
        }}
      />

      {/* Endpoint Agent & Tray Rollout Orchestration */}
      <AgentUpdatesSection
        tenants={tenants}
        serverCompatibility={updaterStatus?.serverCompatibility}
        requestConfirm={requestConfirm}
        refreshNonce={agentFleetRefreshNonce}
      />

      {/* Unified Self-Backup, Local Storage Quota & Schema-Aware Restoration Card */}
      <div className="glass-card" id="unified-backups-card">
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '1rem', flexWrap: 'wrap', gap: '0.75rem' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.65rem' }}>
            <Database size={20} color="var(--accent-success)" />
            <div>
              <h3 style={{ fontSize: '1.1rem', fontWeight: 600, margin: 0 }}>
                Unified Self-Backup, Storage Management &amp; Schema-Aware Restoration
              </h3>
              <p style={{ fontSize: '0.78rem', color: 'var(--text-muted)', margin: '0.2rem 0 0 0' }}>
                Full encrypted disaster-recovery backup archives bundling system database, vault encryption key, branding assets &amp; manifest • Used:{' '}
                <strong>{(backupStorage.usedBytes / (1024 * 1024)).toFixed(2)} MB</strong> / {backupStorage.quotaMb} MB
              </p>
            </div>
          </div>

          <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap' }}>
            <button
              type="button"
              className="btn-glass btn-primary"
              disabled={creatingBackup}
              onClick={handleCreateBackup}
            >
              <Database size={14} />
              <span>{creatingBackup ? 'Bundling Encrypted Archive...' : 'Create On-Demand Backup Now'}</span>
            </button>
            <input
              ref={backupFileInputRef}
              type="file"
              accept=".gz,.vrmm-backup.gz,application/gzip"
              style={{ display: 'none' }}
              onChange={handleBackupFileSelect}
            />
            <button
              type="button"
              className="btn-glass"
              style={{ fontSize: '0.78rem' }}
              disabled={uploadingBackup}
              onClick={() => backupFileInputRef.current?.click()}
            >
              <Upload size={14} /> {uploadingBackup ? 'Verifying Archive...' : 'Upload Backup Archive'}
            </button>
          </div>
        </div>

        <div style={{ display: 'flex', gap: '1.25rem', alignItems: 'center', marginBottom: '0.85rem', flexWrap: 'wrap' }}>
          <label style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', fontSize: '0.84rem', fontWeight: 600, cursor: 'pointer', color: 'var(--text-main)' }}>
            <input
              type="checkbox"
              checked={(formData.backup_schedule_enabled ?? 1) !== 0}
              onChange={(e) => updateFormField('backup_schedule_enabled', e.target.checked ? 1 : 0)}
            />
            <span>Enable Automated Disaster Recovery Schedule</span>
          </label>
        </div>

        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))', gap: '1rem', marginBottom: '1rem' }}>
          <div className="form-group">
            <label className="form-label">Automated Backup Frequency</label>
            <select
              className="glass-select"
              value={formData.backup_schedule_frequency ?? 'daily'}
              onChange={(e) =>
                updateFormField('backup_schedule_frequency', e.target.value as Settings['backup_schedule_frequency'])
              }
            >
              <option value="hourly">Hourly Snapshots</option>
              <option value="daily">Daily Snapshot (Recommended)</option>
              <option value="weekly">Weekly Snapshot</option>
            </select>
          </div>
          <div className="form-group">
            <label className="form-label">Scheduled Run Time (UTC)</label>
            <input
              type="time"
              className="glass-input"
              value={formData.backup_schedule_time ?? '02:30'}
              onChange={(e) => updateFormField('backup_schedule_time', e.target.value)}
            />
          </div>
          <div className="form-group">
            <label className="form-label">Retention Count (Auto-Prune)</label>
            <input
              type="number"
              min={1}
              className="glass-input"
              placeholder="14"
              value={
                formData.backup_retention_count !== undefined
                  ? formData.backup_retention_count
                  : dirtyFields.has('backup_retention_count')
                    ? ''
                    : 14
              }
              onChange={(e) => {
                const raw = e.target.value.trim();
                updateFormField(
                  'backup_retention_count',
                  raw === '' ? undefined : Number.isFinite(Number(raw)) ? parseInt(raw, 10) : undefined
                );
              }}
            />
          </div>
          <div className="form-group">
            <label className="form-label">Local Storage Quota (MB)</label>
            <input
              type="number"
              min={128}
              className="glass-input"
              placeholder="5120"
              value={
                formData.backup_max_storage_mb !== undefined
                  ? formData.backup_max_storage_mb
                  : dirtyFields.has('backup_max_storage_mb')
                    ? ''
                    : 5120
              }
              onChange={(e) => {
                const raw = e.target.value.trim();
                updateFormField(
                  'backup_max_storage_mb',
                  raw === '' ? undefined : Number.isFinite(Number(raw)) ? parseInt(raw, 10) : undefined
                );
              }}
            />
          </div>
        </div>

        {/* AES-256 Archive Encryption & Offsite Vault */}
        <div style={{ marginBottom: '1rem', padding: '0.95rem 1.1rem', borderRadius: '8px', background: 'var(--glass-bg)', border: '1px solid var(--glass-border)', display: 'flex', flexDirection: 'column', gap: '0.85rem' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.65rem' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.65rem', flexWrap: 'wrap' }}>
              <label style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', fontSize: '0.82rem', fontWeight: 600, cursor: 'pointer' }}>
                <input
                  type="checkbox"
                  checked={(formData.backup_encryption_enabled ?? 1) !== 0}
                  onChange={(e) => updateFormField('backup_encryption_enabled', e.target.checked ? 1 : 0)}
                />
                <Lock size={14} color="var(--accent-success)" />
                <span>Encrypt Backup Archives</span>
              </label>

              <label style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', fontSize: '0.82rem', fontWeight: 600, cursor: 'pointer', marginLeft: '0.75rem' }}>
                <input
                  type="checkbox"
                  checked={Boolean(formData.backup_offsite_enabled)}
                  onChange={(e) => updateFormField('backup_offsite_enabled', e.target.checked ? 1 : 0)}
                />
                <CloudUpload size={14} color="var(--primary)" />
                <span>Auto-Replicate to Offsite Cloud / Local Path Vault</span>
              </label>
            </div>

            <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap' }}>
              <button
                type="button"
                className="btn-glass"
                style={{ fontSize: '0.76rem', padding: '0.35rem 0.75rem', borderColor: 'rgba(245, 158, 11, 0.45)', color: 'var(--accent-warning)' }}
                onClick={onRevealBackupKey}
              >
                <KeyRound size={13} />
                <span>Reveal / Export Recovery Key (MFA)</span>
              </button>
              <button
                type="button"
                className="btn-glass"
                style={{ fontSize: '0.76rem', padding: '0.35rem 0.75rem', borderColor: 'rgba(56, 189, 248, 0.45)', color: 'var(--primary)' }}
                disabled={syncingOffsite}
                onClick={handleSyncOffsiteVault}
              >
                <CloudUpload size={13} />
                <span>{syncingOffsite ? 'Replicating to Offsite Vault...' : 'Test & Sync Offsite Vault Now'}</span>
              </button>
              <button
                type="button"
                className="btn-glass"
                style={{ fontSize: '0.76rem', padding: '0.35rem 0.75rem' }}
                disabled={browsingOffsite}
                onClick={handleBrowseOffsiteVault}
              >
                <Download size={13} />
                <span>{browsingOffsite ? 'Listing Vault...' : 'Browse & Pull Offsite Vault'}</span>
              </button>
            </div>
          </div>

          {offsiteObjects && (
            <div style={{ padding: '0.65rem 0.85rem', borderRadius: '8px', background: 'rgba(56, 189, 248, 0.08)', border: '1px solid rgba(56, 189, 248, 0.3)', display: 'flex', flexDirection: 'column', gap: '0.4rem', maxHeight: '140px', overflowY: 'auto' }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <strong style={{ fontSize: '0.76rem', color: 'var(--primary)' }}>
                  Offsite Vault Objects ({offsiteObjects.length})
                </strong>
                <button type="button" className="btn-glass" style={{ padding: '0.15rem 0.45rem', fontSize: '0.68rem' }} onClick={() => setOffsiteObjects(null)}>
                  Close
                </button>
              </div>
              {offsiteObjects.length === 0 ? (
                <div style={{ fontSize: '0.74rem', color: 'var(--text-dim)' }}>No remote archives found in configured offsite bucket/path.</div>
              ) : (
                offsiteObjects.map((obj) => (
                  <div key={obj.key} style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', fontSize: '0.73rem', gap: '0.5rem' }}>
                    <span>
                      <code>{obj.key}</code> ({(obj.sizeBytes / (1024 * 1024)).toFixed(2)} MB)
                    </span>
                    <button
                      type="button"
                      className="btn-glass btn-primary"
                      style={{ padding: '0.18rem 0.55rem', fontSize: '0.7rem' }}
                      onClick={() => handlePullOffsiteObject(obj.key)}
                    >
                      Pull to Local Vault
                    </button>
                  </div>
                ))
              )}
            </div>
          )}

          {revealedBackupKey && (
            <div
              style={{
                padding: '0.75rem 0.95rem',
                borderRadius: '8px',
                background: 'rgba(245, 158, 11, 0.1)',
                border: '1px solid rgba(245, 158, 11, 0.4)',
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
                    setCopiedBackupKey(true);
                    if (copyBackupTimerRef.current !== null) clearTimeout(copyBackupTimerRef.current);
                    copyBackupTimerRef.current = setTimeout(() => setCopiedBackupKey(false), 2000);
                  }
                }}
              >
                {copiedBackupKey ? <Check size={13} color="var(--accent-success)" /> : <Copy size={13} />}
                <span>{copiedBackupKey ? 'Copied' : 'Copy'}</span>
              </button>
              <button
                type="button"
                className="btn-glass btn-primary"
                style={{ fontSize: '0.74rem', padding: '0.3rem 0.7rem' }}
                onClick={() => onDownloadBackupKeyKit(revealedBackupKey)}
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

          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(190px, 1fr))', gap: '0.75rem' }}>
            <div>
              <label className="form-label" style={{ fontSize: '0.72rem' }}>Archive Passphrase (Vaulted)</label>
              <input
                type="password"
                className="glass-input"
                style={{ fontSize: '0.78rem' }}
                placeholder="Optional custom passphrase"
                value={formData.backup_encryption_passphrase ?? ''}
                onChange={(e) => updateFormField('backup_encryption_passphrase', e.target.value)}
              />
            </div>
            <div>
              <label className="form-label" style={{ fontSize: '0.72rem' }}>Offsite Target Provider</label>
              <select
                className="glass-select"
                style={{ fontSize: '0.78rem' }}
                value={formData.backup_offsite_provider ?? 's3'}
                onChange={(e) =>
                  updateFormField('backup_offsite_provider', e.target.value as Settings['backup_offsite_provider'])
                }
              >
                <option value="s3">Amazon S3 / S3-Compatible</option>
                <option value="backblaze_b2">Backblaze B2</option>
                <option value="minio">Self-Hosted MinIO Object Storage</option>
                <option value="smb">Mounted SMB / NFS Local Directory</option>
              </select>
            </div>
            <div>
              <label className="form-label" style={{ fontSize: '0.72rem' }}>Offsite Endpoint URL</label>
              <input
                type="text"
                className="glass-input"
                style={{ fontSize: '0.78rem' }}
                placeholder="https://s3.us-east-005.backblazeb2.com"
                value={formData.backup_offsite_endpoint ?? ''}
                onChange={(e) => updateFormField('backup_offsite_endpoint', e.target.value)}
              />
            </div>
            <div>
              <label className="form-label" style={{ fontSize: '0.72rem' }}>S3 Signing Region</label>
              <input
                type="text"
                className="glass-input"
                style={{ fontSize: '0.78rem' }}
                placeholder="us-east-1"
                value={formData.backup_offsite_region ?? ''}
                onChange={(e) => updateFormField('backup_offsite_region', e.target.value)}
              />
            </div>
            <div>
              <label className="form-label" style={{ fontSize: '0.72rem' }}>Bucket Name or Mounted Path</label>
              <input
                type="text"
                className="glass-input"
                style={{ fontSize: '0.78rem' }}
                placeholder="vitrine-rmm-backups or /mnt/nas"
                value={formData.backup_offsite_bucket ?? ''}
                onChange={(e) => updateFormField('backup_offsite_bucket', e.target.value)}
              />
            </div>
          </div>

          {formData.backup_offsite_provider !== 'smb' && (
            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '0.75rem' }}>
              <div>
                <label className="form-label" style={{ fontSize: '0.72rem' }}>S3 Access Key ID (Vaulted)</label>
                <input
                  type="password"
                  className="glass-input"
                  style={{ fontSize: '0.78rem' }}
                  placeholder="AKIA..."
                  value={formData.backup_offsite_access_key ?? ''}
                  onChange={(e) => updateFormField('backup_offsite_access_key', e.target.value)}
                />
              </div>
              <div>
                <label className="form-label" style={{ fontSize: '0.72rem' }}>S3 Secret Access Key (Vaulted)</label>
                <input
                  type="password"
                  className="glass-input"
                  style={{ fontSize: '0.78rem' }}
                  placeholder="••••••••••••••••"
                  value={formData.backup_offsite_secret_key ?? ''}
                  onChange={(e) => updateFormField('backup_offsite_secret_key', e.target.value)}
                />
              </div>
            </div>
          )}
        </div>

        {backupNotice && (
          <div
            style={{
              marginBottom: '1rem',
              padding: '0.75rem 1rem',
              borderRadius: '8px',
              background: isErrorMessage(backupNotice) ? 'rgba(239, 68, 68, 0.14)' : 'rgba(16, 185, 129, 0.12)',
              border: `1px solid ${isErrorMessage(backupNotice) ? 'rgba(239, 68, 68, 0.35)' : 'rgba(16, 185, 129, 0.35)'}`,
              fontSize: '0.8rem',
              color: isErrorMessage(backupNotice) ? 'var(--accent-danger)' : 'var(--accent-success)'
            }}
          >
            {backupNotice}
          </div>
        )}

        <div className="table-wrapper">
          <table className="glass-table">
            <thead>
              <tr>
                <th>Backup Archive</th>
                <th>Type</th>
                <th>App Target / DB Schema</th>
                <th>Size</th>
                <th>Created</th>
                <th style={{ textAlign: 'right' }}>Actions</th>
              </tr>
            </thead>
            <tbody>
              {backups.length === 0 ? (
                <tr>
                  <td colSpan={6} style={{ textAlign: 'center', padding: '1.5rem', color: 'var(--text-dim)', fontSize: '0.82rem' }}>
                    No backup archives created yet. Click &quot;Create On-Demand Backup Now&quot; to bundle a full encrypted self-restore archive.
                  </td>
                </tr>
              ) : (
                backups.map((b) => {
                  const isNewerSchema = b.db_schema_version > backupStorage.currentAppSchemaVersion;
                  const isOlderSchema = b.db_schema_version < backupStorage.currentAppSchemaVersion;
                  return (
                    <tr key={b.id}>
                      <td>
                        <div style={{ fontWeight: 600, fontSize: '0.8rem', display: 'flex', alignItems: 'center', gap: '0.4rem', flexWrap: 'wrap' }}>
                          <span>{b.filename}</span>
                          {b.encrypted !== 0 && (
                            <span className="status-pill status-online" style={{ fontSize: '0.62rem' }}>AES-256</span>
                          )}
                          {b.offsite_synced === 1 && (
                            <span className="status-pill" style={{ fontSize: '0.62rem', background: 'rgba(56, 189, 248, 0.14)', color: 'var(--primary)' }}>
                              Offsite: {b.offsite_location || formData.backup_offsite_provider || 's3'}
                            </span>
                          )}
                        </div>
                        <div style={{ fontSize: '0.7rem', color: 'var(--text-dim)' }}>{b.notes || 'DB + LAPS Vault + Branding + Config'}</div>
                      </td>
                      <td>
                        <span className="status-pill status-online" style={{ fontSize: '0.68rem' }}>
                          {b.trigger_type.toUpperCase()}
                        </span>
                      </td>
                      <td>
                        <div style={{ fontSize: '0.78rem', fontWeight: 600 }}>
                          App v{b.app_version} (<code>{b.git_commit}</code>)
                        </div>
                        <div style={{ fontSize: '0.72rem', color: isNewerSchema ? 'var(--accent-warning)' : isOlderSchema ? 'var(--primary)' : 'var(--accent-success)' }}>
                          DB Schema v{b.db_schema_version}{' '}
                          {isNewerSchema
                            ? '⚠️ Newer than installed software'
                            : isOlderSchema
                              ? '↪ Auto-migrates forward on restore'
                              : '✓ Matches installed target'}
                        </div>
                      </td>
                      <td style={{ fontSize: '0.78rem' }}>{(b.size_bytes / (1024 * 1024)).toFixed(2)} MB</td>
                      <td style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>{formatSafeLocaleDate(b.created_at)}</td>
                      <td style={{ textAlign: 'right' }}>
                        <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.4rem' }}>
                          <button
                            type="button"
                            className="btn-glass"
                            style={{ padding: '0.25rem 0.55rem', fontSize: '0.73rem', display: 'inline-flex', alignItems: 'center', gap: '0.3rem' }}
                            onClick={async () => {
                              const doDownload = async (): Promise<void> => {
                                const resp = await fetch(getBackupDownloadUrl(b.id), { credentials: 'include' });
                                if (resp.status === 403) {
                                  const errBody = (await resp.json().catch(() => ({}))) as { mfaRequired?: boolean; error?: string };
                                  if (errBody.mfaRequired) {
                                    requestMfaRetry({
                                      title: 'Verify MFA to Download Backup Archive',
                                      secretType: 'backup_download',
                                      onVerified: () => doDownload()
                                    });
                                    return;
                                  }
                                  setBackupNotice(`Error: ${errBody.error || 'Forbidden: unable to download backup.'}`);
                                  return;
                                }
                                if (!resp.ok) {
                                  setBackupNotice(`Error: Failed to download backup (HTTP ${resp.status}).`);
                                  return;
                                }
                                const blob = await resp.blob();
                                const url = URL.createObjectURL(blob);
                                const a = document.createElement('a');
                                a.href = url;
                                a.download = b.filename || `${b.id}.vrmm-backup.gz`;
                                document.body.appendChild(a);
                                a.click();
                                a.remove();
                                setTimeout(() => URL.revokeObjectURL(url), 60_000);
                              };
                              try {
                                await doDownload();
                              } catch (err: unknown) {
                                setBackupNotice(`Error: ${err instanceof Error ? err.message : 'Download failed.'}`);
                              }
                            }}
                          >
                            <Download size={12} /> Download
                          </button>
                          <button
                            type="button"
                            className="btn-glass"
                            style={{
                              padding: '0.25rem 0.6rem',
                              fontSize: '0.73rem',
                              borderColor: isNewerSchema ? 'rgba(245, 158, 11, 0.5)' : undefined,
                              color: isNewerSchema ? 'var(--accent-warning)' : undefined
                            }}
                            disabled={restoringBackupId === b.id}
                            onClick={() => handleInitiateRestore(b)}
                          >
                            {restoringBackupId === b.id ? 'Restoring...' : 'Restore'}
                          </button>
                          <button
                            type="button"
                            className="btn-glass btn-icon"
                            onClick={() => {
                              requestConfirm({
                                title: `Delete Backup "${b.filename || b.id}"`,
                                description: `Delete recovery backup archive "${b.filename || b.id}"? This cannot be undone.`,
                                confirmLabel: 'Delete Backup',
                                variant: 'danger',
                                onConfirm: async () => {
                                  setBackupNotice(null);
                                  try {
                                    const res = await deleteSystemBackup(b.id);
                                    if (!res.success) {
                                      setBackupNotice(`Failed to delete backup: ${extractApiError(res)}`);
                                      return;
                                    }
                                    setBackupNotice('✓ Deleted disaster recovery backup archive.');
                                    await refreshResources(['systemBackups']);
                                  } catch (err: unknown) {
                                    setBackupNotice(`Failed to delete backup: ${getErrorMessage(err)}`);
                                  }
                                }
                              });
                            }}
                            title="Delete Backup"
                          >
                            <Trash2 size={12} color="var(--accent-danger)" />
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Database Schema Version vs. Installed Software Target Mismatch Modal */}
      {schemaMismatchModal && (
        <div className="modal-backdrop" onClick={() => setSchemaMismatchModal(null)}>
          <div className="glass-modal" style={{ maxWidth: '620px' }} onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <div className="modal-title" style={{ color: 'var(--accent-warning)' }}>
                <AlertTriangle size={20} color="var(--accent-warning)" />
                <span>Backup Created With Newer Version</span>
              </div>
            </div>
            <div className="modal-body" style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
              <div style={{ padding: '0.9rem 1.1rem', borderRadius: '8px', background: 'rgba(245, 158, 11, 0.14)', border: '1px solid rgba(245, 158, 11, 0.45)', fontSize: '0.84rem', color: 'var(--text-main)', lineHeight: 1.55 }}>
                <strong>⚠️ Version Compatibility Notice:</strong>
                <br />
                {schemaMismatchModal.warningMessage}
              </div>

              <div className="grid-2" style={{ gap: '0.85rem' }}>
                <div style={{ padding: '0.75rem', borderRadius: '8px', background: 'var(--glass-bg)', border: '1px solid var(--glass-border)' }}>
                  <div style={{ fontSize: '0.73rem', color: 'var(--text-muted)' }}>Backup Archive Version</div>
                  <div style={{ fontSize: '1.05rem', fontWeight: 700, color: 'var(--accent-warning)' }}>
                    {schemaMismatchModal.backup.app_version ? `v${schemaMismatchModal.backup.app_version}` : 'Newer Release'}
                  </div>
                </div>
                <div style={{ padding: '0.75rem', borderRadius: '8px', background: 'var(--glass-bg)', border: '1px solid var(--glass-border)' }}>
                  <div style={{ fontSize: '0.73rem', color: 'var(--text-muted)' }}>Installed Version</div>
                  <div style={{ fontSize: '1.05rem', fontWeight: 700, color: 'var(--primary)' }}>
                    {updaterStatus?.installedVersion || formData.installed_version ? `v${updaterStatus?.installedVersion || formData.installed_version}` : 'Current'}
                  </div>
                </div>
              </div>

              <div style={{ display: 'flex', flexDirection: 'column', gap: '0.65rem' }}>
                <button
                  type="button"
                  className="btn-glass btn-primary"
                  style={{ justifyContent: 'flex-start', padding: '0.85rem 1rem', textAlign: 'left' }}
                  disabled={restoringBackupId !== null}
                  onClick={() => promptTypedRestore(schemaMismatchModal.backup, 'upgrade_software_to_match')}
                >
                  <div>
                    <div style={{ fontWeight: 700, fontSize: '0.86rem' }}>
                      Option 1 (Recommended): Update Vitrine to Match Backup Version &amp; Restore
                    </div>
                    <div style={{ fontSize: '0.75rem', opacity: 0.85, marginTop: '0.2rem' }}>
                      Updates the server to the matching release first, then restores your database, credential vault, and branding.
                    </div>
                  </div>
                </button>

                <button
                  type="button"
                  className="btn-glass"
                  style={{ justifyContent: 'flex-start', padding: '0.85rem 1rem', textAlign: 'left', borderColor: 'rgba(56, 189, 248, 0.4)' }}
                  disabled={restoringBackupId !== null}
                  onClick={() => promptTypedRestore(schemaMismatchModal.backup, 'compatibility_safe_import')}
                >
                  <div>
                    <div style={{ fontWeight: 700, fontSize: '0.86rem', color: 'var(--primary)' }}>
                      Option 2: Compatibility Safe-Import (Preserve Compatible Data)
                    </div>
                    <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)', marginTop: '0.2rem' }}>
                      Takes a pre-restore safety snapshot first, then safely imports all compatible records for this version.
                    </div>
                  </div>
                </button>

                <button
                  type="button"
                  className="btn-glass"
                  style={{ justifyContent: 'center' }}
                  onClick={() => setSchemaMismatchModal(null)}
                >
                  Option 3: Cancel Restore &amp; Keep Current Database Untouched
                </button>
              </div>
            </div>
          </div>
        </div>
      )}
    </>
  );
};
