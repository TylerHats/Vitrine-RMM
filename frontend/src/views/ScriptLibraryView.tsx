import React, { useState, useEffect, useCallback, useRef } from 'react';
import {
  Play,
  CheckCircle2,
  Copy,
  Check,
  Sparkles,
  User,
  Shield,
  Plus,
  X,
  Sliders,
  ToggleLeft,
  ToggleRight,
  Building,
  Trash2,
  Edit3,
  Clock,
  Terminal,
  RefreshCw,
  AlertCircle,
  History,
  RotateCcw,
  Lock,
  ShieldCheck
} from 'lucide-react';
import {
  ApprovalMode,
  ApprovalRequest,
  ScriptItem,
  ScriptParameterDef,
  ScriptVersionItem,
  ScheduledAutomation,
  SmartGroup,
  Device,
  Tenant,
  AuthUser,
  CustomFieldDefinition
} from '../types/index.js';
import {
  fetchScripts,
  runScript,
  fetchScriptExecution,
  createScript,
  updateScript,
  deleteScript,
  fetchScriptExecutions,
  fetchScriptVersions,
  rollbackScriptVersion,
  fetchCustomFields,
  fetchTenants,
  fetchSmartGroups,
  fetchAutomations,
  createAutomation,
  updateAutomation,
  runAutomationNow,
  deleteAutomation
} from '../services/api.js';
import { canMutateFleet } from '../utils/permissions.js';
import { copyToClipboard } from '../utils/clipboard.js';
import { ConfirmActionModal } from '../components/ConfirmActionModal.js';
import { MfaChallengeModal } from '../components/MfaChallengeModal.js';

interface ScriptLibraryViewProps {
  devices: Device[];
  selectedTenantId?: string;
  currentUser?: AuthUser | null;
}

interface ScriptExecutionResponse {
  success: boolean;
  executionId: string;
  dispatchedCount: number;
  message?: string;
}

type CustomFieldExtractMode = 'markers' | 'json' | 'regex' | 'raw';

interface ScriptExecutionRecord {
  id: string;
  hostname?: string;
  device_id?: string;
  run_as?: string;
  triggered_by?: string;
  status?: string;
  exit_code?: number;
  executed_at?: string;
  output_log?: string;
}

type ScriptApprovalMode = 'inherit' | ApprovalMode;

const SCRIPT_APPROVAL_MODE_OPTIONS: Array<{ value: ScriptApprovalMode; label: string }> = [
  { value: 'inherit', label: 'Inherit Global Policy' },
  { value: 'none', label: 'No Approval' },
  { value: 'single_super_admin', label: 'Single Super Admin' },
  { value: 'multi_admin', label: 'Multiple Admins' },
  { value: 'multi_super_admin', label: 'Multiple Super Admins' }
];

const SCRIPT_APPROVAL_MODE_LABELS: Record<string, string> = {
  inherit: 'Inherit Global Policy',
  none: 'No Approval',
  single_super_admin: 'Single Super Admin',
  multi_admin: 'Multiple Admins',
  multi_super_admin: 'Multiple Super Admins'
};

function normalizeScriptApprovalMode(raw?: string | null): ScriptApprovalMode {
  if (
    raw === 'none' ||
    raw === 'single_super_admin' ||
    raw === 'multi_admin' ||
    raw === 'multi_super_admin'
  ) {
    return raw;
  }
  return 'inherit';
}

import { usePersistedTab } from '../utils/uiPersistence.js';

const SCRIPT_TABS = ['library', 'schedules'] as const;

/** Mirrors the server's clampScriptTimeoutSec (5 to 3600 seconds, default 300). */
function clampTimeoutSec(raw: number): number {
  const n = Math.round(Number(raw));
  if (!Number.isFinite(n) || n <= 0) return 300;
  return Math.min(3600, Math.max(5, n));
}

export const ScriptLibraryView: React.FC<ScriptLibraryViewProps> = ({ devices, currentUser }) => {
  const canMutate = canMutateFleet(currentUser);
  const normalizedUserRole = String(currentUser?.role || '').trim().toLowerCase();
  const isStrictSuperAdmin =
    normalizedUserRole === 'msp_super_admin' || normalizedUserRole === 'super_admin';
  const [activeTab, setActiveTab] = usePersistedTab('scripts', SCRIPT_TABS, 'library');
  const [scripts, setScripts] = useState<ScriptItem[]>([]);
  const [tenants, setTenants] = useState<Tenant[]>([]);
  const [smartGroups, setSmartGroups] = useState<SmartGroup[]>([]);
  const [selectedScript, setSelectedScript] = useState<ScriptItem | null>(null);
  const [selectedDeviceIds, setSelectedDeviceIds] = useState<string[]>([]);
  const [runSmartGroupId, setRunSmartGroupId] = useState<string>('');
  const [copied, setCopied] = useState(false);
  const [running, setRunning] = useState(false);
  const [runResult, setRunResult] = useState<ScriptExecutionResponse | null>(null);
  const [pendingApprovalNotice, setPendingApprovalNotice] = useState<{
    request?: ApprovalRequest;
    message?: string;
  } | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [noticeIsError, setNoticeIsError] = useState(false);
  const [showSaveCodeMfa, setShowSaveCodeMfa] = useState(false);
  const [showPolicyMfa, setShowPolicyMfa] = useState(false);
  const [scriptParams, setScriptParams] = useState('');
  const [typedParamValues, setTypedParamValues] = useState<Record<string, string>>({});
  const [runAsContext, setRunAsContext] = useState<'system' | 'user'>('system');
  const [categoryFilter, setCategoryFilter] = useState('all');
  const [roleFilter, setRoleFilter] = useState('all');
  const [tenantFilter, setTenantFilter] = useState('all');
  const [showAddModal, setShowAddModal] = useState(false);

  // Script Execution History Drawer
  const [executions, setExecutions] = useState<ScriptExecutionRecord[]>([]);
  const [loadingExecutions, setLoadingExecutions] = useState(false);
  const selectedScriptRef = useRef<ScriptItem | null>(null);
  const pollGenRef = useRef(0);
  const copyTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const mountedRef = useRef(true);
  const [confirmModal, setConfirmModal] = useState<{
    title: string;
    description: string;
    confirmLabel: string;
    variant: 'danger' | 'warning';
    onConfirm: () => Promise<void>;
  } | null>(null);
  const [confirmBusy, setConfirmBusy] = useState(false);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      if (copyTimerRef.current !== null) clearTimeout(copyTimerRef.current);
    };
  }, []);

  // New script form state (+ Typed Parameters Schema Builder)
  const [newScriptName, setNewScriptName] = useState('');
  const [newScriptDesc, setNewScriptDesc] = useState('');
  const [newScriptCategory, setNewScriptCategory] = useState('Administration');
  const [newScriptLang, setNewScriptLang] = useState<'powershell' | 'batch' | 'bash' | 'python'>('powershell');
  const [newScriptRole, setNewScriptRole] = useState<'admin' | 'technician' | 'readonly'>('technician');
  const [newScriptTenantId, setNewScriptTenantId] = useState('');
  const [newScriptCode, setNewScriptCode] = useState('');
  const [newScriptEnabled, setNewScriptEnabled] = useState(true);
  const [newApprovalMode, setNewApprovalMode] = useState<ScriptApprovalMode>('inherit');
  const [newApprovalRequiredCount, setNewApprovalRequiredCount] = useState(1);
  const [newParamDefs, setNewParamDefs] = useState<ScriptParameterDef[]>([]);
  const [savingNewScript, setSavingNewScript] = useState(false);
  const [editingCode, setEditingCode] = useState(false);
  const [editedCodeBuffer, setEditedCodeBuffer] = useState('');
  const [editApprovalMode, setEditApprovalMode] = useState<ScriptApprovalMode>('inherit');
  const [editApprovalRequiredCount, setEditApprovalRequiredCount] = useState(1);
  const [savingApprovalPolicy, setSavingApprovalPolicy] = useState(false);
  const [customFields, setCustomFields] = useState<CustomFieldDefinition[]>([]);
  const [newCfKey, setNewCfKey] = useState('');
  const [newTimeoutSec, setNewTimeoutSec] = useState(300);
  const [editTimeoutSec, setEditTimeoutSec] = useState(300);
  const [newCfMode, setNewCfMode] = useState<'markers' | 'json' | 'regex' | 'raw'>('markers');
  const [newCfPattern, setNewCfPattern] = useState('');
  const [editCfKey, setEditCfKey] = useState('');
  const [editCfMode, setEditCfMode] = useState<'markers' | 'json' | 'regex' | 'raw'>('markers');
  const [editCfPattern, setEditCfPattern] = useState('');
  const [changeNoteBuffer, setChangeNoteBuffer] = useState('');
  const [versionsModalOpen, setVersionsModalOpen] = useState(false);
  const [scriptVersions, setScriptVersions] = useState<ScriptVersionItem[]>([]);
  const [loadingVersions, setLoadingVersions] = useState(false);
  const [selectedCompareVersion, setSelectedCompareVersion] = useState<ScriptVersionItem | null>(null);
  const [rollingBackId, setRollingBackId] = useState<string | null>(null);

  // Scheduled Automations (Cron) state
  const [automations, setAutomations] = useState<ScheduledAutomation[]>([]);
  const [showCreateScheduleModal, setShowCreateScheduleModal] = useState(false);
  const [schedName, setSchedName] = useState('');
  const [schedScriptId, setSchedScriptId] = useState('');
  const [schedTargetType, setSchedTargetType] = useState<ScheduledAutomation['target_type']>('all');
  const [schedTargetId, setSchedTargetId] = useState('');
  const [schedCron, setSchedCron] = useState('0 3 * * *');
  const [schedRunAs, setSchedRunAs] = useState<'system' | 'user'>('system');
  const [schedNotice, setSchedNotice] = useState<string | null>(null);
  const [schedNoticeIsError, setSchedNoticeIsError] = useState(false);

  const parseParamSchema = (s?: ScriptItem | null): ScriptParameterDef[] => {
    if (!s) return [];
    if (Array.isArray(s.parameters_schema)) return s.parameters_schema;
    if (s.parameters_schema_json) {
      try {
        const parsed = JSON.parse(s.parameters_schema_json);
        if (Array.isArray(parsed)) return parsed;
      } catch {
        // Ignore malformed parameter schema JSON
      }
    }
    return [];
  };

  const loadExecutions = useCallback(async (scriptId?: string) => {
    setLoadingExecutions(true);
    try {
      const list = await fetchScriptExecutions(scriptId);
      setExecutions(list as unknown as ScriptExecutionRecord[]);
    } catch {
      setExecutions([]);
    } finally {
      setLoadingExecutions(false);
    }
  }, []);

  const loadAutomations = useCallback(() => {
    fetchAutomations().then(setAutomations).catch(() => {});
  }, []);

  const applySelectedScript = useCallback((script: ScriptItem | null) => {
    selectedScriptRef.current = script;
    setSelectedScript(script);
    setEditingCode(false);
    setEditedCodeBuffer(script?.code || '');
    setPendingApprovalNotice(null);
    setEditApprovalMode(normalizeScriptApprovalMode(script?.approval_mode));
    setEditApprovalRequiredCount(Math.max(1, Number(script?.approval_required_count) || 1));
    setEditCfKey(script?.custom_field_key || '');
    setEditTimeoutSec(script?.timeout_sec || 300);
    setEditCfMode(
      script?.custom_field_mode === 'json' ||
      script?.custom_field_mode === 'regex' ||
      script?.custom_field_mode === 'raw'
        ? script.custom_field_mode
        : 'markers'
    );
    setEditCfPattern(script?.custom_field_pattern || '');
    setChangeNoteBuffer('');
    if (!script) {
      setTypedParamValues({});
      setExecutions([]);
      return;
    }
    const defs = parseParamSchema(script);
    const defaults: Record<string, string> = {};
    defs.forEach((d) => {
      const defaultVal = d.default ?? d.defaultValue;
      if (defaultVal !== undefined) defaults[d.name] = String(defaultVal);
    });
    setTypedParamValues(defaults);
  }, []);

  const applyScriptsList = useCallback((data: ScriptItem[]) => {
    setScripts(data);
    if (data[0]) {
      setSchedScriptId((prev) => prev || data[0].id);
    }
    const prev = selectedScriptRef.current;
    const next = !prev && data.length > 0 ? data[0] : prev ? data.find((s) => s.id === prev.id) || prev : null;
    if (
      next?.id !== prev?.id ||
      (next &&
        prev &&
        (next.code !== prev.code ||
          next.approval_mode !== prev.approval_mode ||
          next.approval_required_count !== prev.approval_required_count))
    ) {
      applySelectedScript(next);
    } else {
      selectedScriptRef.current = next;
      setSelectedScript(next);
    }
  }, [applySelectedScript]);

  const loadScripts = useCallback(async (tenantIdArg?: string) => {
    const tid = tenantIdArg !== undefined ? tenantIdArg : tenantFilter;
    const arg = (tid === 'all' || tid === 'global') ? undefined : tid;
    const data = await fetchScripts(arg);
    applyScriptsList(data);
  }, [tenantFilter, applyScriptsList]);

  useEffect(() => {
    fetchTenants().then(setTenants).catch(console.error);
    fetchSmartGroups().then(setSmartGroups).catch(() => {});
    fetchCustomFields().then(setCustomFields).catch(() => {});
    fetchAutomations().then(setAutomations).catch(() => {});
  }, []);

  useEffect(() => {
    let cancelled = false;
    const arg = tenantFilter === 'all' || tenantFilter === 'global' ? undefined : tenantFilter;
    fetchScripts(arg)
      .then((data) => {
        if (!cancelled) applyScriptsList(data);
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [tenantFilter, applyScriptsList]);

  useEffect(() => {
    if (!selectedScript?.id) return;
    let cancelled = false;
    fetchScriptExecutions(selectedScript.id)
      .then((list) => {
        if (!cancelled) setExecutions(list as unknown as ScriptExecutionRecord[]);
      })
      .catch(() => {
        if (!cancelled) setExecutions([]);
      });
    return () => {
      cancelled = true;
    };
  }, [selectedScript?.id]);

  const handleOpenVersionHistory = async (scriptId: string) => {
    setVersionsModalOpen(true);
    setLoadingVersions(true);
    try {
      const res = await fetchScriptVersions(scriptId);
      const list = Array.isArray(res.versions) ? res.versions : [];
      setScriptVersions(list);
      setSelectedCompareVersion(list[0] || null);
    } catch {
      setScriptVersions([]);
    } finally {
      setLoadingVersions(false);
    }
  };

  const handleRollbackVersion = (v: ScriptVersionItem) => {
    if (!selectedScript) return;
    const scriptId = selectedScript.id;
    const scriptName = selectedScript.name;
    setConfirmModal({
      title: `Restore Script Version v${v.version_number}`,
      description: `Restore "${scriptName}" back to v${v.version_number}?`,
      confirmLabel: `Restore v${v.version_number}`,
      variant: 'warning',
      onConfirm: async () => {
        setRollingBackId(v.id);
        try {
          const res = await rollbackScriptVersion(scriptId, v.id);
          if (res.success && res.script) {
            setVersionsModalOpen(false);
            setNoticeIsError(false);
            setNotice(`✓ Rolled back "${scriptName}" to v${res.restoredFromVersion} (recorded as v${res.newVersion}).`);
            await loadScripts();
          } else {
            setNoticeIsError(true);
            setNotice(res.error || 'Failed to restore script version.');
          }
        } catch (err: unknown) {
          setNoticeIsError(true);
          setNotice(err instanceof Error ? err.message : 'Failed to restore script version.');
        } finally {
          setRollingBackId(null);
        }
      }
    });
  };

  const handleSaveEditedCode = async () => {
    if (!selectedScript || !editedCodeBuffer.trim()) return;
    setNotice(null);
    setNoticeIsError(false);
    try {
      const payload: Partial<ScriptItem> & { change_note?: string } = {
        code: editedCodeBuffer,
        custom_field_key: editCfKey.trim(),
        timeout_sec: clampTimeoutSec(editTimeoutSec),
        custom_field_mode: editCfMode,
        custom_field_pattern: editCfPattern,
        change_note: changeNoteBuffer.trim() || undefined
      };
      if (isStrictSuperAdmin) {
        payload.approval_mode = editApprovalMode;
        payload.approval_required_count =
          editApprovalMode === 'multi_admin' || editApprovalMode === 'multi_super_admin'
            ? Math.max(1, editApprovalRequiredCount)
            : 1;
      }
      const res = await updateScript(selectedScript.id, payload);
      if (res.mfaRequired) {
        setShowSaveCodeMfa(true);
        return;
      }
      if (res.approvalRequired) {
        setPendingApprovalNotice({ request: res.approvalRequest, message: res.message });
        setNoticeIsError(false);
        setNotice(
          `Dual-Control Approval Required: Policy/script update queued as Request ${res.approvalRequest?.id || 'pending'}.`
        );
        return;
      }
      if (!res.success) {
        setNoticeIsError(true);
        setNotice(res.error || 'Failed to save script code.');
        return;
      }
      setEditingCode(false);
      setNoticeIsError(false);
      setNotice(`✓ Saved updated code & version snapshot for "${selectedScript.name}".`);
      await loadScripts();
    } catch (err: unknown) {
      setNoticeIsError(true);
      setNotice(err instanceof Error ? err.message : 'Failed to save script code.');
    }
  };

  const handleSaveApprovalPolicy = async () => {
    if (!selectedScript || !isStrictSuperAdmin) return;
    setSavingApprovalPolicy(true);
    setNotice(null);
    setNoticeIsError(false);
    try {
      const requiredCount =
        editApprovalMode === 'multi_admin' || editApprovalMode === 'multi_super_admin'
          ? Math.max(1, editApprovalRequiredCount)
          : 1;
      const res = await updateScript(selectedScript.id, {
        approval_mode: editApprovalMode,
        approval_required_count: requiredCount
      });
      if (res.mfaRequired) {
        setShowPolicyMfa(true);
        return;
      }
      if (res.approvalRequired) {
        setPendingApprovalNotice({ request: res.approvalRequest, message: res.message });
        setNoticeIsError(false);
        setNotice(
          `Dual-Control Approval Required: Approval policy change queued as Request ${res.approvalRequest?.id || 'pending'} (${SCRIPT_APPROVAL_MODE_LABELS[res.approvalRequest?.approval_mode || ''] || res.approvalRequest?.approval_mode || 'Dual-Control'}).`
        );
        return;
      }
      if (!res.success) {
        setNoticeIsError(true);
        setNotice(res.error || 'Failed to update script approval policy.');
        return;
      }
      setNoticeIsError(false);
      setNotice(
        `✓ Updated Dual-Control approval policy for "${selectedScript.name}" to ${SCRIPT_APPROVAL_MODE_LABELS[editApprovalMode]}.`
      );
      await loadScripts();
    } catch (err: unknown) {
      setNoticeIsError(true);
      setNotice(err instanceof Error ? err.message : 'Failed to update script approval policy.');
    } finally {
      setSavingApprovalPolicy(false);
    }
  };

  const handleDeleteSelectedScript = () => {
    if (!selectedScript || selectedScript.is_builtin) return;
    const targetScript = selectedScript;
    setConfirmModal({
      title: `Delete Script "${targetScript.name}"`,
      description: `Delete custom script "${targetScript.name}"? Scheduled automations referencing it may stop running.`,
      confirmLabel: 'Delete Script',
      variant: 'danger',
      onConfirm: async () => {
        try {
          const res = await deleteScript(targetScript.id);
          if (res.success !== false) {
            applySelectedScript(null);
            setNoticeIsError(false);
            setNotice(`✓ Deleted custom script "${targetScript.name}".`);
            await loadScripts();
          } else {
            setNoticeIsError(true);
            setNotice(res.error || 'Failed to delete script.');
          }
        } catch (err: unknown) {
          setNoticeIsError(true);
          setNotice(err instanceof Error ? err.message : 'Failed to delete script.');
        }
      }
    });
  };

  const handleCopyCode = async () => {
    if (selectedScript) {
      const ok = await copyToClipboard(selectedScript.code);
      if (ok) {
        setCopied(true);
        if (copyTimerRef.current !== null) clearTimeout(copyTimerRef.current);
        copyTimerRef.current = setTimeout(() => {
          if (mountedRef.current) setCopied(false);
        }, 2000);
      }
    }
  };

  const insertToken = (token: string) => {
    setScriptParams((prev) => (prev ? `${prev} ${token}` : token));
  };

  const handleToggleEnabled = async (script: ScriptItem, e: React.MouseEvent) => {
    e.stopPropagation();
    const newStatus = (script.enabled ?? 1) !== 0 ? 0 : 1;
    setNotice(null);
    setNoticeIsError(false);
    try {
      const res = await updateScript(script.id, { enabled: newStatus });
      if (!res.success) {
        setNoticeIsError(true);
        setNotice(res.error || 'Failed to update script enabled status.');
        return;
      }
      setScripts((prev) => prev.map((s) => (s.id === script.id ? { ...s, enabled: newStatus } : s)));
      if (selectedScript?.id === script.id) {
        setSelectedScript((prev) => {
          const updated = prev ? { ...prev, enabled: newStatus } : null;
          selectedScriptRef.current = updated;
          return updated;
        });
      }
    } catch (err: unknown) {
      setNoticeIsError(true);
      setNotice(err instanceof Error ? err.message : 'Failed to update script enabled status.');
    }
  };

  const handleCreateScript = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newScriptName.trim() || !newScriptCode.trim()) return;
    setSavingNewScript(true);
    setNotice(null);
    setNoticeIsError(false);
    try {
      const cleanParams = newParamDefs.filter((p) => p.name.trim());
      const createPayload: Partial<ScriptItem> = {
        name: newScriptName.trim(),
        description: newScriptDesc.trim(),
        category: newScriptCategory,
        language: newScriptLang,
        required_role: newScriptRole,
        code: newScriptCode,
        enabled: newScriptEnabled ? 1 : 0,
        is_builtin: 0,
        tenant_id: newScriptTenantId || null,
        parameters_schema: cleanParams.length > 0 ? cleanParams : undefined,
        custom_field_key: newCfKey.trim() || undefined,
        timeout_sec: clampTimeoutSec(newTimeoutSec),
        custom_field_mode: newCfMode,
        custom_field_pattern: newCfPattern || undefined
      };
      if (isStrictSuperAdmin) {
        createPayload.approval_mode = newApprovalMode;
        createPayload.approval_required_count =
          newApprovalMode === 'multi_admin' || newApprovalMode === 'multi_super_admin'
            ? Math.max(1, newApprovalRequiredCount)
            : 1;
      }
      const res = await createScript(createPayload);
      if (res.success) {
        setShowAddModal(false);
        setNewScriptName('');
        setNewTimeoutSec(300);
        setNewScriptDesc('');
        setNewScriptCode('');
        setNewScriptTenantId('');
        setNewCfKey('');
        setNewCfMode('markers');
        setNewCfPattern('');
        setNewApprovalMode('inherit');
        setNewApprovalRequiredCount(1);
        setNewParamDefs([]);
        setNoticeIsError(false);
        setNotice(`Script "${newScriptName.trim()}" added to library.`);
        await loadScripts();
      } else {
        setNoticeIsError(true);
        setNotice(res.error || 'Failed to create script.');
      }
    } catch (err: unknown) {
      setNoticeIsError(true);
      setNotice(err instanceof Error ? err.message : 'Failed to create script.');
    } finally {
      setSavingNewScript(false);
    }
  };

  const handleRunMass = async () => {
    if (!selectedScript) return;
    if (!selectedScript.enabled) {
      setNoticeIsError(true);
      setNotice('This script is currently disabled by an administrator. Please enable it before running.');
      return;
    }
    if (selectedDeviceIds.length === 0 && !runSmartGroupId) {
      setNoticeIsError(true);
      setNotice('Please select at least one target device or a Smart Group for orchestration.');
      return;
    }

    setRunning(true);
    setNotice(null);
    setNoticeIsError(false);
    setRunResult(null);
    setPendingApprovalNotice(null);
    try {
      const mergedParams: Record<string, string> = { ...typedParamValues };
      if (scriptParams.trim()) mergedParams.args = scriptParams.trim();
      const res = await runScript(selectedScript.id, selectedDeviceIds, {
        params: Object.keys(mergedParams).length > 0 ? mergedParams : undefined,
        runAs: runAsContext,
        smartGroupId: runSmartGroupId || undefined
      });
      if (res.approvalRequired) {
        setPendingApprovalNotice({
          request: res.approvalRequest,
          message: res.message
        });
        setNoticeIsError(false);
        const modeLabel =
          SCRIPT_APPROVAL_MODE_LABELS[res.approvalRequest?.approval_mode || ''] ||
          res.approvalRequest?.approval_mode ||
          'Dual-Control Approval';
        setNotice(
          `Dual-Control Approval Required: Queued Request ${res.approvalRequest?.id || 'pending'} (${modeLabel}).`
        );
        return;
      }
      if (!res.success) {
        setNoticeIsError(true);
        setNotice(res.error || 'Script execution dispatch failed.');
      } else {
        setRunResult({
          success: true,
          executionId: res.executionId || '',
          dispatchedCount: res.dispatchedCount ?? 0,
          message: res.message
        });
        if (res.running && Array.isArray(res.executions) && res.executions.length > 0) {
          // Runs return immediately; poll until finished with unmount/script-switch guard
          const pending = new Set(res.executions.map((e) => e.executionId));
          const scriptId = selectedScript.id;
          const myPollToken = ++pollGenRef.current;
          const deadline = Date.now() + ((selectedScript.timeout_sec || 300) + 60) * 1000;
          void (async () => {
            while (pending.size > 0 && Date.now() < deadline && pollGenRef.current === myPollToken && mountedRef.current) {
              await new Promise((r) => setTimeout(r, 3000));
              if (pollGenRef.current !== myPollToken || !mountedRef.current) break;
              for (const id of Array.from(pending)) {
                try {
                  const ex = await fetchScriptExecution(id);
                  if (ex.finished) pending.delete(id);
                } catch {
                  pending.delete(id);
                }
              }
              if (pollGenRef.current !== myPollToken || !mountedRef.current) break;
              if (selectedScriptRef.current?.id === scriptId) {
                await loadExecutions(scriptId);
              }
            }
          })();
        }
      }
      await loadExecutions(selectedScript.id);
    } catch (err: unknown) {
      setNoticeIsError(true);
      setNotice(err instanceof Error ? err.message : 'Script execution dispatch failed.');
    } finally {
      setRunning(false);
    }
  };

  const handleCreateAutomation = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!schedName.trim() || !schedScriptId || !schedCron.trim()) return;
    try {
      const res = (await createAutomation({
        name: schedName.trim(),
        script_id: schedScriptId,
        target_type: schedTargetType,
        target_id: schedTargetType === 'all' ? null : schedTargetId || null,
        cron_expr: schedCron.trim(),
        run_as: schedRunAs,
        enabled: true
      })) as { success?: boolean; error?: string };
      if (res.success) {
        setShowCreateScheduleModal(false);
        setSchedName('');
        loadAutomations();
        setSchedNoticeIsError(false);
        setSchedNotice(`Scheduled automation "${schedName.trim()}" active (${schedCron.trim()}).`);
      } else {
        setSchedNoticeIsError(true);
        setSchedNotice(res.error || 'Failed to create scheduled automation.');
      }
    } catch (err: unknown) {
      setSchedNoticeIsError(true);
      setSchedNotice(err instanceof Error ? err.message : 'Failed to create scheduled automation.');
    }
  };

  const handleRunAutomationNow = async (id: string) => {
    try {
      const res = (await runAutomationNow(id)) as {
        success?: boolean;
        approvalRequired?: boolean;
        message?: string;
        targetedDevices?: number;
        error?: string;
      };
      if (res.approvalRequired) {
        setSchedNoticeIsError(false);
        setSchedNotice(`⏳ ${res.message || 'Automation run submitted for Dual-Control approval.'}`);
        loadAutomations();
        return;
      }
      setSchedNoticeIsError(!res.success);
      setSchedNotice(
        res.success
          ? `✓ Dispatched scheduled automation across ${res.targetedDevices ?? 0} endpoint(s).`
          : `⚠ Automation error: ${res.error || 'Failed'}`
      );
      loadAutomations();
    } catch (err: unknown) {
      setSchedNoticeIsError(true);
      setSchedNotice(err instanceof Error ? err.message : 'Failed to execute scheduled automation.');
    }
  };

  const handleToggleAutomation = async (auto: ScheduledAutomation) => {
    try {
      const res = (await updateAutomation(auto.id, { enabled: auto.enabled ? 0 : 1 })) as {
        success?: boolean;
        error?: string;
      };
      if (res?.success === false) {
        setSchedNoticeIsError(true);
        setSchedNotice(res.error || 'Failed to update scheduled automation.');
        return;
      }
      setSchedNoticeIsError(false);
      setSchedNotice(`Schedule "${auto.name}" ${auto.enabled ? 'paused' : 'resumed'}.`);
      loadAutomations();
    } catch (err: unknown) {
      setSchedNoticeIsError(true);
      setSchedNotice(err instanceof Error ? err.message : 'Failed to update scheduled automation.');
    }
  };

  const handleDeleteAutomation = (id: string) => {
    setConfirmModal({
      title: 'Delete Scheduled Automation',
      description: 'Delete this scheduled automation? Future recurring runs will stop immediately.',
      confirmLabel: 'Delete Schedule',
      variant: 'danger',
      onConfirm: async () => {
        try {
          const res = (await deleteAutomation(id)) as { success?: boolean; error?: string };
          if (res?.success === false) {
            setSchedNoticeIsError(true);
            setSchedNotice(res.error || 'Failed to delete scheduled automation.');
            return;
          }
          setSchedNoticeIsError(false);
          setSchedNotice('Scheduled automation removed.');
          loadAutomations();
        } catch (err: unknown) {
          setSchedNoticeIsError(true);
          setSchedNotice(err instanceof Error ? err.message : 'Failed to delete scheduled automation.');
        }
      }
    });
  };

  const toggleDeviceSelection = (id: string) => {
    if (selectedDeviceIds.includes(id)) {
      setSelectedDeviceIds(selectedDeviceIds.filter((d) => d !== id));
    } else {
      setSelectedDeviceIds([...selectedDeviceIds, id]);
    }
  };

  const tenantMap = tenants.reduce<Record<string, string>>((acc, t) => {
    acc[t.id] = t.name;
    return acc;
  }, {});

  const filteredScripts = scripts.filter((s) => {
    if (categoryFilter !== 'all' && s.category !== categoryFilter) return false;
    if (roleFilter !== 'all' && s.required_role !== roleFilter) return false;
    if (tenantFilter === 'global' && s.tenant_id) return false;
    if (tenantFilter !== 'all' && tenantFilter !== 'global' && s.tenant_id !== tenantFilter && s.tenant_id !== null && s.tenant_id !== undefined) return false;
    return true;
  });

  const categories = Array.from(new Set(scripts.map((s) => s.category || 'General')));
  const activeParamDefs = parseParamSchema(selectedScript);

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1.75rem' }} id="script-library-view">
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', flexWrap: 'wrap', gap: '1rem' }}>
        <div>
          <h2 style={{ fontFamily: 'var(--font-heading)', fontSize: '1.5rem', fontWeight: 700 }}>
            Scripts &amp; Automation
          </h2>
          <span style={{ fontSize: '0.85rem', color: 'var(--text-muted)' }}>
            Manage reusable automation scripts, configurable parameters, live execution logs, and recurring schedules
          </span>
        </div>

        <div style={{ display: 'flex', gap: '0.6rem', flexWrap: 'wrap' }}>
          <button
            className={`btn-glass ${activeTab === 'library' ? 'btn-primary' : ''}`}
            onClick={() => setActiveTab('library')}
          >
            <Terminal size={15} /> Script Library ({scripts.length})
          </button>
          <button
            className={`btn-glass ${activeTab === 'schedules' ? 'btn-primary' : ''}`}
            onClick={() => setActiveTab('schedules')}
          >
            <Clock size={15} /> Scheduled Automations ({automations.length})
          </button>
          {canMutate && (activeTab === 'library' ? (
            <button
              className="btn-glass btn-primary"
              onClick={() => setShowAddModal(true)}
              style={{ display: 'flex', alignItems: 'center', gap: '0.4rem' }}
            >
              <Plus size={16} />
              <span>New Automation Script</span>
            </button>
          ) : (
            <button
              className="btn-glass btn-primary"
              onClick={() => setShowCreateScheduleModal(true)}
              style={{ display: 'flex', alignItems: 'center', gap: '0.4rem' }}
            >
              <Plus size={16} />
              <span>New Cron Schedule</span>
            </button>
          ))}
        </div>
      </div>

      {notice && (
        <div
          className="glass-card"
          style={{
            padding: '0.75rem 1.15rem',
            fontSize: '0.82rem',
            background: noticeIsError ? 'rgba(239, 68, 68, 0.14)' : 'rgba(16, 185, 129, 0.12)',
            borderColor: noticeIsError ? 'rgba(239, 68, 68, 0.35)' : 'rgba(16, 185, 129, 0.35)',
            color: noticeIsError ? 'var(--accent-danger)' : 'var(--accent-success)',
            display: 'flex',
            alignItems: 'center',
            gap: '0.55rem'
          }}
        >
          {noticeIsError && <AlertCircle size={15} style={{ flexShrink: 0 }} />}
          <span>{notice}</span>
        </div>
      )}

      {activeTab === 'schedules' && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
          {schedNotice && (
            <div
              className="glass-card"
              style={{
                padding: '0.75rem 1.15rem',
                fontSize: '0.82rem',
                background: schedNoticeIsError ? 'rgba(239, 68, 68, 0.14)' : 'rgba(16, 185, 129, 0.12)',
                borderColor: schedNoticeIsError ? 'rgba(239, 68, 68, 0.35)' : 'rgba(16, 185, 129, 0.35)',
                color: schedNoticeIsError ? 'var(--accent-danger)' : 'var(--accent-success)',
                display: 'flex',
                alignItems: 'center',
                gap: '0.55rem'
              }}
            >
              {schedNoticeIsError && <AlertCircle size={15} style={{ flexShrink: 0 }} />}
              <span>{schedNotice}</span>
            </div>
          )}
          <div className="glass-card" style={{ padding: 0, overflow: 'hidden' }}>
            <div className="table-wrapper" style={{ border: 'none', borderRadius: 0 }}>
              <table className="glass-table">
                <thead>
                  <tr>
                    <th>Schedule Name</th>
                    <th>Linked Script</th>
                    <th>Cron Expression</th>
                    <th>Target Scope</th>
                    <th>Context</th>
                    <th>Next Run / Runs</th>
                    <th style={{ textAlign: 'right' }}>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {automations.map((auto) => (
                    <tr key={auto.id}>
                      <td><strong>{auto.name}</strong></td>
                      <td>{auto.script_name || scripts.find((s) => s.id === auto.script_id)?.name || auto.script_id}</td>
                      <td><code>{auto.cron_expr}</code></td>
                      <td>
                        <span className="status-pill status-online" style={{ fontSize: '0.7rem' }}>
                          {auto.target_type.toUpperCase()} {auto.target_id ? `(${auto.target_id})` : ''}
                        </span>
                      </td>
                      <td><code>{(auto.run_as || 'system').toUpperCase()}</code></td>
                      <td style={{ fontSize: '0.75rem', color: 'var(--text-dim)' }}>
                        {auto.next_run_at ? new Date(auto.next_run_at).toLocaleString() : 'Pending'} ({auto.run_count || 0} runs)
                      </td>
                      <td style={{ textAlign: 'right' }}>
                        {canMutate ? (
                          <div style={{ display: 'inline-flex', gap: '0.4rem' }}>
                            <button
                              className="btn-glass"
                              style={{ padding: '0.22rem 0.55rem', fontSize: '0.74rem' }}
                              onClick={() => void handleToggleAutomation(auto)}
                              title={auto.enabled ? 'Pause Schedule' : 'Resume Schedule'}
                            >
                              {auto.enabled ? 'Pause' : 'Resume'}
                            </button>
                            <button
                              className="btn-glass btn-primary"
                              style={{ padding: '0.22rem 0.6rem', fontSize: '0.74rem' }}
                              onClick={() => handleRunAutomationNow(auto.id)}
                            >
                              <Play size={12} /> Run Now
                            </button>
                            <button
                              className="btn-glass btn-icon"
                              onClick={() => handleDeleteAutomation(auto.id)}
                              title="Delete Schedule"
                            >
                              <Trash2 size={13} color="var(--accent-danger)" />
                            </button>
                          </div>
                        ) : (
                          <span style={{ fontSize: '0.72rem', color: 'var(--text-dim)' }}>Read-only</span>
                        )}
                      </td>
                    </tr>
                  ))}
                  {automations.length === 0 && (
                    <tr>
                      <td colSpan={7} style={{ textAlign: 'center', padding: '2.5rem', color: 'var(--text-muted)' }}>
                        No recurring Cron automations configured yet. Click &quot;New Cron Schedule&quot; to automate recurring scripts across Smart Groups, Clients, or the entire fleet.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {activeTab === 'library' && (
        <>
          {/* Filter Toolbar */}
          <div style={{ display: 'flex', gap: '1rem', alignItems: 'center', flexWrap: 'wrap' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
              <Sliders size={14} color="var(--primary)" />
              <span style={{ fontSize: '0.8rem', fontWeight: 600, color: 'var(--text-dim)' }}>Category:</span>
              <select
                className="glass-select"
                style={{ padding: '0.35rem 0.65rem', fontSize: '0.8rem' }}
                value={categoryFilter}
                onChange={(e) => setCategoryFilter(e.target.value)}
              >
                <option value="all">All Categories</option>
                {categories.map((c) => (
                  <option key={c} value={c}>{c}</option>
                ))}
              </select>
            </div>

            <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
              <Shield size={14} color="var(--secondary)" />
              <span style={{ fontSize: '0.8rem', fontWeight: 600, color: 'var(--text-dim)' }}>RBAC Tier:</span>
              <select
                className="glass-select"
                style={{ padding: '0.35rem 0.65rem', fontSize: '0.8rem' }}
                value={roleFilter}
                onChange={(e) => setRoleFilter(e.target.value)}
              >
                <option value="all">All Roles</option>
                <option value="admin">Admin Only</option>
                <option value="technician">Technician+</option>
                <option value="readonly">Read Only / All</option>
              </select>
            </div>

            <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
              <Building size={14} color="var(--accent-warning)" />
              <span style={{ fontSize: '0.8rem', fontWeight: 600, color: 'var(--text-dim)' }}>Client Scope:</span>
              <select
                className="glass-select"
                style={{ padding: '0.35rem 0.65rem', fontSize: '0.8rem' }}
                value={tenantFilter}
                onChange={(e) => setTenantFilter(e.target.value)}
              >
                <option value="all">All Scopes (Global + Clients)</option>
                <option value="global">Global Only</option>
                {tenants.map((t) => (
                  <option key={t.id} value={t.id}>Client: {t.name}</option>
                ))}
              </select>
            </div>
          </div>

          <div style={{ display: 'grid', gridTemplateColumns: '340px 1fr', gap: '1.5rem', minHeight: '520px' }}>
            {/* Scripts Selector List */}
            <div className="glass-card" style={{ padding: '1rem', display: 'flex', flexDirection: 'column', gap: '0.5rem', maxHeight: '780px', overflowY: 'auto' }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '0.35rem' }}>
                <span style={{ fontSize: '0.75rem', fontWeight: 600, color: 'var(--text-dim)' }}>
                  SCRIPTS ({filteredScripts.length} of {scripts.length})
                </span>
              </div>

              {filteredScripts.map((s) => {
                const isSelected = selectedScript?.id === s.id;
                const isEnabled = (s.enabled ?? 1) !== 0;

                const roleBadgeStyle =
                  s.required_role === 'admin'
                    ? { bg: 'rgba(239, 68, 68, 0.14)', color: 'var(--accent-danger)', border: 'rgba(239, 68, 68, 0.35)' }
                    : s.required_role === 'readonly'
                      ? { bg: 'rgba(16, 185, 129, 0.14)', color: 'var(--accent-success)', border: 'rgba(16, 185, 129, 0.35)' }
                      : { bg: 'rgba(56, 189, 248, 0.14)', color: 'var(--primary)', border: 'rgba(56, 189, 248, 0.35)' };

                return (
                  <div
                    key={s.id}
                    onClick={() => { applySelectedScript(s); setRunResult(null); }}
                    style={{
                      padding: '0.75rem 1rem',
                      borderRadius: '8px',
                      background: isSelected ? 'var(--glass-bg-active)' : 'var(--surface-panel-muted)',
                      border: `1px solid ${isSelected ? 'var(--primary)' : 'var(--glass-border)'}`,
                      cursor: 'pointer',
                      opacity: isEnabled ? 1 : 0.6,
                      transition: 'all 0.15s'
                    }}
                  >
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: '0.5rem' }}>
                      <div style={{ display: 'flex', flexDirection: 'column' }}>
                        <span style={{ fontWeight: 600, fontSize: '0.85rem' }}>{s.name}</span>
                        <span style={{ fontSize: '0.68rem', color: 'var(--text-dim)', marginTop: '0.15rem' }}>
                          {s.category || 'Administration'} {s.is_builtin ? '• Built-in' : '• Custom'}
                        </span>
                      </div>

                      {canMutate && (
                        <button
                          onClick={(e) => handleToggleEnabled(s, e)}
                          title={isEnabled ? 'Click to disable script' : 'Click to enable script'}
                          style={{
                            background: 'none',
                            border: 'none',
                            cursor: 'pointer',
                            color: isEnabled ? 'var(--accent-success)' : 'var(--text-dim)',
                            padding: 0
                          }}
                        >
                          {isEnabled ? <ToggleRight size={22} /> : <ToggleLeft size={22} />}
                        </button>
                      )}
                    </div>

                    <div style={{ display: 'flex', gap: '0.4rem', marginTop: '0.45rem', alignItems: 'center', flexWrap: 'wrap' }}>
                      <span className="status-pill status-reboot" style={{ fontSize: '0.62rem', padding: '0.1rem 0.4rem' }}>
                        {s.language}
                      </span>
                      <span
                        style={{
                          fontSize: '0.62rem',
                          padding: '0.1rem 0.4rem',
                          borderRadius: '4px',
                          background: s.tenant_id ? 'rgba(245, 158, 11, 0.15)' : 'rgba(56, 189, 248, 0.15)',
                          color: s.tenant_id ? 'var(--accent-warning)' : 'var(--primary)',
                          border: `1px solid ${s.tenant_id ? 'rgba(245, 158, 11, 0.3)' : 'rgba(56, 189, 248, 0.3)'}`,
                          fontWeight: 600
                        }}
                      >
                        {s.tenant_id ? (tenantMap[s.tenant_id] || 'Client-Specific') : 'Global'}
                      </span>
                      <span
                        style={{
                          fontSize: '0.62rem',
                          padding: '0.1rem 0.4rem',
                          borderRadius: '4px',
                          background: roleBadgeStyle.bg,
                          color: roleBadgeStyle.color,
                          border: `1px solid ${roleBadgeStyle.border}`,
                          fontWeight: 600
                        }}
                      >
                        {s.required_role ? s.required_role.toUpperCase() : 'TECH'}
                      </span>
                      {!isEnabled && (
                        <span style={{ fontSize: '0.62rem', color: 'var(--accent-danger)', marginLeft: 'auto', fontWeight: 600 }}>
                          DISABLED
                        </span>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>

            {/* Script Editor & Mass Orchestration Target Selector */}
            {selectedScript && (
              <div className="glass-card" style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', flexWrap: 'wrap', gap: '1rem' }}>
                  <div>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '0.65rem' }}>
                      <h3 style={{ fontSize: '1.2rem', fontWeight: 600, margin: 0 }}>{selectedScript.name}</h3>
                      {(selectedScript.enabled ?? 1) === 0 ? (
                        <span style={{ fontSize: '0.7rem', padding: '0.2rem 0.6rem', borderRadius: '4px', background: 'rgba(239, 68, 68, 0.2)', color: 'var(--accent-danger)', border: '1px solid rgba(239, 68, 68, 0.4)' }}>
                          Disabled
                        </span>
                      ) : (
                        <span style={{ fontSize: '0.7rem', padding: '0.2rem 0.6rem', borderRadius: '4px', background: 'rgba(16, 185, 129, 0.2)', color: 'var(--accent-success)', border: '1px solid rgba(16, 185, 129, 0.4)' }}>
                          Active
                        </span>
                      )}
                      <span style={{ fontSize: '0.7rem', color: 'var(--text-dim)' }}>
                        Access Tier: <strong>{selectedScript.required_role?.toUpperCase() || 'TECHNICIAN'}</strong>
                      </span>
                    </div>
                    <p style={{ fontSize: '0.8rem', color: 'var(--text-muted)', margin: '0.35rem 0 0 0' }}>{selectedScript.description}</p>
                  </div>

                  <div style={{ display: 'flex', gap: '0.5rem', alignItems: 'center', flexWrap: 'wrap' }}>
                    {canMutate && (
                      <>
                        <button
                          className="btn-glass"
                          onClick={(e) => handleToggleEnabled(selectedScript, e)}
                          title={(selectedScript.enabled ?? 1) !== 0 ? 'Disable Script' : 'Enable Script'}
                        >
                          {(selectedScript.enabled ?? 1) !== 0 ? <ToggleRight size={16} color="var(--accent-success)" /> : <ToggleLeft size={16} color="var(--text-dim)" />}
                          <span>{(selectedScript.enabled ?? 1) !== 0 ? 'Enabled' : 'Disabled'}</span>
                        </button>
                        <button
                          className="btn-glass"
                          onClick={() => handleOpenVersionHistory(selectedScript.id)}
                          title="View Script Revision History & Rollback"
                        >
                          <History size={14} />
                          <span>Versions</span>
                        </button>
                        <button
                          className="btn-glass"
                          onClick={() => {
                            if (editingCode) {
                              setEditingCode(false);
                            } else {
                              setEditedCodeBuffer(selectedScript.code);
                              setEditingCode(true);
                            }
                          }}
                        >
                          <Edit3 size={14} />
                          <span>{editingCode ? 'Cancel Edit' : 'Edit'}</span>
                        </button>
                        {editingCode && (
                          <button className="btn-glass btn-primary" onClick={handleSaveEditedCode}>
                            <Check size={14} /> Save Code
                          </button>
                        )}
                        {!selectedScript.is_builtin && (
                          <button className="btn-glass btn-icon" title="Delete Custom Script" onClick={handleDeleteSelectedScript}>
                            <Trash2 size={14} color="var(--accent-danger)" />
                          </button>
                        )}
                      </>
                    )}
                    <button className="btn-glass" onClick={handleCopyCode}>
                      {copied ? <Check size={14} color="var(--accent-success)" /> : <Copy size={14} />}
                      <span>{copied ? 'Copied' : 'Copy'}</span>
                    </button>
                    {canMutate && (
                      <button
                        className="btn-glass btn-primary"
                        onClick={handleRunMass}
                        disabled={running || (selectedScript.enabled ?? 1) === 0}
                        title={(selectedScript.enabled ?? 1) === 0 ? 'Script is disabled' : 'Execute script across targets'}
                      >
                        <Play size={14} />
                        <span>{running ? 'Dispatching...' : 'Mass Execute'}</span>
                      </button>
                    )}
                  </div>
                </div>

                {/* Code Viewer / Editor */}
                {editingCode ? (
                  <div style={{ display: 'flex', flexDirection: 'column', gap: '0.65rem' }}>
                    <textarea
                      rows={9}
                      className="glass-input"
                      style={{ fontFamily: 'var(--font-mono)', fontSize: '0.8rem', resize: 'vertical' }}
                      value={editedCodeBuffer}
                      onChange={(e) => setEditedCodeBuffer(e.target.value)}
                    />
                    <label style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', fontSize: '0.76rem', color: 'var(--text-muted)' }}>
                      Time limit
                      <input
                        type="number"
                        min={5}
                        max={3600}
                        step={5}
                        className="glass-input"
                        style={{ width: '6.5rem', fontSize: '0.76rem' }}
                        value={editTimeoutSec}
                        onChange={(e) => setEditTimeoutSec(Number(e.target.value) || 0)}
                        onBlur={() => setEditTimeoutSec(clampTimeoutSec(editTimeoutSec))}
                      />
                      seconds (5 to 3600). The run is stopped and marked Timed Out after this.
                    </label>
                    <div style={{ display: 'grid', gridTemplateColumns: '1fr 0.85fr 1fr 1fr', gap: '0.5rem', background: 'rgba(56, 189, 248, 0.05)', padding: '0.65rem', borderRadius: '8px', border: '1px solid rgba(56, 189, 248, 0.2)' }}>
                      <input
                        type="text"
                        className="glass-input"
                        style={{ fontSize: '0.74rem' }}
                        list="cf-keys-datalist"
                        placeholder="Custom Field Key (e.g. bios_status)"
                        value={editCfKey}
                        onChange={(e) => setEditCfKey(e.target.value)}
                      />
                      <select
                        className="glass-select"
                        style={{ fontSize: '0.74rem' }}
                        value={editCfMode}
                        onChange={(e) => setEditCfMode(e.target.value as CustomFieldExtractMode)}
                      >
                        <option value="markers">Structured Field Output</option>
                        <option value="raw">Save Output to Field</option>
                        <option value="json">Extract JSON Value to Field</option>
                        <option value="regex">Regex Capture Group</option>
                      </select>
                      <input
                        type="text"
                        className="glass-input"
                        style={{ fontSize: '0.74rem' }}
                        placeholder="Regex / JSON path (optional)"
                        value={editCfPattern}
                        onChange={(e) => setEditCfPattern(e.target.value)}
                      />
                      <input
                        type="text"
                        className="glass-input"
                        style={{ fontSize: '0.74rem' }}
                        placeholder="Revision change note (optional)"
                        value={changeNoteBuffer}
                        onChange={(e) => setChangeNoteBuffer(e.target.value)}
                      />
                    </div>
                  </div>
                ) : (
                  <div className="terminal-window" style={{ height: '210px', overflowY: 'auto' }}>
                    {selectedScript.code}
                  </div>
                )}

                {/* Per-Script Dual-Control Approval Policy */}
                <div
                  id="script-approval-policy-bar"
                  style={{
                    background: 'var(--surface-panel-muted)',
                    border: '1px solid var(--glass-border)',
                    borderRadius: '8px',
                    padding: '0.85rem',
                    display: 'flex',
                    justifyContent: 'space-between',
                    alignItems: 'center',
                    flexWrap: 'wrap',
                    gap: '0.85rem'
                  }}
                >
                  <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                    <ShieldCheck size={16} color="var(--primary)" />
                    <div>
                      <div style={{ fontSize: '0.78rem', fontWeight: 600 }}>
                        Per-Script Dual-Control Approval Policy
                      </div>
                      <div style={{ fontSize: '0.7rem', color: 'var(--text-muted)' }}>
                        Override the global script execution approval policy for this script
                      </div>
                    </div>
                    {!isStrictSuperAdmin && (
                      <span
                        className="status-pill status-offline"
                        style={{ fontSize: '0.66rem', padding: '0.15rem 0.5rem', marginLeft: '0.35rem' }}
                        title="Only MSP Super Admins can modify per-script approval policies"
                      >
                        <Lock size={10} /> Locked (Super Admin Only)
                      </span>
                    )}
                  </div>

                  <div style={{ display: 'flex', alignItems: 'center', gap: '0.55rem', flexWrap: 'wrap' }}>
                    <select
                      className="glass-select"
                      style={{ width: 'auto', fontSize: '0.76rem', padding: '0.35rem 0.65rem' }}
                      disabled={!isStrictSuperAdmin}
                      value={editApprovalMode}
                      aria-label="Script Approval Policy"
                      id="select-script-approval-policy"
                      onChange={(e) => {
                        const mode = e.target.value as ScriptApprovalMode;
                        setEditApprovalMode(mode);
                        if (mode === 'multi_admin' || mode === 'multi_super_admin') {
                          setEditApprovalRequiredCount((prev) => Math.max(1, prev));
                        } else {
                          setEditApprovalRequiredCount(1);
                        }
                      }}
                    >
                      {SCRIPT_APPROVAL_MODE_OPTIONS.map((opt) => (
                        <option key={opt.value} value={opt.value}>
                          {opt.label}
                        </option>
                      ))}
                    </select>

                    <div style={{ display: 'flex', alignItems: 'center', gap: '0.35rem' }}>
                      <span style={{ fontSize: '0.72rem', color: 'var(--text-dim)' }}>Required Approvers:</span>
                      <input
                        type="number"
                        className="glass-input"
                        style={{ width: '64px', fontSize: '0.76rem', padding: '0.32rem 0.5rem' }}
                        min={1}
                        max={20}
                        disabled={
                          !isStrictSuperAdmin ||
                          (editApprovalMode !== 'multi_admin' && editApprovalMode !== 'multi_super_admin')
                        }
                        value={editApprovalRequiredCount}
                        aria-label="Required Approvers"
                        id="input-script-required-approvers"
                        onChange={(e) =>
                          setEditApprovalRequiredCount(
                            Math.max(1, Math.min(20, Number(e.target.value) || 1))
                          )
                        }
                      />
                    </div>

                    {isStrictSuperAdmin && (
                      <button
                        type="button"
                        className="btn-glass btn-primary"
                        style={{ fontSize: '0.74rem', padding: '0.35rem 0.75rem' }}
                        disabled={savingApprovalPolicy}
                        onClick={() => void handleSaveApprovalPolicy()}
                        id="btn-save-script-approval-policy"
                      >
                        <Check size={13} /> {savingApprovalPolicy ? 'Saving...' : 'Save Policy'}
                      </button>
                    )}
                  </div>
                </div>

                {/* Script Parameters Form (if defined on script) */}
                {activeParamDefs.length > 0 && (
                  <div style={{ background: 'rgba(56, 189, 248, 0.05)', border: '1px solid rgba(56, 189, 248, 0.25)', borderRadius: '8px', padding: '0.85rem' }}>
                    <div style={{ fontSize: '0.78rem', fontWeight: 700, color: 'var(--primary)', marginBottom: '0.55rem' }}>
                      Script Input Parameters
                    </div>
                    <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))', gap: '0.75rem' }}>
                      {activeParamDefs.map((pd) => (
                        <div key={pd.name}>
                          <label style={{ fontSize: '0.74rem', color: 'var(--text-dim)', display: 'block', marginBottom: '0.2rem' }}>
                            {pd.label || pd.name} {pd.required ? '*' : ''}
                          </label>
                          {(pd.type === 'select' || pd.type === 'choice') && (pd.options || pd.choices) ? (
                            <select
                              className="glass-select"
                              style={{ fontSize: '0.78rem' }}
                              value={typedParamValues[pd.name] ?? ''}
                              onChange={(e) => setTypedParamValues({ ...typedParamValues, [pd.name]: e.target.value })}
                            >
                              {(pd.options || pd.choices || []).map((opt) => (
                                <option key={opt} value={opt}>{opt}</option>
                              ))}
                            </select>
                          ) : pd.type === 'boolean' ? (
                            <select
                              className="glass-select"
                              style={{ fontSize: '0.78rem' }}
                              value={typedParamValues[pd.name] ?? 'true'}
                              onChange={(e) => setTypedParamValues({ ...typedParamValues, [pd.name]: e.target.value })}
                            >
                              <option value="true">True</option>
                              <option value="false">False</option>
                            </select>
                          ) : (
                            <input
                              type={pd.type === 'secret' ? 'password' : pd.type === 'number' ? 'number' : 'text'}
                              className="glass-input"
                              style={{ fontSize: '0.78rem' }}
                              value={typedParamValues[pd.name] ?? ''}
                              onChange={(e) => setTypedParamValues({ ...typedParamValues, [pd.name]: e.target.value })}
                            />
                          )}
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {/* Execution Context & Parameters Bar */}
                <div style={{ display: 'grid', gridTemplateColumns: '1fr 220px', gap: '1rem', background: 'var(--surface-panel-muted)', padding: '0.85rem', borderRadius: '8px', border: '1px solid var(--glass-border)' }}>
                  <div>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '0.35rem' }}>
                      <label style={{ fontSize: '0.75rem', fontWeight: 600, color: 'var(--text-dim)' }}>
                        Runtime Parameters &amp; Flags:
                      </label>
                      <div style={{ display: 'flex', gap: '0.35rem' }}>
                        <button
                          type="button"
                          className="btn-glass"
                          style={{ padding: '0.15rem 0.4rem', fontSize: '0.65rem' }}
                          onClick={() => insertToken('$vitrine.device.hostname')}
                        >
                          <Sparkles size={10} /> $device.hostname
                        </button>
                        <button
                          type="button"
                          className="btn-glass"
                          style={{ padding: '0.15rem 0.4rem', fontSize: '0.65rem' }}
                          onClick={() => insertToken('$vitrine.device.client_id')}
                        >
                          $device.client_id
                        </button>
                        <button
                          type="button"
                          className="btn-glass"
                          style={{ padding: '0.15rem 0.4rem', fontSize: '0.65rem' }}
                          onClick={() => insertToken('$vitrine.custom.asset_tag')}
                        >
                          $custom.asset_tag
                        </button>
                      </div>
                    </div>
                    <input
                      type="text"
                      className="glass-input"
                      style={{ fontSize: '0.8rem', padding: '0.4rem 0.65rem' }}
                      placeholder="e.g. -Force -TargetPort 8443 $vitrine.device.hostname"
                      value={scriptParams}
                      onChange={(e) => setScriptParams(e.target.value)}
                    />
                  </div>

                  <div>
                    <label style={{ fontSize: '0.75rem', fontWeight: 600, color: 'var(--text-dim)', display: 'block', marginBottom: '0.35rem' }}>
                      Execution Context:
                    </label>
                    <div style={{ display: 'flex', gap: '0.5rem' }}>
                      <button
                        type="button"
                        className={`btn-glass ${runAsContext === 'system' ? 'btn-primary' : ''}`}
                        style={{ flex: 1, padding: '0.4rem 0.5rem', fontSize: '0.75rem' }}
                        onClick={() => setRunAsContext('system')}
                      >
                        <Shield size={12} /> SYSTEM
                      </button>
                      <button
                        type="button"
                        className={`btn-glass ${runAsContext === 'user' ? 'btn-primary' : ''}`}
                        style={{ flex: 1, padding: '0.4rem 0.5rem', fontSize: '0.75rem' }}
                        onClick={() => setRunAsContext('user')}
                      >
                        <User size={12} /> User (GUI)
                      </button>
                    </div>
                  </div>
                </div>

                {/* Target Devices Selector */}
                <div style={{ borderTop: '1px solid var(--glass-border)', paddingTop: '1rem' }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '0.75rem', flexWrap: 'wrap', gap: '0.75rem' }}>
                    <span style={{ fontSize: '0.8rem', fontWeight: 600, color: 'var(--text-dim)' }}>
                      TARGET DISPATCH SCOPE ({selectedDeviceIds.length} of {devices.length} selected{runSmartGroupId ? ' + Dynamic Smart Group' : ''})
                    </span>
                    <div style={{ display: 'flex', gap: '0.5rem', alignItems: 'center', flexWrap: 'wrap' }}>
                      <select
                        className="glass-select"
                        style={{ padding: '0.22rem 0.55rem', fontSize: '0.74rem', width: 'auto' }}
                        value={runSmartGroupId}
                        onChange={(e) => setRunSmartGroupId(e.target.value)}
                      >
                        <option value="">-- Optional Smart Group Target --</option>
                        {smartGroups.map((sg) => (
                          <option key={sg.id} value={sg.id}>
                            Smart Group: {sg.name}
                          </option>
                        ))}
                      </select>
                      <button
                        className="btn-glass"
                        style={{ padding: '0.2rem 0.5rem', fontSize: '0.72rem' }}
                        onClick={() => setSelectedDeviceIds(devices.map((d) => d.id))}
                      >
                        Select All
                      </button>
                      <button
                        className="btn-glass"
                        style={{ padding: '0.2rem 0.5rem', fontSize: '0.72rem' }}
                        onClick={() => {
                          setSelectedDeviceIds([]);
                          setRunSmartGroupId('');
                        }}
                      >
                        Clear
                      </button>
                    </div>
                  </div>

                  <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(220px, 1fr))', gap: '0.65rem' }}>
                    {devices.map((d) => {
                      const isChecked = selectedDeviceIds.includes(d.id);
                      return (
                        <label
                          key={d.id}
                          style={{
                            display: 'flex',
                            alignItems: 'center',
                            gap: '0.5rem',
                            padding: '0.5rem 0.75rem',
                            background: isChecked ? 'var(--glass-bg-active)' : 'var(--surface-panel-muted)',
                            border: `1px solid ${isChecked ? 'var(--primary)' : 'var(--glass-border)'}`,
                            borderRadius: '6px',
                            cursor: 'pointer',
                            fontSize: '0.8rem'
                          }}
                        >
                          <input
                            type="checkbox"
                            checked={isChecked}
                            onChange={() => toggleDeviceSelection(d.id)}
                          />
                          <span>{d.hostname}</span>
                          <span style={{ fontSize: '0.7rem', color: 'var(--text-dim)', marginLeft: 'auto' }}>{d.device_role}</span>
                        </label>
                      );
                    })}
                  </div>
                </div>

                {/* Dual-Control Approval Queued Banner (HTTP 202) */}
                {pendingApprovalNotice && (
                  <div
                    id="script-approval-required-banner"
                    style={{
                      background: 'rgba(245, 158, 11, 0.14)',
                      border: '1px solid rgba(245, 158, 11, 0.42)',
                      padding: '0.9rem 1.15rem',
                      borderRadius: '8px',
                      display: 'flex',
                      alignItems: 'flex-start',
                      gap: '0.75rem'
                    }}
                  >
                    <Clock size={18} color="var(--accent-warning)" style={{ flexShrink: 0, marginTop: '0.12rem' }} />
                    <div style={{ fontSize: '0.8rem', color: 'var(--text-main)', display: 'flex', flexDirection: 'column', gap: '0.25rem' }}>
                      <strong style={{ color: 'var(--accent-warning)' }}>
                        Dual-Control Peer Approval Required — Execution Queued
                      </strong>
                      <div>
                        {pendingApprovalNotice.message ||
                          'This script execution requires peer approval before dispatching to endpoints.'}
                      </div>
                      <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)', display: 'flex', gap: '0.85rem', flexWrap: 'wrap' }}>
                        {pendingApprovalNotice.request?.id && (
                          <span>
                            Request ID: <code style={{ color: 'var(--primary)', fontWeight: 700 }}>{pendingApprovalNotice.request.id}</code>
                          </span>
                        )}
                        {pendingApprovalNotice.request?.approval_mode && (
                          <span>
                            Required Mode:{' '}
                            <strong>
                              {SCRIPT_APPROVAL_MODE_LABELS[pendingApprovalNotice.request.approval_mode] ||
                                pendingApprovalNotice.request.approval_mode}
                            </strong>
                          </span>
                        )}
                        {pendingApprovalNotice.request?.required_approvals !== undefined && (
                          <span>
                            Required Approvers: <strong>{pendingApprovalNotice.request.required_approvals}</strong>
                          </span>
                        )}
                      </div>
                    </div>
                  </div>
                )}

                {/* Mass Run Output Banner */}
                {runResult && (
                  <div style={{ background: 'rgba(16, 185, 129, 0.12)', border: '1px solid rgba(16, 185, 129, 0.3)', padding: '0.85rem 1.25rem', borderRadius: '8px', display: 'flex', alignItems: 'center', gap: '0.75rem' }}>
                    <CheckCircle2 size={18} color="var(--accent-success)" />
                    <div style={{ fontSize: '0.82rem', color: 'var(--accent-success)' }}>
                      Execution Dispatched: Script executed across <strong>{runResult.dispatchedCount} endpoints</strong> under <strong>{runAsContext.toUpperCase()}</strong> authority. Execution ID: <code>{runResult.executionId}</code>.
                    </div>
                  </div>
                )}

                {/* Live Script Execution History & Stdout/Stderr Output Log */}
                <div style={{ borderTop: '1px solid var(--glass-border)', paddingTop: '1rem' }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '0.65rem' }}>
                    <span style={{ fontSize: '0.8rem', fontWeight: 700, color: 'var(--text-dim)' }}>
                      RECENT EXECUTION OUTPUTS ({executions.length})
                    </span>
                    <button
                      type="button"
                      className="btn-glass"
                      style={{ padding: '0.2rem 0.55rem', fontSize: '0.72rem' }}
                      onClick={() => loadExecutions(selectedScript.id)}
                    >
                      <RefreshCw size={12} className={loadingExecutions ? 'spin' : ''} /> Refresh Logs
                    </button>
                  </div>
                  {executions.length === 0 ? (
                    <div style={{ fontSize: '0.78rem', color: 'var(--text-dim)' }}>
                      No execution history recorded for this script yet.
                    </div>
                  ) : (
                    <div style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem', maxHeight: '220px', overflowY: 'auto' }}>
                      {executions.slice(0, 12).map((ex) => (
                        <div
                          key={ex.id}
                          style={{
                            padding: '0.6rem 0.85rem',
                            borderRadius: '8px',
                            background: 'var(--surface-panel-muted)',
                            border: '1px solid var(--glass-border)',
                            fontSize: '0.76rem'
                          }}
                        >
                          <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '0.25rem' }}>
                            <span>
                              <strong>{ex.hostname || ex.device_id}</strong> • <code>{(ex.run_as || 'system').toUpperCase()}</code> • by {ex.triggered_by || 'Admin'}
                            </span>
                            <span style={{ color: ex.status === 'completed' || ex.exit_code === 0 ? 'var(--accent-success)' : 'var(--accent-warning)' }}>
                              {ex.status || 'completed'} (exit {ex.exit_code ?? 0}) • {ex.executed_at ? new Date(ex.executed_at).toLocaleTimeString() : ''}
                            </span>
                          </div>
                          {ex.output_log && (
                            <pre style={{ margin: 0, fontFamily: 'var(--font-mono)', fontSize: '0.72rem', color: 'var(--text-main)', whiteSpace: 'pre-wrap' }}>
                              {ex.output_log}
                            </pre>
                          )}
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              </div>
            )}
          </div>
        </>
      )}

      {/* New Automation Script Modal */}
      {showAddModal && (
        <div
          style={{
            position: 'fixed',
            inset: 0,
            background: 'rgba(0, 0, 0, 0.7)',
            backdropFilter: 'blur(8px)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            zIndex: 1000,
            padding: '1.5rem'
          }}
          onClick={() => setShowAddModal(false)}
        >
          <div
            className="glass-card"
            style={{
              width: '100%',
              maxWidth: '680px',
              maxHeight: '90vh',
              overflowY: 'auto',
              display: 'flex',
              flexDirection: 'column',
              gap: '1.1rem',
              padding: '1.75rem',
              border: '1px solid var(--glass-border)',
              boxShadow: '0 25px 50px -12px rgba(15, 23, 42, 0.35)'
            }}
            onClick={(e) => e.stopPropagation()}
          >
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                <Plus size={18} color="var(--primary)" />
                <h3 style={{ fontSize: '1.25rem', fontWeight: 700, margin: 0 }}>Add Automation Script</h3>
              </div>
              <button
                onClick={() => setShowAddModal(false)}
                style={{ background: 'none', border: 'none', color: 'var(--text-dim)', cursor: 'pointer' }}
              >
                <X size={18} />
              </button>
            </div>

            <form onSubmit={handleCreateScript} style={{ display: 'flex', flexDirection: 'column', gap: '0.9rem' }}>
              <div>
                <label style={{ fontSize: '0.8rem', fontWeight: 600, color: 'var(--text-dim)', display: 'block', marginBottom: '0.35rem' }}>
                  Script Name *
                </label>
                <input
                  type="text"
                  required
                  className="glass-input"
                  placeholder="e.g. Purge Printer Spooler & Reset Service"
                  value={newScriptName}
                  onChange={(e) => setNewScriptName(e.target.value)}
                />
              </div>

              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '1rem' }}>
                <div>
                  <label style={{ fontSize: '0.8rem', fontWeight: 600, color: 'var(--text-dim)', display: 'block', marginBottom: '0.35rem' }}>
                    Client Scope
                  </label>
                  <select
                    className="glass-select"
                    value={newScriptTenantId}
                    onChange={(e) => setNewScriptTenantId(e.target.value)}
                  >
                    <option value="">Global (All Clients / Tenants)</option>
                    {tenants.map((t) => (
                      <option key={t.id} value={t.id}>Client: {t.name}</option>
                    ))}
                  </select>
                </div>

                <div>
                  <label style={{ fontSize: '0.8rem', fontWeight: 600, color: 'var(--text-dim)', display: 'block', marginBottom: '0.35rem' }}>
                    Category
                  </label>
                  <select
                    className="glass-select"
                    value={newScriptCategory}
                    onChange={(e) => setNewScriptCategory(e.target.value)}
                  >
                    <option value="Administration">Administration</option>
                    <option value="Maintenance">Maintenance</option>
                    <option value="Remediation">Remediation</option>
                    <option value="Security">Security</option>
                    <option value="Diagnostics">Diagnostics</option>
                    <option value="Custom">Custom</option>
                  </select>
                </div>
              </div>

              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '1rem' }}>
                <div>
                  <label style={{ fontSize: '0.8rem', fontWeight: 600, color: 'var(--text-dim)', display: 'block', marginBottom: '0.35rem' }}>
                    Language
                  </label>
                  <select
                    className="glass-select"
                    value={newScriptLang}
                    onChange={(e) => setNewScriptLang(e.target.value as 'powershell' | 'batch' | 'bash' | 'python')}
                  >
                    <option value="powershell">PowerShell</option>
                    <option value="batch">Batch / CMD</option>
                    <option value="bash">Bash / Shell</option>
                    <option value="python">Python</option>
                  </select>
                </div>

                <div>
                  <label style={{ fontSize: '0.8rem', fontWeight: 600, color: 'var(--text-dim)', display: 'block', marginBottom: '0.35rem' }}>
                    Required RBAC Role
                  </label>
                  <select
                    className="glass-select"
                    value={newScriptRole}
                    onChange={(e) => setNewScriptRole(e.target.value as 'admin' | 'technician' | 'readonly')}
                  >
                    <option value="technician">Technician+</option>
                    <option value="admin">MSP Super Admin Only</option>
                    <option value="readonly">Read-Only (Audit / Inspect)</option>
                  </select>
                </div>
              </div>

              <div style={{ display: 'grid', gridTemplateColumns: '1fr 0.6fr', gap: '1rem', alignItems: 'end' }}>
                <div>
                  <label style={{ fontSize: '0.8rem', fontWeight: 600, color: 'var(--text-dim)', display: 'flex', alignItems: 'center', gap: '0.4rem', marginBottom: '0.35rem' }}>
                    <span>Approval Policy</span>
                    {!isStrictSuperAdmin && (
                      <span className="status-pill status-offline" style={{ fontSize: '0.62rem', padding: '0.08rem 0.4rem' }}>
                        <Lock size={9} /> Super Admin Only
                      </span>
                    )}
                  </label>
                  <select
                    className="glass-select"
                    disabled={!isStrictSuperAdmin}
                    value={newApprovalMode}
                    onChange={(e) => {
                      const mode = e.target.value as ScriptApprovalMode;
                      setNewApprovalMode(mode);
                      if (mode === 'multi_admin' || mode === 'multi_super_admin') {
                        setNewApprovalRequiredCount((prev) => Math.max(1, prev));
                      } else {
                        setNewApprovalRequiredCount(1);
                      }
                    }}
                  >
                    {SCRIPT_APPROVAL_MODE_OPTIONS.map((opt) => (
                      <option key={opt.value} value={opt.value}>
                        {opt.label}
                      </option>
                    ))}
                  </select>
                </div>

                <div>
                  <label style={{ fontSize: '0.8rem', fontWeight: 600, color: 'var(--text-dim)', display: 'block', marginBottom: '0.35rem' }}>
                    Required Approvers
                  </label>
                  <input
                    type="number"
                    className="glass-input"
                    min={1}
                    max={20}
                    disabled={
                      !isStrictSuperAdmin ||
                      (newApprovalMode !== 'multi_admin' && newApprovalMode !== 'multi_super_admin')
                    }
                    value={newApprovalRequiredCount}
                    onChange={(e) =>
                      setNewApprovalRequiredCount(
                        Math.max(1, Math.min(20, Number(e.target.value) || 1))
                      )
                    }
                  />
                </div>
              </div>

              {/* Typed Parameter Schema Builder */}
              <div style={{ background: 'var(--surface-panel-muted)', border: '1px solid var(--glass-border)', borderRadius: '8px', padding: '0.8rem' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '0.45rem' }}>
                  <span style={{ fontSize: '0.78rem', fontWeight: 600, color: 'var(--primary)' }}>
                    Typed Runtime Variables (Optional)
                  </span>
                  <button
                    type="button"
                    className="btn-glass"
                    style={{ fontSize: '0.72rem', padding: '0.2rem 0.5rem' }}
                    onClick={() =>
                      setNewParamDefs([
                        ...newParamDefs,
                        { name: 'TARGET_PORT', label: 'Target Port', type: 'string', default: '443' }
                      ])
                    }
                  >
                    <Plus size={12} /> Add Variable
                  </button>
                </div>
                {newParamDefs.map((pd, idx) => (
                  <div key={idx} style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 0.8fr 0.8fr auto', gap: '0.4rem', marginBottom: '0.35rem' }}>
                    <input
                      className="glass-input"
                      style={{ fontSize: '0.74rem' }}
                      placeholder="ENV_KEY"
                      value={pd.name}
                      onChange={(e) => {
                        const copy = [...newParamDefs];
                        copy[idx] = { ...copy[idx], name: e.target.value.toUpperCase().replace(/[^A-Z0-9_]/g, '_') };
                        setNewParamDefs(copy);
                      }}
                    />
                    <input
                      className="glass-input"
                      style={{ fontSize: '0.74rem' }}
                      placeholder="Display Label"
                      value={pd.label}
                      onChange={(e) => {
                        const copy = [...newParamDefs];
                        copy[idx] = { ...copy[idx], label: e.target.value };
                        setNewParamDefs(copy);
                      }}
                    />
                    <select
                      className="glass-select"
                      style={{ fontSize: '0.74rem' }}
                      value={pd.type}
                      onChange={(e) => {
                        const copy = [...newParamDefs];
                        copy[idx] = { ...copy[idx], type: e.target.value as NonNullable<ScriptParameterDef['type']> };
                        setNewParamDefs(copy);
                      }}
                    >
                      <option value="string">String</option>
                      <option value="number">Number</option>
                      <option value="boolean">Boolean</option>
                      <option value="secret">Secret</option>
                    </select>
                    <input
                      className="glass-input"
                      style={{ fontSize: '0.74rem' }}
                      placeholder="Default"
                      value={String(pd.default ?? '')}
                      onChange={(e) => {
                        const copy = [...newParamDefs];
                        copy[idx] = { ...copy[idx], default: e.target.value };
                        setNewParamDefs(copy);
                      }}
                    />
                    <button
                      type="button"
                      className="btn-glass btn-icon"
                      onClick={() => setNewParamDefs(newParamDefs.filter((_, i) => i !== idx))}
                    >
                      <Trash2 size={12} color="var(--accent-danger)" />
                    </button>
                  </div>
                ))}
              </div>

              <div>
                <label style={{ fontSize: '0.8rem', fontWeight: 600, color: 'var(--text-dim)', display: 'block', marginBottom: '0.35rem' }}>
                  Description
                </label>
                <input
                  type="text"
                  className="glass-input"
                  placeholder="e.g. Stops spooler, deletes corrupt queue files in Spool\PRINTERS, and restarts service"
                  value={newScriptDesc}
                  onChange={(e) => setNewScriptDesc(e.target.value)}
                />
              </div>

              <div>
                <label style={{ fontSize: '0.8rem', fontWeight: 600, color: 'var(--text-dim)', display: 'block', marginBottom: '0.35rem' }}>
                  Script Content / Code *
                </label>
                <textarea
                  required
                  rows={7}
                  className="glass-input"
                  style={{ fontFamily: 'monospace', fontSize: '0.82rem', resize: 'vertical' }}
                  placeholder="# Access typed variables via $env:VITRINE_PARAM_KEY or emit VITRINE_CF_SET:key=value"
                  value={newScriptCode}
                  onChange={(e) => setNewScriptCode(e.target.value)}
                />
              </div>

              <label style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', fontSize: '0.76rem', color: 'var(--text-muted)' }}>
                      Time limit
                      <input
                        type="number"
                        min={5}
                        max={3600}
                        step={5}
                        className="glass-input"
                        style={{ width: '6.5rem', fontSize: '0.76rem' }}
                        value={newTimeoutSec}
                        onChange={(e) => setNewTimeoutSec(Number(e.target.value) || 0)}
                        onBlur={() => setNewTimeoutSec(clampTimeoutSec(newTimeoutSec))}
                      />
                      seconds (5 to 3600). The run is stopped and marked Timed Out after this.
                    </label>


              <div style={{ display: 'grid', gridTemplateColumns: '1fr 0.9fr 1fr', gap: '0.6rem', background: 'rgba(56, 189, 248, 0.05)', padding: '0.65rem', borderRadius: '8px', border: '1px solid rgba(56, 189, 248, 0.2)' }}>
                <input
                  type="text"
                  className="glass-input"
                  style={{ fontSize: '0.76rem' }}
                  list="cf-keys-datalist"
                  placeholder="Output → Custom Field Key (optional)"
                  value={newCfKey}
                  onChange={(e) => setNewCfKey(e.target.value)}
                />
                <select
                  className="glass-select"
                  style={{ fontSize: '0.76rem' }}
                  value={newCfMode}
                  onChange={(e) => setNewCfMode(e.target.value as CustomFieldExtractMode)}
                >
                  <option value="markers">Inline Markers (VITRINE_CF_SET)</option>
                  <option value="raw">Raw Output → Key</option>
                  <option value="json">JSON Output / Dot-Path</option>
                  <option value="regex">Regex Capture</option>
                </select>
                <input
                  type="text"
                  className="glass-input"
                  style={{ fontSize: '0.76rem' }}
                  placeholder="Regex or JSON key path"
                  value={newCfPattern}
                  onChange={(e) => setNewCfPattern(e.target.value)}
                />
              </div>
              <datalist id="cf-keys-datalist">
                {customFields.map((cf) => (
                  <option key={cf.id} value={cf.key}>{cf.label}</option>
                ))}
              </datalist>

              <label style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', cursor: 'pointer', fontSize: '0.85rem' }}>
                <input
                  type="checkbox"
                  checked={newScriptEnabled}
                  onChange={(e) => setNewScriptEnabled(e.target.checked)}
                />
                <span>Enabled by Default</span>
              </label>

              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.75rem' }}>
                <button type="button" className="btn-glass" onClick={() => setShowAddModal(false)}>
                  Cancel
                </button>
                <button type="submit" disabled={savingNewScript} className="btn-glass btn-primary">
                  {savingNewScript ? 'Saving Script...' : 'Save & Publish to Library'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Create Recurring Cron Automation Modal */}
      {showCreateScheduleModal && (
        <div className="modal-overlay" onClick={() => setShowCreateScheduleModal(false)}>
          <div className="glass-modal" style={{ maxWidth: '500px', padding: '1.5rem' }} onClick={(e) => e.stopPropagation()}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '1rem' }}>
              <h3 style={{ margin: 0, fontSize: '1.1rem', fontWeight: 700 }}>Create Recurring Cron Automation</h3>
              <button className="btn-glass btn-icon" onClick={() => setShowCreateScheduleModal(false)}>
                <X size={16} />
              </button>
            </div>
            <form onSubmit={handleCreateAutomation} style={{ display: 'flex', flexDirection: 'column', gap: '0.85rem' }}>
              <div>
                <label style={{ fontSize: '0.78rem', color: 'var(--text-dim)', display: 'block', marginBottom: '0.25rem' }}>
                  Schedule Name
                </label>
                <input
                  type="text"
                  required
                  className="glass-input"
                  placeholder="e.g. Nightly Temp Cleanup & DNS Flush"
                  value={schedName}
                  onChange={(e) => setSchedName(e.target.value)}
                />
              </div>
              <div>
                <label style={{ fontSize: '0.78rem', color: 'var(--text-dim)', display: 'block', marginBottom: '0.25rem' }}>
                  Automation Script
                </label>
                <select className="glass-select" value={schedScriptId} onChange={(e) => setSchedScriptId(e.target.value)}>
                  {scripts.map((s) => (
                    <option key={s.id} value={s.id}>{s.name} ({s.language})</option>
                  ))}
                </select>
              </div>
              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '0.85rem' }}>
                <div>
                  <label style={{ fontSize: '0.78rem', color: 'var(--text-dim)', display: 'block', marginBottom: '0.25rem' }}>
                    Cron Expression (UTC/Local)
                  </label>
                  <input
                    type="text"
                    required
                    className="glass-input"
                    placeholder="0 3 * * *"
                    value={schedCron}
                    onChange={(e) => setSchedCron(e.target.value)}
                  />
                </div>
                <div>
                  <label style={{ fontSize: '0.78rem', color: 'var(--text-dim)', display: 'block', marginBottom: '0.25rem' }}>
                    Run As Context
                  </label>
                  <select className="glass-select" value={schedRunAs} onChange={(e) => setSchedRunAs(e.target.value as 'system' | 'user')}>
                    <option value="system">SYSTEM / root</option>
                    <option value="user">Interactive User</option>
                  </select>
                </div>
              </div>
              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '0.85rem' }}>
                <div>
                  <label style={{ fontSize: '0.78rem', color: 'var(--text-dim)', display: 'block', marginBottom: '0.25rem' }}>
                    Target Scope Type
                  </label>
                  <select
                    className="glass-select"
                    value={schedTargetType}
                    onChange={(e) => {
                      const tt = e.target.value as ScheduledAutomation['target_type'];
                      setSchedTargetType(tt);
                      if (tt === 'tenant') setSchedTargetId(tenants[0]?.id || '');
                      else if (tt === 'smart_group') setSchedTargetId(smartGroups[0]?.id || '');
                      else if (tt === 'device') setSchedTargetId(devices[0]?.id || '');
                      else setSchedTargetId('');
                    }}
                  >
                    <option value="all">Entire Active Fleet</option>
                    <option value="tenant">Client Tenant</option>
                    <option value="smart_group">Dynamic Smart Group</option>
                    <option value="device">Single Endpoint</option>
                  </select>
                </div>
                {schedTargetType !== 'all' && (
                  <div>
                    <label style={{ fontSize: '0.78rem', color: 'var(--text-dim)', display: 'block', marginBottom: '0.25rem' }}>
                      Target Entity
                    </label>
                    <select className="glass-select" value={schedTargetId} onChange={(e) => setSchedTargetId(e.target.value)}>
                      {schedTargetType === 'tenant' && tenants.map((t) => <option key={t.id} value={t.id}>{t.name}</option>)}
                      {schedTargetType === 'smart_group' && smartGroups.map((sg) => <option key={sg.id} value={sg.id}>{sg.name}</option>)}
                      {schedTargetType === 'device' && devices.map((d) => <option key={d.id} value={d.id}>{d.hostname}</option>)}
                    </select>
                  </div>
                )}
              </div>
              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem', marginTop: '0.5rem' }}>
                <button type="button" className="btn-glass" onClick={() => setShowCreateScheduleModal(false)}>
                  Cancel
                </button>
                <button type="submit" className="btn-glass btn-primary">
                  Save Schedule
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {versionsModalOpen && selectedScript && (
        <div className="modal-backdrop" onClick={() => setVersionsModalOpen(false)}>
          <div className="glass-modal" style={{ maxWidth: '860px', width: '95vw', padding: '1.5rem' }} onClick={(e) => e.stopPropagation()}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '1rem' }}>
              <div>
                <h3 style={{ margin: 0, fontSize: '1.1rem', fontWeight: 700, display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                  <History size={18} color="var(--primary)" /> Script Version History — {selectedScript.name}
                </h3>
                <span style={{ fontSize: '0.76rem', color: 'var(--text-muted)' }}>
                  Review historical snapshots and restore any previous version with one click.
                </span>
              </div>
              <button className="btn-glass btn-icon" onClick={() => setVersionsModalOpen(false)}>
                <X size={16} />
              </button>
            </div>

            {loadingVersions ? (
              <div style={{ padding: '2rem', textAlign: 'center', color: 'var(--text-dim)' }}>Loading revision history...</div>
            ) : (
              <div style={{ display: 'grid', gridTemplateColumns: '260px 1fr', gap: '1rem', maxHeight: '62vh' }}>
                <div style={{ display: 'flex', flexDirection: 'column', gap: '0.45rem', overflowY: 'auto' }}>
                  {scriptVersions.map((v) => {
                    const active = selectedCompareVersion?.id === v.id;
                    return (
                      <div
                        key={v.id}
                        onClick={() => setSelectedCompareVersion(v)}
                        style={{
                          padding: '0.6rem 0.75rem',
                          borderRadius: '8px',
                          cursor: 'pointer',
                          background: active ? 'rgba(56, 189, 248, 0.14)' : 'var(--surface-panel)',
                          border: `1px solid ${active ? 'rgba(56, 189, 248, 0.45)' : 'var(--glass-border)'}`
                        }}
                      >
                        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                          <strong style={{ fontSize: '0.82rem', color: 'var(--primary)' }}>v{v.version_number}</strong>
                          <span style={{ fontSize: '0.68rem', color: 'var(--text-dim)' }}>
                            {new Date(v.created_at).toLocaleDateString()}
                          </span>
                        </div>
                        <div style={{ fontSize: '0.73rem', color: 'var(--text-main)', marginTop: '0.2rem' }}>
                          {v.change_note || 'Revision snapshot'}
                        </div>
                        <div style={{ fontSize: '0.68rem', color: 'var(--text-dim)', marginTop: '0.15rem' }}>
                          by {v.created_by || 'system'} • {v.language}
                        </div>
                      </div>
                    );
                  })}
                </div>

                <div style={{ display: 'flex', flexDirection: 'column', gap: '0.75rem', overflowY: 'auto' }}>
                  {selectedCompareVersion && (
                    <>
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                        <span style={{ fontSize: '0.8rem', fontWeight: 600 }}>
                          Snapshot v{selectedCompareVersion.version_number} ({new Date(selectedCompareVersion.created_at).toLocaleString()})
                        </span>
                        <button
                          type="button"
                          className="btn-glass btn-primary"
                          style={{ fontSize: '0.76rem' }}
                          disabled={rollingBackId === selectedCompareVersion.id}
                          onClick={() => handleRollbackVersion(selectedCompareVersion)}
                        >
                          <RotateCcw size={13} />
                          <span>{rollingBackId === selectedCompareVersion.id ? 'Restoring...' : `Restore v${selectedCompareVersion.version_number}`}</span>
                        </button>
                      </div>
                      <pre
                        className="terminal-window"
                        style={{ margin: 0, maxHeight: '42vh', overflow: 'auto', fontSize: '0.76rem', whiteSpace: 'pre-wrap' }}
                      >
                        {selectedCompareVersion.code}
                      </pre>
                    </>
                  )}
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      <ConfirmActionModal
        isOpen={Boolean(confirmModal)}
        onClose={() => {
          if (!confirmBusy) setConfirmModal(null);
        }}
        onConfirm={async () => {
          if (!confirmModal || confirmBusy) return;
          setConfirmBusy(true);
          try {
            await confirmModal.onConfirm();
          } finally {
            if (mountedRef.current) {
              setConfirmBusy(false);
              setConfirmModal(null);
            }
          }
        }}
        title={confirmModal?.title || ''}
        description={confirmModal?.description || ''}
        confirmLabel={confirmModal?.confirmLabel || 'Confirm'}
        variant={confirmModal?.variant || 'danger'}
        loading={confirmBusy}
      />

      <MfaChallengeModal
        isOpen={showSaveCodeMfa}
        onClose={() => setShowSaveCodeMfa(false)}
        onSuccess={() => {
          setShowSaveCodeMfa(false);
          handleSaveEditedCode();
        }}
        title="Verify Identity: Edit Protected Script"
        description="Enter your 6-digit authenticator code or recovery code to authorize modifying protected automation script code."
        secretType="script_library_write"
      />

      <MfaChallengeModal
        isOpen={showPolicyMfa}
        onClose={() => setShowPolicyMfa(false)}
        onSuccess={() => {
          setShowPolicyMfa(false);
          void handleSaveApprovalPolicy();
        }}
        title="Verify Identity: Update Script Approval Policy"
        description="Enter your 6-digit authenticator code or recovery code to authorize updating Dual-Control approval rules."
        secretType="script_approval_policy"
      />
    </div>
  );
};
