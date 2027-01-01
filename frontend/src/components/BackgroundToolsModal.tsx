import React, { useState, useEffect, useRef, useMemo } from 'react';
import {
  Terminal,
  Cpu,
  Layers,
  FileCode,
  FolderTree,
  Calendar,
  X,
  Play,
  RotateCcw,
  Square,
  Trash2,
  RefreshCw,
  Folder,
  FolderOpen,
  File,
  FileText,
  CornerLeftUp,
  Download,
  Upload,
  Search,
  Shield,
  Plus,
  Rocket,
  Check,
  ChevronRight,
  ChevronDown
} from 'lucide-react';
import { Device, ProcessItem, ProcessTreeItem, ServiceItem, EventLogItem, StartupItem } from '../types/index.js';
import { MultiTabTerminalPanel } from './MultiTabTerminalPanel.js';
import { ConfirmActionModal } from './ConfirmActionModal.js';
import { useModalScrollLock } from '../utils/modalScrollLock.js';
import { SortableTh, useTableSort } from '../utils/tableSort.js';
import {
  fetchProcesses,
  fetchProcessTree,
  killProcess,
  killProcessTree,
  fetchServices,
  manageService,
  setServiceStartupType,
  fetchRegistry,
  setRegistryValueFull,
  deleteRegistryValue,
  deleteRegistryKey,
  searchDeviceRegistry,
  fetchScheduledTasks,
  manageScheduledTask,
  createDeviceScheduledTask,
  updateDeviceScheduledTask,
  deleteDeviceScheduledTask,
  fetchDeviceStartupItems,
  addDeviceStartupItem,
  removeDeviceStartupItem,
  fetchFiles,
  manageRemoteFile,
  uploadFileChunked,
  downloadFileChunked,
  MAX_CHUNKED_UPLOAD_BYTES,
  ChunkedUploadProgress,
  ChunkedDownloadProgress,
  fetchFilePermissions,
  updateFilePermissions,
  fetchEventLogs
} from '../services/api.js';

interface BackgroundToolsModalProps {
  device: Device;
  initialTab?: string;
  isStandalonePopout?: boolean;
  onClose: () => void;
}

interface FilePermissionEntry {
  identity: string;
  rights: string;
  access: string;
}

interface FilePermissionsData {
  modeOctal?: string;
  owner?: string;
  group?: string;
  permissionsText?: string;
  raw?: string;
  error?: string;
  entries?: FilePermissionEntry[];
}

function getErrMsg(err: unknown, fallback: string): string {
  return err instanceof Error ? err.message : fallback;
}

const WIN_REG_ROOT_HIVES = ['HKLM', 'HKCU', 'HKU', 'HKCR', 'HKCC'] as const;
const LINUX_REG_ROOTS = ['kernel', 'net.ipv4', 'net.ipv6', 'vm', 'fs'] as const;
const MACOS_REG_ROOTS = [
  'NSGlobalDomain',
  '/Library/Preferences/.GlobalPreferences.plist',
  '/Library/Preferences/com.apple.SoftwareUpdate.plist'
] as const;

function normalizeRegistrySearchJumpPath(rawPath: string, osType: string): string {
  const trimmed = String(rawPath || '').trim();
  if (!trimmed || osType !== 'windows') return trimmed;
  return trimmed
    .replace(/^Microsoft\.PowerShell\.Core\\Registry::/i, '')
    .replace(/^Registry::/i, '')
    .replace(/^HKEY_LOCAL_MACHINE(?=\\|:|$)/i, 'HKLM')
    .replace(/^HKEY_CURRENT_USER(?=\\|:|$)/i, 'HKCU')
    .replace(/^HKEY_USERS(?=\\|:|$)/i, 'HKU')
    .replace(/^HKEY_CLASSES_ROOT(?=\\|:|$)/i, 'HKCR')
    .replace(/^HKEY_CURRENT_CONFIG(?=\\|:|$)/i, 'HKCC')
    .replace(/^(HKLM|HKCU|HKU|HKCR|HKCC):(?=\\|$)/i, (_, hive: string) => hive.toUpperCase());
}

function getRegistryRootsForOs(osType: string): readonly string[] {
  if (osType === 'windows') return WIN_REG_ROOT_HIVES;
  if (osType === 'macos') return MACOS_REG_ROOTS;
  return LINUX_REG_ROOTS;
}

function getParentRegistryPath(path: string, osType: string): string | null {
  const trimmed = normalizeRegistrySearchJumpPath(path, osType);
  if (!trimmed) return null;
  if (osType === 'windows') {
    const cleaned = trimmed.replace(/\\+$/, '');
    const idx = cleaned.lastIndexOf('\\');
    if (idx <= 0) return null;
    return cleaned.slice(0, idx);
  }
  if (osType === 'macos') {
    if (trimmed === 'NSGlobalDomain' || trimmed === '/') return null;
    const cleaned = trimmed.replace(/\/+$/, '');
    const idx = cleaned.lastIndexOf('/');
    if (idx < 0) return null;
    if (idx === 0) return '/';
    return cleaned.slice(0, idx);
  }
  // Linux: dotted sysctl prefixes (e.g. net.ipv4.conf -> net.ipv4)
  if (trimmed.startsWith('/')) {
    const cleaned = trimmed.replace(/\/+$/, '');
    if (cleaned === '/' || cleaned === '') return null;
    const idx = cleaned.lastIndexOf('/');
    return idx <= 0 ? '/' : cleaned.slice(0, idx);
  }
  const cleanSysctl = trimmed.replace(/\.+$/, '');
  if ((LINUX_REG_ROOTS as readonly string[]).includes(cleanSysctl)) return null;
  const dotIdx = cleanSysctl.lastIndexOf('.');
  if (dotIdx <= 0) return null;
  return cleanSysctl.slice(0, dotIdx);
}

function joinRegistryChildPath(parentPath: string, childName: string, osType: string): string {
  const sub = childName.trim();
  if (!sub) return parentPath;
  if (osType === 'windows') {
    if ((WIN_REG_ROOT_HIVES as readonly string[]).includes(sub.toUpperCase())) return sub.toUpperCase();
    const base = parentPath.replace(/\\+$/, '');
    return base ? `${base}\\${sub}` : sub;
  }
  if (osType === 'macos') {
    if (sub.startsWith('/') || sub === 'NSGlobalDomain') return sub;
    const base = parentPath.replace(/\/+$/, '');
    return base ? `${base}/${sub}` : sub;
  }
  if (sub.startsWith('/')) return sub;
  if ((LINUX_REG_ROOTS as readonly string[]).includes(sub) || ['net', 'dev', 'user'].includes(sub)) {
    return sub;
  }
  if (parentPath.startsWith('/')) {
    const base = parentPath.replace(/\/+$/, '');
    return base ? `${base}/${sub}` : `/${sub}`;
  }
  const base = parentPath.replace(/\.+$/, '');
  return base ? `${base}.${sub}` : sub;
}

function buildRegistryTreeChildPaths(parentPath: string, subkeys: string[], osType: string): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const sub of subkeys) {
    const childPath = joinRegistryChildPath(parentPath, sub, osType);
    if (!childPath || childPath === parentPath || seen.has(childPath)) continue;
    if (
      osType === 'linux' &&
      (LINUX_REG_ROOTS as readonly string[]).includes(childPath) &&
      !childPath.startsWith(`${parentPath.replace(/\.+$/, '')}.`)
    ) {
      continue;
    }
    seen.add(childPath);
    out.push(childPath);
  }
  return out;
}

interface TaskFolderNode {
  key: string;
  name: string;
  directCount: number;
  totalCount: number;
  children: TaskFolderNode[];
}

function normalizeTaskFolderKey(rawPath: string, osType: string): string {
  const raw = String(rawPath || '').trim();
  if (osType === 'windows' || raw.includes('\\')) {
    let norm = raw.replace(/\//g, '\\');
    if (!norm || norm === '\\') return '\\';
    if (!norm.startsWith('\\')) norm = `\\${norm}`;
    if (!norm.endsWith('\\')) norm = `${norm}\\`;
    return norm;
  }
  if (!raw || raw === '/') return '/';
  const cleaned = raw.replace(/\/+$/, '');
  return cleaned.startsWith('/') ? cleaned : `/${cleaned}`;
}

function buildTaskFolderTree(
  tasks: Array<{ path: string }>,
  osType: string
): TaskFolderNode {
  const isWin = osType === 'windows';
  const rootKey = isWin ? '\\' : '/';
  const rootName = isWin ? 'Task Scheduler Library' : osType === 'macos' ? 'launchd Jobs' : 'Scheduled Tasks';

  type MutableNode = {
    key: string;
    name: string;
    directCount: number;
    totalCount: number;
    childrenMap: Map<string, MutableNode>;
  };

  const root: MutableNode = {
    key: rootKey,
    name: rootName,
    directCount: 0,
    totalCount: 0,
    childrenMap: new Map()
  };

  for (const t of tasks) {
    const normKey = normalizeTaskFolderKey(t.path, osType);
    if (normKey === rootKey) {
      root.directCount += 1;
      continue;
    }
    const sep = isWin || normKey.includes('\\') ? '\\' : '/';
    const parts = normKey.split(sep).filter(Boolean);
    let curr = root;
    let accum = sep === '\\' ? '\\' : '';
    for (const part of parts) {
      accum = sep === '\\' ? `${accum}${part}\\` : `${accum}/${part}`;
      let child = curr.childrenMap.get(accum);
      if (!child) {
        child = {
          key: accum,
          name: part,
          directCount: 0,
          totalCount: 0,
          childrenMap: new Map()
        };
        curr.childrenMap.set(accum, child);
      }
      curr = child;
    }
    curr.directCount += 1;
  }

  const finalize = (node: MutableNode): TaskFolderNode => {
    const children = Array.from(node.childrenMap.values())
      .map(finalize)
      .sort((a, b) => a.name.localeCompare(b.name));
    const totalCount = node.directCount + children.reduce((sum, c) => sum + c.totalCount, 0);
    return {
      key: node.key,
      name: node.name,
      directCount: node.directCount,
      totalCount,
      children
    };
  };

  return finalize(root);
}

function formatBytesCompact(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

function formatUploadStageLabel(stage: ChunkedUploadProgress['stage']): string {
  switch (stage) {
    case 'hashing':
      return 'Computing SHA-256';
    case 'uploading':
      return 'Stage 1: Uploading chunks';
    case 'assembling':
      return 'Stage 2: Assembling archive';
    case 'pushing':
      return 'Stage 2: Streaming to endpoint';
    case 'completed':
      return 'Verified & delivered';
    case 'failed':
      return 'Transfer failed';
  }
}

export const BackgroundToolsModal: React.FC<BackgroundToolsModalProps> = ({
  device,
  initialTab = 'terminal',
  isStandalonePopout = false,
  onClose
}) => {
  const [activeTab, setActiveTab] = useState(initialTab);
  useModalScrollLock(!isStandalonePopout);
  const procSort = useTableSort<'pid' | 'name' | 'user' | 'cpu' | 'memoryMb' | 'threads'>();
  const svcSort = useTableSort<'name' | 'displayName' | 'status' | 'startType'>();
  const eventSort = useTableSort<'timeGenerated' | 'level' | 'eventId' | 'source' | 'message'>();
  const taskSort = useTableSort<'name' | 'path' | 'state' | 'lastRunTime' | 'nextRunTime' | 'lastResult'>();
  const startupSort = useTableSort<'name' | 'location' | 'command'>();
  const [terminalVisited, setTerminalVisited] = useState(initialTab === 'terminal');
  const osType = device.os_type || 'windows';
  const [toolError, setToolError] = useState<string | null>(null);

  // Process state (+ Process Tree #11)
  const [processes, setProcesses] = useState<ProcessItem[]>([]);
  const [procTree, setProcTree] = useState<ProcessTreeItem[]>([]);
  const [procTreeMode, setProcTreeMode] = useState(false);
  const [procFilter, setProcFilter] = useState('');
  const [loadingProcs, setLoadingProcs] = useState(initialTab === 'processes');

  // Services state (+ Startup Type)
  const [services, setServices] = useState<ServiceItem[]>([]);
  const [svcFilter, setSvcFilter] = useState('');
  const [loadingSvcs, setLoadingSvcs] = useState(initialTab === 'services');

  // Registry / sysctl / plist state (+ Up Navigation, Left Tree Hierarchy & Recursive Search #12)
  const [regPath, setRegPath] = useState(
    osType === 'windows'
      ? 'HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion'
      : osType === 'macos'
        ? '/Library/Preferences/com.apple.SoftwareUpdate.plist'
        : 'kernel'
  );
  const [regData, setRegData] = useState<{ subkeys: string[]; values: Array<{ path: string; name: string; type: string; value: string }> }>({ subkeys: [], values: [] });
  const [loadingReg, setLoadingReg] = useState(initialTab === 'registry');
  const [regTreeChildren, setRegTreeChildren] = useState<Record<string, string[]>>({});
  const [regExpandedNodes, setRegExpandedNodes] = useState<Record<string, boolean>>(() => {
    const initial: Record<string, boolean> = {};
    if (osType === 'windows') {
      initial['HKLM'] = true;
      initial['HKLM\\SOFTWARE'] = true;
    } else if (osType === 'macos') {
      initial['NSGlobalDomain'] = true;
    } else {
      initial['kernel'] = true;
    }
    return initial;
  });
  const [regLoadingNodes, setRegLoadingNodes] = useState<Record<string, boolean>>({});
  const [newRegName, setNewRegName] = useState('');
  const [newRegType, setNewRegType] = useState('REG_SZ');
  const [newRegVal, setNewRegVal] = useState('');
  const [regSearchQuery, setRegSearchQuery] = useState('');
  const [searchingReg, setSearchingReg] = useState(false);
  const [regSearchMatches, setRegSearchMatches] = useState<Array<{ path: string; name: string; type: string; value: string }> | null>(null);

  // Scheduled Tasks state (+ Hierarchical Folder Tree & Rich Create/Edit Modal #13)
  const [tasks, setTasks] = useState<Array<{ name: string; path: string; state: string; lastRunTime: string; nextRunTime: string; lastResult: string }>>([]);
  const [loadingTasks, setLoadingTasks] = useState(initialTab === 'tasks');
  const [selectedTaskFolder, setSelectedTaskFolder] = useState<string>(osType === 'windows' ? '\\' : '/');
  const [expandedTaskFolders, setExpandedTaskFolders] = useState<Record<string, boolean>>({ '\\': true, '/': true });
  const [taskIncludeSubfolders, setTaskIncludeSubfolders] = useState<boolean>(true);
  const [taskSearchQuery, setTaskSearchQuery] = useState<string>('');
  const [showTaskModal, setShowTaskModal] = useState(false);
  const [editingTaskName, setEditingTaskName] = useState<string | null>(null);
  const [taskDraft, setTaskDraft] = useState({
    name: '',
    command: '',
    arguments: '',
    triggerType: 'daily',
    startTime: '03:00',
    daysOfWeek: 'Monday',
    intervalMinutes: 60,
    cronExpr: '0 3 * * *',
    runAsSystem: true,
    enabled: true,
    description: ''
  });

  // Startup Programs state (#13)
  const [startupItems, setStartupItems] = useState<StartupItem[]>([]);
  const [loadingStartup, setLoadingStartup] = useState(initialTab === 'startup');
  const [newStartupName, setNewStartupName] = useState('');
  const [newStartupCmd, setNewStartupCmd] = useState('');
  const [newStartupLoc, setNewStartupLoc] = useState<string>('');
  const effectiveStartupLoc =
    osType === 'windows'
      ? newStartupLoc === 'HKCU Run'
        ? 'HKCU Run'
        : 'HKLM Run'
      : 'System Autostart';

  // Files state (+ 2 MiB Chunked Upload/Download Progress & ACL/chmod Permissions #15)
  const [currentPath, setCurrentPath] = useState(osType === 'windows' ? 'C:\\' : '/');
  const [files, setFiles] = useState<Array<{ name: string; path: string; size: number; isDirectory: boolean; modified: string; permissions: string }>>([]);
  const [loadingFiles, setLoadingFiles] = useState(initialTab === 'files');
  const [newFolderName, setNewFolderName] = useState('');
  const [uploadStatus, setUploadStatus] = useState<ChunkedUploadProgress | null>(null);
  const [uploadSummary, setUploadSummary] = useState<{
    fileName: string;
    remotePath?: string;
    sha256?: string;
    sha256Verified?: boolean;
  } | null>(null);
  const [downloadStatus, setDownloadStatus] = useState<(ChunkedDownloadProgress & { fileName: string }) | null>(null);
  const [permModalPath, setPermModalPath] = useState<string | null>(null);
  const [permData, setPermData] = useState<FilePermissionsData | null>(null);
  const [permOctal, setPermOctal] = useState('644');
  const [permOwner, setPermOwner] = useState('');
  const [permWinIdentity, setPermWinIdentity] = useState('BUILTIN\\Administrators');
  const [permWinRights, setPermWinRights] = useState('FullControl');
  const [savingPerms, setSavingPerms] = useState(false);

  // Confirm modal state (replaces window.confirm)
  const [confirmState, setConfirmState] = useState<{
    title: string;
    description: string;
    confirmLabel: string;
    action: () => Promise<void>;
  } | null>(null);
  const [confirmLoading, setConfirmLoading] = useState(false);

  // Event Viewer state
  const [eventLogs, setEventLogs] = useState<EventLogItem[]>([]);
  const [eventChannel, setEventChannel] = useState('All');
  const [eventLevel, setEventLevel] = useState('all');
  const [eventFilter, setEventFilter] = useState('');
  const [loadingEvents, setLoadingEvents] = useState(initialTab === 'events');
  const fileUploadInputRef = useRef<HTMLInputElement | null>(null);
  const uploadAbortRef = useRef<AbortController | null>(null);
  const downloadAbortRef = useRef<AbortController | null>(null);

  const regPathRef = useRef(regPath);
  const currentPathRef = useRef(currentPath);
  const eventChannelRef = useRef(eventChannel);
  const eventLevelRef = useRef(eventLevel);

  useEffect(() => {
    regPathRef.current = regPath;
    currentPathRef.current = currentPath;
    eventChannelRef.current = eventChannel;
    eventLevelRef.current = eventLevel;
  }, [regPath, currentPath, eventChannel, eventLevel]);

  const requestConfirm = (title: string, description: string, confirmLabel: string, action: () => Promise<void>) => {
    setConfirmState({ title, description, confirmLabel, action });
  };

  useEffect(() => {
    return () => {
      uploadAbortRef.current?.abort();
      downloadAbortRef.current?.abort();
    };
  }, []);

  useEffect(() => {
    if (isStandalonePopout) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key !== 'Escape') return;
      const target = e.target as HTMLElement | null;
      const activeEl = document.activeElement as HTMLElement | null;
      if (target?.closest?.('.xterm') || activeEl?.closest?.('.xterm')) return;
      if (confirmState) return;
      if (permModalPath) {
        setPermModalPath(null);
        return;
      }
      if (showTaskModal) {
        setShowTaskModal(false);
        return;
      }
      onClose();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [isStandalonePopout, confirmState, permModalPath, showTaskModal, onClose]);

  // Load processes (flat + tree)
  const loadProcesses = async () => {
    setLoadingProcs(true);
    setToolError(null);
    try {
      if (procTreeMode) {
        const treeData = await fetchProcessTree(device.id);
        setProcTree(Array.isArray(treeData) ? treeData : []);
      } else {
        const data = await fetchProcesses(device.id);
        setProcesses(Array.isArray(data) ? data : []);
      }
    } catch (err: unknown) {
      setProcesses([]);
      setProcTree([]);
      setToolError(getErrMsg(err, 'Failed to query remote processes.'));
    } finally {
      setLoadingProcs(false);
    }
  };

  const loadStartupItems = async () => {
    setLoadingStartup(true);
    setToolError(null);
    try {
      const items = await fetchDeviceStartupItems(device.id);
      setStartupItems(Array.isArray(items) ? items : []);
    } catch (err: unknown) {
      setStartupItems([]);
      setToolError(getErrMsg(err, 'Failed to load startup programs.'));
    } finally {
      setLoadingStartup(false);
    }
  };

  // Load services
  const loadServices = async () => {
    setLoadingSvcs(true);
    setToolError(null);
    try {
      const data = await fetchServices(device.id);
      setServices(Array.isArray(data) ? data : []);
    } catch (err: unknown) {
      setServices([]);
      setToolError(getErrMsg(err, 'Failed to query remote services.'));
    } finally {
      setLoadingSvcs(false);
    }
  };

  // Load registry
  const loadRegistry = async (path: string) => {
    const normalizedPath = normalizeRegistrySearchJumpPath(path, osType);
    setLoadingReg(true);
    setToolError(null);
    try {
      const data = await fetchRegistry(device.id, normalizedPath);
      const subkeys = Array.isArray(data?.subkeys) ? data.subkeys : [];
      setRegData({
        subkeys,
        values: Array.isArray(data?.values) ? data.values : []
      });
      setRegPath(normalizedPath);
      const childPaths = buildRegistryTreeChildPaths(normalizedPath, subkeys, osType);
      setRegTreeChildren((prev) => ({ ...prev, [normalizedPath]: childPaths }));
      setRegExpandedNodes((prev) => ({ ...prev, [normalizedPath]: true }));
    } catch (err: unknown) {
      setRegData({ subkeys: [], values: [] });
      setToolError(getErrMsg(err, 'Failed to read remote registry/configuration path.'));
    } finally {
      setLoadingReg(false);
    }
  };

  const toggleRegistryTreeNode = async (nodePath: string) => {
    const nextExpanded = !regExpandedNodes[nodePath];
    setRegExpandedNodes((prev) => ({ ...prev, [nodePath]: nextExpanded }));
    if (nextExpanded && !regTreeChildren[nodePath]) {
      setRegLoadingNodes((prev) => ({ ...prev, [nodePath]: true }));
      try {
        const data = await fetchRegistry(device.id, nodePath);
        const subkeys = Array.isArray(data?.subkeys) ? data.subkeys : [];
        const childPaths = buildRegistryTreeChildPaths(nodePath, subkeys, osType);
        setRegTreeChildren((prev) => ({ ...prev, [nodePath]: childPaths }));
      } catch {
        setRegTreeChildren((prev) => ({ ...prev, [nodePath]: [] }));
      } finally {
        setRegLoadingNodes((prev) => ({ ...prev, [nodePath]: false }));
      }
    }
  };

  const handleNavigateRegistryUp = () => {
    const parent = getParentRegistryPath(regPath, osType);
    if (!parent) return;
    setRegSearchMatches(null);
    void loadRegistry(parent);
  };

  // Load tasks
  const loadTasks = async () => {
    setLoadingTasks(true);
    setToolError(null);
    try {
      const data = await fetchScheduledTasks(device.id);
      setTasks(Array.isArray(data) ? data : []);
    } catch (err: unknown) {
      setTasks([]);
      setToolError(getErrMsg(err, 'Failed to load scheduled tasks.'));
    } finally {
      setLoadingTasks(false);
    }
  };

  // Load files
  const loadFiles = async (path: string) => {
    setLoadingFiles(true);
    setToolError(null);
    try {
      const data = await fetchFiles(device.id, path);
      setFiles(Array.isArray(data) ? data : []);
      setCurrentPath(path);
    } catch (err: unknown) {
      setFiles([]);
      setToolError(getErrMsg(err, 'Failed to list remote directory.'));
    } finally {
      setLoadingFiles(false);
    }
  };

  // Load event logs
  const loadEvents = async (channel = eventChannel, level = eventLevel) => {
    setLoadingEvents(true);
    setToolError(null);
    try {
      const data = await fetchEventLogs(device.id, channel, level, 100);
      setEventLogs(Array.isArray(data) ? data : []);
    } catch (err: unknown) {
      setEventLogs([]);
      setToolError(getErrMsg(err, 'Failed to load endpoint event logs.'));
    } finally {
      setLoadingEvents(false);
    }
  };

  const handleNavigateUp = () => {
    if (osType === 'linux' || osType === 'macos') {
      if (currentPath === '/' || !currentPath) return;
      const parts = currentPath.split('/').filter(Boolean);
      parts.pop();
      const parent = parts.length === 0 ? '/' : '/' + parts.join('/');
      loadFiles(parent);
    } else {
      const trimmedPath = currentPath.trim();
      if (!trimmedPath || /^[a-zA-Z]:[\\/]?$/.test(trimmedPath)) return;
      const normalized = trimmedPath.replace(/\\/g, '/');
      const parts = normalized.split('/').filter(Boolean);
      parts.pop();
      if (parts.length === 0) return;
      const parent = parts.length === 1 ? parts[0] + '\\' : parts.join('\\');
      loadFiles(parent);
    }
  };

  const selectTab = (tab: string) => {
    setActiveTab(tab);
    if (tab === 'terminal') setTerminalVisited(true);
    setToolError(null);
    if (tab === 'processes') setLoadingProcs(true);
    if (tab === 'services') setLoadingSvcs(true);
    if (tab === 'registry') setLoadingReg(true);
    if (tab === 'tasks') setLoadingTasks(true);
    if (tab === 'startup') setLoadingStartup(true);
    if (tab === 'files') setLoadingFiles(true);
    if (tab === 'events') setLoadingEvents(true);
  };

  useEffect(() => {
    if (activeTab === 'terminal' || activeTab === 'processes') return;
    let active = true;
    (async () => {
      if (activeTab === 'services') {
        try {
          const data = await fetchServices(device.id);
          if (active) setServices(Array.isArray(data) ? data : []);
        } catch (err: unknown) {
          if (active) {
            setServices([]);
            setToolError(getErrMsg(err, 'Failed to query remote services.'));
          }
        } finally {
          if (active) setLoadingSvcs(false);
        }
      } else if (activeTab === 'registry') {
        try {
          const targetPath = normalizeRegistrySearchJumpPath(regPathRef.current, osType);
          const data = await fetchRegistry(device.id, targetPath);
          if (active) {
            const subkeys = Array.isArray(data?.subkeys) ? data.subkeys : [];
            setRegData({
              subkeys,
              values: Array.isArray(data?.values) ? data.values : []
            });
            setRegTreeChildren((prev) => ({
              ...prev,
              [targetPath]: buildRegistryTreeChildPaths(targetPath, subkeys, osType)
            }));
          }
        } catch (err: unknown) {
          if (active) {
            setRegData({ subkeys: [], values: [] });
            setToolError(getErrMsg(err, 'Failed to read remote registry/configuration path.'));
          }
        } finally {
          if (active) setLoadingReg(false);
        }
      } else if (activeTab === 'tasks') {
        try {
          const data = await fetchScheduledTasks(device.id);
          if (active) setTasks(Array.isArray(data) ? data : []);
        } catch (err: unknown) {
          if (active) {
            setTasks([]);
            setToolError(getErrMsg(err, 'Failed to load scheduled tasks.'));
          }
        } finally {
          if (active) setLoadingTasks(false);
        }
      } else if (activeTab === 'startup') {
        try {
          const items = await fetchDeviceStartupItems(device.id);
          if (active) setStartupItems(Array.isArray(items) ? items : []);
        } catch (err: unknown) {
          if (active) {
            setStartupItems([]);
            setToolError(getErrMsg(err, 'Failed to load startup programs.'));
          }
        } finally {
          if (active) setLoadingStartup(false);
        }
      } else if (activeTab === 'files') {
        try {
          const data = await fetchFiles(device.id, currentPathRef.current);
          if (active) setFiles(Array.isArray(data) ? data : []);
        } catch (err: unknown) {
          if (active) {
            setFiles([]);
            setToolError(getErrMsg(err, 'Failed to list remote directory.'));
          }
        } finally {
          if (active) setLoadingFiles(false);
        }
      } else if (activeTab === 'events') {
        try {
          const data = await fetchEventLogs(device.id, eventChannelRef.current, eventLevelRef.current, 100);
          if (active) setEventLogs(Array.isArray(data) ? data : []);
        } catch (err: unknown) {
          if (active) {
            setEventLogs([]);
            setToolError(getErrMsg(err, 'Failed to load endpoint event logs.'));
          }
        } finally {
          if (active) setLoadingEvents(false);
        }
      }
    })();
    return () => {
      active = false;
    };
  }, [activeTab, device.id, osType]);

  useEffect(() => {
    if (activeTab !== 'processes') return;
    let active = true;
    (async () => {
      try {
        if (procTreeMode) {
          const treeData = await fetchProcessTree(device.id);
          if (active) setProcTree(Array.isArray(treeData) ? treeData : []);
        } else {
          const data = await fetchProcesses(device.id);
          if (active) setProcesses(Array.isArray(data) ? data : []);
        }
      } catch (err: unknown) {
        if (active) {
          setProcesses([]);
          setProcTree([]);
          setToolError(getErrMsg(err, 'Failed to query remote processes.'));
        }
      } finally {
        if (active) setLoadingProcs(false);
      }
    })();
    return () => {
      active = false;
    };
  }, [activeTab, procTreeMode, device.id]);

  const identityBadge =
    osType === 'windows'
      ? 'NT AUTHORITY\\SYSTEM'
      : 'root (System)';

  const handleKillProcess = (pid: number, tree = false) => {
    requestConfirm(
      tree ? `Terminate Process Tree (${pid})` : `Terminate Process (${pid})`,
      `Are you sure you want to silently terminate ${tree ? 'process tree rooted at ' : ''}PID ${pid} on ${device.hostname}?`,
      tree ? 'Terminate Tree' : 'Terminate PID',
      async () => {
        setToolError(null);
        const res = tree ? await killProcessTree(device.id, pid) : await killProcess(device.id, pid);
        if (!res.success) {
          setToolError(res.error || `Failed to terminate PID ${pid}.`);
          return;
        }
        await loadProcesses();
      }
    );
  };

  const handleManageService = async (name: string, action: 'start' | 'stop' | 'restart') => {
    setToolError(null);
    try {
      const res = await manageService(device.id, name, action);
      if (!res.success) {
        setToolError(res.error || `Failed to ${action} service ${name}.`);
        return;
      }
      await loadServices();
    } catch (err: unknown) {
      setToolError(getErrMsg(err, `Failed to ${action} service ${name}.`));
    }
  };

  const handleChangeServiceStartup = async (name: string, startupType: string) => {
    setToolError(null);
    try {
      const res = await setServiceStartupType(device.id, name, startupType);
      if (!res.success) {
        setToolError(res.error || `Failed to change startup type for ${name}.`);
        return;
      }
      await loadServices();
    } catch (err: unknown) {
      setToolError(getErrMsg(err, `Failed to change startup type for ${name}.`));
    }
  };

  const handleDownloadFile = async (filePath: string) => {
    const fileName = filePath.replace(/\\/g, '/').split('/').filter(Boolean).pop() || 'download.bin';
    downloadAbortRef.current?.abort();
    const controller = new AbortController();
    downloadAbortRef.current = controller;
    setToolError(null);
    setDownloadStatus({ fileName, bytesReceived: 0, totalBytes: 0, percent: null });

    try {
      const res = await downloadFileChunked(device.id, filePath, {
        signal: controller.signal,
        onProgress: (p) => setDownloadStatus({ ...p, fileName })
      });
      if (!res.success || !res.blob) {
        setToolError(res.error || `Failed to download ${fileName}.`);
        return;
      }
      const objectUrl = URL.createObjectURL(res.blob);
      try {
        const link = document.createElement('a');
        link.href = objectUrl;
        link.download = res.fileName || fileName;
        link.style.display = 'none';
        document.body.appendChild(link);
        link.click();
        document.body.removeChild(link);
      } finally {
        setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);
      }
    } catch (err: unknown) {
      if ((err as { name?: string })?.name !== 'AbortError') {
        setToolError(getErrMsg(err, `Failed to download ${fileName}.`));
      }
    } finally {
      if (downloadAbortRef.current === controller) {
        downloadAbortRef.current = null;
      }
      setDownloadStatus(null);
    }
  };

  const handleUploadFileSelect = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    if (file.size === 0) {
      setToolError('Cannot upload an empty (0-byte) file via chunked transfer.');
      if (fileUploadInputRef.current) fileUploadInputRef.current.value = '';
      return;
    }
    if (file.size > MAX_CHUNKED_UPLOAD_BYTES) {
      setToolError('File exceeds the 10 GiB transfer limit.');
      if (fileUploadInputRef.current) fileUploadInputRef.current.value = '';
      return;
    }

    uploadAbortRef.current?.abort();
    const controller = new AbortController();
    uploadAbortRef.current = controller;
    setToolError(null);
    setUploadSummary(null);
    setUploadStatus({
      stage: 'hashing',
      percent: 0,
      bytesTransferred: 0,
      totalBytes: file.size
    });

    try {
      const res = await uploadFileChunked(device.id, currentPath, file, {
        signal: controller.signal,
        onStageProgress: setUploadStatus
      });
      if (res.success) {
        setUploadSummary({
          fileName: file.name,
          remotePath: res.remotePath,
          sha256: res.sha256,
          sha256Verified: res.sha256Verified
        });
        await loadFiles(currentPath);
      } else {
        setToolError(res.error || 'Failed to upload file chunks.');
      }
    } catch (err: unknown) {
      if ((err as { name?: string })?.name === 'AbortError') {
        setToolError(`Upload cancelled for ${file.name}.`);
      } else {
        setToolError(getErrMsg(err, 'Failed to upload file chunks.'));
      }
    } finally {
      if (uploadAbortRef.current === controller) {
        uploadAbortRef.current = null;
      }
      setUploadStatus(null);
      if (fileUploadInputRef.current) fileUploadInputRef.current.value = '';
    }
  };

  const handleOpenPermissions = async (targetPath: string) => {
    setPermModalPath(targetPath);
    setPermData(null);
    try {
      const p = (await fetchFilePermissions(device.id, targetPath)) as FilePermissionsData;
      setPermData(p);
      if (p?.modeOctal) setPermOctal(String(p.modeOctal));
      if (p?.owner) setPermOwner(p.group ? `${p.owner}:${p.group}` : p.owner);
    } catch (err: unknown) {
      setToolError(getErrMsg(err, 'Failed to inspect permissions.'));
    }
  };

  const handleSearchRegistry = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!regSearchQuery.trim()) {
      setRegSearchMatches(null);
      return;
    }
    setSearchingReg(true);
    setToolError(null);
    try {
      const res = await searchDeviceRegistry(device.id, regPath, regSearchQuery.trim());
      setRegSearchMatches(Array.isArray(res?.matches) ? res.matches : []);
    } catch (err: unknown) {
      setToolError(getErrMsg(err, 'Registry / OS config search failed.'));
    } finally {
      setSearchingReg(false);
    }
  };

  const handleSaveRegValue = async (e: React.FormEvent) => {
    e.preventDefault();
    if (osType !== 'windows' && !newRegName.trim()) return;
    setToolError(null);
    try {
      const res = await setRegistryValueFull(device.id, {
        path: regPath,
        name: newRegName.trim(),
        type: newRegType,
        value: newRegVal
      });
      if (res.success) {
        setNewRegName('');
        setNewRegVal('');
        await loadRegistry(regPath);
      } else {
        setToolError(res.error || 'Failed to set registry/OS config value.');
      }
    } catch (err: unknown) {
      setToolError(getErrMsg(err, 'Failed to set registry/OS config value.'));
    }
  };

  const handleDeleteRegValue = async (name: string) => {
    setToolError(null);
    try {
      const res = (await deleteRegistryValue(device.id, regPath, name)) as {
        success: boolean;
        subkeys: string[];
        values: Array<{ path: string; name: string; type: string; value: string }>;
        error?: string;
      };
      if (res.success) {
        setRegData({ subkeys: res.subkeys, values: res.values });
      } else {
        setToolError(res.error || 'Failed to delete registry value.');
      }
    } catch (err: unknown) {
      setToolError(getErrMsg(err, 'Failed to delete registry value.'));
    }
  };

  const handleCreateFolder = async () => {
    if (!newFolderName.trim()) return;
    setToolError(null);
    try {
      const res = await manageRemoteFile(device.id, { path: currentPath, action: 'mkdir', name: newFolderName.trim() });
      if (res.success) {
        setFiles(res.files);
        setNewFolderName('');
      } else {
        setToolError(res.error || 'Failed to create folder.');
      }
    } catch (err: unknown) {
      setToolError(getErrMsg(err, 'Failed to create folder.'));
    }
  };

  const handleDeleteFile = (name: string) => {
    requestConfirm(
      'Delete Remote Item',
      `Delete "${name}" from ${currentPath}? This operation cannot be undone.`,
      'Delete',
      async () => {
        setToolError(null);
        const res = await manageRemoteFile(device.id, { path: currentPath, action: 'delete', name });
        if (res.success) {
          setFiles(res.files);
        } else {
          setToolError(res.error || 'Failed to delete remote file.');
        }
      }
    );
  };

  const handleTaskAction = async (name: string, action: 'run' | 'enable' | 'disable', taskPath?: string) => {
    setToolError(null);
    try {
      const res = (await manageScheduledTask(device.id, name, action, taskPath)) as {
        success: boolean;
        tasks: Array<{ name: string; path: string; state: string; lastRunTime: string; nextRunTime: string; lastResult: string }>;
        error?: string;
      };
      if (res.success) {
        setTasks(res.tasks);
      } else {
        setToolError(res.error || `Failed to ${action} task ${name}.`);
      }
    } catch (err: unknown) {
      setToolError(getErrMsg(err, `Failed to ${action} task ${name}.`));
    }
  };

  const taskFolderTree = useMemo(() => buildTaskFolderTree(tasks, osType), [tasks, osType]);

  const filteredTasks = useMemo(() => {
    const query = taskSearchQuery.trim().toLowerCase();
    const normSelected = normalizeTaskFolderKey(selectedTaskFolder, osType);
    return tasks.filter((t) => {
      if (query) {
        return (
          t.name.toLowerCase().includes(query) ||
          t.path.toLowerCase().includes(query) ||
          t.state.toLowerCase().includes(query)
        );
      }
      const normTaskPath = normalizeTaskFolderKey(t.path, osType);
      if (taskIncludeSubfolders) {
        if (normSelected === '\\' || normSelected === '/') return true;
        return normTaskPath === normSelected || normTaskPath.startsWith(normSelected);
      }
      return normTaskPath === normSelected;
    });
  }, [tasks, taskSearchQuery, selectedTaskFolder, taskIncludeSubfolders, osType]);

  const renderRegistryTreeNode = (
    nodePath: string,
    label: string,
    depth: number,
    ancestors: Set<string> = new Set()
  ): React.ReactNode => {
    if (depth > 12 || ancestors.has(nodePath)) return null;
    const nextAncestors = new Set(ancestors);
    nextAncestors.add(nodePath);
    const isExpanded = Boolean(regExpandedNodes[nodePath]);
    const isSelected = regPath === nodePath;
    const isLoadingNode = Boolean(regLoadingNodes[nodePath]);
    const rawChildren =
      regTreeChildren[nodePath] ||
      (isSelected ? buildRegistryTreeChildPaths(nodePath, regData.subkeys, osType) : []);
    const children = rawChildren.filter((c) => !nextAncestors.has(c));

    return (
      <div key={nodePath} style={{ display: 'flex', flexDirection: 'column' }}>
        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            gap: '0.2rem',
            paddingLeft: `${depth * 0.85}rem`,
            borderRadius: '6px',
            background: isSelected ? 'rgba(0, 242, 254, 0.14)' : 'transparent',
            border: isSelected ? '1px solid rgba(0, 242, 254, 0.35)' : '1px solid transparent'
          }}
        >
          <button
            type="button"
            onClick={() => void toggleRegistryTreeNode(nodePath)}
            aria-label={isExpanded ? `Collapse ${label}` : `Expand ${label}`}
            style={{
              background: 'transparent',
              border: 'none',
              color: 'var(--text-dim)',
              cursor: 'pointer',
              padding: '0.25rem 0.15rem',
              display: 'inline-flex',
              alignItems: 'center',
              flexShrink: 0
            }}
          >
            {isLoadingNode ? (
              <RefreshCw size={12} className="spin" />
            ) : isExpanded ? (
              <ChevronDown size={13} />
            ) : (
              <ChevronRight size={13} />
            )}
          </button>
          <button
            type="button"
            onClick={() => {
              setRegSearchMatches(null);
              void loadRegistry(nodePath);
            }}
            style={{
              flex: 1,
              minWidth: 0,
              background: 'transparent',
              border: 'none',
              color: isSelected ? 'var(--primary)' : 'var(--text-main)',
              fontWeight: isSelected ? 600 : 400,
              fontSize: '0.78rem',
              padding: '0.32rem 0.35rem',
              textAlign: 'left',
              cursor: 'pointer',
              display: 'flex',
              alignItems: 'center',
              gap: '0.38rem',
              overflow: 'hidden'
            }}
            title={nodePath}
          >
            {isExpanded ? <FolderOpen size={13} color="var(--primary)" style={{ flexShrink: 0 }} /> : <Folder size={13} color="var(--primary)" style={{ flexShrink: 0 }} />}
            <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{label}</span>
          </button>
        </div>
        {isExpanded && children.length > 0 && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: '0.1rem' }}>
            {children.map((childPath) => {
              const sep = osType === 'windows' ? '\\' : childPath.includes('/') ? '/' : '.';
              const parts = childPath.split(sep).filter(Boolean);
              const childLabel = parts.length > 0 ? parts[parts.length - 1] : childPath;
              return renderRegistryTreeNode(childPath, childLabel, depth + 1, nextAncestors);
            })}
          </div>
        )}
      </div>
    );
  };

  const renderTaskFolderNode = (node: TaskFolderNode, depth: number): React.ReactNode => {
    const isExpanded = expandedTaskFolders[node.key] ?? depth < 2;
    const isSelected = normalizeTaskFolderKey(selectedTaskFolder, osType) === node.key;
    const hasChildren = node.children.length > 0;

    return (
      <div key={node.key} style={{ display: 'flex', flexDirection: 'column' }}>
        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            gap: '0.2rem',
            paddingLeft: `${depth * 0.85}rem`,
            borderRadius: '6px',
            background: isSelected ? 'rgba(0, 242, 254, 0.14)' : 'transparent',
            border: isSelected ? '1px solid rgba(0, 242, 254, 0.35)' : '1px solid transparent'
          }}
        >
          {hasChildren ? (
            <button
              type="button"
              onClick={() =>
                setExpandedTaskFolders((prev) => ({
                  ...prev,
                  [node.key]: !isExpanded
                }))
              }
              aria-label={isExpanded ? `Collapse ${node.name}` : `Expand ${node.name}`}
              style={{
                background: 'transparent',
                border: 'none',
                color: 'var(--text-dim)',
                cursor: 'pointer',
                padding: '0.25rem 0.15rem',
                display: 'inline-flex',
                alignItems: 'center',
                flexShrink: 0
              }}
            >
              {isExpanded ? <ChevronDown size={13} /> : <ChevronRight size={13} />}
            </button>
          ) : (
            <span style={{ width: '18px', flexShrink: 0 }} />
          )}
          <button
            type="button"
            onClick={() => {
              setSelectedTaskFolder(node.key);
              if (depth > 0) {
                setTaskIncludeSubfolders(false);
              }
              if (hasChildren && !isExpanded) {
                setExpandedTaskFolders((prev) => ({ ...prev, [node.key]: true }));
              }
            }}
            style={{
              flex: 1,
              minWidth: 0,
              background: 'transparent',
              border: 'none',
              color: isSelected ? 'var(--primary)' : 'var(--text-main)',
              fontWeight: isSelected ? 600 : 400,
              fontSize: '0.78rem',
              padding: '0.32rem 0.35rem',
              textAlign: 'left',
              cursor: 'pointer',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              gap: '0.35rem',
              overflow: 'hidden'
            }}
            title={node.key}
          >
            <span style={{ display: 'flex', alignItems: 'center', gap: '0.38rem', minWidth: 0, overflow: 'hidden' }}>
              {isExpanded && hasChildren ? (
                <FolderOpen size={13} color="var(--primary)" style={{ flexShrink: 0 }} />
              ) : (
                <Folder size={13} color="var(--primary)" style={{ flexShrink: 0 }} />
              )}
              <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{node.name}</span>
            </span>
            <span style={{ fontSize: '0.68rem', color: 'var(--text-dim)', flexShrink: 0 }}>
              {node.totalCount}
            </span>
          </button>
        </div>
        {isExpanded && hasChildren && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: '0.1rem' }}>
            {node.children.map((child) => renderTaskFolderNode(child, depth + 1))}
          </div>
        )}
      </div>
    );
  };

  return (
    <div
      className={isStandalonePopout ? undefined : 'modal-backdrop'}
      style={
        isStandalonePopout
          ? { position: 'fixed', inset: 0, zIndex: 999, background: 'var(--bg-gradient, #0a0f1c)', display: 'flex', flexDirection: 'column' }
          : undefined
      }
      id="background-tools-modal"
    >
      <div
        className="glass-modal glass-modal-lg"
        role="dialog"
        aria-modal="true"
        aria-label={`Background Tools — ${device.hostname}`}
        style={
          isStandalonePopout
            ? { width: '100vw', height: '100vh', maxWidth: '100vw', maxHeight: '100vh', borderRadius: 0 }
            : { height: '90vh' }
        }
      >
        {/* Header */}
        <div className="modal-header">
          <div className="modal-title">
            <Terminal size={20} style={{ color: 'var(--primary)' }} />
            <span>Silent Background Management Suite — {device.hostname}</span>
            <span className="status-pill status-online" style={{ fontSize: '0.72rem' }}>
              {identityBadge}
            </span>
            <span className="status-pill status-info" style={{ fontSize: '0.7rem' }}>
              {osType.toUpperCase()} Live Tools
            </span>
          </div>
          <button
            type="button"
            className="btn-glass btn-icon"
            onClick={onClose}
            id="close-bg-tools-btn"
            aria-label="Close background tools"
            title="Close"
          >
            <X size={18} />
          </button>
        </div>

        {/* Tab navigation (OS-Adaptive Titles for Windows, Linux, and macOS) */}
        <div style={{ padding: '0 1.5rem', background: 'var(--surface-panel-muted)' }}>
          <div className="tab-list" style={{ marginBottom: 0 }}>
            <button
              className={`tab-btn ${activeTab === 'terminal' ? 'active' : ''}`}
              onClick={() => selectTab('terminal')}
              id="tab-btn-terminal"
            >
              <Terminal size={16} />
              <span>Multi-Tab PTY Terminal</span>
            </button>
            <button
              className={`tab-btn ${activeTab === 'processes' ? 'active' : ''}`}
              onClick={() => selectTab('processes')}
              id="tab-btn-processes"
            >
              <Cpu size={16} />
              <span>Process Manager</span>
            </button>
            <button
              className={`tab-btn ${activeTab === 'services' ? 'active' : ''}`}
              onClick={() => selectTab('services')}
              id="tab-btn-services"
            >
              <Layers size={16} />
              <span>
                {osType === 'windows'
                  ? 'Windows Services'
                  : osType === 'macos'
                    ? 'launchd Daemons'
                    : 'systemd Services'}
              </span>
            </button>
            <button
              className={`tab-btn ${activeTab === 'events' ? 'active' : ''}`}
              onClick={() => selectTab('events')}
              id="tab-btn-events"
            >
              <FileText size={16} />
              <span>
                {osType === 'windows'
                  ? 'Event Viewer'
                  : osType === 'macos'
                    ? 'Unified Logs'
                    : 'journald / syslog'}
              </span>
            </button>
            <button
              className={`tab-btn ${activeTab === 'registry' ? 'active' : ''}`}
              onClick={() => selectTab('registry')}
              id="tab-btn-registry"
            >
              <FileCode size={16} />
              <span>
                {osType === 'windows'
                  ? 'Registry Editor'
                  : osType === 'macos'
                    ? 'plist / defaults'
                    : 'sysctl & /etc Config'}
              </span>
            </button>
            <button
              className={`tab-btn ${activeTab === 'files' ? 'active' : ''}`}
              onClick={() => selectTab('files')}
              id="tab-btn-files"
            >
              <FolderTree size={16} />
              <span>File Manager</span>
            </button>
            <button
              className={`tab-btn ${activeTab === 'tasks' ? 'active' : ''}`}
              onClick={() => selectTab('tasks')}
              id="tab-btn-tasks"
            >
              <Calendar size={16} />
              <span>
                {osType === 'windows'
                  ? 'Task Scheduler'
                  : osType === 'macos'
                    ? 'launchd Jobs'
                    : 'Cron & Timers'}
              </span>
            </button>
            <button
              className={`tab-btn ${activeTab === 'startup' ? 'active' : ''}`}
              onClick={() => selectTab('startup')}
              id="tab-btn-startup"
            >
              <Rocket size={16} />
              <span>Startup Programs</span>
            </button>
          </div>
        </div>

        {/* Modal Body */}
        <div
          className="modal-body"
          style={{
            padding: '1.25rem',
            ...(activeTab === 'terminal' ? { display: 'flex', flexDirection: 'column', minHeight: 0 } : {})
          }}
        >
          {toolError && (
            <div
              style={{
                marginBottom: '1rem',
                padding: '0.65rem 0.9rem',
                borderRadius: '8px',
                background: 'rgba(239, 68, 68, 0.14)',
                border: '1px solid rgba(239, 68, 68, 0.35)',
                color: 'var(--accent-danger)',
                fontSize: '0.8rem',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                gap: '0.75rem',
                flexShrink: 0
              }}
            >
              <span>⚠ {toolError}</span>
              <button
                type="button"
                className="btn-glass btn-icon"
                style={{ padding: '0.2rem' }}
                onClick={() => setToolError(null)}
              >
                <X size={13} />
              </button>
            </div>
          )}

          {/* TAB 1: MULTI-TAB PTY TERMINAL */}
          {terminalVisited && (
            <div
              style={{
                display: activeTab === 'terminal' ? 'flex' : 'none',
                flexDirection: 'column',
                flex: 1,
                minHeight: 0
              }}
            >
              <MultiTabTerminalPanel
                device={device}
                identityBadge={identityBadge}
                isStandalonePopout={isStandalonePopout}
                isVisible={activeTab === 'terminal'}
                onClose={onClose}
                onPopOutClose={onClose}
              />
            </div>
          )}

          {/* TAB 2: PROCESSES (+ PROCESS TREE) */}
          {activeTab === 'processes' && (
            <div>
              <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '1rem', gap: '0.5rem', flexWrap: 'wrap' }}>
                <div style={{ display: 'flex', gap: '0.5rem', alignItems: 'center' }}>
                  <input
                    type="text"
                    className="glass-input"
                    style={{ width: '280px' }}
                    placeholder="Filter processes by name / PID..."
                    value={procFilter}
                    onChange={(e) => setProcFilter(e.target.value)}
                  />
                  <button
                    type="button"
                    className={`btn-glass ${procTreeMode ? 'btn-primary' : ''}`}
                    onClick={() => {
                      setLoadingProcs(true);
                      setToolError(null);
                      setProcTreeMode((prev) => !prev);
                    }}
                    title="Toggle Parent-Child Process Tree View with Command Lines"
                  >
                    <FolderTree size={14} /> {procTreeMode ? 'Tree View Active' : 'Tree View'}
                  </button>
                  <span style={{ fontSize: '0.72rem', color: 'var(--text-dim)' }} title="CPU usage is normalized to total system CPU across all logical cores (0–100%, matching Task Manager).">
                    CPU % = total system (0–100%)
                  </span>
                </div>
                <button className="btn-glass" onClick={loadProcesses} disabled={loadingProcs}>
                  <RefreshCw size={14} className={loadingProcs ? 'spin' : ''} /> {loadingProcs ? 'Loading...' : 'Refresh'}
                </button>
              </div>

              <div className="table-wrapper">
                <table className="glass-table">
                  <thead>
                    <tr>
                      <SortableTh label={procTreeMode ? 'PID / PPID' : 'PID'} columnKey="pid" activeKey={procSort.sortKey} direction={procSort.sortDir} onSort={procSort.toggleSort} />
                      <SortableTh label="Process Name" columnKey="name" activeKey={procSort.sortKey} direction={procSort.sortDir} onSort={procSort.toggleSort} />
                      <SortableTh label="User Account" columnKey="user" activeKey={procSort.sortKey} direction={procSort.sortDir} onSort={procSort.toggleSort} />
                      <SortableTh label="CPU % (Total)" columnKey="cpu" activeKey={procSort.sortKey} direction={procSort.sortDir} onSort={procSort.toggleSort} title="Normalized % of total system CPU across all cores (0–100%, matching Task Manager)" />
                      <SortableTh label="RAM (MB)" columnKey="memoryMb" activeKey={procSort.sortKey} direction={procSort.sortDir} onSort={procSort.toggleSort} />
                      <SortableTh label={procTreeMode ? 'Command Line' : 'Threads'} columnKey="threads" activeKey={procSort.sortKey} direction={procSort.sortDir} onSort={procSort.toggleSort} />
                      <th>Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {loadingProcs && (procTreeMode ? procTree.length === 0 : processes.length === 0) ? (
                      <tr>
                        <td colSpan={7} style={{ textAlign: 'center', padding: '1.5rem', color: 'var(--text-dim)' }}>
                          Querying live processes from {device.hostname}...
                        </td>
                      </tr>
                    ) : procTreeMode ? (
                      (() => {
                        const flt = procFilter.toLowerCase();
                        const byPid = new Map(procTree.map((p) => [p.pid, p]));
                        const depthOf = (p: ProcessTreeItem) => {
                          let d = 0;
                          let cur: ProcessTreeItem | undefined = p;
                          const seen = new Set<number>([p.pid]);
                          while (cur && cur.ppid && cur.ppid !== cur.pid && !seen.has(cur.ppid) && d < 6) {
                            const par = byPid.get(cur.ppid);
                            if (!par) break;
                            seen.add(par.pid);
                            cur = par;
                            d++;
                          }
                          return d;
                        };
                        const rows = procSort.sortItems(
                          procTree.filter(
                            (p) =>
                              !flt ||
                              p.name.toLowerCase().includes(flt) ||
                              String(p.pid).includes(flt) ||
                              String(p.commandLine || '').toLowerCase().includes(flt)
                          ),
                          (p, k) => (k === 'threads' ? p.commandLine || '' : p[k])
                        );
                        if (rows.length === 0) {
                          return (
                            <tr>
                              <td colSpan={7} style={{ textAlign: 'center', padding: '1.5rem', color: 'var(--text-dim)' }}>
                                No processes match current filter.
                              </td>
                            </tr>
                          );
                        }
                        return rows.map((p) => {
                          const depth = depthOf(p);
                          return (
                            <tr key={p.pid}>
                              <td>
                                <strong>{p.pid}</strong>{' '}
                                <span style={{ fontSize: '0.7rem', color: 'var(--text-dim)' }}>({p.ppid})</span>
                              </td>
                              <td style={{ paddingLeft: `${0.75 + depth * 1.1}rem` }}>
                                {depth > 0 && <span style={{ color: 'var(--primary)', marginRight: '0.3rem' }}>└─</span>}
                                {p.name}
                              </td>
                              <td><span style={{ fontSize: '0.78rem', color: 'var(--text-muted)' }}>{p.user}</span></td>
                              <td>{Number(p.cpu || 0).toFixed(1)}%</td>
                              <td>{Number(p.memoryMb || 0).toFixed(1)} MB</td>
                              <td style={{ maxWidth: '280px', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', fontSize: '0.72rem', color: 'var(--text-dim)' }} title={p.commandLine}>
                                {p.commandLine || p.name}
                              </td>
                              <td>
                                <div className="action-group">
                                  <button
                                    className="btn-glass btn-danger"
                                    style={{ padding: '0.2rem 0.5rem', fontSize: '0.72rem' }}
                                    onClick={() => handleKillProcess(p.pid, true)}
                                    title="Terminate process and all child processes"
                                  >
                                    <Trash2 size={12} /> Kill Tree
                                  </button>
                                </div>
                              </td>
                            </tr>
                          );
                        });
                      })()
                    ) : processes.filter((p) => p.name.toLowerCase().includes(procFilter.toLowerCase()) || p.pid.toString().includes(procFilter)).length === 0 ? (
                      <tr>
                        <td colSpan={7} style={{ textAlign: 'center', padding: '1.5rem', color: 'var(--text-dim)' }}>
                          No running processes returned{procFilter ? ' matching filter' : ''}.
                        </td>
                      </tr>
                    ) : procSort.sortItems(
                      processes.filter((p) => p.name.toLowerCase().includes(procFilter.toLowerCase()) || p.pid.toString().includes(procFilter)),
                      (p, k) => p[k]
                    ).map((p) => (
                        <tr key={p.pid}>
                          <td><strong>{p.pid}</strong></td>
                          <td>{p.name}</td>
                          <td><span style={{ fontSize: '0.78rem', color: 'var(--text-muted)' }}>{p.user}</span></td>
                          <td>
                            <span style={{ color: p.cpu > 10 ? '#ef4444' : '#10b981', fontWeight: 600 }}>
                              {p.cpu.toFixed(1)}%
                            </span>
                          </td>
                          <td>{p.memoryMb.toFixed(1)} MB</td>
                          <td>{p.threads}</td>
                          <td>
                            <button
                              className="btn-glass btn-danger"
                              style={{ padding: '0.2rem 0.5rem', fontSize: '0.72rem' }}
                              onClick={() => handleKillProcess(p.pid, false)}
                            >
                              <Trash2 size={12} /> Kill
                            </button>
                          </td>
                        </tr>
                      ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* TAB 3: SERVICES (+ STARTUP TYPE EDITOR) */}
          {activeTab === 'services' && (
            <div>
              <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '1rem' }}>
                <input
                  type="text"
                  className="glass-input"
                  style={{ width: '280px' }}
                  placeholder={osType === 'windows' ? 'Filter Windows services...' : 'Filter services / daemons...'}
                  value={svcFilter}
                  onChange={(e) => setSvcFilter(e.target.value)}
                />
                <button className="btn-glass" onClick={loadServices} disabled={loadingSvcs}>
                  <RefreshCw size={14} className={loadingSvcs ? 'spin' : ''} /> {loadingSvcs ? 'Loading...' : 'Refresh'}
                </button>
              </div>

              <div className="table-wrapper">
                <table className="glass-table">
                  <thead>
                    <tr>
                      <SortableTh label="Service Name" columnKey="name" activeKey={svcSort.sortKey} direction={svcSort.sortDir} onSort={svcSort.toggleSort} />
                      <SortableTh label="Display Name" columnKey="displayName" activeKey={svcSort.sortKey} direction={svcSort.sortDir} onSort={svcSort.toggleSort} />
                      <SortableTh label="Status" columnKey="status" activeKey={svcSort.sortKey} direction={svcSort.sortDir} onSort={svcSort.toggleSort} />
                      <SortableTh label="Startup Type" columnKey="startType" activeKey={svcSort.sortKey} direction={svcSort.sortDir} onSort={svcSort.toggleSort} />
                      <th>Controls</th>
                    </tr>
                  </thead>
                  <tbody>
                    {loadingSvcs && services.length === 0 ? (
                      <tr>
                        <td colSpan={5} style={{ textAlign: 'center', padding: '1.5rem', color: 'var(--text-dim)' }}>
                          Querying live services from {device.hostname}...
                        </td>
                      </tr>
                    ) : services.filter((s) => s.displayName.toLowerCase().includes(svcFilter.toLowerCase()) || s.name.toLowerCase().includes(svcFilter.toLowerCase())).length === 0 ? (
                      <tr>
                        <td colSpan={5} style={{ textAlign: 'center', padding: '1.5rem', color: 'var(--text-dim)' }}>
                          No services returned{svcFilter ? ' matching filter' : ''}.
                        </td>
                      </tr>
                    ) : svcSort.sortItems(
                      services.filter((s) => s.displayName.toLowerCase().includes(svcFilter.toLowerCase()) || s.name.toLowerCase().includes(svcFilter.toLowerCase())),
                      (s, k) => s[k]
                    ).map((s) => (
                        <tr key={s.name}>
                          <td><strong>{s.name}</strong></td>
                          <td>{s.displayName}</td>
                          <td>
                            <span className={`status-pill ${s.status === 'Running' ? 'status-online' : 'status-offline'}`}>
                              {s.status}
                            </span>
                          </td>
                          <td>
                            <select
                              className="glass-select"
                              style={{ width: 'auto', padding: '0.18rem 0.45rem', fontSize: '0.74rem' }}
                              value={
                                osType === 'windows'
                                  ? s.startType || 'Manual'
                                  : /enabled|active|auto/i.test(String(s.startType || ''))
                                    ? 'enable'
                                    : 'disable'
                              }
                              onChange={(e) => handleChangeServiceStartup(s.name, e.target.value)}
                            >
                              {osType === 'windows' ? (
                                <>
                                  <option value="Automatic">Automatic</option>
                                  <option value="AutomaticDelayedStart">Automatic (Delayed)</option>
                                  <option value="Manual">Manual</option>
                                  <option value="Disabled">Disabled</option>
                                </>
                              ) : (
                                <>
                                  <option value="enable">Enabled at Boot</option>
                                  <option value="disable">Disabled</option>
                                </>
                              )}
                            </select>
                          </td>
                          <td>
                            <div className="action-group">
                              {s.status === 'Running' ? (
                                <>
                                  <button
                                    className="btn-glass"
                                    style={{ padding: '0.2rem 0.5rem', fontSize: '0.72rem' }}
                                    onClick={() => handleManageService(s.name, 'restart')}
                                  >
                                    <RotateCcw size={12} /> Restart
                                  </button>
                                  <button
                                    className="btn-glass btn-danger"
                                    style={{ padding: '0.2rem 0.5rem', fontSize: '0.72rem' }}
                                    onClick={() => handleManageService(s.name, 'stop')}
                                  >
                                    <Square size={12} /> Stop
                                  </button>
                                </>
                              ) : (
                                <button
                                  className="btn-glass btn-primary"
                                  style={{ padding: '0.2rem 0.5rem', fontSize: '0.72rem' }}
                                  onClick={() => handleManageService(s.name, 'start')}
                                >
                                  <Play size={12} /> Start
                                </button>
                              )}
                            </div>
                          </td>
                        </tr>
                      ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* TAB 4: EVENT VIEWER */}
          {activeTab === 'events' && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.75rem' }}>
                <div style={{ display: 'flex', gap: '0.65rem', alignItems: 'center' }}>
                  <select
                    className="glass-select"
                    value={eventChannel}
                    onChange={(e) => {
                      setEventChannel(e.target.value);
                      loadEvents(e.target.value, eventLevel);
                    }}
                    style={{ width: '170px' }}
                  >
                    <option value="All">All Log Channels</option>
                    {osType === 'windows' ? (
                      <>
                        <option value="System">System Log</option>
                        <option value="Application">Application Log</option>
                        <option value="Security">Security Log</option>
                      </>
                    ) : osType === 'macos' ? (
                      <>
                        <option value="system">system.log</option>
                        <option value="securityd">securityd (FileVault/Gatekeeper)</option>
                        <option value="kernel">kernel (Darwin/SMC)</option>
                        <option value="install">install.log</option>
                      </>
                    ) : (
                      <>
                        <option value="journald">systemd-journald</option>
                        <option value="auth">auth.log (PAM/SSH)</option>
                        <option value="kern">kern.log (Netfilter)</option>
                      </>
                    )}
                  </select>

                  <select
                    className="glass-select"
                    value={eventLevel}
                    onChange={(e) => {
                      setEventLevel(e.target.value);
                      loadEvents(eventChannel, e.target.value);
                    }}
                    style={{ width: '140px' }}
                  >
                    <option value="all">All Levels</option>
                    <option value="Critical">Critical</option>
                    <option value="Error">Error</option>
                    <option value="Warning">Warning</option>
                    <option value="Information">Information</option>
                  </select>

                  <input
                    type="text"
                    className="glass-input"
                    placeholder="Search Event ID, Source, keyword..."
                    value={eventFilter}
                    onChange={(e) => setEventFilter(e.target.value)}
                    style={{ width: '260px' }}
                  />
                </div>

                <button className="btn-glass" onClick={() => loadEvents(eventChannel, eventLevel)} disabled={loadingEvents}>
                  <RefreshCw size={14} className={loadingEvents ? 'spin' : ''} /> {loadingEvents ? 'Loading...' : 'Refresh Events'}
                </button>
              </div>

              <div className="table-wrapper">
                <table className="glass-table">
                  <thead>
                    <tr>
                      <SortableTh label="Date / Time" columnKey="timeGenerated" activeKey={eventSort.sortKey} direction={eventSort.sortDir} onSort={eventSort.toggleSort} style={{ width: '140px' }} />
                      <SortableTh label="Level" columnKey="level" activeKey={eventSort.sortKey} direction={eventSort.sortDir} onSort={eventSort.toggleSort} style={{ width: '110px' }} />
                      <SortableTh label="Event ID" columnKey="eventId" activeKey={eventSort.sortKey} direction={eventSort.sortDir} onSort={eventSort.toggleSort} style={{ width: '90px' }} />
                      <SortableTh label="Source Provider" columnKey="source" activeKey={eventSort.sortKey} direction={eventSort.sortDir} onSort={eventSort.toggleSort} style={{ width: '220px' }} />
                      <SortableTh label="Message Details" columnKey="message" activeKey={eventSort.sortKey} direction={eventSort.sortDir} onSort={eventSort.toggleSort} />
                    </tr>
                  </thead>
                  <tbody>
                    {loadingEvents && eventLogs.length === 0 ? (
                      <tr>
                        <td colSpan={5} style={{ textAlign: 'center', padding: '1.5rem', color: 'var(--text-dim)' }}>
                          Querying live logs from {device.hostname}...
                        </td>
                      </tr>
                    ) : eventLogs.filter((ev) => {
                        if (!eventFilter.trim()) return true;
                        const q = eventFilter.toLowerCase();
                        return (
                          ev.eventId.toString().includes(q) ||
                          ev.source.toLowerCase().includes(q) ||
                          ev.message.toLowerCase().includes(q)
                        );
                      }).length === 0 ? (
                      <tr>
                        <td colSpan={5} style={{ textAlign: 'center', padding: '1.5rem', color: 'var(--text-dim)' }}>
                          No endpoint event logs returned for this filter.
                        </td>
                      </tr>
                    ) : eventSort.sortItems(
                      eventLogs.filter((ev) => {
                        if (!eventFilter.trim()) return true;
                        const q = eventFilter.toLowerCase();
                        return (
                          ev.eventId.toString().includes(q) ||
                          ev.source.toLowerCase().includes(q) ||
                          ev.message.toLowerCase().includes(q)
                        );
                      }),
                      (ev, k) => ev[k]
                    ).map((ev) => (
                        <tr key={ev.id}>
                          <td><span style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>{new Date(ev.timeGenerated).toLocaleTimeString()}</span></td>
                          <td>
                            <span
                              className={`status-pill ${
                                ev.level === 'Critical' || ev.level === 'Error'
                                  ? 'status-isolated'
                                  : ev.level === 'Warning'
                                  ? 'status-reboot'
                                  : 'status-online'
                              }`}
                              style={{ fontSize: '0.7rem' }}
                            >
                              {ev.level}
                            </span>
                          </td>
                          <td><strong>{ev.eventId}</strong></td>
                          <td><span style={{ fontSize: '0.8rem', fontWeight: 500 }}>{ev.source}</span></td>
                          <td><span style={{ fontSize: '0.78rem', color: 'var(--text-muted)', lineHeight: 1.4 }}>{ev.message}</span></td>
                        </tr>
                      ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* TAB 5: REGISTRY / SYSCTL / DEFAULTS (#12) */}
          {activeTab === 'registry' && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
              <div style={{ display: 'flex', gap: '0.6rem', alignItems: 'center', flexWrap: 'wrap' }}>
                <button
                  type="button"
                  className="btn-glass"
                  id="registry-up-btn"
                  onClick={handleNavigateRegistryUp}
                  disabled={!getParentRegistryPath(regPath, osType) || loadingReg}
                  title="Navigate up one level"
                  style={{ display: 'inline-flex', alignItems: 'center', gap: '0.35rem', padding: '0.45rem 0.75rem' }}
                >
                  <CornerLeftUp size={15} />
                  <span>Up</span>
                </button>
                <input
                  type="text"
                  className="glass-input"
                  style={{ flex: 1, minWidth: '220px' }}
                  value={regPath}
                  onChange={(e) => setRegPath(e.target.value)}
                  placeholder={osType === 'windows' ? 'Registry Hive Path (HKLM\\SOFTWARE\\...)' : osType === 'macos' ? 'Defaults domain (e.g. NSGlobalDomain)' : 'sysctl prefix (e.g. net.ipv4)'}
                />
                <button className="btn-glass btn-primary" onClick={() => { setRegSearchMatches(null); loadRegistry(regPath); }} disabled={loadingReg}>
                  <RefreshCw size={14} className={loadingReg ? 'spin' : ''} /> {loadingReg ? 'Reading...' : 'Browse'}
                </button>
                {osType === 'windows' && (
                  <button
                    type="button"
                    className="btn-glass btn-danger"
                    onClick={() => {
                      const targetKeyPath = regPath;
                      requestConfirm(
                        'Delete Registry Key',
                        `Recursively delete registry key "${targetKeyPath}"?`,
                        'Delete Key',
                        async () => {
                          setToolError(null);
                          const res = await deleteRegistryKey(device.id, targetKeyPath);
                          if (!res.success) setToolError(res.error || 'Failed deleting key');
                          else loadRegistry(targetKeyPath.replace(/\\[^\\]+$/, ''));
                        }
                      );
                    }}
                    title="Delete currently selected registry subkey"
                  >
                    <Trash2 size={14} /> Delete Key
                  </button>
                )}
              </div>

              {/* Recursive Registry / Config Search Bar */}
              <form onSubmit={handleSearchRegistry} style={{ display: 'flex', gap: '0.5rem', alignItems: 'center' }}>
                <div style={{ position: 'relative', flex: 1 }}>
                  <Search size={14} style={{ position: 'absolute', left: '0.7rem', top: '0.68rem', color: 'var(--text-dim)' }} />
                  <input
                    type="text"
                    className="glass-input"
                    style={{ paddingLeft: '2.1rem', fontSize: '0.8rem' }}
                    placeholder={osType === 'windows' ? 'Recursively search keys, value names, and data under current hive...' : 'Search sysctl / defaults keys and values...'}
                    value={regSearchQuery}
                    onChange={(e) => setRegSearchQuery(e.target.value)}
                  />
                </div>
                <button type="submit" className="btn-glass" disabled={searchingReg}>
                  <Search size={14} /> {searchingReg ? 'Searching...' : 'Search'}
                </button>
                {regSearchMatches && (
                  <button type="button" className="btn-glass" onClick={() => setRegSearchMatches(null)}>
                    Clear Results
                  </button>
                )}
              </form>

              {regSearchMatches ? (
                <div className="table-wrapper">
                  <table className="glass-table">
                    <thead>
                      <tr>
                        <th>Path</th>
                        <th>Name</th>
                        <th>Type</th>
                        <th>Data</th>
                        <th>Action</th>
                      </tr>
                    </thead>
                    <tbody>
                      {regSearchMatches.length === 0 ? (
                        <tr><td colSpan={5} style={{ textAlign: 'center', padding: '1.25rem', color: 'var(--text-dim)' }}>No matches found for &quot;{regSearchQuery}&quot;.</td></tr>
                      ) : regSearchMatches.map((m, i) => (
                        <tr key={i}>
                          <td style={{ fontSize: '0.72rem', fontFamily: 'monospace' }}>{m.path}</td>
                          <td><strong>{m.name}</strong></td>
                          <td><span className="status-pill status-info" style={{ fontSize: '0.68rem' }}>{m.type}</span></td>
                          <td><code>{m.value}</code></td>
                          <td>
                            <button
                              type="button"
                              className="btn-glass"
                              style={{ padding: '0.18rem 0.5rem', fontSize: '0.72rem' }}
                              onClick={() => {
                                setRegSearchMatches(null);
                                void loadRegistry(normalizeRegistrySearchJumpPath(m.path, osType));
                              }}
                            >
                              Jump
                            </button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : (
                <div style={{ display: 'grid', gridTemplateColumns: '280px 1fr', gap: '1rem', minHeight: '380px' }}>
                  <div className="glass-card" style={{ padding: '0.85rem', maxHeight: '480px', overflowY: 'auto' }}>
                    <div style={{ fontSize: '0.72rem', fontWeight: 700, color: 'var(--text-dim)', marginBottom: '0.5rem', letterSpacing: '0.04em' }}>
                      {osType === 'windows' ? 'REGISTRY HIVE TREE' : osType === 'macos' ? 'DEFAULTS / PLIST TREE' : 'SYSCTL TREE'}
                    </div>
                    <div style={{ display: 'flex', flexDirection: 'column', gap: '0.15rem' }}>
                      {getRegistryRootsForOs(osType).map((rootPath) => renderRegistryTreeNode(rootPath, rootPath, 0))}
                    </div>

                    {regData.subkeys.length > 0 && (
                      <div style={{ marginTop: '0.85rem', paddingTop: '0.75rem', borderTop: '1px solid var(--glass-border)' }}>
                        <div style={{ fontSize: '0.69rem', fontWeight: 600, color: 'var(--text-dim)', marginBottom: '0.35rem' }}>
                          SUBKEYS IN CURRENT PATH
                        </div>
                        <div style={{ display: 'flex', flexDirection: 'column', gap: '0.25rem' }}>
                          {regData.subkeys.map((sub) => (
                            <button
                              key={sub}
                              type="button"
                              className="btn-glass"
                              style={{ textAlign: 'left', justifyContent: 'flex-start', padding: '0.32rem 0.55rem', fontSize: '0.75rem' }}
                              onClick={() => {
                                setRegSearchMatches(null);
                                void loadRegistry(joinRegistryChildPath(regPath, sub, osType));
                              }}
                            >
                              <Folder size={13} color="var(--primary)" />
                              <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{sub}</span>
                            </button>
                          ))}
                        </div>
                      </div>
                    )}
                  </div>

                  <div className="table-wrapper" style={{ display: 'flex', flexDirection: 'column', gap: '0.75rem' }}>
                    <form onSubmit={handleSaveRegValue} style={{ display: 'flex', gap: '0.5rem', padding: '0.75rem', background: 'rgba(255,255,255,0.02)', borderBottom: '1px solid var(--glass-border)', flexWrap: 'wrap' }}>
                      <input
                        type="text"
                        className="glass-input"
                        placeholder={osType === 'windows' ? 'Entry Name (or empty for Default)' : osType === 'macos' ? 'Defaults Key Name' : 'sysctl key (e.g. vm.swappiness)'}
                        value={newRegName}
                        onChange={(e) => setNewRegName(e.target.value)}
                        style={{ flex: 1, minWidth: '150px' }}
                      />
                      {osType === 'windows' && (
                        <select className="glass-select" value={newRegType} onChange={(e) => setNewRegType(e.target.value)} style={{ width: '165px' }}>
                          <option value="REG_SZ">REG_SZ</option>
                          <option value="REG_EXPAND_SZ">REG_EXPAND_SZ</option>
                          <option value="REG_MULTI_SZ">REG_MULTI_SZ</option>
                          <option value="REG_DWORD">REG_DWORD</option>
                          <option value="REG_QWORD">REG_QWORD</option>
                          <option value="REG_BINARY">REG_BINARY (Hex)</option>
                        </select>
                      )}
                      <input
                        type="text"
                        className="glass-input"
                        placeholder={newRegType === 'REG_BINARY' ? 'Hex bytes (e.g. 0A FF 1B)' : 'Value Data...'}
                        value={newRegVal}
                        onChange={(e) => setNewRegVal(e.target.value)}
                        style={{ flex: 1, minWidth: '150px' }}
                      />
                      <button type="submit" className="btn-glass btn-primary" style={{ fontSize: '0.78rem' }}>
                        + Set Value
                      </button>
                    </form>
                    <table className="glass-table">
                      <thead>
                        <tr>
                          <th>Value Name</th>
                          <th>Type</th>
                          <th>Data</th>
                          <th>Actions</th>
                        </tr>
                      </thead>
                      <tbody>
                        {loadingReg && regData.values.length === 0 ? (
                          <tr>
                            <td colSpan={4} style={{ textAlign: 'center', padding: '1.25rem', color: 'var(--text-dim)' }}>
                              Reading values from {device.hostname}...
                            </td>
                          </tr>
                        ) : regData.values.length === 0 ? (
                          <tr>
                            <td colSpan={4} style={{ textAlign: 'center', padding: '1.25rem', color: 'var(--text-dim)' }}>
                              No values found at {regPath || 'this path'}.
                            </td>
                          </tr>
                        ) : regData.values.map((v, idx) => (
                          <tr key={idx}>
                            <td><strong>{v.name}</strong></td>
                            <td><span className="status-pill status-reboot" style={{ fontSize: '0.7rem' }}>{osType === 'windows' ? v.type : osType === 'macos' ? (v.type && !/^REG_/.test(String(v.type)) ? v.type : 'value') : 'sysctl'}</span></td>
                            <td><code>{v.value}</code></td>
                            <td>
                              <div className="action-group">
                                <button
                                  type="button"
                                  className="btn-glass"
                                  style={{ padding: '0.18rem 0.45rem', fontSize: '0.7rem' }}
                                  onClick={() => { setNewRegName(v.name === '(Default)' ? '' : v.name); setNewRegType(v.type || 'REG_SZ'); setNewRegVal(String(v.value || '')); }}
                                >
                                  Edit
                                </button>
                                {v.name !== '(Default)' && (
                                  <button
                                    className="btn-glass btn-danger"
                                    style={{ padding: '0.18rem 0.45rem', fontSize: '0.7rem' }}
                                    onClick={() => handleDeleteRegValue(v.name)}
                                  >
                                    <Trash2 size={11} /> Delete
                                  </button>
                                )}
                              </div>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}
            </div>
          )}

          {/* TAB 6: FILES */}
          {activeTab === 'files' && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
              <div style={{ display: 'flex', gap: '0.65rem', alignItems: 'center', flexWrap: 'wrap' }}>
                <button
                  className="btn-glass"
                  onClick={handleNavigateUp}
                  title="Navigate to parent directory"
                  style={{ display: 'flex', alignItems: 'center', gap: '0.35rem', padding: '0.45rem 0.75rem' }}
                >
                  <CornerLeftUp size={16} />
                  <span>Up</span>
                </button>
                <span style={{ fontSize: '0.8rem', color: 'var(--text-dim)' }}>Location:</span>
                <input
                  type="text"
                  className="glass-input"
                  style={{ flex: 1 }}
                  value={currentPath}
                  onChange={(e) => setCurrentPath(e.target.value)}
                />
                <button className="btn-glass btn-primary" onClick={() => loadFiles(currentPath)} disabled={loadingFiles}>
                  {loadingFiles ? 'Loading...' : 'Go'}
                </button>
                <input
                  type="text"
                  className="glass-input"
                  style={{ width: '170px' }}
                  placeholder="New folder name..."
                  value={newFolderName}
                  onChange={(e) => setNewFolderName(e.target.value)}
                />
                <button className="btn-glass" onClick={handleCreateFolder}>
                  + New Folder
                </button>
                <input
                  ref={fileUploadInputRef}
                  type="file"
                  style={{ display: 'none' }}
                  onChange={handleUploadFileSelect}
                />
                <button
                  className="btn-glass btn-primary"
                  id="files-upload-btn"
                  onClick={() => fileUploadInputRef.current?.click()}
                  disabled={uploadStatus !== null}
                >
                  <Upload size={14} />{' '}
                  {uploadStatus !== null
                    ? `${formatUploadStageLabel(uploadStatus.stage)} (${uploadStatus.percent}%)`
                    : 'Upload File'}
                </button>
              </div>

              {uploadStatus !== null && (
                <div
                  style={{
                    padding: '0.65rem 0.85rem',
                    borderRadius: '8px',
                    background: 'var(--surface-panel-muted)',
                    border: '1px solid var(--border-color)',
                    display: 'flex',
                    flexDirection: 'column',
                    gap: '0.45rem'
                  }}
                >
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', fontSize: '0.78rem', gap: '0.5rem', flexWrap: 'wrap' }}>
                    <span>
                      <strong>{formatUploadStageLabel(uploadStatus.stage)}</strong> — {uploadStatus.percent}% (
                      {formatBytesCompact(uploadStatus.bytesTransferred)} / {formatBytesCompact(uploadStatus.totalBytes)})
                      {uploadStatus.speedBps ? ` • ${(uploadStatus.speedBps / (1024 * 1024)).toFixed(2)} MB/s` : ''}
                    </span>
                    <button
                      type="button"
                      className="btn-glass btn-danger"
                      style={{ padding: '0.2rem 0.55rem', fontSize: '0.72rem' }}
                      onClick={() => uploadAbortRef.current?.abort()}
                    >
                      Cancel Upload
                    </button>
                  </div>
                  <div style={{ width: '100%', height: '6px', background: 'var(--border-color)', borderRadius: '4px', overflow: 'hidden' }}>
                    <div
                      style={{
                        width: `${Math.min(100, Math.max(2, uploadStatus.percent))}%`,
                        height: '100%',
                        background: 'linear-gradient(90deg, var(--primary), var(--secondary))',
                        transition: 'width 0.15s ease'
                      }}
                    />
                  </div>
                </div>
              )}

              {uploadSummary && uploadStatus === null && (
                <div
                  style={{
                    padding: '0.55rem 0.85rem',
                    borderRadius: '8px',
                    background: 'rgba(16, 185, 129, 0.1)',
                    border: '1px solid rgba(16, 185, 129, 0.35)',
                    color: 'var(--accent-success)',
                    fontSize: '0.78rem',
                    display: 'flex',
                    justifyContent: 'space-between',
                    alignItems: 'center',
                    gap: '0.75rem',
                    flexWrap: 'wrap'
                  }}
                >
                  <span style={{ display: 'flex', alignItems: 'center', gap: '0.4rem' }}>
                    <Check size={14} />
                    <span>
                      Uploaded <strong>{uploadSummary.fileName}</strong>
                      {uploadSummary.remotePath ? ` → ${uploadSummary.remotePath}` : ''}
                      {uploadSummary.sha256Verified && ' • SHA-256 Verified'}
                      {uploadSummary.sha256 ? ` (${uploadSummary.sha256.slice(0, 12)}…)` : ''}
                    </span>
                  </span>
                  <button
                    type="button"
                    className="btn-glass btn-icon"
                    style={{ padding: '0.15rem' }}
                    onClick={() => setUploadSummary(null)}
                    aria-label="Dismiss upload summary"
                  >
                    <X size={13} />
                  </button>
                </div>
              )}

              {downloadStatus && (
                <div
                  style={{
                    padding: '0.65rem 0.85rem',
                    borderRadius: '8px',
                    background: 'var(--surface-panel-muted)',
                    border: '1px solid var(--border-color)',
                    display: 'flex',
                    flexDirection: 'column',
                    gap: '0.4rem'
                  }}
                >
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', fontSize: '0.78rem', gap: '0.5rem' }}>
                    <span>
                      Downloading <strong>{downloadStatus.fileName}</strong> —{' '}
                      {formatBytesCompact(downloadStatus.bytesReceived)}
                      {downloadStatus.totalBytes > 0 ? ` / ${formatBytesCompact(downloadStatus.totalBytes)}` : ''}
                      {downloadStatus.percent !== null ? ` (${downloadStatus.percent}%)` : ''}
                      {downloadStatus.speedBps ? ` • ${(downloadStatus.speedBps / (1024 * 1024)).toFixed(2)} MB/s` : ''}
                    </span>
                    <button
                      type="button"
                      className="btn-glass btn-danger"
                      style={{ padding: '0.2rem 0.55rem', fontSize: '0.72rem' }}
                      onClick={() => downloadAbortRef.current?.abort()}
                    >
                      Cancel
                    </button>
                  </div>
                  <div style={{ width: '100%', height: '5px', background: 'var(--border-color)', borderRadius: '4px', overflow: 'hidden' }}>
                    <div
                      style={{
                        width: `${downloadStatus.percent !== null ? Math.min(100, Math.max(4, downloadStatus.percent)) : 45}%`,
                        height: '100%',
                        background: 'var(--primary)',
                        transition: 'width 0.15s ease'
                      }}
                    />
                  </div>
                </div>
              )}

              <div className="table-wrapper">
                <table className="glass-table">
                  <thead>
                    <tr>
                      <th>Name</th>
                      <th>Size</th>
                      <th>Modified</th>
                      <th>Permissions</th>
                      <th>Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {loadingFiles && files.length === 0 ? (
                      <tr>
                        <td colSpan={5} style={{ textAlign: 'center', padding: '1.5rem', color: 'var(--text-dim)' }}>
                          Listing directory {currentPath} on {device.hostname}...
                        </td>
                      </tr>
                    ) : files.length === 0 ? (
                      <tr>
                        <td colSpan={5} style={{ textAlign: 'center', padding: '1.5rem', color: 'var(--text-dim)' }}>
                          Directory is empty or inaccessible.
                        </td>
                      </tr>
                    ) : files.map((f, i) => (
                      <tr key={i}>
                        <td style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                          {f.isDirectory ? <Folder size={16} style={{ color: 'var(--primary)' }} /> : <File size={16} style={{ color: 'var(--text-muted)' }} />}
                          <span
                            style={{ cursor: f.isDirectory ? 'pointer' : 'default', fontWeight: f.isDirectory ? 600 : 400 }}
                            onClick={() => f.isDirectory && loadFiles(f.path)}
                          >
                            {f.name}
                          </span>
                        </td>
                        <td>{f.isDirectory ? '--' : `${(f.size / 1024).toFixed(1)} KB`}</td>
                        <td>{f.modified}</td>
                        <td><code>{f.permissions}</code></td>
                        <td>
                          <div className="action-group">
                            <button
                              className="btn-glass"
                              style={{ padding: '0.2rem 0.5rem', fontSize: '0.72rem', display: 'flex', alignItems: 'center', gap: '0.3rem' }}
                              onClick={() => handleOpenPermissions(f.path)}
                              title="Inspect or modify ACL / POSIX chmod permissions"
                            >
                              <Shield size={12} /> Permissions
                            </button>
                            {!f.isDirectory && (
                              <button
                                className="btn-glass"
                                style={{ padding: '0.2rem 0.5rem', fontSize: '0.72rem', display: 'flex', alignItems: 'center', gap: '0.3rem' }}
                                onClick={() => handleDownloadFile(f.path)}
                              >
                                <Download size={12} /> Download
                              </button>
                            )}
                            <button
                              className="btn-glass btn-danger"
                              style={{ padding: '0.2rem 0.5rem', fontSize: '0.72rem' }}
                              onClick={() => handleDeleteFile(f.name)}
                            >
                              <Trash2 size={12} />
                            </button>
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* TAB 7: TASKS (+ HIERARCHICAL FOLDER TREE & RICH CREATE/EDIT & DELETE #13) */}
          {activeTab === 'tasks' && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '0.85rem' }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.65rem', flexWrap: 'wrap' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.55rem', flexWrap: 'wrap', flex: 1 }}>
                  <button
                    type="button"
                    className="btn-glass btn-primary"
                    onClick={() => {
                      setEditingTaskName(null);
                      setTaskDraft({
                        name: '',
                        command: '',
                        arguments: '',
                        triggerType: 'daily',
                        startTime: '03:00',
                        daysOfWeek: 'Monday',
                        intervalMinutes: 60,
                        cronExpr: '0 3 * * *',
                        runAsSystem: true,
                        enabled: true,
                        description: ''
                      });
                      setShowTaskModal(true);
                    }}
                  >
                    <Plus size={14} /> New Scheduled Task
                  </button>
                  <div style={{ position: 'relative', flex: '1 1 220px', maxWidth: '320px' }}>
                    <Search size={14} style={{ position: 'absolute', left: '0.65rem', top: '0.65rem', color: 'var(--text-dim)' }} />
                    <input
                      type="text"
                      className="glass-input"
                      style={{ paddingLeft: '2rem', fontSize: '0.8rem' }}
                      placeholder="Filter tasks across all folders..."
                      value={taskSearchQuery}
                      onChange={(e) => setTaskSearchQuery(e.target.value)}
                    />
                  </div>
                  <label style={{ display: 'inline-flex', alignItems: 'center', gap: '0.35rem', fontSize: '0.78rem', color: 'var(--text-muted)', cursor: 'pointer' }}>
                    <input
                      type="checkbox"
                      checked={taskIncludeSubfolders}
                      onChange={(e) => setTaskIncludeSubfolders(e.target.checked)}
                    />
                    <span>Include subfolders</span>
                  </label>
                </div>
                <button className="btn-glass" onClick={loadTasks} disabled={loadingTasks}>
                  <RefreshCw size={14} className={loadingTasks ? 'spin' : ''} /> {loadingTasks ? 'Loading...' : 'Refresh Tasks'}
                </button>
              </div>

              <div style={{ display: 'grid', gridTemplateColumns: '270px 1fr', gap: '1rem', minHeight: '380px' }}>
                <div className="glass-card" style={{ padding: '0.85rem', maxHeight: '480px', overflowY: 'auto' }}>
                  <div style={{ fontSize: '0.72rem', fontWeight: 700, color: 'var(--text-dim)', marginBottom: '0.5rem', letterSpacing: '0.04em' }}>
                    {osType === 'windows' ? 'TASK SCHEDULER FOLDERS' : 'TASK FOLDERS'}
                  </div>
                  {loadingTasks && tasks.length === 0 ? (
                    <div style={{ fontSize: '0.76rem', color: 'var(--text-dim)' }}>Loading folder tree...</div>
                  ) : (
                    <div style={{ display: 'flex', flexDirection: 'column', gap: '0.12rem' }}>
                      {renderTaskFolderNode(taskFolderTree, 0)}
                    </div>
                  )}
                </div>

                <div className="table-wrapper" style={{ display: 'flex', flexDirection: 'column' }}>
                  <div
                    style={{
                      padding: '0.55rem 0.85rem',
                      borderBottom: '1px solid var(--glass-border)',
                      fontSize: '0.75rem',
                      color: 'var(--text-muted)',
                      display: 'flex',
                      justifyContent: 'space-between',
                      alignItems: 'center'
                    }}
                  >
                    <span>
                      Folder: <code style={{ color: 'var(--primary)' }}>{taskSearchQuery.trim() ? 'All Folders (Filtered)' : selectedTaskFolder}</code>
                    </span>
                    <span>{filteredTasks.length} task(s)</span>
                  </div>
                  <table className="glass-table">
                    <thead>
                      <tr>
                        <SortableTh label="Task Name" columnKey="name" activeKey={taskSort.sortKey} direction={taskSort.sortDir} onSort={taskSort.toggleSort} />
                        <SortableTh label="Path" columnKey="path" activeKey={taskSort.sortKey} direction={taskSort.sortDir} onSort={taskSort.toggleSort} />
                        <SortableTh label="State" columnKey="state" activeKey={taskSort.sortKey} direction={taskSort.sortDir} onSort={taskSort.toggleSort} />
                        <SortableTh label="Last Run" columnKey="lastRunTime" activeKey={taskSort.sortKey} direction={taskSort.sortDir} onSort={taskSort.toggleSort} />
                        <SortableTh label="Next Run" columnKey="nextRunTime" activeKey={taskSort.sortKey} direction={taskSort.sortDir} onSort={taskSort.toggleSort} />
                        <SortableTh label="Result" columnKey="lastResult" activeKey={taskSort.sortKey} direction={taskSort.sortDir} onSort={taskSort.toggleSort} />
                        <th>Controls</th>
                      </tr>
                    </thead>
                    <tbody>
                      {loadingTasks && tasks.length === 0 ? (
                        <tr>
                          <td colSpan={7} style={{ textAlign: 'center', padding: '1.5rem', color: 'var(--text-dim)' }}>
                            Querying scheduled tasks from {device.hostname}...
                          </td>
                        </tr>
                      ) : filteredTasks.length === 0 ? (
                        <tr>
                          <td colSpan={7} style={{ textAlign: 'center', padding: '1.5rem', color: 'var(--text-dim)' }}>
                            {tasks.length === 0
                              ? 'No scheduled tasks returned by endpoint.'
                              : 'No tasks in this folder matching current filter.'}
                          </td>
                        </tr>
                      ) : taskSort.sortItems(filteredTasks, (t, k) => t[k]).map((t, i) => (
                        <tr key={`${t.path}-${t.name}-${i}`}>
                          <td><strong>{t.name}</strong></td>
                          <td style={{ fontSize: '0.74rem', fontFamily: 'monospace' }}>{t.path}</td>
                          <td>
                            <span className={`status-pill ${t.state === 'Disabled' ? 'status-offline' : 'status-online'}`}>
                              {t.state}
                            </span>
                          </td>
                          <td>{t.lastRunTime}</td>
                          <td>{t.nextRunTime}</td>
                          <td><code>{t.lastResult}</code></td>
                          <td>
                            <div className="action-group">
                              <button
                                className="btn-glass"
                                style={{ padding: '0.2rem 0.5rem', fontSize: '0.72rem' }}
                                onClick={() => {
                                  setEditingTaskName(t.name);
                                  setTaskDraft({
                                    name: t.name,
                                    command: '',
                                    arguments: '',
                                    triggerType: 'daily',
                                    startTime: '03:00',
                                    daysOfWeek: 'Monday',
                                    intervalMinutes: 60,
                                    cronExpr: '0 3 * * *',
                                    runAsSystem: true,
                                    enabled: t.state !== 'Disabled',
                                    description: ''
                                  });
                                  setShowTaskModal(true);
                                }}
                                title="Edit Scheduled Task"
                              >
                                Edit
                              </button>
                              <button
                                className="btn-glass btn-primary"
                                style={{ padding: '0.2rem 0.5rem', fontSize: '0.72rem' }}
                                onClick={() => handleTaskAction(t.name, 'run', t.path)}
                              >
                                <Play size={11} /> Run Now
                              </button>
                              {t.state === 'Disabled' ? (
                                <button
                                  className="btn-glass"
                                  style={{ padding: '0.2rem 0.5rem', fontSize: '0.72rem' }}
                                  onClick={() => handleTaskAction(t.name, 'enable', t.path)}
                                >
                                  Enable
                                </button>
                              ) : (
                                <button
                                  className="btn-glass"
                                  style={{ padding: '0.2rem 0.5rem', fontSize: '0.72rem' }}
                                  onClick={() => handleTaskAction(t.name, 'disable', t.path)}
                                >
                                  Disable
                                </button>
                              )}
                              <button
                                type="button"
                                className="btn-glass btn-danger"
                                style={{ padding: '0.2rem 0.5rem', fontSize: '0.72rem' }}
                                onClick={() => {
                                  requestConfirm(
                                    'Delete Scheduled Task',
                                    `Delete scheduled task "${t.name}" on ${device.hostname}?`,
                                    'Delete Task',
                                    async () => {
                                      setToolError(null);
                                      const res = await deleteDeviceScheduledTask(device.id, t.name, t.path);
                                      if (!res.success) setToolError(res.error || `Failed to delete task ${t.name}.`);
                                      await loadTasks();
                                    }
                                  );
                                }}
                              >
                                <Trash2 size={11} /> Delete
                              </button>
                            </div>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>
          )}

          {/* TAB 8: STARTUP PROGRAMS (#13) */}
          {activeTab === 'startup' && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
              <form
                onSubmit={async (e) => {
                  e.preventDefault();
                  if (!newStartupName.trim() || !newStartupCmd.trim()) return;
                  const res = await addDeviceStartupItem(device.id, {
                    name: newStartupName.trim(),
                    command: newStartupCmd.trim(),
                    location: effectiveStartupLoc
                  });
                  if (!res.success) setToolError(res.error || 'Failed to add startup item');
                  else {
                    setNewStartupName('');
                    setNewStartupCmd('');
                    await loadStartupItems();
                  }
                }}
                style={{ display: 'grid', gridTemplateColumns: '1fr 1.6fr 0.9fr auto auto', gap: '0.5rem', alignItems: 'center' }}
              >
                <input
                  type="text"
                  className="glass-input"
                  placeholder="Entry Name"
                  value={newStartupName}
                  onChange={(e) => setNewStartupName(e.target.value)}
                />
                <input
                  type="text"
                  className="glass-input"
                  placeholder="Executable path / command..."
                  value={newStartupCmd}
                  onChange={(e) => setNewStartupCmd(e.target.value)}
                />
                <select className="glass-select" value={effectiveStartupLoc} onChange={(e) => setNewStartupLoc(e.target.value)}>
                  {osType === 'windows' ? (
                    <>
                      <option value="HKLM Run">HKLM Run (All Users)</option>
                      <option value="HKCU Run">HKCU Run (User)</option>
                    </>
                  ) : (
                    <option value="System Autostart">System Autostart</option>
                  )}
                </select>
                <button type="submit" className="btn-glass btn-primary">
                  <Plus size={14} /> Add Startup Item
                </button>
                <button type="button" className="btn-glass" onClick={loadStartupItems} disabled={loadingStartup}>
                  <RefreshCw size={14} className={loadingStartup ? 'spin' : ''} />
                </button>
              </form>

              <div className="table-wrapper">
                <table className="glass-table">
                  <thead>
                    <tr>
                      <SortableTh label="Name" columnKey="name" activeKey={startupSort.sortKey} direction={startupSort.sortDir} onSort={startupSort.toggleSort} />
                      <SortableTh label="Location" columnKey="location" activeKey={startupSort.sortKey} direction={startupSort.sortDir} onSort={startupSort.toggleSort} />
                      <SortableTh label="Command / Unit" columnKey="command" activeKey={startupSort.sortKey} direction={startupSort.sortDir} onSort={startupSort.toggleSort} />
                      <th>Action</th>
                    </tr>
                  </thead>
                  <tbody>
                    {loadingStartup && startupItems.length === 0 ? (
                      <tr><td colSpan={4} style={{ textAlign: 'center', padding: '1.5rem', color: 'var(--text-dim)' }}>Enumerating startup items...</td></tr>
                    ) : startupItems.length === 0 ? (
                      <tr><td colSpan={4} style={{ textAlign: 'center', padding: '1.5rem', color: 'var(--text-dim)' }}>No startup entries returned.</td></tr>
                    ) : startupSort.sortItems(startupItems, (it, k) => it[k]).map((it, idx) => (
                      <tr key={idx}>
                        <td><strong>{it.name}</strong></td>
                        <td><span className="status-pill status-info" style={{ fontSize: '0.7rem' }}>{it.location}</span></td>
                        <td><code style={{ fontSize: '0.74rem' }}>{it.command}</code></td>
                        <td>
                          <button
                            type="button"
                            className="btn-glass btn-danger"
                            style={{ padding: '0.2rem 0.5rem', fontSize: '0.72rem' }}
                            onClick={() => {
                              requestConfirm(
                                'Remove Startup Entry',
                                `Remove startup entry "${it.name}" from ${device.hostname}?`,
                                'Remove',
                                async () => {
                                  setToolError(null);
                                  const res = await removeDeviceStartupItem(device.id, { name: it.name, registryPath: it.registryPath });
                                  if (!res.success) setToolError(res.error || 'Failed to remove startup item');
                                  else await loadStartupItems();
                                }
                              );
                            }}
                          >
                            <Trash2 size={11} /> Remove
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* File Permissions / ACL Modal (#15) */}
          {permModalPath && (
            <div className="modal-backdrop" onClick={() => setPermModalPath(null)}>
              <div className="glass-modal" style={{ maxWidth: '560px', padding: '1.4rem' }} onClick={(e) => e.stopPropagation()}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '0.85rem' }}>
                  <h4 style={{ margin: 0, fontSize: '1rem', display: 'flex', alignItems: 'center', gap: '0.45rem' }}>
                    <Shield size={16} style={{ color: 'var(--primary)' }} /> File Permissions — {permModalPath}
                  </h4>
                  <button type="button" className="btn-glass btn-icon" onClick={() => setPermModalPath(null)}><X size={15} /></button>
                </div>
                {!permData ? (
                  <div style={{ color: 'var(--text-dim)', fontSize: '0.82rem' }}>Inspecting ACL / mode...</div>
                ) : osType === 'windows' ? (
                  <div style={{ display: 'flex', flexDirection: 'column', gap: '0.75rem' }}>
                    <div style={{ fontSize: '0.78rem', color: 'var(--text-muted)' }}>Owner: <strong>{permData.owner}</strong></div>
                    <div style={{ maxHeight: '180px', overflowY: 'auto', fontSize: '0.75rem', border: '1px solid var(--border-color)', borderRadius: '6px', padding: '0.5rem' }}>
                      {(permData.entries || []).map((en: FilePermissionEntry, i: number) => (
                        <div key={i} style={{ display: 'flex', justifyContent: 'space-between', padding: '0.2rem 0', borderBottom: '1px solid var(--border-color)' }}>
                          <span>{en.identity}</span>
                          <code>{en.rights} ({en.access})</code>
                        </div>
                      ))}
                    </div>
                    <div style={{ display: 'grid', gridTemplateColumns: '1fr 0.8fr auto', gap: '0.45rem' }}>
                      <input type="text" className="glass-input" value={permWinIdentity} onChange={(e) => setPermWinIdentity(e.target.value)} placeholder="Domain\\Principal" />
                      <select className="glass-select" value={permWinRights} onChange={(e) => setPermWinRights(e.target.value)}>
                        <option value="FullControl">Full Control (F)</option>
                        <option value="Modify">Modify (M)</option>
                        <option value="ReadAndExecute">Read & Execute (RX)</option>
                      </select>
                      <button
                        type="button"
                        className="btn-glass btn-primary"
                        disabled={savingPerms}
                        onClick={async () => {
                          setSavingPerms(true);
                          setToolError(null);
                          try {
                            const res = await updateFilePermissions(device.id, {
                              path: permModalPath,
                              mode: 'grant',
                              identity: permWinIdentity,
                              rights: permWinRights
                            });
                            if (!res.success) {
                              setToolError(res.error || 'Failed to grant Windows ACL permissions.');
                              return;
                            }
                            await handleOpenPermissions(permModalPath);
                            await loadFiles(currentPath);
                          } catch (err: unknown) {
                            setToolError(getErrMsg(err, 'Failed to grant Windows ACL permissions.'));
                          } finally {
                            setSavingPerms(false);
                          }
                        }}
                      >
                        {savingPerms ? 'Saving...' : 'Grant ACL'}
                      </button>
                    </div>
                  </div>
                ) : (
                  <div style={{ display: 'flex', flexDirection: 'column', gap: '0.75rem' }}>
                    <div style={{ fontSize: '0.8rem', color: 'var(--text-muted)' }}>
                      Current: <code>{permData.permissionsText}</code> • Owner: <strong>{permData.owner}:{permData.group}</strong>
                    </div>
                    <div style={{ display: 'grid', gridTemplateColumns: '0.6fr 1fr auto', gap: '0.5rem' }}>
                      <input type="text" className="glass-input" value={permOctal} onChange={(e) => setPermOctal(e.target.value)} placeholder="chmod (e.g. 644)" />
                      <input type="text" className="glass-input" value={permOwner} onChange={(e) => setPermOwner(e.target.value)} placeholder="chown (user:group)" />
                      <button
                        type="button"
                        className="btn-glass btn-primary"
                        disabled={savingPerms}
                        onClick={async () => {
                          setSavingPerms(true);
                          setToolError(null);
                          try {
                            const res = await updateFilePermissions(device.id, {
                              path: permModalPath,
                              modeOctal: permOctal,
                              owner: permOwner
                            });
                            if (!res.success) {
                              setToolError(res.error || 'Failed to update file permissions.');
                              return;
                            }
                            await handleOpenPermissions(permModalPath);
                            await loadFiles(currentPath);
                          } catch (err: unknown) {
                            setToolError(getErrMsg(err, 'Failed to update file permissions.'));
                          } finally {
                            setSavingPerms(false);
                          }
                        }}
                      >
                        {savingPerms ? 'Applying...' : 'Apply chmod/chown'}
                      </button>
                    </div>
                  </div>
                )}
              </div>
            </div>
          )}

          {/* Rich Create / Edit Scheduled Task Modal (#13) */}
          {showTaskModal && (
            <div className="modal-backdrop" onClick={() => setShowTaskModal(false)}>
              <div className="glass-modal" style={{ maxWidth: '580px', padding: '1.5rem' }} onClick={(e) => e.stopPropagation()}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '1rem' }}>
                  <h4 style={{ margin: 0, fontSize: '1.05rem', fontWeight: 700 }}>
                    {editingTaskName ? `Edit Scheduled Task: ${editingTaskName}` : `Create Scheduled Task (${osType.toUpperCase()})`}
                  </h4>
                  <button type="button" className="btn-glass btn-icon" onClick={() => { setShowTaskModal(false); setEditingTaskName(null); }}><X size={16} /></button>
                </div>
                <form
                  onSubmit={async (e) => {
                    e.preventDefault();
                    const res = editingTaskName
                      ? await updateDeviceScheduledTask(device.id, { ...taskDraft, originalName: editingTaskName })
                      : await createDeviceScheduledTask(device.id, taskDraft);
                    if (!res.success) {
                      setToolError(res.error || 'Failed to save scheduled task.');
                    } else {
                      setShowTaskModal(false);
                      setEditingTaskName(null);
                      await loadTasks();
                    }
                  }}
                  style={{ display: 'flex', flexDirection: 'column', gap: '0.75rem' }}
                >
                  <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '0.65rem' }}>
                    <input
                      type="text"
                      required
                      className="glass-input"
                      placeholder="Task Name (e.g. Vitrine Cleanup)"
                      value={taskDraft.name}
                      onChange={(e) => setTaskDraft({ ...taskDraft, name: e.target.value })}
                    />
                    <select
                      className="glass-select"
                      value={taskDraft.triggerType}
                      onChange={(e) => setTaskDraft({ ...taskDraft, triggerType: e.target.value })}
                    >
                      <option value="daily">Daily Schedule</option>
                      <option value="weekly">Weekly Schedule</option>
                      <option value="interval">Repeating Interval (Minutes)</option>
                      <option value="startup">At Boot / System Startup</option>
                      <option value="logon">At User Logon</option>
                      <option value="once">Run Once At Time</option>
                    </select>
                  </div>
                  <div style={{ display: 'grid', gridTemplateColumns: '1.3fr 1fr', gap: '0.65rem' }}>
                    <input
                      type="text"
                      required
                      className="glass-input"
                      placeholder={osType === 'windows' ? 'Executable (e.g. powershell.exe)' : 'Command (e.g. /usr/local/bin/job.sh)'}
                      value={taskDraft.command}
                      onChange={(e) => setTaskDraft({ ...taskDraft, command: e.target.value })}
                    />
                    <input
                      type="text"
                      className="glass-input"
                      placeholder="Arguments (optional)"
                      value={taskDraft.arguments}
                      onChange={(e) => setTaskDraft({ ...taskDraft, arguments: e.target.value })}
                    />
                  </div>
                  <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '0.65rem' }}>
                    {osType === 'linux' ? (
                      <input
                        type="text"
                        className="glass-input"
                        placeholder="Cron expression (e.g. 0 3 * * *)"
                        value={taskDraft.cronExpr}
                        onChange={(e) => setTaskDraft({ ...taskDraft, cronExpr: e.target.value })}
                      />
                    ) : (
                      <input
                        type="text"
                        className="glass-input"
                        placeholder="Start Time (HH:MM, e.g. 03:00)"
                        value={taskDraft.startTime}
                        onChange={(e) => setTaskDraft({ ...taskDraft, startTime: e.target.value })}
                      />
                    )}
                    {taskDraft.triggerType === 'interval' ? (
                      <input
                        type="number"
                        min={5}
                        className="glass-input"
                        placeholder="Interval (min)"
                        value={taskDraft.intervalMinutes}
                        onChange={(e) => setTaskDraft({ ...taskDraft, intervalMinutes: Number(e.target.value) })}
                      />
                    ) : taskDraft.triggerType === 'weekly' && osType === 'windows' ? (
                      <input
                        type="text"
                        className="glass-input"
                        placeholder="Days (e.g. Monday,Friday)"
                        value={taskDraft.daysOfWeek}
                        onChange={(e) => setTaskDraft({ ...taskDraft, daysOfWeek: e.target.value })}
                      />
                    ) : (
                      <input
                        type="text"
                        className="glass-input"
                        placeholder="Description"
                        value={taskDraft.description}
                        onChange={(e) => setTaskDraft({ ...taskDraft, description: e.target.value })}
                      />
                    )}
                  </div>
                  <div style={{ display: 'flex', gap: '1.25rem', fontSize: '0.8rem' }}>
                    <label style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', cursor: 'pointer' }}>
                      <input type="checkbox" checked={taskDraft.runAsSystem} onChange={(e) => setTaskDraft({ ...taskDraft, runAsSystem: e.target.checked })} />
                      <span>Run with Highest SYSTEM / Root Privileges</span>
                    </label>
                    <label style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', cursor: 'pointer' }}>
                      <input type="checkbox" checked={taskDraft.enabled} onChange={(e) => setTaskDraft({ ...taskDraft, enabled: e.target.checked })} />
                      <span>Enabled</span>
                    </label>
                  </div>
                  <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem', marginTop: '0.35rem' }}>
                    <button type="button" className="btn-glass" onClick={() => setShowTaskModal(false)}>Cancel</button>
                    <button type="submit" className="btn-glass btn-primary">Create / Save Task</button>
                  </div>
                </form>
              </div>
            </div>
          )}
        </div>
      </div>

      <ConfirmActionModal
        isOpen={Boolean(confirmState)}
        onClose={() => !confirmLoading && setConfirmState(null)}
        onConfirm={async () => {
          if (!confirmState) return;
          setConfirmLoading(true);
          try {
            await confirmState.action();
            setConfirmState(null);
          } catch (err: unknown) {
            setToolError(getErrMsg(err, 'Action failed.'));
            setConfirmState(null);
          } finally {
            setConfirmLoading(false);
          }
        }}
        title={confirmState?.title || 'Confirm Action'}
        description={confirmState?.description || ''}
        confirmLabel={confirmState?.confirmLabel || 'Confirm'}
        variant="danger"
        loading={confirmLoading}
      />
    </div>
  );
};
