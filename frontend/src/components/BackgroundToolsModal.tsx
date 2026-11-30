import React, { useState, useEffect, useRef } from 'react';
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
  File,
  FileText,
  CornerLeftUp,
  Download,
  Upload,
  Search,
  Shield,
  Plus,
  Rocket
} from 'lucide-react';
import { Device, ProcessItem, ProcessTreeItem, ServiceItem, EventLogItem, StartupItem } from '../types/index.js';
import { MultiTabTerminalPanel } from './MultiTabTerminalPanel.js';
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
  deleteDeviceScheduledTask,
  fetchDeviceStartupItems,
  addDeviceStartupItem,
  removeDeviceStartupItem,
  fetchFiles,
  manageRemoteFile,
  uploadFileChunked,
  getChunkedFileDownloadUrl,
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

export const BackgroundToolsModal: React.FC<BackgroundToolsModalProps> = ({
  device,
  initialTab = 'terminal',
  isStandalonePopout = false,
  onClose
}) => {
  const [activeTab, setActiveTab] = useState(initialTab);
  const osType = device.os_type || 'windows';
  const [toolError, setToolError] = useState<string | null>(null);

  // Process state (+ Process Tree #11)
  const [processes, setProcesses] = useState<ProcessItem[]>([]);
  const [procTree, setProcTree] = useState<ProcessTreeItem[]>([]);
  const [procTreeMode, setProcTreeMode] = useState(false);
  const [procFilter, setProcFilter] = useState('');
  const [loadingProcs, setLoadingProcs] = useState(false);

  // Services state (+ Startup Type)
  const [services, setServices] = useState<ServiceItem[]>([]);
  const [svcFilter, setSvcFilter] = useState('');
  const [loadingSvcs, setLoadingSvcs] = useState(false);

  // Registry / sysctl / plist state (+ Recursive Search & All Types #12)
  const [regPath, setRegPath] = useState(
    osType === 'windows'
      ? 'HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion'
      : osType === 'macos'
        ? '/Library/Preferences/com.apple.SoftwareUpdate.plist'
        : 'kernel.'
  );
  const [regData, setRegData] = useState<{ subkeys: string[]; values: Array<{ path: string; name: string; type: string; value: string }> }>({ subkeys: [], values: [] });
  const [loadingReg, setLoadingReg] = useState(false);
  const [newRegName, setNewRegName] = useState('');
  const [newRegType, setNewRegType] = useState('REG_SZ');
  const [newRegVal, setNewRegVal] = useState('');
  const [regSearchQuery, setRegSearchQuery] = useState('');
  const [searchingReg, setSearchingReg] = useState(false);
  const [regSearchMatches, setRegSearchMatches] = useState<Array<{ path: string; name: string; type: string; value: string }> | null>(null);

  // Scheduled Tasks state (+ Rich Create/Edit Modal #13)
  const [tasks, setTasks] = useState<Array<{ name: string; path: string; state: string; lastRunTime: string; nextRunTime: string; lastResult: string }>>([]);
  const [loadingTasks, setLoadingTasks] = useState(false);
  const [showTaskModal, setShowTaskModal] = useState(false);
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
  const [loadingStartup, setLoadingStartup] = useState(false);
  const [newStartupName, setNewStartupName] = useState('');
  const [newStartupCmd, setNewStartupCmd] = useState('');
  const [newStartupLoc, setNewStartupLoc] = useState('HKLM Run');

  // Files state (+ 2 MiB Chunked Upload Progress & ACL/chmod Permissions #15)
  const [currentPath, setCurrentPath] = useState(osType === 'windows' ? 'C:\\' : '/');
  const [files, setFiles] = useState<Array<{ name: string; path: string; size: number; isDirectory: boolean; modified: string; permissions: string }>>([]);
  const [loadingFiles, setLoadingFiles] = useState(false);
  const [newFolderName, setNewFolderName] = useState('');
  const [uploadProgress, setUploadProgress] = useState<number | null>(null);
  const [permModalPath, setPermModalPath] = useState<string | null>(null);
  const [permData, setPermData] = useState<any>(null);
  const [permOctal, setPermOctal] = useState('644');
  const [permOwner, setPermOwner] = useState('');
  const [permWinIdentity, setPermWinIdentity] = useState('BUILTIN\\Administrators');
  const [permWinRights, setPermWinRights] = useState('FullControl');
  const [savingPerms, setSavingPerms] = useState(false);

  // Event Viewer state
  const [eventLogs, setEventLogs] = useState<EventLogItem[]>([]);
  const [eventChannel, setEventChannel] = useState('All');
  const [eventLevel, setEventLevel] = useState('all');
  const [eventFilter, setEventFilter] = useState('');
  const [loadingEvents, setLoadingEvents] = useState(false);
  const fileUploadInputRef = useRef<HTMLInputElement | null>(null);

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
    } catch (err: any) {
      setProcesses([]);
      setProcTree([]);
      setToolError(err?.message || 'Failed to query remote processes.');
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
    } catch (err: any) {
      setStartupItems([]);
      setToolError(err?.message || 'Failed to load startup programs.');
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
    } catch (err: any) {
      setServices([]);
      setToolError(err?.message || 'Failed to query remote services.');
    } finally {
      setLoadingSvcs(false);
    }
  };

  // Load registry
  const loadRegistry = async (path: string) => {
    setLoadingReg(true);
    setToolError(null);
    try {
      const data = await fetchRegistry(device.id, path);
      setRegData({
        subkeys: Array.isArray(data?.subkeys) ? data.subkeys : [],
        values: Array.isArray(data?.values) ? data.values : []
      });
      setRegPath(path);
    } catch (err: any) {
      setRegData({ subkeys: [], values: [] });
      setToolError(err?.message || 'Failed to read remote registry/configuration path.');
    } finally {
      setLoadingReg(false);
    }
  };

  // Load tasks
  const loadTasks = async () => {
    setLoadingTasks(true);
    setToolError(null);
    try {
      const data = await fetchScheduledTasks(device.id);
      setTasks(Array.isArray(data) ? data : []);
    } catch (err: any) {
      setTasks([]);
      setToolError(err?.message || 'Failed to load scheduled tasks.');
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
    } catch (err: any) {
      setFiles([]);
      setToolError(err?.message || 'Failed to list remote directory.');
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
    } catch (err: any) {
      setEventLogs([]);
      setToolError(err?.message || 'Failed to load endpoint event logs.');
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

  useEffect(() => {
    setToolError(null);
    if (activeTab === 'processes') loadProcesses();
    if (activeTab === 'services') loadServices();
    if (activeTab === 'registry') loadRegistry(regPath);
    if (activeTab === 'tasks') loadTasks();
    if (activeTab === 'startup') loadStartupItems();
    if (activeTab === 'files') loadFiles(currentPath);
    if (activeTab === 'events') loadEvents(eventChannel, eventLevel);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [activeTab]);

  useEffect(() => {
    if (activeTab === 'processes') loadProcesses();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [procTreeMode]);

  const identityBadge =
    osType === 'windows'
      ? 'NT AUTHORITY\\SYSTEM'
      : osType === 'macos'
        ? 'root (UID 0 LaunchDaemon)'
        : 'root (UID 0 systemd)';

  const handleKillProcess = async (pid: number, tree = false) => {
    if (confirm(`Are you sure you want to silently terminate ${tree ? 'process tree rooted at ' : ''}PID ${pid}?`)) {
      setToolError(null);
      try {
        const res = tree ? await killProcessTree(device.id, pid) : await killProcess(device.id, pid);
        if (!res.success) {
          setToolError(res.error || `Failed to terminate PID ${pid}.`);
          return;
        }
        await loadProcesses();
      } catch (err: any) {
        setToolError(err?.message || `Failed to terminate PID ${pid}.`);
      }
    }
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
    } catch (err: any) {
      setToolError(err?.message || `Failed to ${action} service ${name}.`);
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
    } catch (err: any) {
      setToolError(err?.message || `Failed to change startup type for ${name}.`);
    }
  };

  const handleDownloadFile = (filePath: string) => {
    window.open(getChunkedFileDownloadUrl(device.id, filePath), '_blank', 'noopener,noreferrer');
  };

  const handleUploadFileSelect = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    if (file.size > 50 * 1024 * 1024) {
      setToolError('File exceeds the 50 MiB chunked transfer limit.');
      if (fileUploadInputRef.current) fileUploadInputRef.current.value = '';
      return;
    }
    setToolError(null);
    setUploadProgress(5);
    try {
      const res = await uploadFileChunked(device.id, currentPath, file, (pct) => setUploadProgress(pct));
      if (res.success) {
        await loadFiles(currentPath);
      } else {
        setToolError(res.error || 'Failed to upload file chunks.');
      }
    } catch (err: any) {
      setToolError(err?.message || 'Failed to upload file chunks.');
    } finally {
      setUploadProgress(null);
      if (fileUploadInputRef.current) fileUploadInputRef.current.value = '';
    }
  };

  const handleOpenPermissions = async (targetPath: string) => {
    setPermModalPath(targetPath);
    setPermData(null);
    try {
      const p = await fetchFilePermissions(device.id, targetPath);
      setPermData(p);
      if (p?.modeOctal) setPermOctal(String(p.modeOctal));
      if (p?.owner) setPermOwner(p.group ? `${p.owner}:${p.group}` : p.owner);
    } catch (err: any) {
      setToolError(err?.message || 'Failed to inspect permissions.');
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
    } catch (err: any) {
      setToolError(err?.message || 'Registry / OS config search failed.');
    } finally {
      setSearchingReg(false);
    }
  };

  const handleSaveRegValue = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newRegName.trim()) return;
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
    } catch (err: any) {
      setToolError(err?.message || 'Failed to set registry/OS config value.');
    }
  };

  const handleDeleteRegValue = async (name: string) => {
    setToolError(null);
    try {
      const res = await deleteRegistryValue(device.id, regPath, name);
      if (res.success) {
        setRegData({ subkeys: res.subkeys, values: res.values });
      } else {
        setToolError((res as any).error || 'Failed to delete registry value.');
      }
    } catch (err: any) {
      setToolError(err?.message || 'Failed to delete registry value.');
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
    } catch (err: any) {
      setToolError(err?.message || 'Failed to create folder.');
    }
  };

  const handleDeleteFile = async (name: string) => {
    if (!confirm(`Delete ${name} from ${currentPath}?`)) return;
    setToolError(null);
    try {
      const res = await manageRemoteFile(device.id, { path: currentPath, action: 'delete', name });
      if (res.success) {
        setFiles(res.files);
      } else {
        setToolError(res.error || 'Failed to delete remote file.');
      }
    } catch (err: any) {
      setToolError(err?.message || 'Failed to delete remote file.');
    }
  };

  const handleTaskAction = async (name: string, action: 'run' | 'enable' | 'disable') => {
    setToolError(null);
    try {
      const res = await manageScheduledTask(device.id, name, action);
      if (res.success) {
        setTasks(res.tasks);
      } else {
        setToolError((res as any).error || `Failed to ${action} task ${name}.`);
      }
    } catch (err: any) {
      setToolError(err?.message || `Failed to ${action} task ${name}.`);
    }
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
        style={
          isStandalonePopout
            ? { width: '100vw', height: '100vh', maxWidth: '100vw', maxHeight: '100vh', borderRadius: 0 }
            : { height: '90vh' }
        }
      >
        {/* Header */}
        <div className="modal-header">
          <div className="modal-title">
            <Terminal size={20} style={{ color: '#00f2fe' }} />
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
        <div style={{ padding: '0 1.5rem', background: 'rgba(0, 0, 0, 0.2)' }}>
          <div className="tab-list" style={{ marginBottom: 0 }}>
            <button
              className={`tab-btn ${activeTab === 'terminal' ? 'active' : ''}`}
              onClick={() => setActiveTab('terminal')}
              id="tab-btn-terminal"
            >
              <Terminal size={16} />
              <span>Multi-Tab PTY Terminal</span>
            </button>
            <button
              className={`tab-btn ${activeTab === 'processes' ? 'active' : ''}`}
              onClick={() => setActiveTab('processes')}
              id="tab-btn-processes"
            >
              <Cpu size={16} />
              <span>Process Manager</span>
            </button>
            <button
              className={`tab-btn ${activeTab === 'services' ? 'active' : ''}`}
              onClick={() => setActiveTab('services')}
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
              onClick={() => setActiveTab('events')}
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
              onClick={() => setActiveTab('registry')}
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
              onClick={() => setActiveTab('files')}
              id="tab-btn-files"
            >
              <FolderTree size={16} />
              <span>File Manager</span>
            </button>
            <button
              className={`tab-btn ${activeTab === 'tasks' ? 'active' : ''}`}
              onClick={() => setActiveTab('tasks')}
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
              onClick={() => setActiveTab('startup')}
              id="tab-btn-startup"
            >
              <Rocket size={16} />
              <span>Startup Programs</span>
            </button>
          </div>
        </div>

        {/* Modal Body */}
        <div className="modal-body" style={{ padding: '1.25rem' }}>
          {toolError && (
            <div
              style={{
                marginBottom: '1rem',
                padding: '0.65rem 0.9rem',
                borderRadius: '8px',
                background: 'rgba(239, 68, 68, 0.14)',
                border: '1px solid rgba(239, 68, 68, 0.35)',
                color: '#f87171',
                fontSize: '0.8rem',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                gap: '0.75rem'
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
          {activeTab === 'terminal' && (
            <MultiTabTerminalPanel
              device={device}
              identityBadge={identityBadge}
              isStandalonePopout={isStandalonePopout}
            />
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
                    onClick={() => setProcTreeMode(!procTreeMode)}
                    title="Toggle Parent-Child Process Tree View with Command Lines"
                  >
                    <FolderTree size={14} /> {procTreeMode ? 'Tree View Active' : 'Tree View'}
                  </button>
                </div>
                <button className="btn-glass" onClick={loadProcesses} disabled={loadingProcs}>
                  <RefreshCw size={14} className={loadingProcs ? 'spin' : ''} /> {loadingProcs ? 'Loading...' : 'Refresh'}
                </button>
              </div>

              <div className="table-wrapper">
                <table className="glass-table">
                  <thead>
                    <tr>
                      <th>PID {procTreeMode ? '/ PPID' : ''}</th>
                      <th>Process Name</th>
                      <th>User Account</th>
                      <th>CPU %</th>
                      <th>RAM (MB)</th>
                      <th>{procTreeMode ? 'Command Line' : 'Threads'}</th>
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
                        const rows = procTree.filter(
                          (p) =>
                            !flt ||
                            p.name.toLowerCase().includes(flt) ||
                            String(p.pid).includes(flt) ||
                            String(p.commandLine || '').toLowerCase().includes(flt)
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
                                {depth > 0 && <span style={{ color: '#38bdf8', marginRight: '0.3rem' }}>└─</span>}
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
                    ) : processes
                      .filter((p) => p.name.toLowerCase().includes(procFilter.toLowerCase()) || p.pid.toString().includes(procFilter))
                      .map((p) => (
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
                      <th>Service Name</th>
                      <th>Display Name</th>
                      <th>Status</th>
                      <th>Startup Type</th>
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
                    ) : services
                      .filter((s) => s.displayName.toLowerCase().includes(svcFilter.toLowerCase()) || s.name.toLowerCase().includes(svcFilter.toLowerCase()))
                      .map((s) => (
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
                      <th style={{ width: '140px' }}>Date / Time</th>
                      <th style={{ width: '110px' }}>Level</th>
                      <th style={{ width: '90px' }}>Event ID</th>
                      <th style={{ width: '220px' }}>Source Provider</th>
                      <th>Message Details</th>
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
                    ) : eventLogs
                      .filter((ev) => {
                        if (!eventFilter.trim()) return true;
                        const q = eventFilter.toLowerCase();
                        return (
                          ev.eventId.toString().includes(q) ||
                          ev.source.toLowerCase().includes(q) ||
                          ev.message.toLowerCase().includes(q)
                        );
                      })
                      .map((ev) => (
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
              <div style={{ display: 'grid', gridTemplateColumns: '1fr auto auto', gap: '0.6rem' }}>
                <input
                  type="text"
                  className="glass-input"
                  value={regPath}
                  onChange={(e) => setRegPath(e.target.value)}
                  placeholder={osType === 'windows' ? 'Registry Hive Path (HKLM\\SOFTWARE\\...)' : osType === 'macos' ? 'Defaults domain (e.g. NSGlobalDomain)' : 'sysctl prefix (e.g. net.ipv4.)'}
                />
                <button className="btn-glass btn-primary" onClick={() => { setRegSearchMatches(null); loadRegistry(regPath); }} disabled={loadingReg}>
                  <RefreshCw size={14} className={loadingReg ? 'spin' : ''} /> {loadingReg ? 'Reading...' : 'Browse'}
                </button>
                {osType === 'windows' && (
                  <button
                    type="button"
                    className="btn-glass btn-danger"
                    onClick={async () => {
                      if (!confirm(`Recursively delete registry key "${regPath}"?`)) return;
                      const res = await deleteRegistryKey(device.id, regPath);
                      if (!res.success) setToolError(res.error || 'Failed deleting key');
                      else loadRegistry(regPath.replace(/\\[^\\]+$/, ''));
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
                              onClick={() => { setRegSearchMatches(null); loadRegistry(m.path); }}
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
                <div style={{ display: 'grid', gridTemplateColumns: '260px 1fr', gap: '1rem', minHeight: '360px' }}>
                  <div className="glass-card" style={{ padding: '1rem' }}>
                    <div style={{ fontSize: '0.75rem', fontWeight: 600, color: 'var(--text-dim)', marginBottom: '0.5rem' }}>SUBKEYS / PREFIXES</div>
                    <div style={{ display: 'flex', flexDirection: 'column', gap: '0.35rem' }}>
                      {loadingReg && regData.subkeys.length === 0 ? (
                        <div style={{ fontSize: '0.76rem', color: 'var(--text-dim)' }}>Loading subkeys...</div>
                      ) : regData.subkeys.length === 0 ? (
                        <div style={{ fontSize: '0.76rem', color: 'var(--text-dim)' }}>No subkeys at this path.</div>
                      ) : regData.subkeys.map((sub) => (
                        <button
                          key={sub}
                          className="btn-glass"
                          style={{ textAlign: 'left', justifyContent: 'flex-start', padding: '0.4rem 0.65rem', fontSize: '0.78rem' }}
                          onClick={() => {
                            if (sub.startsWith('/')) {
                              loadRegistry(sub);
                            } else if (osType === 'windows') {
                              loadRegistry(`${regPath.replace(/\\+$/, '')}\\${sub}`);
                            } else if (osType === 'macos') {
                              loadRegistry(`${regPath.replace(/\/+$/, '')}/${sub}`);
                            } else {
                              loadRegistry(regPath ? `${regPath.replace(/\.+$/, '')}.${sub}` : sub);
                            }
                          }}
                        >
                          <Folder size={14} color="var(--primary)" />
                          <span>{sub}</span>
                        </button>
                      ))}
                    </div>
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
                            <td><span className="status-pill status-reboot" style={{ fontSize: '0.7rem' }}>{v.type}</span></td>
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
                  onClick={() => fileUploadInputRef.current?.click()}
                  disabled={uploadProgress !== null}
                >
                  <Upload size={14} /> {uploadProgress !== null ? `Uploading ${uploadProgress}%...` : 'Upload (2 MiB Chunked)'}
                </button>
              </div>
              {uploadProgress !== null && (
                <div style={{ width: '100%', height: '6px', background: 'rgba(255,255,255,0.08)', borderRadius: '4px', overflow: 'hidden' }}>
                  <div style={{ width: `${uploadProgress}%`, height: '100%', background: 'linear-gradient(90deg, #00f2fe, #4facfe)', transition: 'width 0.15s ease' }} />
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
                          {f.isDirectory ? <Folder size={16} color="#00f2fe" /> : <File size={16} color="#94a3b8" />}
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

          {/* TAB 7: TASKS (+ RICH CREATE/EDIT & DELETE #13) */}
          {activeTab === 'tasks' && (
            <div>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '0.85rem' }}>
                <button
                  type="button"
                  className="btn-glass btn-primary"
                  onClick={() => {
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
                <button className="btn-glass" onClick={loadTasks} disabled={loadingTasks}>
                  <RefreshCw size={14} className={loadingTasks ? 'spin' : ''} /> {loadingTasks ? 'Loading...' : 'Refresh Tasks'}
                </button>
              </div>
              <div className="table-wrapper">
                <table className="glass-table">
                  <thead>
                    <tr>
                      <th>Task Name</th>
                      <th>Path</th>
                      <th>State</th>
                      <th>Last Run</th>
                      <th>Next Run</th>
                      <th>Result</th>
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
                    ) : tasks.length === 0 ? (
                      <tr>
                        <td colSpan={7} style={{ textAlign: 'center', padding: '1.5rem', color: 'var(--text-dim)' }}>
                          No scheduled tasks returned by endpoint.
                        </td>
                      </tr>
                    ) : tasks.map((t, i) => (
                      <tr key={i}>
                        <td><strong>{t.name}</strong></td>
                        <td>{t.path}</td>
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
                              className="btn-glass btn-primary"
                              style={{ padding: '0.2rem 0.5rem', fontSize: '0.72rem' }}
                              onClick={() => handleTaskAction(t.name, 'run')}
                            >
                              <Play size={11} /> Run Now
                            </button>
                            {t.state === 'Disabled' ? (
                              <button
                                className="btn-glass"
                                style={{ padding: '0.2rem 0.5rem', fontSize: '0.72rem' }}
                                onClick={() => handleTaskAction(t.name, 'enable')}
                              >
                                Enable
                              </button>
                            ) : (
                              <button
                                className="btn-glass"
                                style={{ padding: '0.2rem 0.5rem', fontSize: '0.72rem' }}
                                onClick={() => handleTaskAction(t.name, 'disable')}
                              >
                                Disable
                              </button>
                            )}
                            <button
                              type="button"
                              className="btn-glass btn-danger"
                              style={{ padding: '0.2rem 0.5rem', fontSize: '0.72rem' }}
                              onClick={async () => {
                                if (!confirm(`Delete scheduled task "${t.name}"?`)) return;
                                await deleteDeviceScheduledTask(device.id, t.name);
                                await loadTasks();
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
                    location: newStartupLoc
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
                <select className="glass-select" value={newStartupLoc} onChange={(e) => setNewStartupLoc(e.target.value)}>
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
                      <th>Name</th>
                      <th>Location</th>
                      <th>Command / Unit</th>
                      <th>Action</th>
                    </tr>
                  </thead>
                  <tbody>
                    {loadingStartup && startupItems.length === 0 ? (
                      <tr><td colSpan={4} style={{ textAlign: 'center', padding: '1.5rem', color: 'var(--text-dim)' }}>Enumerating startup items...</td></tr>
                    ) : startupItems.length === 0 ? (
                      <tr><td colSpan={4} style={{ textAlign: 'center', padding: '1.5rem', color: 'var(--text-dim)' }}>No startup entries returned.</td></tr>
                    ) : startupItems.map((it, idx) => (
                      <tr key={idx}>
                        <td><strong>{it.name}</strong></td>
                        <td><span className="status-pill status-info" style={{ fontSize: '0.7rem' }}>{it.location}</span></td>
                        <td><code style={{ fontSize: '0.74rem' }}>{it.command}</code></td>
                        <td>
                          <button
                            type="button"
                            className="btn-glass btn-danger"
                            style={{ padding: '0.2rem 0.5rem', fontSize: '0.72rem' }}
                            onClick={async () => {
                              if (!confirm(`Remove startup entry "${it.name}"?`)) return;
                              const res = await removeDeviceStartupItem(device.id, { name: it.name, registryPath: it.registryPath });
                              if (!res.success) setToolError(res.error || 'Failed to remove startup item');
                              else await loadStartupItems();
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
                    <Shield size={16} color="#00f2fe" /> File Permissions — {permModalPath}
                  </h4>
                  <button type="button" className="btn-glass btn-icon" onClick={() => setPermModalPath(null)}><X size={15} /></button>
                </div>
                {!permData ? (
                  <div style={{ color: 'var(--text-dim)', fontSize: '0.82rem' }}>Inspecting ACL / mode...</div>
                ) : osType === 'windows' ? (
                  <div style={{ display: 'flex', flexDirection: 'column', gap: '0.75rem' }}>
                    <div style={{ fontSize: '0.78rem', color: 'var(--text-muted)' }}>Owner: <strong>{permData.owner}</strong></div>
                    <div style={{ maxHeight: '180px', overflowY: 'auto', fontSize: '0.75rem', border: '1px solid var(--border-color)', borderRadius: '6px', padding: '0.5rem' }}>
                      {(permData.entries || []).map((en: any, i: number) => (
                        <div key={i} style={{ display: 'flex', justifyContent: 'space-between', padding: '0.2rem 0', borderBottom: '1px solid rgba(255,255,255,0.05)' }}>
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
                          await updateFilePermissions(device.id, { path: permModalPath, mode: 'grant', identity: permWinIdentity, rights: permWinRights });
                          setSavingPerms(false);
                          await handleOpenPermissions(permModalPath);
                          await loadFiles(currentPath);
                        }}
                      >
                        Grant ACL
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
                          await updateFilePermissions(device.id, { path: permModalPath, modeOctal: permOctal, owner: permOwner });
                          setSavingPerms(false);
                          await handleOpenPermissions(permModalPath);
                          await loadFiles(currentPath);
                        }}
                      >
                        Apply chmod/chown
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
                  <h4 style={{ margin: 0, fontSize: '1.05rem', fontWeight: 700 }}>Create Scheduled Task ({osType.toUpperCase()})</h4>
                  <button type="button" className="btn-glass btn-icon" onClick={() => setShowTaskModal(false)}><X size={16} /></button>
                </div>
                <form
                  onSubmit={async (e) => {
                    e.preventDefault();
                    const res = await createDeviceScheduledTask(device.id, taskDraft);
                    if (!res.success) {
                      setToolError(res.error || 'Failed to save scheduled task.');
                    } else {
                      setShowTaskModal(false);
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
    </div>
  );
};
