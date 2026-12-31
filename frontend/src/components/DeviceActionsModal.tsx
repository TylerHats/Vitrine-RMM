import React, { useEffect, useMemo, useState } from 'react';
import {
  CheckCircle2,
  Cpu,
  Play,
  Power,
  Search,
  Terminal,
  X,
  Zap
} from 'lucide-react';
import type { Device, ScriptItem } from '../types/index.js';
import { fetchScripts, runScript } from '../services/api.js';
import { isIntelAmtEligible } from '../utils/deviceHelpers.js';
import type { EnabledModulesMap } from '../utils/modules.js';
import { isDeviceWolEnabled } from '../views/deviceDetail/helpers.js';

interface DeviceActionsModalProps {
  isOpen: boolean;
  onClose: () => void;
  device: Device;
  deviceStatus: Device['status'];
  enabledModules: EnabledModulesMap;
  wakingUp: boolean;
  enablingWol: boolean;
  onWakeOnLan: (bootTarget?: 'normal' | 'bios_uefi' | 'pxe') => void;
  onEnableWol: () => void;
  onScriptExecuted?: () => void;
}

function extractPlaceholders(code: string): string[] {
  const found = new Set<string>();
  const re = /\{\{\s*([a-zA-Z0-9_]+)\s*\}\}/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(code)) !== null) {
    if (m[1]) found.add(m[1]);
  }
  return Array.from(found);
}

function scriptMatchesOs(script: ScriptItem, osType: Device['os_type']): boolean {
  const target = String(script.os_type || 'all').trim().toLowerCase();
  if (target === 'all' || target === 'any') {
    if (osType === 'windows') return script.language === 'powershell' || script.language === 'batch' || script.language === 'python';
    return script.language === 'bash' || script.language === 'python';
  }
  return target === osType;
}

export const DeviceActionsModal: React.FC<DeviceActionsModalProps> = ({
  isOpen,
  onClose,
  device,
  deviceStatus,
  enabledModules,
  wakingUp,
  enablingWol,
  onWakeOnLan,
  onEnableWol,
  onScriptExecuted
}) => {
  const [scripts, setScripts] = useState<ScriptItem[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [search, setSearch] = useState('');
  const [category, setCategory] = useState<string>('all');
  const [runAs, setRunAs] = useState<'system' | 'user'>('system');
  const [runningId, setRunningId] = useState<string | null>(null);
  const [confirmScriptId, setConfirmScriptId] = useState<string | null>(null);
  const [paramValues, setParamValues] = useState<Record<string, Record<string, string>>>({});
  const [resultBanner, setResultBanner] = useState<{ ok: boolean; title: string; output: string } | null>(null);

  const wolEnabled = isDeviceWolEnabled(device);
  const showAmtBoot = Boolean(
    enabledModules.intel_amt && device.intel_amt_enabled && isIntelAmtEligible(device)
  );

  useEffect(() => {
    if (!isOpen) return;
    let active = true;
    void Promise.resolve().then(() => {
      if (!active) return;
      setLoading(true);
      setError(null);
      setResultBanner(null);
      setConfirmScriptId(null);
    });
    fetchScripts(device.tenant_id || undefined)
      .then((list) => {
        if (!active) return;
        setScripts((list || []).filter((s) => s.enabled !== 0 && s.enabled !== false));
      })
      .catch((err) => {
        if (!active) return;
        setError(err instanceof Error ? err.message : 'Failed to load scripts.');
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [isOpen, device.tenant_id]);

  const osScripts = useMemo(
    () => scripts.filter((s) => scriptMatchesOs(s, device.os_type)),
    [scripts, device.os_type]
  );

  const categories = useMemo(() => {
    const cats = new Set<string>();
    for (const s of osScripts) {
      if (s.category) cats.add(s.category);
    }
    return ['all', ...Array.from(cats).sort()];
  }, [osScripts]);

  const filteredScripts = useMemo(() => {
    const q = search.trim().toLowerCase();
    return osScripts.filter((s) => {
      if (category !== 'all' && s.category !== category) return false;
      if (q) {
        const hay = `${s.name} ${s.description} ${s.category} ${s.language}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [osScripts, category, search]);

  const builtinFiltered = filteredScripts.filter((s) => Boolean(s.is_builtin));
  const customFiltered = filteredScripts.filter((s) => !s.is_builtin);

  if (!isOpen) return null;

  const isDestructive = (s: ScriptItem) =>
    s.category.toLowerCase() === 'power' || /isolate|quarantine|shutdown|force.*restart/i.test(s.name);

  const handleExecute = async (s: ScriptItem) => {
    if (isDestructive(s) && confirmScriptId !== s.id) {
      setConfirmScriptId(s.id);
      return;
    }
    setConfirmScriptId(null);
    setRunningId(s.id);
    setResultBanner(null);
    try {
      const res = await runScript(s.id, [device.id], {
        runAs,
        params: paramValues[s.id] || {}
      });
      if (res.approvalRequired) {
        setResultBanner({
          ok: true,
          title: `Approval Required — ${s.name}`,
          output: res.message || 'Execution submitted for dual-control approval.'
        });
      } else if (res.success !== false) {
        const firstRes = Array.isArray(res.results) ? res.results[0] : undefined;
        setResultBanner({
          ok: true,
          title: `Executed: ${s.name}`,
          output:
            String(firstRes?.output || res.output || res.message || 'Task queued/dispatched to endpoint.').slice(0, 1200)
        });
        onScriptExecuted?.();
      } else {
        setResultBanner({
          ok: false,
          title: `Failed: ${s.name}`,
          output: res.error || 'Execution returned an error.'
        });
      }
    } catch (err) {
      setResultBanner({
        ok: false,
        title: `Failed: ${s.name}`,
        output: err instanceof Error ? err.message : 'Unable to execute script.'
      });
    } finally {
      setRunningId(null);
    }
  };

  const renderScriptRow = (s: ScriptItem) => {
    const placeholders = extractPlaceholders(s.code || '');
    const isBusy = runningId === s.id;
    const isConfirming = confirmScriptId === s.id;
    const catLower = s.category.toLowerCase();
    const catColor =
      catLower === 'power'
        ? '#f59e0b'
        : catLower === 'security'
          ? '#f87171'
          : catLower === 'bitlocker'
            ? '#a78bfa'
            : catLower === 'networking'
              ? '#38bdf8'
              : '#34d399';

    return (
      <div
        key={s.id}
        style={{
          padding: '0.6rem 0.8rem',
          borderRadius: '8px',
          background: 'var(--surface-panel-muted)',
          border: `1px solid ${isConfirming ? 'rgba(245, 158, 11, 0.5)' : 'var(--glass-border)'}`,
          display: 'flex',
          flexDirection: 'column',
          gap: '0.45rem'
        }}
      >
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.75rem', flexWrap: 'wrap' }}>
          <div style={{ minWidth: 0, flex: '1 1 260px' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', flexWrap: 'wrap' }}>
              <strong style={{ fontSize: '0.84rem', color: 'var(--text-main)' }}>{s.name}</strong>
              <span
                className="status-pill"
                style={{
                  fontSize: '0.62rem',
                  padding: '0.06rem 0.42rem',
                  color: catColor,
                  borderColor: `${catColor}66`,
                  background: `${catColor}18`
                }}
              >
                {s.category}
              </span>
              <span style={{ fontSize: '0.66rem', color: 'var(--text-dim)', fontFamily: 'var(--font-mono)' }}>
                {s.language}
              </span>
            </div>
            <div style={{ fontSize: '0.74rem', color: 'var(--text-muted)', marginTop: '0.15rem' }}>
              {s.description}
            </div>
          </div>
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', flexShrink: 0 }}>
            {isConfirming && (
              <button
                type="button"
                className="btn-glass"
                style={{ fontSize: '0.72rem', padding: '0.26rem 0.55rem' }}
                onClick={() => setConfirmScriptId(null)}
              >
                Cancel
              </button>
            )}
            <button
              type="button"
              className={`btn-glass ${isConfirming ? 'btn-danger' : 'btn-primary'}`}
              style={{ fontSize: '0.74rem', padding: '0.28rem 0.7rem' }}
              disabled={isBusy}
              onClick={() => void handleExecute(s)}
            >
              <Play size={12} />
              <span>{isBusy ? 'Running...' : isConfirming ? 'Confirm Run' : 'Run'}</span>
            </button>
          </div>
        </div>
        {placeholders.length > 0 && (
          <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap', paddingTop: '0.2rem' }}>
            {placeholders.map((p) => (
              <input
                key={p}
                type="text"
                className="glass-input"
                placeholder={`Parameter: ${p}`}
                value={paramValues[s.id]?.[p] || ''}
                onChange={(e) =>
                  setParamValues((prev) => ({
                    ...prev,
                    [s.id]: { ...(prev[s.id] || {}), [p]: e.target.value }
                  }))
                }
                style={{ fontSize: '0.74rem', padding: '0.25rem 0.5rem', width: '190px' }}
              />
            ))}
          </div>
        )}
      </div>
    );
  };

  return (
    <div
      className="modal-overlay"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
      style={{
        position: 'fixed',
        inset: 0,
        background: 'rgba(2, 6, 23, 0.72)',
        backdropFilter: 'blur(6px)',
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'center',
        zIndex: 1000,
        padding: '1rem'
      }}
    >
      <div
        className="glass-card"
        role="dialog"
        aria-modal="true"
        aria-label={`Actions & Scripts for ${device.hostname}`}
        style={{
          width: 'min(820px, 100%)',
          maxHeight: '88vh',
          display: 'flex',
          flexDirection: 'column',
          gap: '0.9rem',
          background: 'var(--surface-elevated)',
          border: '1px solid var(--border-glass)',
          boxShadow: '0 24px 64px rgba(0,0,0,0.45)',
          overflow: 'hidden'
        }}
      >
        {/* Header */}
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.75rem' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem' }}>
            <Terminal size={20} color="var(--accent-success)" />
            <div>
              <h3 style={{ margin: 0, fontSize: '1.08rem', fontWeight: 700 }}>
                Actions &amp; Scripts — {device.hostname}
              </h3>
              <span style={{ fontSize: '0.74rem', color: 'var(--text-muted)' }}>
                Filtered for {device.os_type.toUpperCase()} endpoints ({osScripts.length} available)
              </span>
            </div>
          </div>
          <button
            type="button"
            className="btn-glass btn-icon"
            onClick={onClose}
            aria-label="Close actions modal"
          >
            <X size={16} />
          </button>
        </div>

        {/* Power & Wake-on-LAN Quick Row */}
        <div
          style={{
            padding: '0.65rem 0.85rem',
            borderRadius: '8px',
            background: 'var(--surface-panel-muted)',
            border: '1px solid var(--glass-border)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            flexWrap: 'wrap',
            gap: '0.6rem'
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', fontSize: '0.76rem', fontWeight: 600, color: 'var(--text-main)' }}>
            <Zap size={15} color="var(--primary)" />
            <span>Power &amp; Wake-on-LAN</span>
            {wolEnabled && (
              <span className="status-pill status-online" style={{ fontSize: '0.62rem', padding: '0.05rem 0.4rem' }}>
                WoL Enabled
              </span>
            )}
          </div>
          <div style={{ display: 'flex', gap: '0.45rem', flexWrap: 'wrap' }}>
            <button
              type="button"
              className="btn-glass"
              style={{ fontSize: '0.74rem', padding: '0.28rem 0.65rem' }}
              disabled={wakingUp}
              onClick={() => onWakeOnLan('normal')}
            >
              <Zap size={13} color="var(--primary)" />
              <span>
                {wakingUp
                  ? 'Sending Wake Signal...'
                  : deviceStatus === 'offline'
                    ? 'Wake Device (WoL)'
                    : 'Test Wake Reachability'}
              </span>
            </button>
            {!wolEnabled && (
              <button
                type="button"
                className="btn-glass"
                style={{ fontSize: '0.74rem', padding: '0.28rem 0.65rem' }}
                disabled={enablingWol}
                onClick={onEnableWol}
                id="btn-enable-wol-action"
              >
                <Power size={13} color="var(--accent-warning)" />
                <span>
                  {enablingWol
                    ? 'Queueing WoL...'
                    : deviceStatus === 'online'
                      ? 'Enable WoL (OS & BIOS)'
                      : 'Enable WoL (Queue for Online)'}
                </span>
              </button>
            )}
            {showAmtBoot && (
              <button
                type="button"
                className="btn-glass"
                style={{ fontSize: '0.74rem', padding: '0.28rem 0.65rem', color: 'var(--accent-warning)' }}
                disabled={wakingUp}
                onClick={() => onWakeOnLan('bios_uefi')}
              >
                <Cpu size={13} />
                <span>Peer-Relayed AMT Boot</span>
              </button>
            )}
          </div>
        </div>

        {/* Search + Run As + Category Chips */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: '0.55rem' }}>
          <div style={{ display: 'flex', gap: '0.6rem', flexWrap: 'wrap', alignItems: 'center' }}>
            <div style={{ position: 'relative', flex: '1 1 240px' }}>
              <Search
                size={14}
                style={{ position: 'absolute', left: '0.65rem', top: '50%', transform: 'translateY(-50%)', color: 'var(--text-dim)' }}
              />
              <input
                type="text"
                className="glass-input"
                placeholder="Search scripts and actions..."
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                style={{ paddingLeft: '2rem', fontSize: '0.8rem', width: '100%' }}
              />
            </div>
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.35rem', fontSize: '0.75rem' }}>
              <span style={{ color: 'var(--text-dim)' }}>Run as:</span>
              <select
                className="glass-select"
                value={runAs}
                onChange={(e) => setRunAs(e.target.value === 'user' ? 'user' : 'system')}
                style={{ fontSize: '0.75rem', padding: '0.24rem 0.5rem', minHeight: 'auto', width: 'auto' }}
              >
                <option value="system">SYSTEM / root</option>
                <option value="user">Logged-in User</option>
              </select>
            </div>
          </div>

          <div style={{ display: 'flex', gap: '0.35rem', flexWrap: 'wrap' }}>
            {categories.map((cat) => (
              <button
                key={cat}
                type="button"
                className={`btn-glass ${category === cat ? 'btn-primary' : ''}`}
                style={{ fontSize: '0.7rem', padding: '0.2rem 0.55rem' }}
                onClick={() => setCategory(cat)}
              >
                {cat === 'all' ? 'All' : cat}
              </button>
            ))}
          </div>
        </div>

        {/* Inline Execution Result */}
        {resultBanner && (
          <div
            style={{
              padding: '0.55rem 0.8rem',
              borderRadius: '8px',
              background: resultBanner.ok ? 'rgba(16, 185, 129, 0.12)' : 'rgba(239, 68, 68, 0.14)',
              border: `1px solid ${resultBanner.ok ? 'rgba(16, 185, 129, 0.35)' : 'rgba(239, 68, 68, 0.38)'}`,
              fontSize: '0.76rem'
            }}
          >
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', fontWeight: 600, color: resultBanner.ok ? 'var(--accent-success)' : 'var(--accent-danger)' }}>
              {resultBanner.ok && <CheckCircle2 size={14} />}
              <span>{resultBanner.title}</span>
            </div>
            {resultBanner.output && (
              <pre
                style={{
                  margin: '0.35rem 0 0',
                  whiteSpace: 'pre-wrap',
                  wordBreak: 'break-word',
                  fontFamily: 'var(--font-mono)',
                  fontSize: '0.7rem',
                  maxHeight: '110px',
                  overflowY: 'auto',
                  color: 'var(--text-main)'
                }}
              >
                {resultBanner.output}
              </pre>
            )}
          </div>
        )}

        {error && (
          <div style={{ padding: '0.55rem 0.8rem', borderRadius: '8px', background: 'rgba(239, 68, 68, 0.12)', border: '1px solid rgba(239, 68, 68, 0.35)', color: 'var(--accent-danger)', fontSize: '0.78rem' }}>
            {error}
          </div>
        )}

        {/* Scrollable Scripts List */}
        <div style={{ flex: 1, overflowY: 'auto', display: 'flex', flexDirection: 'column', gap: '0.85rem', paddingRight: '0.2rem' }}>
          {loading ? (
            <div style={{ padding: '1.5rem', textAlign: 'center', color: 'var(--text-muted)', fontSize: '0.82rem' }}>
              Loading available actions &amp; scripts...
            </div>
          ) : filteredScripts.length === 0 ? (
            <div style={{ padding: '1.5rem', textAlign: 'center', color: 'var(--text-muted)', fontSize: '0.82rem' }}>
              No scripts match the current filter for {device.os_type.toUpperCase()}.
            </div>
          ) : (
            <>
              {builtinFiltered.length > 0 && (
                <div style={{ display: 'flex', flexDirection: 'column', gap: '0.45rem' }}>
                  <div style={{ fontSize: '0.7rem', fontWeight: 700, textTransform: 'uppercase', letterSpacing: '0.05em', color: 'var(--text-dim)' }}>
                    Built-In Actions ({builtinFiltered.length})
                  </div>
                  {builtinFiltered.map(renderScriptRow)}
                </div>
              )}
              {customFiltered.length > 0 && (
                <div style={{ display: 'flex', flexDirection: 'column', gap: '0.45rem' }}>
                  <div style={{ fontSize: '0.7rem', fontWeight: 700, textTransform: 'uppercase', letterSpacing: '0.05em', color: 'var(--text-dim)' }}>
                    Custom Scripts ({customFiltered.length})
                  </div>
                  {customFiltered.map(renderScriptRow)}
                </div>
              )}
            </>
          )}
        </div>
      </div>
    </div>
  );
};
