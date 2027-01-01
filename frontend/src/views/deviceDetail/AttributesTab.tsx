import React, { useMemo, useState } from 'react';
import { CalendarClock, Clock, Eye, EyeOff, MapPin, RotateCw, Save, ShieldCheck } from 'lucide-react';
import type {
  CustomFieldDefinition,
  DeviceRebootSchedule,
  MonthlyMode,
  RebootFrequency,
  Site
} from '../../types/index.js';
import { DEVICE_ROLE_OPTIONS, parseFieldOptions } from './helpers.js';

const WEEKDAY_OPTIONS = [
  { value: 0, label: 'Sunday' },
  { value: 1, label: 'Monday' },
  { value: 2, label: 'Tuesday' },
  { value: 3, label: 'Wednesday' },
  { value: 4, label: 'Thursday' },
  { value: 5, label: 'Friday' },
  { value: 6, label: 'Saturday' }
];

const NTH_WEEK_OPTIONS = [
  { value: 1, label: '1st' },
  { value: 2, label: '2nd' },
  { value: 3, label: '3rd' },
  { value: 4, label: '4th' },
  { value: -1, label: 'Last' }
];

const QUARTERLY_MONTH_OPTIONS = [
  { value: 1, label: '1st Month (Jan, Apr, Jul, Oct)' },
  { value: 2, label: '2nd Month (Feb, May, Aug, Nov)' },
  { value: 3, label: '3rd Month (Mar, Jun, Sep, Dec)' }
];

const SEMIANNUAL_MONTH_OPTIONS = [
  { value: 1, label: 'Jan & Jul' },
  { value: 2, label: 'Feb & Aug' },
  { value: 3, label: 'Mar & Sep' },
  { value: 4, label: 'Apr & Oct' },
  { value: 5, label: 'May & Nov' },
  { value: 6, label: 'Jun & Dec' }
];

const ANNUAL_MONTH_OPTIONS = [
  { value: 1, label: 'January' },
  { value: 2, label: 'February' },
  { value: 3, label: 'March' },
  { value: 4, label: 'April' },
  { value: 5, label: 'May' },
  { value: 6, label: 'June' },
  { value: 7, label: 'July' },
  { value: 8, label: 'August' },
  { value: 9, label: 'September' },
  { value: 10, label: 'October' },
  { value: 11, label: 'November' },
  { value: 12, label: 'December' }
];

const COMMON_TIMEZONES = [
  'UTC',
  'America/New_York',
  'America/Chicago',
  'America/Denver',
  'America/Los_Angeles',
  'America/Anchorage',
  'Pacific/Honolulu',
  'America/Toronto',
  'America/Phoenix',
  'Europe/London',
  'Europe/Dublin',
  'Europe/Berlin',
  'Europe/Paris',
  'Europe/Amsterdam',
  'Europe/Madrid',
  'Asia/Tokyo',
  'Asia/Seoul',
  'Asia/Singapore',
  'Asia/Hong_Kong',
  'Australia/Sydney',
  'Australia/Melbourne',
  'Pacific/Auckland'
];

function ordinal(n: number): string {
  const mod100 = n % 100;
  if (mod100 >= 11 && mod100 <= 13) return `${n}th`;
  switch (n % 10) {
    case 1:
      return `${n}st`;
    case 2:
      return `${n}nd`;
    case 3:
      return `${n}rd`;
    default:
      return `${n}th`;
  }
}

function getBrowserTimezone(): string {
  try {
    return Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC';
  } catch {
    return 'UTC';
  }
}

function getTodayYmd(): string {
  const d = new Date();
  const y = d.getFullYear();
  const m = String(d.getMonth() + 1).padStart(2, '0');
  const day = String(d.getDate()).padStart(2, '0');
  return `${y}-${m}-${day}`;
}

function buildDefaultSchedule(): DeviceRebootSchedule {
  return {
    enabled: false,
    frequency: 'weekly',
    time: '03:00',
    timezone: getBrowserTimezone(),
    dayOfWeek: 0,
    anchorDate: getTodayYmd(),
    monthlyMode: 'day_of_month',
    dayOfMonth: 1,
    nthWeek: 1,
    nthWeekday: 0,
    monthOfYear: 1,
    skipIfOffline: true,
    onlyIfPendingReboot: false
  };
}

function normalizeDraft(src: DeviceRebootSchedule | null | undefined): DeviceRebootSchedule {
  const base = buildDefaultSchedule();
  if (!src) return base;
  return {
    ...base,
    ...src,
    enabled: Boolean(src.enabled),
    frequency: src.frequency || 'weekly',
    time: src.time || '03:00',
    timezone: src.timezone || base.timezone,
    dayOfWeek: src.dayOfWeek ?? 0,
    anchorDate: src.anchorDate || base.anchorDate,
    monthlyMode: src.monthlyMode || 'day_of_month',
    dayOfMonth: src.dayOfMonth ?? 1,
    nthWeek: src.nthWeek ?? 1,
    nthWeekday: src.nthWeekday ?? 0,
    monthOfYear: src.monthOfYear ?? 1,
    skipIfOffline: src.skipIfOffline !== false,
    onlyIfPendingReboot: Boolean(src.onlyIfPendingReboot)
  };
}

function formatDraftSummary(s: DeviceRebootSchedule): string {
  if (!s.enabled) return 'Scheduled reboots are disabled for this endpoint.';
  const timePart = `at ${s.time} (${s.timezone})`;
  const dow = WEEKDAY_OPTIONS.find((w) => w.value === (s.dayOfWeek ?? 0))?.label || 'Sunday';
  const dayDesc =
    s.monthlyMode === 'nth_weekday'
      ? `the ${s.nthWeek === -1 ? 'last' : ordinal(s.nthWeek ?? 1)} ${WEEKDAY_OPTIONS.find((w) => w.value === (s.nthWeekday ?? 0))?.label || 'Sunday'}`
      : `the ${ordinal(s.dayOfMonth ?? 1)}`;
  switch (s.frequency) {
    case 'daily':
      return `Daily ${timePart}`;
    case 'weekly':
      return `Weekly on ${dow} ${timePart}`;
    case 'biweekly':
      return `Biweekly on ${dow} ${timePart}${s.anchorDate ? ` (from ${s.anchorDate})` : ''}`;
    case 'monthly':
      return `Monthly on ${dayDesc} ${timePart}`;
    case 'quarterly': {
      const q = QUARTERLY_MONTH_OPTIONS.find((o) => o.value === (s.monthOfYear ?? 1))?.label || '1st Month';
      return `Quarterly (${q}) on ${dayDesc} ${timePart}`;
    }
    case 'semiannual': {
      const sa = SEMIANNUAL_MONTH_OPTIONS.find((o) => o.value === (s.monthOfYear ?? 1))?.label || 'Jan & Jul';
      return `Semiannually (${sa}) on ${dayDesc} ${timePart}`;
    }
    case 'annually': {
      const mo = ANNUAL_MONTH_OPTIONS.find((o) => o.value === (s.monthOfYear ?? 1))?.label || 'January';
      return `Annually in ${mo} on ${dayDesc} ${timePart}`;
    }
    default:
      return timePart;
  }
}

interface AttributesTabProps {
  deviceId?: string;
  customFields: CustomFieldDefinition[];
  fieldValues: Record<string, string>;
  onChangeFieldValue: (fieldId: string, value: string) => void;
  revealedSecretFields: Record<string, boolean>;
  onToggleRevealSecretField: (fieldId: string) => void;
  canMutate: boolean;
  savingFields: boolean;
  fieldsSavedNotice: boolean;
  fieldsErrorNotice: string | null;
  onSaveCustomFields: () => void;
  currentRole?: string;
  isManualRole?: boolean;
  savingRole?: boolean;
  onRoleChange?: (val: string) => void;
  currentSiteId?: string;
  availableSites?: Site[];
  savingSite?: boolean;
  onSiteChange?: (siteId: string) => void;
  siteRoleNotice?: string | null;
  rebootSchedule?: DeviceRebootSchedule | null;
  rebootScheduleNextRunAt?: string | null;
  rebootScheduleLastRunAt?: string | null;
  rebootScheduleSummary?: string | null;
  savingRebootSchedule?: boolean;
  rebootScheduleNotice?: string | null;
  onSaveRebootSchedule?: (schedule: DeviceRebootSchedule) => Promise<void> | void;
}

export const AttributesTab: React.FC<AttributesTabProps> = ({
  deviceId,
  customFields,
  fieldValues,
  onChangeFieldValue,
  revealedSecretFields,
  onToggleRevealSecretField,
  canMutate,
  savingFields,
  onSaveCustomFields,
  currentRole = 'Workstation',
  isManualRole = false,
  savingRole = false,
  onRoleChange,
  currentSiteId = '',
  availableSites = [],
  savingSite = false,
  onSiteChange,
  siteRoleNotice = null,
  rebootSchedule = null,
  rebootScheduleNextRunAt = null,
  rebootScheduleLastRunAt = null,
  rebootScheduleSummary = null,
  savingRebootSchedule = false,
  rebootScheduleNotice = null,
  onSaveRebootSchedule
}) => {
  const sourceKey = `${deviceId || ''}|${JSON.stringify(rebootSchedule || null)}`;
  const [draftState, setDraftState] = useState<{ key: string; value: DeviceRebootSchedule }>(() => ({
    key: sourceKey,
    value: normalizeDraft(rebootSchedule)
  }));
  const draft = draftState.key === sourceKey ? draftState.value : normalizeDraft(rebootSchedule);
  const setDraft = (updater: (prev: DeviceRebootSchedule) => DeviceRebootSchedule) => {
    setDraftState((prev) => {
      const base = prev.key === sourceKey ? prev.value : normalizeDraft(rebootSchedule);
      return { key: sourceKey, value: updater(base) };
    });
  };

  const timezoneOptions = useMemo(() => {
    const browserTz = getBrowserTimezone();
    const list = new Set<string>([browserTz, ...COMMON_TIMEZONES]);
    if (draft.timezone) list.add(draft.timezone);
    return Array.from(list);
  }, [draft.timezone]);

  const isMonthlyFamily =
    draft.frequency === 'monthly' ||
    draft.frequency === 'quarterly' ||
    draft.frequency === 'semiannual' ||
    draft.frequency === 'annually';

  const handleFrequencyChange = (freq: RebootFrequency) => {
    setDraft((prev) => {
      const next: DeviceRebootSchedule = { ...prev, frequency: freq };
      if (freq === 'quarterly' && (prev.monthOfYear ?? 1) > 3) next.monthOfYear = 1;
      if (freq === 'semiannual' && (prev.monthOfYear ?? 1) > 6) next.monthOfYear = 1;
      if (freq === 'biweekly' && !prev.anchorDate) next.anchorDate = getTodayYmd();
      return next;
    });
  };

  const formatTimestamp = (iso: string | null | undefined): string => {
    if (!iso) return '—';
    const ms = Date.parse(iso);
    if (!Number.isFinite(ms)) return iso;
    try {
      return new Date(ms).toLocaleString(undefined, {
        weekday: 'short',
        year: 'numeric',
        month: 'short',
        day: 'numeric',
        hour: '2-digit',
        minute: '2-digit'
      });
    } catch {
      return iso;
    }
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
      <div className="glass-card" style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.5rem' }}>
          <div>
            <h3 style={{ fontSize: '1.08rem', fontWeight: 600 }}>Device Classification &amp; Site Assignment</h3>
            <span style={{ fontSize: '0.78rem', color: 'var(--text-muted)' }}>
              Assign this endpoint to a client site and manage its policy role. Changes save immediately and push live tray/policy updates.
            </span>
          </div>
          {siteRoleNotice && (
            <span style={{ fontSize: '0.76rem', color: siteRoleNotice.startsWith('⚠') ? 'var(--accent-danger)' : 'var(--accent-success)' }}>
              {siteRoleNotice}
            </span>
          )}
        </div>

        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(260px, 1fr))', gap: '1.25rem' }}>
          <div className="form-group" style={{ marginBottom: 0 }}>
            <label className="form-label" style={{ display: 'flex', alignItems: 'center', gap: '0.35rem' }}>
              <MapPin size={14} color="var(--primary)" /> Client Site
            </label>
            <select
              className="glass-select"
              value={currentSiteId}
              disabled={!canMutate || savingSite || !onSiteChange}
              onChange={(e) => onSiteChange?.(e.target.value)}
            >
              <option value="">Unassigned (Client Root)</option>
              {availableSites.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.name}{s.subnet ? ` (${s.subnet})` : ''}
                </option>
              ))}
            </select>
            <span style={{ fontSize: '0.71rem', color: 'var(--text-dim)', marginTop: '0.25rem', display: 'block' }}>
              {savingSite
                ? 'Saving site assignment...'
                : availableSites.length === 0
                  ? 'No sites configured for this client yet (manage sites in Settings → Users & Clients).'
                  : 'Controls site-level policy inheritance and network grouping.'}
            </span>
          </div>

          <div className="form-group" style={{ marginBottom: 0 }}>
            <label className="form-label" style={{ display: 'flex', alignItems: 'center', gap: '0.35rem' }}>
              <ShieldCheck size={14} color="var(--primary)" /> Device Role
              <span className="status-pill" style={{ fontSize: '0.6rem', marginLeft: '0.25rem' }}>
                {isManualRole ? 'Manual' : 'Auto'}
              </span>
            </label>
            <select
              className="glass-select"
              value={currentRole}
              disabled={!canMutate || savingRole || !onRoleChange}
              onChange={(e) => onRoleChange?.(e.target.value)}
            >
              {!(DEVICE_ROLE_OPTIONS as readonly string[]).includes(currentRole) && (
                <option value={currentRole}>{currentRole}</option>
              )}
              {DEVICE_ROLE_OPTIONS.map((roleOpt) => (
                <option key={roleOpt} value={roleOpt}>
                  {roleOpt}
                </option>
              ))}
              {isManualRole && <option value="auto">Auto-Detect (Reset)</option>}
            </select>
            <span style={{ fontSize: '0.71rem', color: 'var(--text-dim)', marginTop: '0.25rem', display: 'block' }}>
              {savingRole
                ? 'Updating device role...'
                : 'Controls role-based policy overrides and unattended consent behavior.'}
            </span>
          </div>
        </div>
      </div>

      {/* Scheduled Reboot Card */}
      <div className="glass-card" style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.75rem' }}>
          <div>
            <h3 style={{ fontSize: '1.08rem', fontWeight: 600, display: 'flex', alignItems: 'center', gap: '0.45rem' }}>
              <CalendarClock size={16} color="var(--primary)" />
              <span>Scheduled Reboot</span>
              <span
                className={`status-pill ${draft.enabled ? 'status-online' : ''}`}
                style={{ fontSize: '0.62rem', marginLeft: '0.15rem' }}
              >
                {draft.enabled ? 'Active' : 'Disabled'}
              </span>
            </h3>
            <span style={{ fontSize: '0.78rem', color: 'var(--text-muted)' }}>
              Configure a recurring maintenance reboot for this endpoint. Saved schedules appear in the device&apos;s Scheduled Tasks queue.
            </span>
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem', flexWrap: 'wrap' }}>
            {rebootScheduleNotice && (
              <span
                style={{
                  fontSize: '0.76rem',
                  color: rebootScheduleNotice.startsWith('⚠') ? 'var(--accent-danger)' : 'var(--accent-success)'
                }}
              >
                {rebootScheduleNotice}
              </span>
            )}
            <label
              style={{
                display: 'inline-flex',
                alignItems: 'center',
                gap: '0.45rem',
                fontSize: '0.82rem',
                fontWeight: 500,
                cursor: canMutate ? 'pointer' : 'default'
              }}
            >
              <input
                type="checkbox"
                checked={draft.enabled}
                disabled={!canMutate || savingRebootSchedule}
                onChange={(e) => setDraft((prev) => ({ ...prev, enabled: e.target.checked }))}
              />
              <span>Enable</span>
            </label>
            {canMutate && onSaveRebootSchedule && (
              <button
                type="button"
                className="btn-glass btn-primary"
                disabled={savingRebootSchedule}
                onClick={() => void onSaveRebootSchedule(draft)}
              >
                <Save size={14} /> {savingRebootSchedule ? 'Saving...' : 'Save Schedule'}
              </button>
            )}
          </div>
        </div>

        <div
          style={{
            display: 'grid',
            gridTemplateColumns: 'repeat(auto-fit, minmax(210px, 1fr))',
            gap: '1rem',
            opacity: draft.enabled ? 1 : 0.65,
            transition: 'opacity 0.15s ease'
          }}
        >
          <div className="form-group" style={{ marginBottom: 0 }}>
            <label className="form-label">Frequency</label>
            <select
              className="glass-select"
              value={draft.frequency}
              disabled={!canMutate || savingRebootSchedule}
              onChange={(e) => handleFrequencyChange(e.target.value as RebootFrequency)}
            >
              <option value="daily">Daily</option>
              <option value="weekly">Weekly</option>
              <option value="biweekly">Biweekly (Every 2 Weeks)</option>
              <option value="monthly">Monthly</option>
              <option value="quarterly">Quarterly (Every 3 Months)</option>
              <option value="semiannual">Semiannual (Every 6 Months)</option>
              <option value="annually">Annually (Once a Year)</option>
            </select>
          </div>

          {(draft.frequency === 'weekly' || draft.frequency === 'biweekly') && (
            <div className="form-group" style={{ marginBottom: 0 }}>
              <label className="form-label">Day of Week</label>
              <select
                className="glass-select"
                value={draft.dayOfWeek ?? 0}
                disabled={!canMutate || savingRebootSchedule}
                onChange={(e) => setDraft((prev) => ({ ...prev, dayOfWeek: Number(e.target.value) }))}
              >
                {WEEKDAY_OPTIONS.map((opt) => (
                  <option key={opt.value} value={opt.value}>
                    {opt.label}
                  </option>
                ))}
              </select>
            </div>
          )}

          {draft.frequency === 'biweekly' && (
            <div className="form-group" style={{ marginBottom: 0 }}>
              <label className="form-label">Starting / Anchor Date</label>
              <input
                type="date"
                className="glass-input"
                value={draft.anchorDate || getTodayYmd()}
                disabled={!canMutate || savingRebootSchedule}
                onChange={(e) => setDraft((prev) => ({ ...prev, anchorDate: e.target.value }))}
              />
            </div>
          )}

          {draft.frequency === 'quarterly' && (
            <div className="form-group" style={{ marginBottom: 0 }}>
              <label className="form-label">Quarter Month</label>
              <select
                className="glass-select"
                value={draft.monthOfYear ?? 1}
                disabled={!canMutate || savingRebootSchedule}
                onChange={(e) => setDraft((prev) => ({ ...prev, monthOfYear: Number(e.target.value) }))}
              >
                {QUARTERLY_MONTH_OPTIONS.map((opt) => (
                  <option key={opt.value} value={opt.value}>
                    {opt.label}
                  </option>
                ))}
              </select>
            </div>
          )}

          {draft.frequency === 'semiannual' && (
            <div className="form-group" style={{ marginBottom: 0 }}>
              <label className="form-label">Months</label>
              <select
                className="glass-select"
                value={draft.monthOfYear ?? 1}
                disabled={!canMutate || savingRebootSchedule}
                onChange={(e) => setDraft((prev) => ({ ...prev, monthOfYear: Number(e.target.value) }))}
              >
                {SEMIANNUAL_MONTH_OPTIONS.map((opt) => (
                  <option key={opt.value} value={opt.value}>
                    {opt.label}
                  </option>
                ))}
              </select>
            </div>
          )}

          {draft.frequency === 'annually' && (
            <div className="form-group" style={{ marginBottom: 0 }}>
              <label className="form-label">Month</label>
              <select
                className="glass-select"
                value={draft.monthOfYear ?? 1}
                disabled={!canMutate || savingRebootSchedule}
                onChange={(e) => setDraft((prev) => ({ ...prev, monthOfYear: Number(e.target.value) }))}
              >
                {ANNUAL_MONTH_OPTIONS.map((opt) => (
                  <option key={opt.value} value={opt.value}>
                    {opt.label}
                  </option>
                ))}
              </select>
            </div>
          )}

          {isMonthlyFamily && (
            <div className="form-group" style={{ marginBottom: 0 }}>
              <label className="form-label">Day Pattern</label>
              <select
                className="glass-select"
                value={draft.monthlyMode || 'day_of_month'}
                disabled={!canMutate || savingRebootSchedule}
                onChange={(e) =>
                  setDraft((prev) => ({ ...prev, monthlyMode: e.target.value as MonthlyMode }))
                }
              >
                <option value="day_of_month">Specific Day (1st, 2nd, 3rd...)</option>
                <option value="nth_weekday">Nth Weekday (e.g. 2nd Tuesday)</option>
              </select>
            </div>
          )}

          {isMonthlyFamily && (draft.monthlyMode || 'day_of_month') === 'day_of_month' && (
            <div className="form-group" style={{ marginBottom: 0 }}>
              <label className="form-label">Day of Month</label>
              <select
                className="glass-select"
                value={draft.dayOfMonth ?? 1}
                disabled={!canMutate || savingRebootSchedule}
                onChange={(e) => setDraft((prev) => ({ ...prev, dayOfMonth: Number(e.target.value) }))}
              >
                {Array.from({ length: 31 }, (_, i) => i + 1).map((d) => (
                  <option key={d} value={d}>
                    {ordinal(d)}
                  </option>
                ))}
              </select>
            </div>
          )}

          {isMonthlyFamily && draft.monthlyMode === 'nth_weekday' && (
            <>
              <div className="form-group" style={{ marginBottom: 0 }}>
                <label className="form-label">Occurrence</label>
                <select
                  className="glass-select"
                  value={draft.nthWeek ?? 1}
                  disabled={!canMutate || savingRebootSchedule}
                  onChange={(e) => setDraft((prev) => ({ ...prev, nthWeek: Number(e.target.value) }))}
                >
                  {NTH_WEEK_OPTIONS.map((opt) => (
                    <option key={opt.value} value={opt.value}>
                      {opt.label}
                    </option>
                  ))}
                </select>
              </div>
              <div className="form-group" style={{ marginBottom: 0 }}>
                <label className="form-label">Weekday</label>
                <select
                  className="glass-select"
                  value={draft.nthWeekday ?? 0}
                  disabled={!canMutate || savingRebootSchedule}
                  onChange={(e) => setDraft((prev) => ({ ...prev, nthWeekday: Number(e.target.value) }))}
                >
                  {WEEKDAY_OPTIONS.map((opt) => (
                    <option key={opt.value} value={opt.value}>
                      {opt.label}
                    </option>
                  ))}
                </select>
              </div>
            </>
          )}

          <div className="form-group" style={{ marginBottom: 0 }}>
            <label className="form-label" style={{ display: 'flex', alignItems: 'center', gap: '0.35rem' }}>
              <Clock size={13} color="var(--primary)" /> Time
            </label>
            <input
              type="time"
              className="glass-input"
              value={draft.time}
              disabled={!canMutate || savingRebootSchedule}
              onChange={(e) => setDraft((prev) => ({ ...prev, time: e.target.value }))}
            />
          </div>

          <div className="form-group" style={{ marginBottom: 0 }}>
            <label className="form-label">Timezone</label>
            <select
              className="glass-select"
              value={draft.timezone}
              disabled={!canMutate || savingRebootSchedule}
              onChange={(e) => setDraft((prev) => ({ ...prev, timezone: e.target.value }))}
            >
              {timezoneOptions.map((tz) => (
                <option key={tz} value={tz}>
                  {tz}
                </option>
              ))}
            </select>
          </div>
        </div>

        <div style={{ display: 'flex', flexWrap: 'wrap', gap: '1.25rem', alignItems: 'center' }}>
          <label
            style={{
              display: 'inline-flex',
              alignItems: 'center',
              gap: '0.45rem',
              fontSize: '0.8rem',
              color: 'var(--text-secondary)',
              cursor: canMutate ? 'pointer' : 'default'
            }}
          >
            <input
              type="checkbox"
              checked={draft.skipIfOffline !== false}
              disabled={!canMutate || savingRebootSchedule}
              onChange={(e) => setDraft((prev) => ({ ...prev, skipIfOffline: e.target.checked }))}
            />
            <span>Skip reboot if device is offline</span>
          </label>
          <label
            style={{
              display: 'inline-flex',
              alignItems: 'center',
              gap: '0.45rem',
              fontSize: '0.8rem',
              color: 'var(--text-secondary)',
              cursor: canMutate ? 'pointer' : 'default'
            }}
          >
            <input
              type="checkbox"
              checked={Boolean(draft.onlyIfPendingReboot)}
              disabled={!canMutate || savingRebootSchedule}
              onChange={(e) => setDraft((prev) => ({ ...prev, onlyIfPendingReboot: e.target.checked }))}
            />
            <span>Only reboot if a reboot is pending</span>
          </label>
        </div>

        <div
          style={{
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center',
            flexWrap: 'wrap',
            gap: '0.75rem',
            padding: '0.65rem 0.85rem',
            borderRadius: '0.55rem',
            background: 'rgba(255,255,255,0.03)',
            border: '1px solid var(--border-subtle)',
            fontSize: '0.78rem'
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', color: 'var(--text-secondary)' }}>
            <RotateCw size={13} color={draft.enabled ? 'var(--accent-success)' : 'var(--text-dim)'} />
            <span>{formatDraftSummary(draft)}</span>
          </div>
          <div style={{ display: 'flex', alignItems: 'center', gap: '1rem', flexWrap: 'wrap', color: 'var(--text-muted)' }}>
            {rebootSchedule?.enabled && rebootScheduleNextRunAt && (
              <span>
                <strong style={{ color: 'var(--text-primary)' }}>Next:</strong> {formatTimestamp(rebootScheduleNextRunAt)}
              </span>
            )}
            {rebootScheduleLastRunAt && (
              <span>
                <strong style={{ color: 'var(--text-primary)' }}>Last:</strong> {formatTimestamp(rebootScheduleLastRunAt)}
              </span>
            )}
            {rebootSchedule?.enabled && rebootScheduleSummary && !rebootScheduleNextRunAt && (
              <span>{rebootScheduleSummary}</span>
            )}
          </div>
        </div>
      </div>

      <div className="glass-card" style={{ display: 'flex', flexDirection: 'column', gap: '1.5rem' }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
        <div>
          <h3 style={{ fontSize: '1.15rem', fontWeight: 600 }}>Custom Attributes &amp; Inventory Parameters</h3>
          <span style={{ fontSize: '0.8rem', color: 'var(--text-muted)' }}>
            Custom endpoint attributes. Values are available to automation scripts and policies.
          </span>
        </div>
        {canMutate && (
          <button
            type="button"
            className="btn-glass btn-primary"
            onClick={onSaveCustomFields}
            disabled={savingFields}
          >
            <Save size={15} /> {savingFields ? 'Saving...' : 'Save Attributes'}
          </button>
        )}
      </div>

      <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '1.5rem' }}>
        {customFields.map((f) => {
          const currentVal = fieldValues[f.id] ?? '';
          const options = parseFieldOptions(f.options);

          return (
            <div key={f.id} className="form-group">
              <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '0.35rem' }}>
                <label className="form-label" style={{ margin: 0 }}>
                  {f.label}
                </label>
                <div style={{ display: 'flex', gap: '0.35rem', alignItems: 'center' }}>
                  {f.field_type === 'secret' && (
                    <span className="status-pill status-online" style={{ fontSize: '0.62rem' }}>
                      Encrypted Vault
                    </span>
                  )}
                  <span className="status-pill status-reboot" style={{ fontSize: '0.65rem' }}>
                    {f.category}
                  </span>
                </div>
              </div>

              {f.field_type === 'dropdown' ? (
                <select
                  className="glass-select"
                  value={currentVal}
                  disabled={!canMutate}
                  onChange={(e) => onChangeFieldValue(f.id, e.target.value)}
                >
                  <option value="">-- Unassigned --</option>
                  {options.map((opt) => (
                    <option key={opt} value={opt}>
                      {opt}
                    </option>
                  ))}
                </select>
              ) : f.field_type === 'checkbox' ? (
                <label
                  style={{
                    display: 'flex',
                    alignItems: 'center',
                    gap: '0.5rem',
                    cursor: canMutate ? 'pointer' : 'default',
                    fontSize: '0.85rem'
                  }}
                >
                  <input
                    type="checkbox"
                    checked={currentVal === 'true'}
                    disabled={!canMutate}
                    onChange={(e) => onChangeFieldValue(f.id, e.target.checked ? 'true' : 'false')}
                  />
                  <span>Enabled</span>
                </label>
              ) : f.field_type === 'secret' ? (
                <div style={{ display: 'flex', gap: '0.45rem' }}>
                  <input
                    type={revealedSecretFields[f.id] ? 'text' : 'password'}
                    className="glass-input"
                    placeholder="Enter secret value (AES-256-GCM encrypted at rest)"
                    value={currentVal}
                    disabled={!canMutate}
                    onChange={(e) => onChangeFieldValue(f.id, e.target.value)}
                  />
                  {canMutate && (f.has_secret || Boolean(currentVal)) && (
                    <button
                      type="button"
                      className="btn-glass"
                      style={{ whiteSpace: 'nowrap', fontSize: '0.75rem', padding: '0 0.7rem' }}
                      onClick={() => onToggleRevealSecretField(f.id)}
                    >
                      {revealedSecretFields[f.id] ? <EyeOff size={14} /> : <Eye size={14} />}
                      <span>{revealedSecretFields[f.id] ? 'Hide' : 'Reveal (MFA)'}</span>
                    </button>
                  )}
                </div>
              ) : (
                <input
                  type="text"
                  className="glass-input"
                  value={currentVal}
                  disabled={!canMutate}
                  onChange={(e) => onChangeFieldValue(f.id, e.target.value)}
                />
              )}
            </div>
          );
        })}
      </div>
      </div>
    </div>
  );
};
