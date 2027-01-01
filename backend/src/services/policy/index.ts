import crypto from 'crypto';
import { nextLocalTicketNumber } from '../../utils/ticketNumbers.js';
import fs from 'fs';
import path from 'path';
import { db, BRANDING_DIR_PATH } from '../../db/index.js';
import { maskSecretValue, decryptVaultSecret, safeOutboundFetch, isLoopbackIntegrationAllowed } from '../vault/index.js';
import { sendAlertEmailUsingStoredSettings, parseRecipientList } from '../smtp/index.js';
import { getDeviceRelayAssignments, resolveActiveRelayForScope } from '../relays/index.js';
import { formatUtcSqlTimestamp, parseUtcSqlTimestampMs } from '../../utils/time.js';
import { mediaHub } from '../media/mediaHub.js';
import {
  type BlankScreenHoldTheme,
  DEFAULT_BLANK_SCREEN_HOLD_THEME,
  getDefaultBlankScreenHoldTheme,
  parsePolicyBlankScreenTheme
} from './holdTheme.js';
export {
  type BlankScreenHoldTheme,
  DEFAULT_BLANK_SCREEN_HOLD_THEME,
  getDefaultBlankScreenHoldTheme,
  parsePolicyBlankScreenTheme
};
import {
  getItflowRuntimeConfig,
  createItflowTicket,
  updateItflowTicket,
  addItflowTicketNote,
  normalizeItflowApiBase,
  resolveItflowClientIdForTicket
} from '../itflow/index.js';

export function normalizeConsentTimeoutAction(raw?: string | null): 'allow' | 'deny' {
  const val = String(raw || '').trim().toLowerCase();
  if (val === 'allow' || val === 'autoconnect' || val === 'auto_connect' || val === 'grant') {
    return 'allow';
  }
  return 'deny';
}

export function parseConsentSkipRoles(raw?: string | string[] | null): string[] {
  const defaults = ['Server', 'Domain Controller'];
  if (raw == null) return defaults;
  let arr: any[] = [];
  if (Array.isArray(raw)) {
    arr = raw;
  } else if (typeof raw === 'string') {
    const trimmed = raw.trim();
    if (!trimmed) return defaults;
    try {
      const parsed = JSON.parse(trimmed);
      if (Array.isArray(parsed)) arr = parsed;
      else return trimmed.split(',').map((s) => s.trim()).filter(Boolean);
    } catch {
      return trimmed.split(',').map((s) => s.trim()).filter(Boolean);
    }
  }
  const clean = Array.from(new Set(arr.map((s) => String(s || '').trim()).filter(Boolean)));
  return clean;
}

/**
 * Human-readable title for a condition rule, used in alert, email and ticket
 * titles. Rule labels are templates ("System Storage Free Space < X%"), and
 * the literal "X" used to leak into tickets that clients can see. This fills
 * in the configured threshold and avoids Windows-only names (BitLocker) on
 * Linux and macOS devices.
 */
export function conditionDisplayLabel(rule: Pick<ConditionAlertRule, 'conditionId' | 'label' | 'thresholdValue' | 'thresholdUnit'>, osType?: string | null): string {
  const label = String(rule.label || '');
  const t = rule.thresholdValue;
  const has = t !== undefined && t !== null && Number.isFinite(Number(t));
  const num = has ? String(Number(t)) : '';
  const unit = String(rule.thresholdUnit || '').trim();
  if (rule.conditionId === 'bitlocker_unencrypted' && /BitLocker \/ Disk Encryption Suspended or Decrypted/i.test(label)) {
    return osType && osType !== 'windows' ? 'Disk Not Encrypted' : 'BitLocker Disk Encryption Off or Suspended';
  }
  if (!/\bX\b/.test(label)) return label;
  if (!has) return label.replace(/\s*(?:<|>|>=|<=)\s*X\b\s*(%|Duration|Days)?/g, '').replace(/\(CVSS\s*\)/, '').trim();
  return label
    .replace(/<\s*X%/g, `Below ${num}%`)
    .replace(/>\s*X%/g, `Above ${num}%`)
    .replace(/>\s*X Duration/g, `Over ${num} ${Number(t) === 1 ? (unit || 'units').replace(/s$/, '') : unit || 'units'}`)
    .replace(/>\s*X Days/g, `Over ${num} Days`)
    .replace(/>=\s*X\b/g, `${num} or Higher`)
    .replace(/<=\s*X\b/g, `${num} or Lower`)
    .replace(/>\s*X\b/g, `Over ${num}${unit === 'percent' ? '%' : unit ? ` ${unit}` : ''}`)
    .replace(/<\s*X\b/g, `Under ${num}${unit === 'percent' ? '%' : unit ? ` ${unit}` : ''}`)
    .replace(/\bX\b/g, num);
}

export interface ConditionAlertRule {
  conditionId: string;
  label: string;
  category: 'availability' | 'security' | 'hardware_storage' | 'specialty_network';
  enabled: boolean;
  thresholdValue: number;
  thresholdUnit: 'hours' | 'days' | 'percent' | 'cvss' | 'state';
  severity: 'info' | 'warning' | 'critical';
  sustainMinutes?: number;
  notifyWebUi: boolean;
  notifyEmail: boolean;
  createPsaTicket: boolean;
  autoResolveTicket: boolean;
  psaNoteOnUpdate?: boolean;
  psaNoteType?: 'Internal' | 'Public';
  // Event ID Alerting (#20)
  eventIdsCsv?: string;
  eventLogName?: string;
  eventSourceFilter?: string;
  eventLevel?: string;
  // Custom Field Alerting (#33)
  customFieldKey?: string;
  customFieldOperator?: 'eq' | 'neq' | 'contains' | 'gt' | 'lt' | 'is_empty' | 'is_not_empty';
  customFieldTargetValue?: string;
  // Direct High-Priority Email Routing (#29)
  directEmailRecipients?: string[];
  directEmailUserIds?: string[];
}

export function getDefaultConditionAlertRules(tier?: string, targetId?: string | null): ConditionAlertRule[] {
  const isServerRole =
    tier === 'role' &&
    targetId &&
    (targetId.toLowerCase().includes('server') ||
      targetId.toLowerCase().includes('controller') ||
      targetId.toLowerCase().includes('hypervisor'));

  return [
    {
      conditionId: 'endpoint_offline',
      label: 'Endpoint Offline > X Duration',
      category: 'availability',
      enabled: true,
      thresholdValue: isServerRole ? 1 : 7,
      thresholdUnit: isServerRole ? 'hours' : 'days',
      severity: isServerRole ? 'critical' : 'warning',
      notifyWebUi: true,
      notifyEmail: true,
      createPsaTicket: Boolean(isServerRole),
      autoResolveTicket: true
    },
    {
      conditionId: 'disk_free_low',
      label: 'System Storage Free Space < X%',
      category: 'hardware_storage',
      enabled: true,
      thresholdValue: 10,
      thresholdUnit: 'percent',
      sustainMinutes: 15,
      severity: 'critical',
      notifyWebUi: true,
      notifyEmail: true,
      createPsaTicket: true,
      autoResolveTicket: true
    },
    {
      conditionId: 'smart_disk_health',
      label: 'SMART Disk Health Warning / Predictive Failure',
      category: 'hardware_storage',
      enabled: true,
      thresholdValue: 1,
      thresholdUnit: 'state',
      severity: 'critical',
      notifyWebUi: true,
      notifyEmail: true,
      createPsaTicket: true,
      autoResolveTicket: false
    },
    {
      conditionId: 'cpu_ram_sustained',
      label: 'Sustained High CPU / RAM Load > X%',
      category: 'hardware_storage',
      enabled: true,
      thresholdValue: 90,
      thresholdUnit: 'percent',
      sustainMinutes: 15,
      severity: 'warning',
      notifyWebUi: true,
      notifyEmail: false,
      createPsaTicket: false,
      autoResolveTicket: true
    },
    {
      conditionId: 'edr_av_inactive',
      label: 'EDR / Antivirus Missing, Tampered, or Disabled',
      category: 'security',
      enabled: true,
      thresholdValue: 1,
      thresholdUnit: 'state',
      severity: 'critical',
      notifyWebUi: true,
      notifyEmail: true,
      createPsaTicket: true,
      autoResolveTicket: true
    },
    {
      conditionId: 'bitlocker_unencrypted',
      label: 'BitLocker / Disk Encryption Suspended or Decrypted',
      category: 'security',
      enabled: true,
      thresholdValue: 1,
      thresholdUnit: 'state',
      severity: 'warning',
      notifyWebUi: true,
      notifyEmail: true,
      createPsaTicket: false,
      autoResolveTicket: true
    },
    {
      conditionId: 'pending_reboot_overdue',
      label: 'Pending Reboot Overdue > X Days',
      category: 'availability',
      enabled: true,
      thresholdValue: 7,
      thresholdUnit: 'days',
      severity: 'warning',
      notifyWebUi: true,
      notifyEmail: false,
      createPsaTicket: false,
      autoResolveTicket: true
    },
    {
      conditionId: 'critical_cve_detected',
      label: 'Zero-Day / Critical Software Vulnerability (CVSS >= X)',
      category: 'security',
      enabled: true,
      thresholdValue: 9.0,
      thresholdUnit: 'cvss',
      severity: 'critical',
      notifyWebUi: true,
      notifyEmail: true,
      createPsaTicket: true,
      autoResolveTicket: true
    },
    {
      conditionId: 'hardware_tamper_drift',
      label: 'Hardware Component Drift / Physical Tamper (RAM/NVMe/GPU)',
      category: 'hardware_storage',
      enabled: true,
      thresholdValue: 1,
      thresholdUnit: 'state',
      severity: 'warning',
      notifyWebUi: true,
      notifyEmail: true,
      createPsaTicket: true,
      autoResolveTicket: false
    },
    {
      conditionId: 'network_rogue_drift',
      label: 'Network / Untrusted Gateway or Rogue Subnet Drift',
      category: 'security',
      enabled: true,
      thresholdValue: 1,
      thresholdUnit: 'state',
      severity: 'warning',
      notifyWebUi: true,
      notifyEmail: true,
      createPsaTicket: false,
      autoResolveTicket: true
    },
    {
      conditionId: 'warranty_expiring',
      label: 'OEM Hardware Warranty Expiring < X Days',
      category: 'hardware_storage',
      enabled: true,
      thresholdValue: 30,
      thresholdUnit: 'days',
      severity: 'info',
      notifyWebUi: true,
      notifyEmail: true,
      createPsaTicket: false,
      autoResolveTicket: true
    },
    {
      conditionId: 'laps_secret_access',
      label: 'LAPS Admin Password Revealed or Break-Glass Sheet Exported',
      category: 'security',
      enabled: true,
      thresholdValue: 1,
      thresholdUnit: 'state',
      severity: 'info',
      notifyWebUi: true,
      notifyEmail: true,
      createPsaTicket: false,
      autoResolveTicket: true
    },
    {
      conditionId: 'specialty_appliance_state',
      label: 'Specialty / Network Appliance Offline, UPS on Battery, NAS Degraded, or SSL/WAN Alert',
      category: 'specialty_network',
      enabled: true,
      thresholdValue: 1,
      thresholdUnit: 'state',
      severity: 'critical',
      notifyWebUi: true,
      notifyEmail: true,
      createPsaTicket: true,
      autoResolveTicket: true
    },
    {
      conditionId: 'event_log_match',
      label: 'Windows / System Event ID Match Alert',
      category: 'security',
      enabled: false,
      thresholdValue: 1,
      thresholdUnit: 'state',
      severity: 'warning',
      notifyWebUi: true,
      notifyEmail: true,
      createPsaTicket: false,
      autoResolveTicket: true,
      eventIdsCsv: '4625,7034,41,6008',
      eventLogName: 'System',
      eventSourceFilter: '',
      eventLevel: ''
    },
    {
      conditionId: 'custom_field_match',
      label: 'Device Custom Field Condition Match',
      category: 'hardware_storage',
      enabled: false,
      thresholdValue: 1,
      thresholdUnit: 'state',
      severity: 'warning',
      notifyWebUi: true,
      notifyEmail: false,
      createPsaTicket: false,
      autoResolveTicket: true,
      customFieldKey: '',
      customFieldOperator: 'eq',
      customFieldTargetValue: ''
    },
    {
      conditionId: 'relay_agent_offline',
      label: 'Assigned Client / Site Relay Agent Offline',
      category: 'security',
      enabled: true,
      thresholdValue: 1,
      thresholdUnit: 'state',
      severity: 'critical',
      notifyWebUi: true,
      notifyEmail: true,
      createPsaTicket: true,
      autoResolveTicket: true
    }
  ];
}

/**
 * Devices whose role says "server" (or domain controller / hypervisor) get the server offline
 * defaults (alert after 1 hour, critical) even when no Role-tier policy exists. Before this, a
 * server with only the Global baseline used the workstation default (7 days), so an offline
 * server never produced an alert email in a normal timeframe. Only applies while the Global
 * policy has not customised the offline rule itself; any client/site/role override still wins.
 */
export function isServerLikeDeviceRole(role?: string | null): boolean {
  const r = String(role || '').toLowerCase();
  return r.includes('server') || r.includes('controller') || r.includes('hypervisor');
}

export function applyServerRoleOfflineDefault(
  effective: { alertRules: ConditionAlertRule[] },
  globalAlertRulesJson: string | null | undefined,
  deviceRole?: string | null
): void {
  if (!isServerLikeDeviceRole(deviceRole)) return;
  try {
    const parsed = globalAlertRulesJson ? JSON.parse(globalAlertRulesJson) : null;
    if (Array.isArray(parsed) && parsed.some((r: any) => r && r.conditionId === 'endpoint_offline')) return;
  } catch {}
  const serverDefault = getDefaultConditionAlertRules('role', 'server').find((r) => r.conditionId === 'endpoint_offline');
  if (!serverDefault) return;
  effective.alertRules = effective.alertRules.map((r) =>
    r.conditionId === 'endpoint_offline'
      ? {
          ...r,
          thresholdValue: serverDefault.thresholdValue,
          thresholdUnit: serverDefault.thresholdUnit,
          severity: serverDefault.severity,
          createPsaTicket: serverDefault.createPsaTicket
        }
      : r
  );
}

/** How often an incident that stays open sends its notification again. VITRINE_ALERT_REMINDER_HOURS (min 1, default 24). */
export function resolveAlertReminderMs(): number {
  const v = Number(process.env.VITRINE_ALERT_REMINDER_HOURS || '');
  const hours = Number.isFinite(v) && v >= 1 ? v : 24;
  return hours * 3600 * 1000;
}

export function parsePolicyAlertRules(
  rawJson?: string | null,
  tier?: string,
  targetId?: string | null
): ConditionAlertRule[] {
  const defaults = getDefaultConditionAlertRules(tier, targetId).map((r) => ({
    ...r,
    psaNoteOnUpdate: r.psaNoteOnUpdate ?? true,
    psaNoteType: r.psaNoteType ?? ('Internal' as const)
  }));
  if (!rawJson) return defaults;
  try {
    const parsed = JSON.parse(rawJson);
    if (!Array.isArray(parsed)) return defaults;
    const defaultIds = new Set(defaults.map((d) => d.conditionId));
    const mergedDefaults = defaults.map((def) => {
      const match = parsed.find((p: any) => p.conditionId === def.conditionId);
      return match ? { ...def, ...match } : def;
    });
    const extras = parsed
      .filter((p: any) => p && typeof p.conditionId === 'string' && !defaultIds.has(p.conditionId))
      .map((p: any) => ({
        psaNoteOnUpdate: true,
        psaNoteType: 'Internal' as const,
        ...p
      }));
    return [...mergedDefaults, ...extras];
  } catch {
    return defaults;
  }
}

function mergeAlertRules(baseRules: ConditionAlertRule[], overrideJson?: string | null): ConditionAlertRule[] {
  const normalizedBase = baseRules.map((r) => ({
    ...r,
    psaNoteOnUpdate: r.psaNoteOnUpdate ?? true,
    psaNoteType: r.psaNoteType ?? ('Internal' as const)
  }));
  if (!overrideJson) return normalizedBase;
  try {
    const parsed = JSON.parse(overrideJson);
    if (!Array.isArray(parsed)) return normalizedBase;
    const baseIds = new Set(normalizedBase.map((r) => r.conditionId));
    const merged = normalizedBase.map((rule) => {
      const override = parsed.find((o: any) => o.conditionId === rule.conditionId);
      return override ? { ...rule, ...override } : rule;
    });
    const extras = parsed
      .filter((o: any) => o && typeof o.conditionId === 'string' && !baseIds.has(o.conditionId))
      .map((o: any) => ({
        psaNoteOnUpdate: true,
        psaNoteType: 'Internal' as const,
        ...o
      }));
    return [...merged, ...extras];
  } catch {
    return normalizedBase;
  }
}

export interface TrayMenuItem {
  id: string;
  label: string;
  type: 'message_support' | 'open_url' | 'endpoint_status' | 'copy_hostname_ip' | 'custom_info' | 'separator';
  target?: string;
  enabled: boolean;
}

const VALID_TRAY_ITEM_TYPES = new Set<TrayMenuItem['type']>([
  'message_support',
  'open_url',
  'endpoint_status',
  'copy_hostname_ip',
  'custom_info',
  'separator'
]);

export function getDefaultTrayMenuItems(): TrayMenuItem[] {
  return [
    { id: 'msg-support', label: 'Message IT Support', type: 'message_support', enabled: true },
    { id: 'copy-info', label: 'Copy Device Name & IP', type: 'copy_hostname_ip', enabled: true },
    { id: 'sep-1', label: '---', type: 'separator', enabled: true },
    { id: 'status', label: 'Endpoint Status', type: 'endpoint_status', enabled: true }
  ];
}

const LEGACY_TRAY_ACTION_MAP: Record<string, TrayMenuItem['type']> = {
  open_url: 'open_url',
  open_support_ticket: 'message_support',
  request_remote_help: 'message_support',
  show_device_info: 'endpoint_status',
  copy_hostname: 'copy_hostname_ip',
  custom_message: 'custom_info'
};

function sanitizeHttpOrHttpsUrl(raw: unknown, maxLen = 500): string {
  const trimmed = String(raw ?? '').trim().slice(0, maxLen);
  if (!trimmed) return '';
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
      return parsed.toString().slice(0, maxLen);
    }
  } catch {}
  return '';
}

function resolveRolePolicyFromDb(deviceRole: string): any | undefined {
  return db
    .prepare(
      `SELECT * FROM policies
       WHERE tier = 'role'
         AND COALESCE(is_active, 1) = 1
         AND COALESCE(target_id, '') != ''
         AND (
           LOWER(?) = LOWER(target_id)
           OR LOWER(?) LIKE '%' || REPLACE(REPLACE(REPLACE(LOWER(target_id), '\\', '\\\\'), '%', '\\%'), '_', '\\_') || '%' ESCAPE '\\'
         )
       ORDER BY CASE WHEN LOWER(target_id) = LOWER(?) THEN 0 ELSE 1 END, LENGTH(target_id) DESC
       LIMIT 1`
    )
    .get(deviceRole, deviceRole, deviceRole) as any;
}

export function parsePolicyTrayMenuItems(rawJson?: string | null): TrayMenuItem[] {
  const defaults = getDefaultTrayMenuItems();
  if (!rawJson) return defaults;
  try {
    const parsed = typeof rawJson === 'string' ? JSON.parse(rawJson) : rawJson;
    if (!Array.isArray(parsed)) return defaults;
    const cleaned: TrayMenuItem[] = [];
    for (let i = 0; i < parsed.length; i++) {
      const item = parsed[i];
      if (!item || typeof item !== 'object') continue;
      const rawType = typeof item.type === 'string' ? item.type : LEGACY_TRAY_ACTION_MAP[String(item.action || '')];
      const itemType = VALID_TRAY_ITEM_TYPES.has(rawType as TrayMenuItem['type'])
        ? (rawType as TrayMenuItem['type'])
        : 'custom_info';
      const label =
        itemType === 'separator'
          ? '---'
          : String(item.label || '').trim().slice(0, 80);
      if (!label) continue;
      const cleanItem: TrayMenuItem = {
        id: String(item.id || `tray-item-${i + 1}`).replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 48) || `tray-item-${i + 1}`,
        label,
        type: itemType,
        enabled: item.enabled !== false
      };
      if (itemType === 'open_url') {
        const safeUrl = sanitizeHttpOrHttpsUrl(item.target, 500);
        if (!safeUrl) continue;
        cleanItem.target = safeUrl;
      } else if (item.target != null && String(item.target).trim()) {
        const rawTarget = String(item.target).trim().slice(0, 500);
        if (/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(rawTarget)) {
          const safeUrl = sanitizeHttpOrHttpsUrl(rawTarget, 500);
          if (safeUrl) cleanItem.target = safeUrl;
        } else {
          cleanItem.target = rawTarget;
        }
      }
      cleaned.push(cleanItem);
    }
    return cleaned.length > 0 ? cleaned : defaults;
  } catch {
    return defaults;
  }
}

export interface BannerConfig {
  title: string;
  body: string;
  accentColor: string;
  headerLabel: string;
  themeMode: 'inherit' | 'dark' | 'light' | 'system';
  openUrlLabel: string;
  openUrlTarget: string;
  allowAcknowledge: boolean;
  allowDismiss: boolean;
  allowSnooze: boolean;
  snoozeIntervalsMin: number[];
  allowRebootNow: boolean;
  countdownSec: number;
}

export const DEFAULT_BANNER_CONFIG: BannerConfig = {
  title: 'IT Maintenance & System Update Notice',
  body: 'Critical security updates have been staged on this endpoint. Save any open work and restart when convenient.',
  accentColor: '#38bdf8',
  headerLabel: 'IT Support Notification',
  themeMode: 'inherit',
  openUrlLabel: 'View Maintenance Notes',
  openUrlTarget: '',
  allowAcknowledge: true,
  allowDismiss: true,
  allowSnooze: true,
  snoozeIntervalsMin: [15, 30, 60, 120, 240],
  allowRebootNow: true,
  countdownSec: 300
};

export function parsePolicyBannerConfig(rawJson?: string | null): BannerConfig {
  if (!rawJson) return { ...DEFAULT_BANNER_CONFIG, snoozeIntervalsMin: [...DEFAULT_BANNER_CONFIG.snoozeIntervalsMin] };
  try {
    const parsed = typeof rawJson === 'string' ? JSON.parse(rawJson) : rawJson;
    if (!parsed || typeof parsed !== 'object') {
      return { ...DEFAULT_BANNER_CONFIG, snoozeIntervalsMin: [...DEFAULT_BANNER_CONFIG.snoozeIntervalsMin] };
    }
    const intervals = Array.isArray(parsed.snoozeIntervalsMin)
      ? parsed.snoozeIntervalsMin.map((n: any) => Math.max(5, Math.min(1440, Number(n) || 60)))
      : DEFAULT_BANNER_CONFIG.snoozeIntervalsMin;
    return {
      title: String(parsed.title ?? DEFAULT_BANNER_CONFIG.title).slice(0, 140),
      body: String(parsed.body ?? DEFAULT_BANNER_CONFIG.body).slice(0, 1000),
      accentColor: /^#[0-9a-fA-F]{6}$/.test(String(parsed.accentColor || ''))
        ? String(parsed.accentColor)
        : DEFAULT_BANNER_CONFIG.accentColor,
      headerLabel: String(parsed.headerLabel ?? DEFAULT_BANNER_CONFIG.headerLabel).slice(0, 80),
      themeMode: ['inherit', 'dark', 'light', 'system'].includes(String(parsed.themeMode))
        ? (parsed.themeMode as BannerConfig['themeMode'])
        : 'inherit',
      openUrlLabel: String(parsed.openUrlLabel ?? DEFAULT_BANNER_CONFIG.openUrlLabel).slice(0, 60),
      openUrlTarget: sanitizeHttpOrHttpsUrl(parsed.openUrlTarget, 500),
      allowAcknowledge: parsed.allowAcknowledge !== false,
      allowDismiss: parsed.allowDismiss !== false,
      allowSnooze: parsed.allowSnooze !== false,
      snoozeIntervalsMin: intervals.length > 0 ? intervals : [...DEFAULT_BANNER_CONFIG.snoozeIntervalsMin],
      allowRebootNow: parsed.allowRebootNow !== false,
      countdownSec: Math.max(0, Math.min(3600, Number(parsed.countdownSec ?? DEFAULT_BANNER_CONFIG.countdownSec)))
    };
  } catch {
    return { ...DEFAULT_BANNER_CONFIG, snoozeIntervalsMin: [...DEFAULT_BANNER_CONFIG.snoozeIntervalsMin] };
  }
}

export function normalizeChatArchiveMinRole(raw: unknown): string {
  const s = String(raw || '').trim();
  if (s === 'super_admin' || s === 'admin' || s === 'technician') return s;
  if (s.startsWith('role:') && /^[A-Za-z0-9._-]{1,80}$/.test(s.slice(5))) return s;
  return 'technician';
}

export function canUserViewChatArchives(user: any, policy: { chatArchiveMinRole?: string } | null | undefined): boolean {
  if (!user) return false;
  const role = String(user.role || '').trim().toLowerCase();
  if (role === 'super_admin' || role === 'msp_super_admin') return true;
  const minRole = normalizeChatArchiveMinRole(policy?.chatArchiveMinRole);
  if (minRole === 'super_admin') return false;
  if (minRole === 'admin') {
    if (role === 'admin') return true;
    if (user.custom_role_id) {
      try {
        const cr = db.prepare('SELECT base_tier FROM custom_roles WHERE id = ?').get(String(user.custom_role_id)) as
          | { base_tier?: string }
          | undefined;
        const bt = String(cr?.base_tier || '').toLowerCase();
        return bt === 'admin' || bt === 'super_admin';
      } catch {
        return false;
      }
    }
    return false;
  }
  if (minRole.startsWith('role:')) {
    const reqRoleId = minRole.slice(5);
    return Boolean(user.custom_role_id && String(user.custom_role_id) === reqRoleId);
  }
  return true;
}

export interface PolicyRule {
  id: string;
  name: string;
  tier: 'global' | 'quicksupport' | 'client' | 'site' | 'role' | 'device';
  targetId: string | null;
  telemetryIntervalSec: number;
  requireRemoteConsent: boolean;
  consentTimeoutSec: number;
  consentTimeoutAction: 'allow' | 'deny';
  consentSkipWhenLocked: boolean;
  consentSkipRoles: string[];
  autoLockOnDisconnect: boolean;
  chatArchiveMinRole: string;
  patchSchedule: string;
  patchRebootEnforcement: string;
  selfHealingEnabled: boolean;
  maxSnoozeHours: number;
  forceRebootAfterSnooze: boolean;
  finalCountdownSec: number;
  lapsEnabled: boolean;
  lapsAutoCreateAccount: boolean;
  lapsAccountName: string;
  lapsPasswordMode: 'random' | 'passphrase' | 'static';
  lapsPasswordLength: number;
  lapsComplexity: string;
  lapsPassphraseWords: number;
  lapsPassphraseSeparator: string;
  lapsStaticPassword?: string;
  lapsStaticPasswordRaw?: string;
  lapsRotationDays: number;
  lapsRotateOnAccess: boolean;
  lapsPostAccessGraceHours: number;
  lapsCleanupOldAccountOnRename: 'disable' | 'delete' | 'keep';
  lapsDisableBuiltinSid500Admin: boolean;
  lapsOffboardExplicitDeviceAction:
    | 'remove_account'
    | 'disable_account'
    | 'keep_account_rotate_final'
    | 'keep_account_as_is';
  lapsOffboardClientArchivedAction:
    | 'remove_account'
    | 'disable_account'
    | 'keep_account_rotate_final'
    | 'keep_account_as_is';
  lapsOffboardClientDeletedAction:
    | 'remove_account'
    | 'disable_account'
    | 'keep_account_rotate_final'
    | 'keep_account_as_is';
  offboardOfflineAutoArchiveDays: number;
  requireMfaForSecrets: boolean;
  telemetryHistoryRetentionDays: number;
  hardwareAuditEnabled: boolean;
  networkDriftDetectionEnabled: boolean;
  selfHealingMaxHourlyRuns: number;
  selfHealingAlertPsa: boolean;
  psaFlapGraceMinutes: number;
  autoPatchCveMinCvss: number;
  osPatchApprovalJson?: string;
  thirdPartyPatchApprovalJson?: string;
  requiredSoftwareJson?: string;
  defenderPolicyJson?: string;
  backupPolicyId?: string | null;
  trayBrandName: string;
  trayIconUrl: string;
  trayThemeMode: 'system' | 'dark' | 'light';
  trayEnabled: boolean;
  trayTooltip: string;
  traySupportUrl: string;
  traySupportPhone: string;
  traySupportEmail: string;
  trayMenuItems: TrayMenuItem[];
  bannerConfig: BannerConfig;
  blankScreenTheme: BlankScreenHoldTheme;
  companionAutoDeploy: boolean;
  alertRules: ConditionAlertRule[];
}

export interface EffectiveDevicePolicy extends PolicyRule {
  require_mfa_for_secrets?: boolean;
  inheritanceChain: Array<{ tier: string; name: string }>;
}

export function sanitizeEffectivePolicyForResponse(eff: EffectiveDevicePolicy): EffectiveDevicePolicy {
  const copy = { ...eff };
  delete copy.lapsStaticPasswordRaw;
  return copy;
}

function buildBaseEffectivePolicy(
  label: string,
  targetId: string | null,
  preloaded?: { globalRow?: any; settingsRow?: { brand_name?: string; brand_logo_url?: string; tray_theme_mode?: string } }
): {
  effective: EffectiveDevicePolicy;
  globalRow: any;
} {
  const globalRow = preloaded?.globalRow ?? (db.prepare("SELECT * FROM policies WHERE tier = 'global' LIMIT 1").get() as any);
  const settingsRow =
    preloaded?.settingsRow ??
    ((db.prepare('SELECT brand_name, brand_logo_url, tray_theme_mode FROM settings WHERE id = 1').get() || {}) as {
      brand_name?: string;
      brand_logo_url?: string;
      tray_theme_mode?: string;
    });
  const baseTrayTheme =
    globalRow?.tray_theme_mode === 'light' || globalRow?.tray_theme_mode === 'dark' || globalRow?.tray_theme_mode === 'system'
      ? globalRow.tray_theme_mode
      : settingsRow.tray_theme_mode === 'light' || settingsRow.tray_theme_mode === 'dark'
        ? settingsRow.tray_theme_mode
        : 'system';

  const effective: EffectiveDevicePolicy = {
    id: 'effective-' + (targetId || 'scope'),
    name: label,
    tier: 'global',
    targetId,
    telemetryIntervalSec: globalRow?.telemetry_interval_sec ?? 30,
    requireRemoteConsent: Boolean(globalRow?.require_remote_consent ?? 1),
    consentTimeoutSec: globalRow?.consent_timeout_sec ?? 30,
    consentTimeoutAction: normalizeConsentTimeoutAction(globalRow?.consent_timeout_action),
    consentSkipWhenLocked: Boolean(globalRow?.consent_skip_when_locked ?? 1),
    consentSkipRoles: parseConsentSkipRoles(globalRow?.consent_skip_roles_json),
    autoLockOnDisconnect: Boolean(globalRow?.auto_lock_on_disconnect ?? 1),
    chatArchiveMinRole: normalizeChatArchiveMinRole(globalRow?.chat_archive_min_role),
    patchSchedule: globalRow?.patch_schedule ?? 'Tuesdays @ 02:00 AM',
    patchRebootEnforcement: globalRow?.patch_reboot_enforcement ?? 'Prompt 4h, then force reboot',
    selfHealingEnabled: Boolean(globalRow?.self_healing_enabled ?? 1),
    maxSnoozeHours: globalRow?.max_snooze_hours ?? 8,
    forceRebootAfterSnooze: Boolean(globalRow?.force_reboot_after_snooze ?? 1),
    finalCountdownSec: globalRow?.final_countdown_sec ?? 300,
    lapsEnabled: Boolean(globalRow?.laps_enabled ?? 1),
    lapsAutoCreateAccount: Boolean(globalRow?.laps_auto_create_account ?? 1),
    lapsAccountName: globalRow?.laps_account_name || 'LocalAdmin',
    lapsPasswordMode: (globalRow?.laps_password_mode as 'random' | 'passphrase' | 'static') || 'random',
    lapsPasswordLength: globalRow?.laps_password_length ?? 20,
    lapsComplexity: globalRow?.laps_complexity || 'alphanumeric_symbols',
    lapsPassphraseWords: globalRow?.laps_passphrase_words ?? 5,
    lapsPassphraseSeparator: globalRow?.laps_passphrase_separator || '-',
    lapsStaticPassword: maskSecretValue(globalRow?.laps_static_password),
    lapsStaticPasswordRaw: globalRow?.laps_static_password || '',
    lapsRotationDays: globalRow?.laps_rotation_days ?? 30,
    lapsRotateOnAccess: Boolean(globalRow?.laps_rotate_on_access ?? 1),
    lapsPostAccessGraceHours: globalRow?.laps_post_access_grace_hours ?? 2,
    lapsCleanupOldAccountOnRename: (globalRow?.laps_cleanup_old_account_on_rename as any) || 'disable',
    lapsDisableBuiltinSid500Admin: Boolean(globalRow?.laps_disable_builtin_sid500_admin ?? 1),
    lapsOffboardExplicitDeviceAction: (globalRow?.laps_offboard_explicit_device_action as any) || 'remove_account',
    lapsOffboardClientArchivedAction:
      (globalRow?.laps_offboard_client_archived_action as any) || 'keep_account_rotate_final',
    lapsOffboardClientDeletedAction: (globalRow?.laps_offboard_client_deleted_action as any) || 'remove_account',
    offboardOfflineAutoArchiveDays: globalRow?.offboard_offline_auto_archive_days ?? 14,
    requireMfaForSecrets: Boolean(globalRow?.require_mfa_for_secrets ?? 1),
    require_mfa_for_secrets: Boolean(globalRow?.require_mfa_for_secrets ?? 1),
    telemetryHistoryRetentionDays: globalRow?.telemetry_history_retention_days ?? 90,
    hardwareAuditEnabled: Boolean(globalRow?.hardware_audit_enabled ?? 1),
    networkDriftDetectionEnabled: Boolean(globalRow?.network_drift_detection_enabled ?? 1),
    selfHealingMaxHourlyRuns: globalRow?.self_healing_max_hourly_runs ?? 3,
    selfHealingAlertPsa: Boolean(globalRow?.self_healing_alert_psa ?? 1),
    psaFlapGraceMinutes: globalRow?.psa_flap_grace_minutes ?? 15,
    autoPatchCveMinCvss: Number(globalRow?.auto_patch_cve_min_cvss ?? 8.0),
    osPatchApprovalJson: globalRow?.os_patch_approval_json || '{}',
    thirdPartyPatchApprovalJson: globalRow?.third_party_patch_approval_json || '{}',
    requiredSoftwareJson: globalRow?.required_software_json || '[]',
    defenderPolicyJson: globalRow?.defender_policy_json || '{}',
    backupPolicyId: globalRow?.backup_policy_id || null,
    trayBrandName: String(globalRow?.tray_brand_name || settingsRow.brand_name || 'Vitrine RMM').trim(),
    trayIconUrl: String(globalRow?.tray_icon_url || settingsRow.brand_logo_url || '').trim(),
    trayThemeMode: baseTrayTheme as 'system' | 'dark' | 'light',
    trayEnabled: Boolean(globalRow?.tray_enabled ?? 1),
    trayTooltip: String(globalRow?.tray_tooltip || '').trim(),
    traySupportUrl: String(globalRow?.tray_support_url || '').trim(),
    traySupportPhone: String(globalRow?.tray_support_phone || '').trim(),
    traySupportEmail: String(globalRow?.tray_support_email || '').trim(),
    trayMenuItems: parsePolicyTrayMenuItems(globalRow?.tray_menu_items_json),
    bannerConfig: parsePolicyBannerConfig(globalRow?.banner_config_json),
    blankScreenTheme: parsePolicyBlankScreenTheme(globalRow?.blank_screen_theme_json),
    companionAutoDeploy: Boolean(globalRow?.companion_auto_deploy ?? 0),
    alertRules: parsePolicyAlertRules(globalRow?.alert_rules_json, 'global', null),
    inheritanceChain: [{ tier: 'global', name: globalRow?.name || 'Global MSP Baseline' }]
  };

  return { effective, globalRow };
}

function resolveLapsTemplateAccount(
  effective: EffectiveDevicePolicy,
  tenantId?: string | null,
  siteId?: string | null,
  deviceRole?: string | null,
  preloaded?: {
    tenantsById?: Map<string, { name?: string; slug?: string }>;
    sitesById?: Map<string, { name?: string }>;
  }
): void {
  const tenantRow = tenantId
    ? preloaded?.tenantsById
      ? preloaded.tenantsById.get(tenantId)
      : (db.prepare('SELECT name, slug FROM tenants WHERE id = ?').get(tenantId) as
          | { name?: string; slug?: string }
          | undefined)
    : undefined;
  const siteRow = siteId
    ? preloaded?.sitesById
      ? preloaded.sitesById.get(siteId)
      : (db.prepare('SELECT name FROM sites WHERE id = ?').get(siteId) as { name?: string } | undefined)
    : undefined;
  const clientSlugClean = (tenantRow?.slug || tenantRow?.name || 'Client').replace(/[^a-zA-Z0-9]/g, '').slice(0, 10);
  const siteSlugClean = (siteRow?.name || 'Site').replace(/[^a-zA-Z0-9]/g, '').slice(0, 8);
  const roleClean = (deviceRole || 'Endpoint').replace(/[^a-zA-Z0-9]/g, '').slice(0, 8);

  effective.lapsAccountName =
    (effective.lapsAccountName || 'LocalAdmin')
      .replace(/\{ClientSlug\}/gi, clientSlugClean)
      .replace(/\{ClientName\}/gi, clientSlugClean)
      .replace(/\{SiteSlug\}/gi, siteSlugClean)
      .replace(/\{Role\}/gi, roleClean)
      .replace(/[^a-zA-Z0-9._-]/g, '')
      .slice(0, 20) || 'LocalAdmin';
}

function matchRolePolicyFromList(rolePolicies: any[], deviceRole: string): any | undefined {
  const roleLower = deviceRole.toLowerCase();
  const candidates = rolePolicies.filter((p) => {
    const tid = String(p.target_id || '').trim().toLowerCase();
    return tid !== '' && (roleLower === tid || roleLower.includes(tid));
  });
  candidates.sort((a, b) => {
    const aTid = String(a.target_id || '').trim().toLowerCase();
    const bTid = String(b.target_id || '').trim().toLowerCase();
    const aExact = aTid === roleLower ? 0 : 1;
    const bExact = bTid === roleLower ? 0 : 1;
    if (aExact !== bExact) return aExact - bExact;
    return bTid.length - aTid.length;
  });
  return candidates[0];
}

export function resolveEffectiveDevicePolicy(deviceId: string): EffectiveDevicePolicy {
  const device = db.prepare('SELECT * FROM devices WHERE id = ?').get(deviceId) as any;
  if (!device) {
    throw new Error(`Device ${deviceId} not found`);
  }

  const { effective, globalRow } = buildBaseEffectivePolicy('Effective Policy for ' + device.hostname, deviceId);
  applyServerRoleOfflineDefault(effective, globalRow?.alert_rules_json, device.device_role);

  // 1b. QuickSupport Session Baseline Override (when running as temporary QuickSupport session)
  if (String(device.device_role || '').toLowerCase() === 'quicksupport') {
    const qsPolicy = db
      .prepare("SELECT * FROM policies WHERE tier = 'quicksupport' OR id = 'pol-quicksupport' LIMIT 1")
      .get() as any;
    if (qsPolicy) {
      applyOverrides(effective, qsPolicy, globalRow);
      effective.inheritanceChain.push({ tier: 'quicksupport', name: qsPolicy.name });
    }
  }

  // 2. Client Tier Override
  if (device.tenant_id) {
    const clientPolicy = db
      .prepare("SELECT * FROM policies WHERE tier = 'client' AND target_id = ? AND COALESCE(is_active, 1) = 1")
      .get(device.tenant_id) as any;
    if (clientPolicy) {
      applyOverrides(effective, clientPolicy, globalRow);
      effective.inheritanceChain.push({ tier: 'client', name: clientPolicy.name });
    }
  }

  // 3. Site Tier Override
  if (device.site_id) {
    const sitePolicy = db
      .prepare("SELECT * FROM policies WHERE tier = 'site' AND target_id = ? AND COALESCE(is_active, 1) = 1")
      .get(device.site_id) as any;
    if (sitePolicy) {
      applyOverrides(effective, sitePolicy, globalRow);
      effective.inheritanceChain.push({ tier: 'site', name: sitePolicy.name });
    }
  }

  // 4. Role Tier Override
  if (device.device_role) {
    const rolePolicy = resolveRolePolicyFromDb(String(device.device_role));
    if (rolePolicy) {
      applyOverrides(effective, rolePolicy, globalRow);
      effective.inheritanceChain.push({ tier: 'role', name: rolePolicy.name });
    }
  }

  // 5. Device Tier Override (highest precedence)
  const devicePolicy = db
    .prepare("SELECT * FROM policies WHERE tier = 'device' AND target_id = ? AND COALESCE(is_active, 1) = 1")
    .get(deviceId) as any;
  if (devicePolicy) {
    applyOverrides(effective, devicePolicy, globalRow);
    effective.inheritanceChain.push({ tier: 'device', name: devicePolicy.name });
  }

  resolveLapsTemplateAccount(effective, device.tenant_id, device.site_id, device.device_role);
  return effective;
}

const brandingHashCache = new Map<string, { mtimeMs: number; size: number; hash12: string }>();

/**
 * Computes a deterministic cache-busted URL (`/branding/file.png?v=<sha256_12>`) for local branding assets
 * so web UI browsers and Windows/Linux/macOS desktop trays immediately invalidate stale cached icons
 * whenever an icon file is replaced or a policy overrides `tray_icon_url`.
 */
export function resolveCacheBustedBrandingUrl(rawUrl?: string | null): string {
  const raw = String(rawUrl || '').trim();
  if (!raw) return '';
  if (!raw.startsWith('/branding/')) return raw;
  const basePath = raw.split('?')[0];
  const rel = basePath.slice('/branding/'.length).replace(/[^a-zA-Z0-9._-]/g, '');
  if (!rel) return basePath;
  const targetPath = path.join(BRANDING_DIR_PATH, rel);
  try {
    const st = fs.statSync(targetPath);
    if (!st.isFile()) return basePath;
    const cached = brandingHashCache.get(targetPath);
    if (cached && cached.mtimeMs === st.mtimeMs && cached.size === st.size) {
      return `${basePath}?v=${cached.hash12}`;
    }
    const hash12 = crypto.createHash('sha256').update(fs.readFileSync(targetPath)).digest('hex').slice(0, 12);
    brandingHashCache.set(targetPath, { mtimeMs: st.mtimeMs, size: st.size, hash12 });
    return `${basePath}?v=${hash12}`;
  } catch {
    return basePath;
  }
}

export interface EffectiveTrayConfigPayload {
  brandName: string;
  iconUrl: string;
  themeMode: 'system' | 'dark' | 'light';
  enabled: boolean;
  tooltip: string;
  supportUrl: string;
  supportPhone: string;
  supportEmail: string;
  menuItems: TrayMenuItem[];
}

export function buildEffectiveTrayConfigForDevice(deviceId: string): EffectiveTrayConfigPayload {
  const effPolicy = resolveEffectiveDevicePolicy(deviceId);
  return {
    brandName: effPolicy.trayBrandName,
    iconUrl: resolveCacheBustedBrandingUrl(effPolicy.trayIconUrl),
    themeMode: effPolicy.trayThemeMode,
    enabled: effPolicy.trayEnabled,
    tooltip: effPolicy.trayTooltip,
    supportUrl: effPolicy.traySupportUrl,
    supportPhone: effPolicy.traySupportPhone,
    supportEmail: effPolicy.traySupportEmail,
    menuItems: effPolicy.trayMenuItems
  };
}

export function resolvePolicyForInstallerScope(scope: {
  mode?: 'permanent' | 'quicksupport' | 'companion_only';
  tenantId?: string | null;
  siteId?: string | null;
  deviceRole?: string | null;
  deviceId?: string | null;
}): EffectiveDevicePolicy {
  if (scope.deviceId) {
    const existing = db.prepare('SELECT id FROM devices WHERE id = ?').get(scope.deviceId) as { id?: string } | undefined;
    if (existing?.id) {
      return resolveEffectiveDevicePolicy(existing.id);
    }
  }

  const { effective, globalRow } = buildBaseEffectivePolicy(
    scope.mode === 'quicksupport' ? 'Effective Policy for QuickSupport' : 'Effective Installer Scope Policy',
    scope.tenantId || null
  );

  if (scope.mode === 'quicksupport') {
    const qsPolicy = db
      .prepare("SELECT * FROM policies WHERE tier = 'quicksupport' OR id = 'pol-quicksupport' LIMIT 1")
      .get() as any;
    if (qsPolicy) {
      applyOverrides(effective, qsPolicy, globalRow);
      effective.inheritanceChain.push({ tier: 'quicksupport', name: qsPolicy.name });
    }
    if (scope.tenantId && scope.tenantId !== 'default' && scope.tenantId !== 'quicksupport') {
      const clientPolicy = db
        .prepare("SELECT * FROM policies WHERE tier = 'client' AND target_id = ?")
        .get(scope.tenantId) as any;
      if (clientPolicy) {
        applyOverrides(effective, clientPolicy, globalRow);
        effective.inheritanceChain.push({ tier: 'client', name: clientPolicy.name });
      }
    }
  } else {
    if (scope.tenantId && scope.tenantId !== 'quicksupport') {
      const clientPolicy = db
        .prepare("SELECT * FROM policies WHERE tier = 'client' AND target_id = ?")
        .get(scope.tenantId) as any;
      if (clientPolicy) {
        applyOverrides(effective, clientPolicy, globalRow);
        effective.inheritanceChain.push({ tier: 'client', name: clientPolicy.name });
      }
    }
    if (scope.siteId) {
      const sitePolicy = db
        .prepare("SELECT * FROM policies WHERE tier = 'site' AND target_id = ?")
        .get(scope.siteId) as any;
      if (sitePolicy) {
        applyOverrides(effective, sitePolicy, globalRow);
        effective.inheritanceChain.push({ tier: 'site', name: sitePolicy.name });
      }
    }
    if (scope.deviceRole) {
      const rolePolicy = resolveRolePolicyFromDb(String(scope.deviceRole));
      if (rolePolicy) {
        applyOverrides(effective, rolePolicy, globalRow);
        effective.inheritanceChain.push({ tier: 'role', name: rolePolicy.name });
      }
    }
  }

  resolveLapsTemplateAccount(effective, scope.tenantId, scope.siteId, scope.deviceRole);
  return effective;
}

const SQLITE_POLICY_DEFAULTS: Record<string, unknown> = {
  telemetry_interval_sec: 30,
  require_remote_consent: 1,
  consent_timeout_sec: 30,
  consent_timeout_action: 'deny',
  consent_skip_when_locked: 1,
  consent_skip_roles_json: '["Server","Domain Controller"]',
  auto_lock_on_disconnect: 1,
  chat_archive_min_role: 'technician',
  patch_schedule: 'Tuesdays @ 02:00 AM',
  patch_reboot_enforcement: 'Prompt 4h, then force reboot',
  self_healing_enabled: 1,
  max_snooze_hours: 8,
  force_reboot_after_snooze: 1,
  final_countdown_sec: 300,
  laps_enabled: 1,
  laps_auto_create_account: 1,
  laps_account_name: 'LocalAdmin',
  laps_password_mode: 'random',
  laps_password_length: 20,
  laps_complexity: 'alphanumeric_symbols',
  laps_passphrase_words: 5,
  laps_passphrase_separator: '-',
  laps_static_password: '',
  laps_rotation_days: 30,
  laps_rotate_on_access: 1,
  laps_post_access_grace_hours: 2,
  laps_cleanup_old_account_on_rename: 'disable',
  laps_disable_builtin_sid500_admin: 1,
  laps_offboard_explicit_device_action: 'remove_account',
  laps_offboard_client_archived_action: 'keep_account_rotate_final',
  laps_offboard_client_deleted_action: 'remove_account',
  offboard_offline_auto_archive_days: 14,
  require_mfa_for_secrets: 1,
  telemetry_history_retention_days: 90,
  hardware_audit_enabled: 1,
  network_drift_detection_enabled: 1,
  self_healing_max_hourly_runs: 3,
  self_healing_alert_psa: 1,
  psa_flap_grace_minutes: 15,
  auto_patch_cve_min_cvss: 8.0,
  os_patch_approval_json: '{}',
  third_party_patch_approval_json: '{}',
  required_software_json: '[]',
  defender_policy_json: '{}',
  backup_policy_id: null,
  tray_brand_name: '',
  tray_icon_url: '',
  tray_theme_mode: '',
  tray_enabled: 1,
  tray_tooltip: '',
  tray_support_url: '',
  tray_support_phone: '',
  tray_support_email: '',
  tray_menu_items_json: null,
  banner_config_json: null,
  blank_screen_theme_json: null,
  companion_auto_deploy: 0
};

function applyOverrides(target: EffectiveDevicePolicy, source: any, _globalRow?: any) {
  let explicitKeys: Set<string> | null = null;
  if (source.overrides_json) {
    try {
      const parsed = JSON.parse(source.overrides_json);
      if (Array.isArray(parsed)) {
        explicitKeys = new Set(parsed);
      } else if (parsed && typeof parsed === 'object') {
        explicitKeys = new Set(Object.keys(parsed).filter((k) => parsed[k]));
      }
    } catch {
      explicitKeys = null;
    }
  }

  const shouldApply = (col: string): boolean => {
    if (explicitKeys) {
      if (!explicitKeys.has(col)) return false;
      if (source[col] == null) {
        return (
          col === 'backup_policy_id' ||
          col === 'tray_menu_items_json' ||
          col === 'banner_config_json' ||
          col === 'blank_screen_theme_json'
        );
      }
      return true;
    }
    if (source[col] == null) return false;
    return source[col] !== SQLITE_POLICY_DEFAULTS[col];
  };

  if (shouldApply('telemetry_interval_sec')) target.telemetryIntervalSec = Number(source.telemetry_interval_sec);
  if (shouldApply('require_remote_consent')) target.requireRemoteConsent = Boolean(source.require_remote_consent);
  if (shouldApply('consent_timeout_sec')) target.consentTimeoutSec = Number(source.consent_timeout_sec);
  if (shouldApply('consent_timeout_action')) target.consentTimeoutAction = normalizeConsentTimeoutAction(source.consent_timeout_action);
  if (shouldApply('consent_skip_when_locked')) target.consentSkipWhenLocked = Boolean(source.consent_skip_when_locked);
  if (shouldApply('consent_skip_roles_json')) target.consentSkipRoles = parseConsentSkipRoles(source.consent_skip_roles_json);
  if (shouldApply('auto_lock_on_disconnect')) target.autoLockOnDisconnect = Boolean(source.auto_lock_on_disconnect);
  if (shouldApply('chat_archive_min_role')) target.chatArchiveMinRole = normalizeChatArchiveMinRole(source.chat_archive_min_role);
  if (shouldApply('patch_schedule')) target.patchSchedule = source.patch_schedule;
  if (shouldApply('patch_reboot_enforcement')) target.patchRebootEnforcement = source.patch_reboot_enforcement;
  if (shouldApply('self_healing_enabled')) target.selfHealingEnabled = Boolean(source.self_healing_enabled);
  if (shouldApply('max_snooze_hours')) target.maxSnoozeHours = Number(source.max_snooze_hours);
  if (shouldApply('force_reboot_after_snooze'))
    target.forceRebootAfterSnooze = Boolean(source.force_reboot_after_snooze);
  if (shouldApply('final_countdown_sec')) target.finalCountdownSec = Number(source.final_countdown_sec);
  if (shouldApply('laps_enabled')) target.lapsEnabled = Boolean(source.laps_enabled);
  if (shouldApply('laps_auto_create_account')) target.lapsAutoCreateAccount = Boolean(source.laps_auto_create_account);
  if (shouldApply('laps_account_name')) target.lapsAccountName = source.laps_account_name;
  if (shouldApply('laps_password_mode')) target.lapsPasswordMode = source.laps_password_mode;
  if (shouldApply('laps_password_length')) target.lapsPasswordLength = Number(source.laps_password_length);
  if (shouldApply('laps_complexity')) target.lapsComplexity = source.laps_complexity;
  if (shouldApply('laps_passphrase_words')) target.lapsPassphraseWords = Number(source.laps_passphrase_words);
  if (shouldApply('laps_passphrase_separator')) target.lapsPassphraseSeparator = source.laps_passphrase_separator;
  if (shouldApply('laps_static_password')) {
    if (source.laps_static_password) {
      target.lapsStaticPasswordRaw = source.laps_static_password;
      target.lapsStaticPassword = maskSecretValue(source.laps_static_password);
    } else if (explicitKeys?.has('laps_static_password')) {
      target.lapsStaticPasswordRaw = '';
      target.lapsStaticPassword = '';
    }
  }
  if (shouldApply('laps_rotation_days')) target.lapsRotationDays = Number(source.laps_rotation_days);
  if (shouldApply('laps_rotate_on_access')) target.lapsRotateOnAccess = Boolean(source.laps_rotate_on_access);
  if (shouldApply('laps_post_access_grace_hours'))
    target.lapsPostAccessGraceHours = Number(source.laps_post_access_grace_hours);
  if (shouldApply('laps_cleanup_old_account_on_rename'))
    target.lapsCleanupOldAccountOnRename = source.laps_cleanup_old_account_on_rename;
  if (shouldApply('laps_disable_builtin_sid500_admin'))
    target.lapsDisableBuiltinSid500Admin = Boolean(source.laps_disable_builtin_sid500_admin);
  if (shouldApply('laps_offboard_explicit_device_action'))
    target.lapsOffboardExplicitDeviceAction = source.laps_offboard_explicit_device_action;
  if (shouldApply('laps_offboard_client_archived_action'))
    target.lapsOffboardClientArchivedAction = source.laps_offboard_client_archived_action;
  if (shouldApply('laps_offboard_client_deleted_action'))
    target.lapsOffboardClientDeletedAction = source.laps_offboard_client_deleted_action;
  if (shouldApply('offboard_offline_auto_archive_days'))
    target.offboardOfflineAutoArchiveDays = Number(source.offboard_offline_auto_archive_days);
  if (shouldApply('require_mfa_for_secrets')) {
    target.requireMfaForSecrets = Boolean(source.require_mfa_for_secrets);
    target.require_mfa_for_secrets = Boolean(source.require_mfa_for_secrets);
  }
  if (shouldApply('telemetry_history_retention_days'))
    target.telemetryHistoryRetentionDays = Number(source.telemetry_history_retention_days);
  if (shouldApply('hardware_audit_enabled')) target.hardwareAuditEnabled = Boolean(source.hardware_audit_enabled);
  if (shouldApply('network_drift_detection_enabled'))
    target.networkDriftDetectionEnabled = Boolean(source.network_drift_detection_enabled);
  if (shouldApply('self_healing_max_hourly_runs'))
    target.selfHealingMaxHourlyRuns = Number(source.self_healing_max_hourly_runs);
  if (shouldApply('self_healing_alert_psa')) target.selfHealingAlertPsa = Boolean(source.self_healing_alert_psa);
  if (shouldApply('psa_flap_grace_minutes')) target.psaFlapGraceMinutes = Number(source.psa_flap_grace_minutes);
  if (shouldApply('auto_patch_cve_min_cvss')) target.autoPatchCveMinCvss = Number(source.auto_patch_cve_min_cvss);
  if (shouldApply('os_patch_approval_json')) target.osPatchApprovalJson = source.os_patch_approval_json;
  if (shouldApply('third_party_patch_approval_json'))
    target.thirdPartyPatchApprovalJson = source.third_party_patch_approval_json;
  if (shouldApply('required_software_json')) target.requiredSoftwareJson = source.required_software_json;
  if (shouldApply('defender_policy_json')) target.defenderPolicyJson = source.defender_policy_json;
  if (shouldApply('backup_policy_id')) target.backupPolicyId = source.backup_policy_id;

  const applyNonEmptyStringOverride = (col: string, setter: (v: string) => void) => {
    if (!shouldApply(col)) return;
    const val = String(source[col] ?? '').trim();
    if (val || (explicitKeys && explicitKeys.has(col))) {
      setter(val);
    }
  };
  applyNonEmptyStringOverride('tray_brand_name', (v) => {
    if (v) target.trayBrandName = v;
  });
  applyNonEmptyStringOverride('tray_icon_url', (v) => {
    target.trayIconUrl = v;
  });
  if (shouldApply('tray_theme_mode')) {
    const t = String(source.tray_theme_mode || '').trim();
    if (t === 'system' || t === 'dark' || t === 'light') {
      target.trayThemeMode = t;
    }
  }
  if (shouldApply('tray_enabled')) target.trayEnabled = Boolean(source.tray_enabled);
  applyNonEmptyStringOverride('tray_tooltip', (v) => {
    target.trayTooltip = v;
  });
  applyNonEmptyStringOverride('tray_support_url', (v) => {
    target.traySupportUrl = v;
  });
  applyNonEmptyStringOverride('tray_support_phone', (v) => {
    target.traySupportPhone = v;
  });
  applyNonEmptyStringOverride('tray_support_email', (v) => {
    target.traySupportEmail = v;
  });
  if (shouldApply('tray_menu_items_json')) {
    target.trayMenuItems = parsePolicyTrayMenuItems(source.tray_menu_items_json);
  }
  if (shouldApply('banner_config_json')) {
    target.bannerConfig = parsePolicyBannerConfig(source.banner_config_json);
  }
  if (shouldApply('blank_screen_theme_json')) {
    target.blankScreenTheme = parsePolicyBlankScreenTheme(source.blank_screen_theme_json);
  }
  if (shouldApply('companion_auto_deploy')) target.companionAutoDeploy = Boolean(source.companion_auto_deploy);

  if (source.alert_rules_json) {
    target.alertRules = mergeAlertRules(target.alertRules, source.alert_rules_json);
  }
}

function parseSqlTimestampMs(raw?: string | null): number {
  return parseUtcSqlTimestampMs(raw);
}

function escapeSqlLikePrefix(input: string): string {
  return input.replace(/[\\%_]/g, (m) => `\\${m}`);
}

export function isEntityInMaintenanceSuppression(
  deviceId?: string | null,
  tenantId?: string | null,
  maintenanceUntil?: string | null
): boolean {
  const nowIso = new Date().toISOString();
  if (maintenanceUntil && parseSqlTimestampMs(maintenanceUntil) > Date.now()) {
    return true;
  }
  const activeWin = db
    .prepare(`
      SELECT id FROM maintenance_windows
      WHERE is_active = 1
        AND suppress_alerts = 1
        AND datetime(start_time) <= datetime(?)
        AND datetime(end_time) >= datetime(?)
        AND (
          (device_id IS NOT NULL AND device_id = ?)
          OR (device_id IS NULL AND tenant_id IS NOT NULL AND tenant_id = ?)
          OR (device_id IS NULL AND tenant_id IS NULL)
        )
      LIMIT 1
    `)
    .get(nowIso, nowIso, deviceId || '', tenantId || '') as { id?: string } | undefined;

  return Boolean(activeWin);
}

// ============================================================================
// Multi-Channel Webhook Dispatcher (Slack / MS Teams / Discord / PagerDuty / Generic HMAC)
// ============================================================================
export async function dispatchAlertToNotificationChannels(alert: {
  incidentId?: string;
  tenantId?: string | null;
  entityName: string;
  clientName: string;
  conditionId: string;
  label: string;
  detail: string;
  severity: 'info' | 'warning' | 'critical';
  eventAction?: 'trigger' | 'resolve';
}): Promise<string[]> {
  const rows = db
    .prepare(
      'SELECT * FROM notification_channels WHERE enabled = 1 AND (tenant_id IS NULL OR tenant_id = ?)'
    )
    .all(alert.tenantId || '') as any[];

  const dispatchedNames: string[] = [];
  const sevRank = { info: 1, warning: 2, critical: 3 };

  for (const ch of rows) {
    const minSevKey = String(ch.min_severity || 'warning').trim().toLowerCase() as 'info' | 'warning' | 'critical';
    const minRank = sevRank[minSevKey] || 2;
    const alertSevKey = String(alert.severity || 'warning').trim().toLowerCase() as 'info' | 'warning' | 'critical';
    const alertRank = sevRank[alertSevKey] || 2;
    if (alertRank < minRank) continue;

    if (ch.events_json) {
      try {
        const parsedEvents = JSON.parse(ch.events_json);
        if (Array.isArray(parsedEvents) && parsedEvents.length > 0) {
          const eventName = alert.eventAction === 'resolve' ? 'alert.resolved' : 'alert.triggered';
          const allowed = parsedEvents.map((ev: unknown) => String(ev).trim().toLowerCase());
          const matchesEvent =
            allowed.includes('*') ||
            allowed.includes('all') ||
            allowed.includes(eventName) ||
            allowed.includes(String(alert.conditionId || '').toLowerCase()) ||
            allowed.includes(alertSevKey);
          if (!matchesEvent) continue;
        }
      } catch {}
    }

    const type = String(ch.channel_type || 'webhook').toLowerCase();
    const targetUrl = decryptVaultSecret(ch.webhook_url_encrypted) || '';
    const secret =
      decryptVaultSecret(ch.secret_encrypted) || decryptVaultSecret(ch.signing_secret_encrypted) || '';
    const routingKey = decryptVaultSecret(ch.routing_key_encrypted) || '';
    if (!targetUrl && !(type === 'pagerduty' && (routingKey || secret))) continue;

    const colorHex = alert.severity === 'critical' ? '#ef4444' : alert.severity === 'warning' ? '#f59e0b' : '#06b6d4';
    const colorInt = alert.severity === 'critical' ? 0xef4444 : alert.severity === 'warning' ? 0xf59e0b : 0x06b6d4;
    const titleText =
      alert.eventAction === 'resolve'
        ? `[RESOLVED] ${alert.label}: ${alert.entityName}`
        : `[${alert.severity.toUpperCase()}] ${alert.label}: ${alert.entityName}`;

    let bodyObj: any;
    const headers: Record<string, string> = { 'Content-Type': 'application/json' };

    if (type === 'slack') {
      bodyObj = {
        text: `${titleText} — ${alert.detail}`,
        blocks: [
          {
            type: 'header',
            text: { type: 'plain_text', text: titleText.slice(0, 140) }
          },
          {
            type: 'section',
            fields: [
              { type: 'mrkdwn', text: `*Endpoint:*\n${alert.entityName}` },
              { type: 'mrkdwn', text: `*Client:*\n${alert.clientName}` },
              { type: 'mrkdwn', text: `*Condition:*\n${alert.label}` },
              { type: 'mrkdwn', text: `*Severity:*\n${alert.severity.toUpperCase()}` }
            ]
          },
          {
            type: 'section',
            text: { type: 'mrkdwn', text: alert.detail }
          }
        ]
      };
    } else if (type === 'teams') {
      bodyObj = {
        '@type': 'MessageCard',
        '@context': 'http://schema.org/extensions',
        themeColor: colorHex.replace('#', ''),
        summary: titleText,
        sections: [
          {
            activityTitle: titleText,
            activitySubtitle: `Client: ${alert.clientName}`,
            facts: [
              { name: 'Endpoint', value: alert.entityName },
              { name: 'Severity', value: alert.severity.toUpperCase() },
              { name: 'Details', value: alert.detail }
            ],
            markdown: true
          }
        ]
      };
    } else if (type === 'discord') {
      bodyObj = {
        embeds: [
          {
            title: titleText,
            description: alert.detail,
            color: colorInt,
            fields: [
              { name: 'Client', value: alert.clientName, inline: true },
              { name: 'Severity', value: alert.severity.toUpperCase(), inline: true }
            ],
            timestamp: new Date().toISOString()
          }
        ]
      };
    } else if (type === 'pagerduty') {
      const dedupTenant = alert.tenantId ? String(alert.tenantId).trim() : 'global';
      bodyObj = {
        routing_key: routingKey || secret || targetUrl,
        event_action: alert.eventAction === 'resolve' ? 'resolve' : 'trigger',
        dedup_key: `vitrine-${dedupTenant}-${alert.conditionId}-${alert.entityName}`.slice(0, 255),
        payload: {
          summary: `${titleText} — ${alert.detail}`.slice(0, 1000),
          source: alert.entityName,
          severity: alert.severity === 'critical' ? 'critical' : alert.severity === 'warning' ? 'warning' : 'info',
          custom_details: {
            client: alert.clientName,
            conditionId: alert.conditionId,
            incidentId: alert.incidentId
          }
        }
      };
    } else {
      bodyObj = {
        event: alert.eventAction === 'resolve' ? 'alert.resolved' : 'alert.triggered',
        incidentId: alert.incidentId || null,
        timestamp: new Date().toISOString(),
        severity: alert.severity,
        conditionId: alert.conditionId,
        label: alert.label,
        entityName: alert.entityName,
        clientName: alert.clientName,
        detail: alert.detail
      };
    }

    const rawBody = JSON.stringify(bodyObj);
    if (secret && type !== 'pagerduty') {
      const sig = crypto.createHmac('sha256', secret).update(rawBody, 'utf8').digest('hex');
      headers['X-Vitrine-Signature-256'] = `sha256=${sig}`;
      // Replay-resistant signature: receivers should check the timestamp is recent (e.g. 5 minutes) and
      // ignore delivery ids they've already seen. The older header above stays for existing receivers.
      const ts = String(Math.floor(Date.now() / 1000));
      const deliveryId = crypto.randomUUID();
      const sigV2 = crypto.createHmac('sha256', secret).update(`${ts}.${deliveryId}.${rawBody}`, 'utf8').digest('hex');
      headers['X-Vitrine-Timestamp'] = ts;
      headers['X-Vitrine-Delivery'] = deliveryId;
      headers['X-Vitrine-Signature'] = `t=${ts},id=${deliveryId},v2=${sigV2}`;
    }

    try {
      const targetEndpoint =
        type === 'pagerduty' && !targetUrl.startsWith('http')
          ? 'https://events.pagerduty.com/v2/enqueue'
          : targetUrl;
      const res = await safeOutboundFetch(targetEndpoint, {
        method: 'POST',
        headers,
        body: rawBody,
        timeoutMs: 6000,
        safety: { allowLoopback: false, allowPrivateLan: false }
      });
      const nowIso = new Date().toISOString();
      if (res.status >= 200 && res.status < 300) {
        dispatchedNames.push(`${ch.name} (${type})`);
        try {
          db.prepare('UPDATE notification_channels SET last_triggered_at = ?, last_status = ? WHERE id = ?').run(
            nowIso,
            'OK',
            ch.id
          );
        } catch {}
      } else {
        try {
          db.prepare('UPDATE notification_channels SET last_triggered_at = ?, last_status = ? WHERE id = ?').run(
            nowIso,
            `HTTP ${res.status}`,
            ch.id
          );
        } catch {}
      }
    } catch (err: any) {
      try {
        db.prepare('UPDATE notification_channels SET last_triggered_at = ?, last_status = ? WHERE id = ?').run(
          new Date().toISOString(),
          String(err?.message || 'Webhook delivery failed').slice(0, 180),
          ch.id
        );
      } catch {}
    }
  }

  return dispatchedNames;
}

// ============================================================================
// Multi-PSA Connector Ticket Dispatcher (ITFlow, HaloPSA, ConnectWise, Autotask, Syncro, Zammad)
// ============================================================================
export async function syncTicketWithExternalPsas(ticket: {
  localTicketId?: string;
  ticketNumber: string;
  title: string;
  clientName: string;
  priority: string;
  details?: string;
  deviceId?: string | null;
  tenantId?: string | null;
  source?: 'condition' | 'manual' | 'watchdog';
}): Promise<void> {
  const detailsText =
    ticket.details ||
    `Created automatically by Vitrine RMM Condition Engine (${ticket.ticketNumber}) for client ${ticket.clientName}.`;

  // 1. Unified ITFlow Service Connector (never invoke legacy ITFlow endpoint when itflowCfg.enabled === false)
  const itflowCfg = getItflowRuntimeConfig();
  const shouldSyncConditionTicketToItflow =
    itflowCfg.enabled && (ticket.source !== 'condition' || itflowCfg.options.syncTicketsOnConditions);
  let handledByUnifiedItflow = false;
  if (shouldSyncConditionTicketToItflow) {
    // All ITFlow tickets go through the unified client (correct /api/v1 base,
    // X-API-KEY header, client_id and asset link). The old fallback posted to
    // `${itflow_url}/tickets/create.php` with no client and skipped hosts
    // containing 'itflow.internal'.
    try {
      const existingTkt = ticket.localTicketId
        ? (db
            .prepare('SELECT external_provider, external_ticket_id FROM psa_tickets WHERE id = ?')
            .get(ticket.localTicketId) as { external_provider?: string; external_ticket_id?: string } | undefined)
        : undefined;
      if (existingTkt?.external_provider === 'itflow' && existingTkt?.external_ticket_id) {
        handledByUnifiedItflow = true;
      } else {
        const res = await createItflowTicket({
          localTicketId: ticket.localTicketId || null,
          tenantId: ticket.tenantId,
          deviceId: ticket.deviceId,
          clientName: ticket.clientName,
          subject: ticket.title,
          details: detailsText,
          priority: ticket.priority,
          source: ticket.source
        });
        if (res.ok) handledByUnifiedItflow = true;
      }
    } catch {}
  }

  // 2. Multi-PSA Integrations Table (`psa_integrations`)
  let integrations: any[] = [];
  try {
    integrations = db.prepare('SELECT * FROM psa_integrations WHERE enabled = 1').all() as any[];
  } catch {
    return;
  }
  for (const psa of integrations) {
    const baseUrl = String(psa.base_url || '').trim().replace(/\/$/, '');
    const apiKey =
      decryptVaultSecret(psa.api_key_encrypted) || decryptVaultSecret(psa.api_secret_encrypted) || '';
    const clientSecret = decryptVaultSecret(psa.client_secret_encrypted) || '';
    if (!baseUrl || (!apiKey && !clientSecret)) continue;

    const provider = String(psa.provider || '').toLowerCase();
    if (provider === 'itflow' && handledByUnifiedItflow) {
      continue;
    }
    try {
      let endpoint = `${baseUrl}/api/tickets`;
      const headers: Record<string, string> = { 'Content-Type': 'application/json' };
      let payload: any = { subject: ticket.title, body: detailsText, priority: ticket.priority };

      if (provider === 'halopsa') {
        endpoint = `${baseUrl}/api/Tickets`;
        headers.Authorization = `Bearer ${apiKey}`;
        payload = [{ summary: ticket.title, details: detailsText, priority_id: ticket.priority === 'Critical' ? 1 : 2 }];
      } else if (provider === 'connectwise') {
        endpoint = `${baseUrl}/v4_6_release/apis/3.0/service/tickets`;
        headers.Authorization = `Basic ${Buffer.from(`${psa.client_id || ''}:${apiKey}`).toString('base64')}`;
        if (clientSecret) headers.clientId = clientSecret;
        payload = { summary: ticket.title.slice(0, 100), initialDescription: detailsText };
      } else if (provider === 'autotask') {
        endpoint = `${baseUrl}/ATServicesRest/V1.0/Tickets`;
        headers.ApiIntegrationCode = psa.client_id || '';
        headers.UserName = psa.default_board || '';
        headers.Secret = apiKey;
        payload = { title: ticket.title, description: detailsText, status: 1, priority: 1 };
      } else if (provider === 'syncro') {
        endpoint = `${baseUrl}/api/v1/tickets`;
        headers.Authorization = `Bearer ${apiKey}`;
        payload = { subject: ticket.title, problem_type: 'RMM Alert', status: 'New', comment_body: detailsText };
      } else if (provider === 'zammad') {
        endpoint = `${baseUrl}/api/v1/tickets`;
        headers.Authorization = `Token token=${apiKey}`;
        payload = {
          title: ticket.title,
          group: psa.default_board || 'Users',
          article: { subject: ticket.title, body: detailsText, type: 'note', internal: false }
        };
      } else if (provider === 'itflow') {
        const itflowBase = normalizeItflowApiBase(baseUrl);
        endpoint = `${itflowBase}/tickets/create.php`;
        headers['X-API-Key'] = apiKey;
        const resolvedCid = psa.client_id
          ? Number(psa.client_id)
          : resolveItflowClientIdForTicket({
              tenantId: ticket.tenantId,
              deviceId: ticket.deviceId,
              clientName: ticket.clientName
            });
        payload = {
          api_key: apiKey,
          ticket_subject: ticket.title,
          ticket_priority: ticket.priority,
          ticket_details: detailsText,
          ...(resolvedCid && Number.isFinite(resolvedCid) ? { client_id: resolvedCid } : {})
        };
      } else {
        headers.Authorization = `Bearer ${apiKey}`;
      }

      const res = await safeOutboundFetch(endpoint, {
        method: 'POST',
        headers,
        body: JSON.stringify(payload),
        timeoutMs: 6000,
        safety: { allowLoopback: isLoopbackIntegrationAllowed(), allowPrivateLan: true }
      });
      const rawText = typeof res.text === 'function' ? res.text() : String(res.text || '');
      let parsedResp: any = null;
      try {
        parsedResp = rawText ? JSON.parse(rawText) : null;
      } catch {
        parsedResp = null;
      }
      const syncIso = new Date().toISOString();
      if (res.status >= 200 && res.status < 300) {
        const extTicketId =
          parsedResp?.ticket?.id ??
          parsedResp?.data?.ticket_id ??
          parsedResp?.ticket_id ??
          parsedResp?.itemId ??
          parsedResp?.id ??
          null;
        if (ticket.localTicketId && extTicketId != null) {
          try {
            db.prepare(`
              UPDATE psa_tickets
              SET external_provider = COALESCE(external_provider, ?),
                  external_ticket_id = COALESCE(external_ticket_id, ?)
              WHERE id = ?
            `).run(provider, String(extTicketId), ticket.localTicketId);
            db.prepare(`
              UPDATE alert_incidents
              SET external_psa_provider = COALESCE(external_psa_provider, ?),
                  external_psa_ticket_id = COALESCE(external_psa_ticket_id, ?)
              WHERE psa_ticket_id = ?
            `).run(provider, String(extTicketId), ticket.localTicketId);
          } catch {}
        }
        try {
          db.prepare(
            "UPDATE psa_integrations SET last_synced_at = ?, last_status = 'OK', last_error = NULL WHERE id = ?"
          ).run(syncIso, psa.id);
        } catch {
          try {
            db.prepare("UPDATE psa_integrations SET last_synced_at = ?, last_status = 'OK' WHERE id = ?").run(
              syncIso,
              psa.id
            );
          } catch {}
        }
      } else {
        const errMsg = `HTTP ${res.status}`;
        try {
          db.prepare('UPDATE psa_integrations SET last_status = ?, last_error = ? WHERE id = ?').run(
            errMsg,
            errMsg,
            psa.id
          );
        } catch {
          try {
            db.prepare('UPDATE psa_integrations SET last_status = ? WHERE id = ?').run(errMsg, psa.id);
          } catch {}
        }
      }
    } catch (err: any) {
      const errMsg = String(err?.message || 'PSA sync error').slice(0, 180);
      try {
        db.prepare('UPDATE psa_integrations SET last_status = ?, last_error = ? WHERE id = ?').run(
          errMsg,
          errMsg,
          psa.id
        );
      } catch {
        try {
          db.prepare('UPDATE psa_integrations SET last_status = ? WHERE id = ?').run(errMsg, psa.id);
        } catch {}
      }
    }
  }
}

export async function resolveTicketAcrossExternalPsas(
  localTicketId: string,
  resolutionNote: string,
  noteType: 'Internal' | 'Public' = 'Internal',
  options?: { skipItflow?: boolean }
): Promise<void> {
  const tkt = db
    .prepare('SELECT id, ticket_number, title, external_provider, external_ticket_id FROM psa_tickets WHERE id = ?')
    .get(localTicketId) as any;
  if (!tkt) return;

  if (!options?.skipItflow && tkt.external_provider === 'itflow' && tkt.external_ticket_id) {
    await addItflowTicketNote({
      localTicketId: tkt.id,
      author: 'Vitrine Condition Engine',
      body: resolutionNote,
      noteType,
      status: 'Resolved',
      source: 'condition'
    }).catch(() => {});
    await updateItflowTicket(tkt.id, { status: 'Resolved' }).catch(() => {});
  }

  let integrations: any[] = [];
  try {
    integrations = db.prepare('SELECT * FROM psa_integrations WHERE enabled = 1 AND COALESCE(auto_close_on_resolve, 1) = 1').all() as any[];
  } catch {
    return;
  }
  const extId = String(tkt.external_ticket_id || '').trim();
  if (!extId) return;

  for (const psa of integrations) {
    const provider = String(psa.provider || '').toLowerCase();
    if (provider === 'itflow' && tkt.external_provider === 'itflow') continue;
    if (tkt.external_provider && tkt.external_provider !== provider) continue;

    const baseUrl = String(psa.base_url || '').trim().replace(/\/$/, '');
    const apiKey =
      decryptVaultSecret(psa.api_key_encrypted) || decryptVaultSecret(psa.api_secret_encrypted) || '';
    const clientSecret = decryptVaultSecret(psa.client_secret_encrypted) || '';
    if (!baseUrl || (!apiKey && !clientSecret)) continue;

    try {
      const headers: Record<string, string> = { 'Content-Type': 'application/json' };
      let endpoint = `${baseUrl}/api/tickets/${encodeURIComponent(extId)}/resolve`;
      let method: 'POST' | 'PATCH' | 'PUT' = 'POST';
      let payload: any = { status: 'Resolved', resolution_note: resolutionNote };

      if (provider === 'halopsa') {
        endpoint = `${baseUrl}/api/Tickets`;
        headers.Authorization = `Bearer ${apiKey}`;
        payload = [{ id: Number(extId) || extId, status_id: 9, close_note: resolutionNote }];
      } else if (provider === 'connectwise') {
        endpoint = `${baseUrl}/v4_6_release/apis/3.0/service/tickets/${encodeURIComponent(extId)}`;
        headers.Authorization = `Basic ${Buffer.from(`${psa.client_id || ''}:${apiKey}`).toString('base64')}`;
        if (clientSecret) headers.clientId = clientSecret;
        method = 'PATCH';
        payload = [{ op: 'replace', path: 'status/name', value: 'Closed' }];
      } else if (provider === 'autotask') {
        endpoint = `${baseUrl}/ATServicesRest/V1.0/Tickets`;
        headers.ApiIntegrationCode = psa.client_id || '';
        headers.UserName = psa.default_board || '';
        headers.Secret = apiKey;
        method = 'PATCH';
        payload = { id: Number(extId) || extId, status: 5, resolution: resolutionNote };
      } else if (provider === 'syncro') {
        endpoint = `${baseUrl}/api/v1/tickets/${encodeURIComponent(extId)}`;
        headers.Authorization = `Bearer ${apiKey}`;
        method = 'PUT';
        payload = { status: 'Resolved', comment: resolutionNote };
      } else if (provider === 'zammad') {
        endpoint = `${baseUrl}/api/v1/tickets/${encodeURIComponent(extId)}`;
        headers.Authorization = `Token token=${apiKey}`;
        method = 'PUT';
        payload = { state: 'closed', article: { body: resolutionNote, type: 'note', internal: true } };
      } else {
        headers.Authorization = `Bearer ${apiKey}`;
      }

      await safeOutboundFetch(endpoint, {
        method,
        headers,
        body: JSON.stringify(payload),
        timeoutMs: 6000,
        safety: { allowLoopback: isLoopbackIntegrationAllowed(), allowPrivateLan: true }
      });
    } catch {}
  }
}

export async function evaluateFleetAlertConditions(allowedTenants?: string[] | null): Promise<{
  success: boolean;
  evaluatedDevices: number;
  evaluatedAppliances: number;
  suppressedByMaintenance: number;
  autoResolvedTickets: number;
  triggeredConditions: Array<{
    entityName: string;
    conditionId: string;
    label: string;
    detail: string;
    severity: string;
    channelsDispatched: string[];
  }>;
  webUiNotificationsCreated: number;
  emailsDispatched: number;
  psaTicketsCreated: number;
}> {
  const allowedTenantSet = Array.isArray(allowedTenants) ? new Set(allowedTenants) : null;
  let hasLastNotifiedAtCol = false;
  try {
    const incCols = db.prepare('PRAGMA table_info(alert_incidents)').all() as Array<{ name: string }>;
    hasLastNotifiedAtCol = incCols.some((c) => c.name === 'last_notified_at');
  } catch {}

  const allActiveDevices = db
    .prepare(
      "SELECT d.id, d.hostname, d.os_type, d.tenant_id, d.site_id, d.device_role, d.status, d.last_seen, d.maintenance_until, d.disk_total_gb, d.disk_free_gb, d.smart_status, d.cpu_usage, d.ram_total_gb, d.ram_used_gb, d.edr_status, d.edr_name, d.bitlocker_status, d.pending_reboot, d.reboot_required, d.pending_reboot_since, d.enrolled_at, d.created_at, d.warranty_expiration, d.event_log_alerts_json, t.name as tenant_name FROM devices d LEFT JOIN tenants t ON d.tenant_id = t.id WHERE COALESCE(d.lifecycle_state, 'active') = 'active'"
    )
    .all() as any[];
  const allAppliances = db
    .prepare('SELECT a.*, t.name as tenant_name FROM network_appliances a LEFT JOIN tenants t ON a.tenant_id = t.id')
    .all() as any[];

  const activeDevices = allowedTenantSet
    ? allActiveDevices.filter((d) => d.tenant_id && allowedTenantSet.has(d.tenant_id))
    : allActiveDevices;
  const appliances = allowedTenantSet
    ? allAppliances.filter((a) => a.tenant_id && allowedTenantSet.has(a.tenant_id))
    : allAppliances;

  // Preload alert sweep state once to avoid N+1 queries inside device loops
  const sweepNowIso = new Date().toISOString();
  let globalMaintenanceSuppressed = false;
  const suppressedDeviceIds = new Set<string>();
  const suppressedTenantIds = new Set<string>();
  try {
    const activeWins = db
      .prepare(
        `SELECT device_id, tenant_id FROM maintenance_windows
         WHERE is_active = 1 AND suppress_alerts = 1
           AND datetime(start_time) <= datetime(?) AND datetime(end_time) >= datetime(?)`
      )
      .all(sweepNowIso, sweepNowIso) as Array<{ device_id?: string | null; tenant_id?: string | null }>;
    for (const w of activeWins) {
      if (w.device_id) suppressedDeviceIds.add(w.device_id);
      else if (w.tenant_id) suppressedTenantIds.add(w.tenant_id);
      else globalMaintenanceSuppressed = true;
    }
  } catch {}

  const openIncidentKeys = new Set<string>();
  try {
    const incRows = db
      .prepare("SELECT condition_id, device_id, appliance_id FROM alert_incidents WHERE status != 'resolved'")
      .all() as Array<{ condition_id: string; device_id?: string | null; appliance_id?: string | null }>;
    for (const ir of incRows) {
      if (ir.device_id) openIncidentKeys.add(`d:${ir.device_id}:${ir.condition_id}`);
      if (ir.appliance_id) openIncidentKeys.add(`a:${ir.appliance_id}:${ir.condition_id}`);
    }
  } catch {}

  const devicesWithOpenTickets = new Set<string>();
  const clientsWithOpenTickets = new Set<string>();
  try {
    const openTktRows = db
      .prepare("SELECT device_id, client_name FROM psa_tickets WHERE status != 'Resolved' AND status != 'Closed' AND title LIKE '[%'")
      .all() as Array<{ device_id?: string | null; client_name?: string | null }>;
    for (const tr of openTktRows) {
      if (tr.device_id) devicesWithOpenTickets.add(tr.device_id);
      if (tr.client_name) clientsWithOpenTickets.add(tr.client_name);
    }
  } catch {}

  const topPatchByDevice = new Map<string, { kb_id?: string; cve_id?: string; cvss_score: number }>();
  try {
    const patchRows = db
      .prepare(
        "SELECT device_id, kb_id, cve_id, cvss_score FROM patches WHERE status != 'Installed' AND COALESCE(is_blacklisted, 0) = 0 AND COALESCE(cvss_score, 0) > 0 ORDER BY cvss_score DESC"
      )
      .all() as Array<{ device_id: string; kb_id?: string; cve_id?: string; cvss_score: number }>;
    for (const pr of patchRows) {
      if (!topPatchByDevice.has(pr.device_id)) topPatchByDevice.set(pr.device_id, pr);
    }
  } catch {}

  const topSoftByDevice = new Map<string, { name: string; highest_cvss: number }>();
  try {
    const softRows = db
      .prepare("SELECT device_id, name, highest_cvss FROM software_inventory WHERE cve_check_status = 'checked' AND cve_count > 0 AND highest_cvss > 0 ORDER BY highest_cvss DESC")
      .all() as Array<{ device_id: string; name: string; highest_cvss: number }>;
    for (const sr of softRows) {
      if (!topSoftByDevice.has(sr.device_id)) topSoftByDevice.set(sr.device_id, sr);
    }
  } catch {}

  const unackHwByDevice = new Map<string, { change_type?: string; description?: string }>();
  try {
    const hwRows = db
      .prepare('SELECT device_id, change_type, description FROM hardware_history WHERE COALESCE(acknowledged, 0) = 0 ORDER BY timestamp DESC')
      .all() as Array<{ device_id: string; change_type?: string; description?: string }>;
    for (const hr of hwRows) {
      if (!unackHwByDevice.has(hr.device_id)) unackHwByDevice.set(hr.device_id, hr);
    }
  } catch {}

  const driftNetByDevice = new Map<string, { ssid?: string; subnet?: string; gateway_ip?: string }>();
  try {
    const netRows = db
      .prepare('SELECT device_id, ssid, subnet, gateway_ip FROM network_history WHERE is_flagged_drift = 1 AND disconnected_at IS NULL ORDER BY connected_at DESC')
      .all() as Array<{ device_id: string; ssid?: string; subnet?: string; gateway_ip?: string }>;
    for (const nr of netRows) {
      if (!driftNetByDevice.has(nr.device_id)) driftNetByDevice.set(nr.device_id, nr);
    }
  } catch {}

  const warrantyByDevice = new Map<string, { warranty_expiration?: string; manufacturer?: string }>();
  try {
    const warRows = db.prepare('SELECT device_id, warranty_expiration, manufacturer FROM oem_warranties').all() as Array<{
      device_id: string;
      warranty_expiration?: string;
      manufacturer?: string;
    }>;
    for (const wr of warRows) {
      warrantyByDevice.set(wr.device_id, wr);
    }
  } catch {}

  const recentLapsByDevice = new Map<string, { username?: string }>();
  let recentGlobalBreakGlass: { username?: string } | null = null;
  try {
    const cutoffMs = Date.now() - 15 * 60 * 1000;
    const recentCutoffSql = formatUtcSqlTimestamp(new Date(cutoffMs));
    const lapsRows = db
      .prepare(
        "SELECT device_id, username, action, timestamp FROM audit_logs WHERE action IN ('LAPS Ephemeral Access', 'Emergency Break-Glass Vault Export') AND timestamp >= ? ORDER BY timestamp DESC"
      )
      .all(recentCutoffSql) as Array<{ device_id?: string | null; username?: string; action?: string; timestamp?: string }>;
    for (const lr of lapsRows) {
      const tsMs = parseUtcSqlTimestampMs(lr.timestamp);
      if (!Number.isNaN(tsMs) && tsMs < cutoffMs) continue;
      if (lr.device_id) {
        if (!recentLapsByDevice.has(lr.device_id)) recentLapsByDevice.set(lr.device_id, lr);
      } else if (lr.action === 'Emergency Break-Glass Vault Export' && !recentGlobalBreakGlass) {
        recentGlobalBreakGlass = lr;
      }
    }
  } catch {}

  // Preload policies, settings, tenants, sites, and custom field definitions/values once to eliminate N+1 queries inside loops
  const allPolicies = db.prepare('SELECT * FROM policies').all() as any[];
  const globalPol = allPolicies.find((p) => p.tier === 'global') || null;
  const qsPol = allPolicies.find((p) => p.tier === 'quicksupport' || p.id === 'pol-quicksupport') || null;
  const clientPolByTarget = new Map<string, any>();
  const sitePolByTarget = new Map<string, any>();
  const devicePolByTarget = new Map<string, any>();
  const rolePolicies: any[] = [];
  for (const p of allPolicies) {
    if (p.tier === 'client' && p.target_id) clientPolByTarget.set(p.target_id, p);
    else if (p.tier === 'site' && p.target_id) sitePolByTarget.set(p.target_id, p);
    else if (p.tier === 'device' && p.target_id) devicePolByTarget.set(p.target_id, p);
    else if (p.tier === 'role') rolePolicies.push(p);
  }

  const settingsPreload = (db
    .prepare('SELECT brand_name, brand_logo_url, tray_theme_mode, high_priority_email_recipients FROM settings WHERE id = 1')
    .get() || {}) as {
    brand_name?: string;
    brand_logo_url?: string;
    tray_theme_mode?: string;
    high_priority_email_recipients?: string;
  };

  const tenantsById = new Map<string, { id: string; name?: string; slug?: string }>();
  try {
    for (const t of db.prepare('SELECT id, name, slug FROM tenants').all() as any[]) {
      tenantsById.set(t.id, t);
    }
  } catch {}

  const sitesById = new Map<string, { id: string; name?: string }>();
  try {
    for (const s of db.prepare('SELECT id, name FROM sites').all() as any[]) {
      sitesById.set(s.id, s);
    }
  } catch {}

  const cfDefByLowerKey = new Map<string, { id: string; label?: string }>();
  try {
    const cfDefs = db
      .prepare("SELECT id, key, label FROM custom_field_definitions WHERE COALESCE(field_type, 'text') != 'secret'")
      .all() as Array<{ id: string; key: string; label?: string }>;
    for (const def of cfDefs) {
      if (def.key) cfDefByLowerKey.set(def.key.toLowerCase(), { id: def.id, label: def.label });
    }
  } catch {}

  const cfValuesByEntityField = new Map<string, string>();
  try {
    const cfVals = db
      .prepare('SELECT field_id, entity_id, value FROM custom_field_values')
      .all() as Array<{ field_id: string; entity_id: string; value?: string | null }>;
    for (const v of cfVals) {
      cfValuesByEntityField.set(`${v.entity_id}:${v.field_id}`, String(v.value ?? ''));
    }
  } catch {}

  const resolveEffectivePolicyFromMaps = (d: any): EffectiveDevicePolicy => {
    const { effective, globalRow } = buildBaseEffectivePolicy('Effective Policy for ' + d.hostname, d.id, {
      globalRow: globalPol,
      settingsRow: settingsPreload
    });
    applyServerRoleOfflineDefault(effective, globalRow?.alert_rules_json, d.device_role);
    if (String(d.device_role || '').toLowerCase() === 'quicksupport' && qsPol) {
      applyOverrides(effective, qsPol, globalRow);
      effective.inheritanceChain.push({ tier: 'quicksupport', name: qsPol.name });
    }
    if (d.tenant_id) {
      const clientPolicy = clientPolByTarget.get(d.tenant_id);
      if (clientPolicy) {
        applyOverrides(effective, clientPolicy, globalRow);
        effective.inheritanceChain.push({ tier: 'client', name: clientPolicy.name });
      }
    }
    if (d.site_id) {
      const sitePolicy = sitePolByTarget.get(d.site_id);
      if (sitePolicy) {
        applyOverrides(effective, sitePolicy, globalRow);
        effective.inheritanceChain.push({ tier: 'site', name: sitePolicy.name });
      }
    }
    if (d.device_role) {
      const rolePolicy = matchRolePolicyFromList(rolePolicies, String(d.device_role));
      if (rolePolicy) {
        applyOverrides(effective, rolePolicy, globalRow);
        effective.inheritanceChain.push({ tier: 'role', name: rolePolicy.name });
      }
    }
    if (d.id) {
      const devicePolicy = devicePolByTarget.get(d.id);
      if (devicePolicy) {
        applyOverrides(effective, devicePolicy, globalRow);
        effective.inheritanceChain.push({ tier: 'device', name: devicePolicy.name });
      }
    }
    resolveLapsTemplateAccount(effective, d.tenant_id, d.site_id, d.device_role, { tenantsById, sitesById });
    return effective;
  };

  const triggeredConditions: Array<{
    entityName: string;
    conditionId: string;
    label: string;
    detail: string;
    severity: string;
    channelsDispatched: string[];
  }> = [];

  let webUiNotificationsCreated = 0;
  let emailsDispatched = 0;
  let psaTicketsCreated = 0;
  let suppressedByMaintenance = 0;
  let autoResolvedTickets = 0;

  const deviceOsTypeCache = new Map<string, string | null>();
  const deviceOsTypeOf = (deviceId: string): string | null => {
    if (deviceOsTypeCache.has(deviceId)) return deviceOsTypeCache.get(deviceId) ?? null;
    let os: string | null = null;
    try {
      os = ((db.prepare('SELECT os_type FROM devices WHERE id = ?').get(deviceId) as { os_type?: string } | undefined)?.os_type) ?? null;
    } catch {}
    deviceOsTypeCache.set(deviceId, os);
    return os;
  };

  const autoResolveConditionState = async (
    entityId: string,
    entityName: string,
    clientName: string,
    rule: ConditionAlertRule,
    isAppliance = false,
    tenantId?: string | null
  ) => {
    const legacyTicketPrefix = `[${rule.label}] ${entityName}:`;
    rule = { ...rule, label: conditionDisplayLabel(rule, isAppliance ? null : deviceOsTypeOf(entityId)) };
    const incKey = `${isAppliance ? 'a' : 'd'}:${entityId}:${rule.conditionId}`;
    const hasOpenInc = openIncidentKeys.has(incKey);
    const mayHaveOpenTicket =
      rule.autoResolveTicket &&
      (isAppliance ? clientsWithOpenTickets.has(clientName || 'Global MSP') : devicesWithOpenTickets.has(entityId));
    if (!hasOpenInc && !mayHaveOpenTicket) {
      return;
    }

    // 1. Resolve open alert_incidents row if present
    const openInc = hasOpenInc
      ? (db
          .prepare(
            "SELECT id, psa_ticket_id FROM alert_incidents WHERE condition_id = ? AND ((? = 0 AND device_id = ?) OR (? = 1 AND appliance_id = ?)) AND status != 'resolved' LIMIT 1"
          )
          .get(rule.conditionId, isAppliance ? 1 : 0, entityId, isAppliance ? 1 : 0, entityId) as
          | { id?: string; psa_ticket_id?: string | null }
          | undefined)
      : undefined;

    if (openInc?.id) {
      db.prepare("UPDATE alert_incidents SET status = 'resolved', resolved_at = ? WHERE id = ?").run(
        new Date().toISOString(),
        openInc.id
      );
      await dispatchAlertToNotificationChannels({
        incidentId: openInc.id,
        tenantId,
        entityName,
        clientName,
        conditionId: rule.conditionId,
        label: rule.label,
        detail: 'Condition cleared automatically on endpoint telemetry recovery.',
        severity: rule.severity,
        eventAction: 'resolve'
      });
    }

    // 2. Scoped PSA ticket auto-resolution: resolve linked `alert_incidents.psa_ticket_id` first, then title-prefix fallback
    if (!rule.autoResolveTicket) return;
    const resolvedTicketIds = new Set<string>();
    if (openInc?.psa_ticket_id) {
      const directTicketRes = db
        .prepare(
          "UPDATE psa_tickets SET status = 'Resolved', updated_at = CURRENT_TIMESTAMP WHERE id = ? AND status NOT IN ('Resolved', 'Closed')"
        )
        .run(openInc.psa_ticket_id);
      if (directTicketRes.changes > 0) {
        autoResolvedTickets += directTicketRes.changes;
        resolvedTicketIds.add(openInc.psa_ticket_id);
      }
    }

    const escapedPrefix = escapeSqlLikePrefix(`[${rule.label}] ${entityName}:`);
    // Tickets opened before titles were made readable used the raw template label.
    const escapedLegacyPrefix = escapeSqlLikePrefix(legacyTicketPrefix);
    const openTicketsToResolve = (isAppliance
      ? db
          .prepare(
            "SELECT id, external_provider, external_ticket_id FROM psa_tickets WHERE status != 'Resolved' AND status != 'Closed' AND client_name = ? AND (title LIKE ? ESCAPE '\\' OR title LIKE ? ESCAPE '\\')"
          )
          .all(clientName || 'Global MSP', `${escapedPrefix}%`, `${escapedLegacyPrefix}%`)
      : db
          .prepare(
            "SELECT id, external_provider, external_ticket_id FROM psa_tickets WHERE status != 'Resolved' AND status != 'Closed' AND device_id = ? AND (title LIKE ? ESCAPE '\\' OR title LIKE ? ESCAPE '\\')"
          )
          .all(entityId, `${escapedPrefix}%`, `${escapedLegacyPrefix}%`)) as Array<{
      id: string;
      external_provider?: string | null;
      external_ticket_id?: string | null;
    }>;

    const res = isAppliance
      ? db
          .prepare(
            "UPDATE psa_tickets SET status = 'Resolved', updated_at = CURRENT_TIMESTAMP WHERE status != 'Resolved' AND status != 'Closed' AND client_name = ? AND (title LIKE ? ESCAPE '\\' OR title LIKE ? ESCAPE '\\')"
          )
          .run(clientName || 'Global MSP', `${escapedPrefix}%`, `${escapedLegacyPrefix}%`)
      : db
          .prepare(
            "UPDATE psa_tickets SET status = 'Resolved', updated_at = CURRENT_TIMESTAMP WHERE status != 'Resolved' AND status != 'Closed' AND device_id = ? AND (title LIKE ? ESCAPE '\\' OR title LIKE ? ESCAPE '\\')"
          )
          .run(entityId, `${escapedPrefix}%`, `${escapedLegacyPrefix}%`);
    if (res.changes > 0) {
      autoResolvedTickets += res.changes;
      for (const tkt of openTicketsToResolve) {
        resolvedTicketIds.add(tkt.id);
      }
    }

    for (const tktId of resolvedTicketIds) {
      await resolveTicketAcrossExternalPsas(
        tktId,
        `Condition cleared automatically on endpoint telemetry recovery (${rule.label} on ${entityName}).`,
        rule.psaNoteType === 'Public' ? 'Public' : 'Internal'
      ).catch(() => {});
    }
  };

  const dispatchConditionAlert = async (
    entityId: string,
    entityName: string,
    clientName: string,
    rule: ConditionAlertRule,
    detail: string,
    flapGraceMinutes = 15,
    tenantId?: string | null,
    isAppliance = false
  ) => {
    if (!rule.enabled) return;
    const legacyTicketPrefix = `[${rule.label}] ${entityName}:`;
    rule = { ...rule, label: conditionDisplayLabel(rule, isAppliance ? null : deviceOsTypeOf(entityId)) };

    const resolvedTenantId =
      tenantId !== undefined
        ? tenantId
        : isAppliance
        ? ((db.prepare('SELECT tenant_id FROM network_appliances WHERE id = ?').get(entityId) as any)?.tenant_id ?? null)
        : ((db.prepare('SELECT tenant_id FROM devices WHERE id = ?').get(entityId) as any)?.tenant_id ?? null);

    const nowIso = new Date().toISOString();
    const parseIncSnapshot = (rawJson?: string | null): Record<string, any> => {
      try {
        const parsed = rawJson ? JSON.parse(rawJson) : null;
        return parsed && typeof parsed === 'object' ? parsed : {};
      } catch {
        return {};
      }
    };

    // Upsert stateful alert_incidents record (respecting snoozed & acknowledged states!)
    const existingInc = db
      .prepare(
        "SELECT * FROM alert_incidents WHERE condition_id = ? AND ((? = 0 AND device_id = ?) OR (? = 1 AND appliance_id = ?)) AND status != 'resolved' LIMIT 1"
      )
      .get(rule.conditionId, isAppliance ? 1 : 0, entityId, isAppliance ? 1 : 0, entityId) as any;

    let incidentId = existingInc?.id as string | undefined;
    let suppressedBySnoozeOrAck = false;

    const graceMs = Math.max(1, flapGraceMinutes) * 60 * 1000;
    let prevNotifiedIso: string | null = null;
    if (existingInc) {
      const snap = parseIncSnapshot(existingInc.metric_snapshot_json);
      prevNotifiedIso = existingInc.last_notified_at || snap.last_notified_at || existingInc.first_seen_at || null;
    } else {
      // Check recent resolved incidents for true flap suppression when alerts resolve & rapidly re-open
      const recentResolved = db
        .prepare(
          "SELECT * FROM alert_incidents WHERE condition_id = ? AND ((? = 0 AND device_id = ?) OR (? = 1 AND appliance_id = ?)) AND status = 'resolved' ORDER BY COALESCE(resolved_at, last_seen_at) DESC LIMIT 1"
        )
        .get(rule.conditionId, isAppliance ? 1 : 0, entityId, isAppliance ? 1 : 0, entityId) as any;
      if (recentResolved) {
        const snap = parseIncSnapshot(recentResolved.metric_snapshot_json);
        prevNotifiedIso =
          recentResolved.last_notified_at ||
          snap.last_notified_at ||
          recentResolved.resolved_at ||
          recentResolved.last_seen_at ||
          null;
      }
    }

    const prevNotifiedMs = prevNotifiedIso ? parseSqlTimestampMs(prevNotifiedIso) : NaN;
    // An incident that is still open re-notifies only once per reminder window (default 24 h),
    // instead of every flap-grace period. Before, every open alert re-sent its email every
    // 15 minutes, which buried real alerts. Re-opened (recently resolved) incidents still use
    // the flap grace window.
    const dedupWindowMs = existingInc ? Math.max(graceMs, resolveAlertReminderMs()) : graceMs;
    const isDeduplicated = Boolean(!Number.isNaN(prevNotifiedMs) && Date.now() - prevNotifiedMs < dedupWindowMs);

    if (existingInc) {
      if (existingInc.status === 'snoozed' && existingInc.snoozed_until && parseSqlTimestampMs(existingInc.snoozed_until) > Date.now()) {
        suppressedBySnoozeOrAck = true;
      } else if (existingInc.status === 'snoozed') {
        db.prepare("UPDATE alert_incidents SET status = 'open', snoozed_until = NULL WHERE id = ?").run(existingInc.id);
      }
      if (existingInc.status === 'acknowledged') {
        suppressedBySnoozeOrAck = true;
      }
      const nextSnap = parseIncSnapshot(existingInc.metric_snapshot_json);
      if (!suppressedBySnoozeOrAck && !isDeduplicated) {
        nextSnap.last_notified_at = nowIso;
      }
      if (hasLastNotifiedAtCol && !suppressedBySnoozeOrAck && !isDeduplicated) {
        db.prepare(`
          UPDATE alert_incidents
          SET detail = ?, severity = ?, last_seen_at = ?, last_notified_at = ?, metric_snapshot_json = ?, occurrence_count = COALESCE(occurrence_count, 1) + 1
          WHERE id = ?
        `).run(detail, rule.severity, nowIso, nowIso, JSON.stringify(nextSnap), existingInc.id);
      } else {
        db.prepare(`
          UPDATE alert_incidents
          SET detail = ?, severity = ?, last_seen_at = ?, metric_snapshot_json = ?, occurrence_count = COALESCE(occurrence_count, 1) + 1
          WHERE id = ?
        `).run(detail, rule.severity, nowIso, JSON.stringify(nextSnap), existingInc.id);
      }
    } else {
      incidentId = `inc-${crypto.randomUUID()}`;
      const initSnap = isDeduplicated ? (prevNotifiedIso ? { last_notified_at: prevNotifiedIso } : {}) : { last_notified_at: nowIso };
      const initNotifiedVal = isDeduplicated ? prevNotifiedIso : nowIso;
      if (hasLastNotifiedAtCol) {
        db.prepare(`
          INSERT INTO alert_incidents (
            id, tenant_id, device_id, appliance_id, entity_name, condition_id, title, detail, severity, status, metric_snapshot_json, first_seen_at, last_seen_at, last_notified_at, occurrence_count
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', ?, ?, ?, ?, 1)
        `).run(
          incidentId,
          resolvedTenantId,
          isAppliance ? null : entityId,
          isAppliance ? entityId : null,
          entityName,
          rule.conditionId,
          `${rule.label}: ${entityName}`,
          detail,
          rule.severity,
          JSON.stringify(initSnap),
          nowIso,
          nowIso,
          initNotifiedVal
        );
      } else {
        db.prepare(`
          INSERT INTO alert_incidents (
            id, tenant_id, device_id, appliance_id, entity_name, condition_id, title, detail, severity, status, metric_snapshot_json, first_seen_at, last_seen_at, occurrence_count
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', ?, ?, ?, 1)
        `).run(
          incidentId,
          resolvedTenantId,
          isAppliance ? null : entityId,
          isAppliance ? entityId : null,
          entityName,
          rule.conditionId,
          `${rule.label}: ${entityName}`,
          detail,
          rule.severity,
          JSON.stringify(initSnap),
          nowIso,
          nowIso
        );
      }
    }

    if (suppressedBySnoozeOrAck) {
      return;
    }

    const expectedTitlePrefix = `[${rule.severity.toUpperCase()}] ${rule.label}: ${entityName}`;

    const channels: string[] = [];

    if (rule.notifyWebUi && !isDeduplicated) {
      channels.push('Web UI Notification');
      webUiNotificationsCreated++;
      db.prepare(`
        INSERT INTO notifications (id, tenant_id, type, title, message, severity)
        VALUES (?, ?, ?, ?, ?, ?)
      `).run(
        `notif-cond-${crypto.randomUUID()}`,
        resolvedTenantId,
        rule.conditionId,
        expectedTitlePrefix,
        `${detail} (${clientName || 'Global MSP'})`,
        rule.severity
      );
    }

    if (rule.notifyEmail && !isDeduplicated) {
      // Collect high-priority direct recipients (#29): per-rule recipients + per-rule users + global high-priority recipients
      const directTargets: string[] = [];
      if (Array.isArray(rule.directEmailRecipients) && rule.directEmailRecipients.length > 0) {
        directTargets.push(...parseRecipientList(rule.directEmailRecipients));
      }
      if (Array.isArray(rule.directEmailUserIds) && rule.directEmailUserIds.length > 0) {
        try {
          const ph = rule.directEmailUserIds.map(() => '?').join(',');
          const rows = db
            .prepare(`SELECT email FROM users WHERE id IN (${ph}) AND COALESCE(active, 1) = 1`)
            .all(...rule.directEmailUserIds) as Array<{ email?: string }>;
          for (const r of rows) {
            directTargets.push(...parseRecipientList(r.email));
          }
        } catch {}
      }
      if (rule.severity === 'critical' || rule.severity === 'warning') {
        directTargets.push(...parseRecipientList(settingsPreload.high_priority_email_recipients));
      }
      const uniqueExplicit = Array.from(new Set(directTargets));
      const emailRes = await sendAlertEmailUsingStoredSettings({
        subject: `${expectedTitlePrefix}`,
        headline: `${rule.label} — ${entityName}`,
        bodyContent: `${detail}\nClient: ${clientName || 'Global MSP'}`,
        severity: rule.severity === 'critical' ? 'Critical' : rule.severity === 'warning' ? 'Warning' : 'Info',
        targetDevice: entityName,
        explicitRecipients: uniqueExplicit.length > 0 ? uniqueExplicit : undefined
      });
      if (emailRes.dispatched) {
        channels.push('Email Dispatch');
        emailsDispatched++;
      }
    }

    if (!isDeduplicated) {
      const webhookSent = await dispatchAlertToNotificationChannels({
        incidentId,
        tenantId: resolvedTenantId,
        entityName,
        clientName: clientName || 'Global MSP',
        conditionId: rule.conditionId,
        label: rule.label,
        detail,
        severity: rule.severity,
        eventAction: 'trigger'
      });
      channels.push(...webhookSent);
    }

    if (rule.createPsaTicket) {
      const ticketPrefix = `[${rule.label}] ${entityName}:`;
      const escapedPrefix = escapeSqlLikePrefix(ticketPrefix);
      const escapedLegacyPrefix = escapeSqlLikePrefix(legacyTicketPrefix);
      const existingOpenTicket = isAppliance
        ? (db
            .prepare(
              "SELECT id FROM psa_tickets WHERE status NOT IN ('Resolved', 'Closed') AND client_name = ? AND (title LIKE ? ESCAPE '\\' OR title LIKE ? ESCAPE '\\') LIMIT 1"
            )
            .get(clientName || 'Global MSP', `${escapedPrefix}%`, `${escapedLegacyPrefix}%`) as { id?: string } | undefined)
        : (db
            .prepare(
              "SELECT id FROM psa_tickets WHERE status NOT IN ('Resolved', 'Closed') AND device_id = ? AND (title LIKE ? ESCAPE '\\' OR title LIKE ? ESCAPE '\\') LIMIT 1"
            )
            .get(entityId, `${escapedPrefix}%`, `${escapedLegacyPrefix}%`) as { id?: string } | undefined);

      if (!existingOpenTicket) {
        channels.push('Direct PSA Ticket');
        psaTicketsCreated++;
        const ticketNum = nextLocalTicketNumber('INC');
        const priority = rule.severity === 'critical' ? 'Critical' : rule.severity === 'warning' ? 'High' : 'Medium';
        const fullTitle = `${ticketPrefix} ${detail}`;
        const localTicketId = `tkt-cond-${crypto.randomUUID()}`;

        db.prepare(`
          INSERT INTO psa_tickets (id, ticket_number, title, description, client_name, tenant_id, device_id, status, priority)
          VALUES (?, ?, ?, ?, ?, ?, ?, 'Open', ?)
        `).run(
          localTicketId,
          ticketNum,
          fullTitle,
          detail,
          clientName || 'Global MSP',
          resolvedTenantId || null,
          isAppliance ? null : entityId,
          priority
        );

        if (incidentId) {
          db.prepare('UPDATE alert_incidents SET psa_ticket_id = ? WHERE id = ?').run(localTicketId, incidentId);
        }

        await syncTicketWithExternalPsas({
          localTicketId,
          ticketNumber: ticketNum,
          title: fullTitle,
          details: detail,
          clientName: clientName || 'Global MSP',
          priority,
          deviceId: isAppliance ? null : entityId,
          tenantId: resolvedTenantId,
          source: 'condition'
        });
      } else if (!isDeduplicated && rule.psaNoteOnUpdate !== false && existingOpenTicket?.id) {
        await addItflowTicketNote({
          localTicketId: existingOpenTicket.id,
          author: 'Vitrine Condition Engine',
          body: `[Condition Active Update — ${rule.label}] ${detail}`,
          noteType: rule.psaNoteType === 'Public' || rule.psaNoteType === 'Internal' ? rule.psaNoteType : undefined,
          source: 'condition'
        }).catch(() => {});
      }
    }

    triggeredConditions.push({
      entityName,
      conditionId: rule.conditionId,
      label: rule.label,
      detail,
      severity: rule.severity,
      channelsDispatched: channels.length > 0 ? channels : ['Active (Deduplicated within Grace Window)']
    });
  };

  const checkConditionSustained = (deviceId: string, conditionId: string, sustainMinutes?: number): boolean => {
    const mins = Number(sustainMinutes ?? 0);
    if (!Number.isFinite(mins) || mins <= 0) return true;
    const nowIso = new Date().toISOString();
    try {
      const existing = db
        .prepare(
          'SELECT first_breached_at, consecutive_breaches FROM alert_condition_breach_state WHERE device_id = ? AND condition_id = ?'
        )
        .get(deviceId, conditionId) as { first_breached_at?: string; consecutive_breaches?: number } | undefined;
      if (!existing?.first_breached_at) {
        db.prepare(
          `INSERT INTO alert_condition_breach_state (device_id, condition_id, first_breached_at, consecutive_breaches, last_checked_at)
           VALUES (?, ?, ?, 1, ?)
           ON CONFLICT(device_id, condition_id) DO UPDATE SET
             first_breached_at = excluded.first_breached_at,
             consecutive_breaches = 1,
             last_checked_at = excluded.last_checked_at`
        ).run(deviceId, conditionId, nowIso, nowIso);
        return false;
      }
      const nextCount = Number(existing.consecutive_breaches || 1) + 1;
      db.prepare(
        'UPDATE alert_condition_breach_state SET consecutive_breaches = ?, last_checked_at = ? WHERE device_id = ? AND condition_id = ?'
      ).run(nextCount, nowIso, deviceId, conditionId);
      const firstMs = parseSqlTimestampMs(existing.first_breached_at);
      if (Number.isNaN(firstMs)) return false;
      return nextCount >= 2 && Date.now() - firstMs >= mins * 60_000;
    } catch {
      return false;
    }
  };

  const clearConditionBreachState = (deviceId: string, conditionId: string): void => {
    try {
      db.prepare('DELETE FROM alert_condition_breach_state WHERE device_id = ? AND condition_id = ?').run(
        deviceId,
        conditionId
      );
    } catch {}
  };

  for (const d of activeDevices) {
    const devMaintUntil = d.maintenance_until ? parseSqlTimestampMs(d.maintenance_until) : NaN;
    if (
      globalMaintenanceSuppressed ||
      suppressedDeviceIds.has(d.id) ||
      (d.tenant_id && suppressedTenantIds.has(d.tenant_id)) ||
      (!Number.isNaN(devMaintUntil) && devMaintUntil > Date.now())
    ) {
      suppressedByMaintenance++;
      continue;
    }

    const eff = resolveEffectivePolicyFromMaps(d);

    const clientLabel = d.tenant_name || 'Unassigned Client';
    const graceMin = eff.psaFlapGraceMinutes || 15;
    const findRule = (id: string) => eff.alertRules.find((r) => r.conditionId === id);

    // 1. Endpoint Offline > X Duration
    const offlineRule = findRule('endpoint_offline');
    if (offlineRule && offlineRule.enabled) {
      if (d.status !== 'online') {
        const lastSeenMs = parseSqlTimestampMs(d.last_seen);
        const offlineHours = Number.isNaN(lastSeenMs) ? 0 : Math.max(0, (Date.now() - lastSeenMs) / (1000 * 3600));
        const thresholdHours =
          offlineRule.thresholdUnit === 'days' ? offlineRule.thresholdValue * 24 : offlineRule.thresholdValue;
        if (offlineHours >= thresholdHours) {
          await dispatchConditionAlert(
            d.id,
            d.hostname,
            clientLabel,
            offlineRule,
            `This device has not checked in for ${offlineHours.toFixed(1)} hours. The alert is set to go off after ${offlineRule.thresholdValue} ${Number(offlineRule.thresholdValue) === 1 ? String(offlineRule.thresholdUnit).replace(/s$/, '') : offlineRule.thresholdUnit}.`,
            graceMin,
            d.tenant_id
          );
        }
      } else {
        await autoResolveConditionState(d.id, d.hostname, clientLabel, offlineRule, false, d.tenant_id);
      }
    }

    // 2. Low Disk Free %
    const diskPct = d.disk_total_gb > 0 ? (d.disk_free_gb / d.disk_total_gb) * 100 : 100;
    const diskRule = findRule('disk_free_low');
    if (diskRule && diskRule.enabled) {
      if (diskPct < diskRule.thresholdValue) {
        const sustainMin = diskRule.sustainMinutes !== undefined ? Number(diskRule.sustainMinutes) : 15;
        if (checkConditionSustained(d.id, 'disk_free_low', sustainMin)) {
          await dispatchConditionAlert(
            d.id,
            d.hostname,
            clientLabel,
            diskRule,
            `System disk free space is ${diskPct.toFixed(1)}% (< ${diskRule.thresholdValue}% policy threshold for ${sustainMin}m)`,
            graceMin,
            d.tenant_id
          );
        }
      } else {
        clearConditionBreachState(d.id, 'disk_free_low');
        await autoResolveConditionState(d.id, d.hostname, clientLabel, diskRule, false, d.tenant_id);
      }
    }

    // 3. SMART Disk Health
    const smartRule = findRule('smart_disk_health');
    if (smartRule && smartRule.enabled) {
      const smartNorm = String(d.smart_status || '').trim();
      const smartDegraded =
        smartNorm !== '' &&
        !/^(?:healthy|ok|passed|good|unknown|not supported|unsupported|n\/a|unavailable)$/i.test(smartNorm);
      if (smartDegraded) {
        await dispatchConditionAlert(
          d.id,
          d.hostname,
          clientLabel,
          smartRule,
          `SMART disk telemetry reported status: ${smartNorm}`,
          graceMin,
          d.tenant_id
        );
      } else {
        await autoResolveConditionState(d.id, d.hostname, clientLabel, smartRule, false, d.tenant_id);
      }
    }

    // 4. Sustained High CPU / RAM Load > X%
    const loadRule = findRule('cpu_ram_sustained');
    if (loadRule && loadRule.enabled && d.status === 'online') {
      const ramPct = d.ram_total_gb > 0 ? (d.ram_used_gb / d.ram_total_gb) * 100 : 0;
      if (d.cpu_usage >= loadRule.thresholdValue || ramPct >= loadRule.thresholdValue) {
        const sustainMin = loadRule.sustainMinutes !== undefined ? Number(loadRule.sustainMinutes) : 15;
        if (checkConditionSustained(d.id, 'cpu_ram_sustained', sustainMin)) {
          await dispatchConditionAlert(
            d.id,
            d.hostname,
            clientLabel,
            loadRule,
            `Resource utilization exceeded ${loadRule.thresholdValue}% for ${sustainMin}m (CPU: ${Number(d.cpu_usage).toFixed(1)}%, RAM: ${ramPct.toFixed(1)}%)`,
            graceMin,
            d.tenant_id
          );
        }
      } else {
        clearConditionBreachState(d.id, 'cpu_ram_sustained');
        await autoResolveConditionState(d.id, d.hostname, clientLabel, loadRule, false, d.tenant_id);
      }
    }

    // 5. EDR / Antivirus Missing, Tampered, or Disabled
    const edrRule = findRule('edr_av_inactive');
    if (edrRule && edrRule.enabled) {
      const edrStatusStr = String(d.edr_status || '').trim();
      const isKnownEdr = edrStatusStr !== '' && !/^(?:unknown|n\/a|unavailable)$/i.test(edrStatusStr);
      const edrBad =
        isKnownEdr && /disabled|inactive|tamper|missing|stopped|unprotected|outdated|not installed/i.test(edrStatusStr);
      if (edrBad) {
        await dispatchConditionAlert(
          d.id,
          d.hostname,
          clientLabel,
          edrRule,
          `EDR/AV sensor (${d.edr_name || 'Endpoint Protection'}) status: '${edrStatusStr}'`,
          graceMin,
          d.tenant_id
        );
      } else if (isKnownEdr && !edrBad) {
        await autoResolveConditionState(d.id, d.hostname, clientLabel, edrRule, false, d.tenant_id);
      }
    }

    // 6. BitLocker / Disk Encryption Unencrypted
    const bitRule = findRule('bitlocker_unencrypted');
    if (bitRule && bitRule.enabled) {
      const bitStatus = String(d.bitlocker_status || '').trim();
      const isKnownBitlocker = bitStatus !== '' && !/^unknown$/i.test(bitStatus);
      const hasNegBitlocker = /\b(not encrypted|unencrypted|none|off|disabled|suspended|decrypted|protectionoff)\b/i.test(bitStatus);
      const hasPosBitlocker = /\b(encrypted|protectionon|active|on|fullyencrypted)\b/i.test(bitStatus);
      const unencrypted = isKnownBitlocker && (hasNegBitlocker || !hasPosBitlocker);
      if (unencrypted) {
        await dispatchConditionAlert(
          d.id,
          d.hostname,
          clientLabel,
          bitRule,
          `Disk encryption state is '${d.bitlocker_status}'`,
          graceMin,
          d.tenant_id
        );
      } else if (isKnownBitlocker && !hasNegBitlocker && hasPosBitlocker) {
        await autoResolveConditionState(d.id, d.hostname, clientLabel, bitRule, false, d.tenant_id);
      }
    }

    // 7. Pending Reboot Overdue > X Days
    const rebRule = findRule('pending_reboot_overdue');
    if (rebRule && rebRule.enabled) {
      if (Boolean(d.pending_reboot || d.reboot_required)) {
        const sinceIso = d.pending_reboot_since || d.enrolled_at || d.created_at;
        const sinceMs = parseSqlTimestampMs(sinceIso);
        const pendingDays = !Number.isNaN(sinceMs) ? (Date.now() - sinceMs) / (1000 * 86400) : rebRule.thresholdValue;
        if (pendingDays >= rebRule.thresholdValue) {
          await dispatchConditionAlert(
            d.id,
            d.hostname,
            clientLabel,
            rebRule,
            `Pending reboot overdue for ${pendingDays.toFixed(1)} days (threshold: > ${rebRule.thresholdValue} days)`,
            graceMin,
            d.tenant_id
          );
        }
      } else {
        await autoResolveConditionState(d.id, d.hostname, clientLabel, rebRule, false, d.tenant_id);
      }
    }

    // 8. Critical CVE Detected (CVSS >= X)
    const cveRule = findRule('critical_cve_detected');
    if (cveRule && cveRule.enabled) {
      const topPatch = topPatchByDevice.get(d.id);
      const critPatch = topPatch && topPatch.cvss_score >= cveRule.thresholdValue ? topPatch : undefined;
      const topSoft = topSoftByDevice.get(d.id);
      const critSoft = topSoft && topSoft.highest_cvss >= cveRule.thresholdValue ? topSoft : undefined;

      if (critPatch || critSoft) {
        const desc = critPatch
          ? `Unpatched ${critPatch.cve_id || critPatch.kb_id} (CVSS ${critPatch.cvss_score})`
          : `Vulnerable package ${critSoft?.name} (CVSS ${critSoft?.highest_cvss})`;
        await dispatchConditionAlert(d.id, d.hostname, clientLabel, cveRule, desc, graceMin, d.tenant_id);
      } else {
        await autoResolveConditionState(d.id, d.hostname, clientLabel, cveRule, false, d.tenant_id);
      }
    }

    // 9. Hardware Component Drift / Physical Tamper
    const hwRule = findRule('hardware_tamper_drift');
    if (hwRule && hwRule.enabled && eff.hardwareAuditEnabled) {
      const unackHw = unackHwByDevice.get(d.id);
      if (unackHw) {
        await dispatchConditionAlert(
          d.id,
          d.hostname,
          clientLabel,
          hwRule,
          `Hardware change detected (${unackHw.change_type}): ${unackHw.description}`,
          graceMin,
          d.tenant_id
        );
      } else {
        await autoResolveConditionState(d.id, d.hostname, clientLabel, hwRule, false, d.tenant_id);
      }
    }

    // 10. Network / Untrusted Gateway or Rogue Subnet Drift
    const netRule = findRule('network_rogue_drift');
    if (netRule && netRule.enabled && eff.networkDriftDetectionEnabled) {
      const driftNet = driftNetByDevice.get(d.id);
      if (driftNet) {
        await dispatchConditionAlert(
          d.id,
          d.hostname,
          clientLabel,
          netRule,
          `Connected to untrusted network (${driftNet.ssid || driftNet.subnet || driftNet.gateway_ip})`,
          graceMin,
          d.tenant_id
        );
      } else {
        await autoResolveConditionState(d.id, d.hostname, clientLabel, netRule, false, d.tenant_id);
      }
    }

    // 11. OEM Hardware Warranty Expiring < X Days
    const warRule = findRule('warranty_expiring');
    if (warRule && warRule.enabled) {
      const war = warrantyByDevice.get(d.id);
      const expDateStr = war?.warranty_expiration || d.warranty_expiration;
      if (expDateStr) {
        const expMs = parseUtcSqlTimestampMs(expDateStr);
        if (Number.isFinite(expMs)) {
          const daysLeft = (expMs - Date.now()) / (1000 * 86400);
          if (daysLeft <= warRule.thresholdValue) {
            await dispatchConditionAlert(
              d.id,
              d.hostname,
              clientLabel,
              warRule,
              daysLeft < 0
                ? `OEM warranty expired ${Math.abs(Math.round(daysLeft))} days ago (${expDateStr})`
                : `OEM warranty expires in ${Math.round(daysLeft)} days (${expDateStr})`,
              graceMin,
              d.tenant_id
            );
          } else {
            await autoResolveConditionState(d.id, d.hostname, clientLabel, warRule, false, d.tenant_id);
          }
        }
      }
    }

    // 12. LAPS Admin Secret Access / Break-Glass Audit Event (within last 15m)
    const lapsRule = findRule('laps_secret_access');
    if (lapsRule && lapsRule.enabled) {
      const lapsAudit = recentLapsByDevice.get(d.id);
      if (lapsAudit) {
        await dispatchConditionAlert(
          d.id,
          d.hostname,
          clientLabel,
          lapsRule,
          `LAPS administrator credential accessed by '${lapsAudit.username}'`,
          graceMin,
          d.tenant_id
        );
      } else {
        await autoResolveConditionState(d.id, d.hostname, clientLabel, lapsRule, false, d.tenant_id);
      }
    }

    // 12b. Windows / System Event ID Match Alerting (#20)
    const eventRules = eff.alertRules.filter(
      (r) => r.enabled && (r.conditionId === 'event_log_match' || r.conditionId.startsWith('event_log_match:'))
    );
    if (eventRules.length > 0) {
      let devEvents: Array<{ log?: string; eventId?: number; source?: string; level?: string; message?: string }> = [];
      try {
        devEvents = d.event_log_alerts_json ? JSON.parse(d.event_log_alerts_json) : [];
        if (!Array.isArray(devEvents)) devEvents = [];
      } catch {
        devEvents = [];
      }
      for (const evRule of eventRules) {
        const wantedIds = new Set(
          String(evRule.eventIdsCsv || '')
            .split(/[\s,;]+/)
            .map((s) => Number(s.trim()))
            .filter((n) => Number.isFinite(n) && n > 0)
        );
        const wantedLog = String(evRule.eventLogName || '').trim().toLowerCase();
        const wantedSource = String(evRule.eventSourceFilter || '').trim().toLowerCase();
        const wantedLevel = String(evRule.eventLevel || '').trim().toLowerCase();
        const matched = devEvents.find((ev) => {
          if (wantedIds.size > 0 && !wantedIds.has(Number(ev.eventId))) return false;
          if (wantedLog && String(ev.log || '').toLowerCase() !== wantedLog) return false;
          if (wantedSource && !String(ev.source || '').toLowerCase().includes(wantedSource)) return false;
          if (wantedLevel && String(ev.level || '').toLowerCase() !== wantedLevel) return false;
          return true;
        });
        if (matched) {
          await dispatchConditionAlert(
            d.id,
            d.hostname,
            clientLabel,
            evRule,
            `Matched Event ID ${matched.eventId} in ${matched.log || 'Log'} (${matched.source || 'System'}): ${String(matched.message || '').slice(0, 200)}`,
            graceMin,
            d.tenant_id
          );
        } else {
          await autoResolveConditionState(d.id, d.hostname, clientLabel, evRule, false, d.tenant_id);
        }
      }
    }

    // 12c. Custom Field Value Condition Rules (#33)
    const cfRules = eff.alertRules.filter(
      (r) =>
        r.enabled &&
        (r.conditionId === 'custom_field_match' || r.conditionId.startsWith('custom_field_match:')) &&
        String(r.customFieldKey || '').trim() !== ''
    );
    for (const cfRule of cfRules) {
      const cfKey = String(cfRule.customFieldKey || '').trim();
      const def = cfDefByLowerKey.get(cfKey.toLowerCase());
      if (!def) continue;
      const actual = String(cfValuesByEntityField.get(`${d.id}:${def.id}`) ?? '').trim();
      const target = String(cfRule.customFieldTargetValue ?? '').trim();
      const op = cfRule.customFieldOperator || 'eq';
      let hit = false;
      if (op === 'is_empty') hit = actual === '';
      else if (op === 'is_not_empty') hit = actual !== '';
      else if (op === 'eq') hit = actual.toLowerCase() === target.toLowerCase();
      else if (op === 'neq') hit = actual.toLowerCase() !== target.toLowerCase();
      else if (op === 'contains') hit = actual.toLowerCase().includes(target.toLowerCase());
      else if (op === 'gt' || op === 'lt') {
        if (actual !== '' && target !== '') {
          const aNum = Number(actual);
          const tNum = Number(target);
          hit = Number.isFinite(aNum) && Number.isFinite(tNum) && (op === 'gt' ? aNum > tNum : aNum < tNum);
        }
      }

      if (hit) {
        await dispatchConditionAlert(
          d.id,
          d.hostname,
          clientLabel,
          cfRule,
          `Custom field '${def.label || cfKey}' matched condition (${op} '${target}'): actual='${actual || '(empty)'}'`,
          graceMin,
          d.tenant_id
        );
      } else {
        await autoResolveConditionState(d.id, d.hostname, clientLabel, cfRule, false, d.tenant_id);
      }
    }

    // 12d. Primary / Fallback Relay Agent Offline Alert & Failover Visibility
    const relayRule = findRule('relay_agent_offline');
    if (relayRule && relayRule.enabled) {
      const relayAssign = getDeviceRelayAssignments(d.id);
      if (relayAssign.isAssigned) {
        if (d.status !== 'online') {
          const fallbackResolved = resolveActiveRelayForScope({ tenantId: d.tenant_id, siteId: d.site_id });
          const failoverText =
            fallbackResolved.online && fallbackResolved.relayDeviceId
              ? `Failover active via '${fallbackResolved.hostname}' (${fallbackResolved.slot}).`
              : 'NO online fallback relay available for scope!';
          await dispatchConditionAlert(
            d.id,
            d.hostname,
            clientLabel,
            relayRule,
            `Designated relay agent offline (${relayAssign.summaryLabel}). ${failoverText}`,
            graceMin,
            d.tenant_id
          );
        } else {
          await autoResolveConditionState(d.id, d.hostname, clientLabel, relayRule, false, d.tenant_id);
        }
      }
    }
  }

  // 13. Evaluate Specialty & Network Appliances (cascading Global -> Client -> Site rules)
  const baseAppRules = parsePolicyAlertRules(globalPol?.alert_rules_json, 'global', null);

  if (allowedTenantSet === null) {
    const globalLapsRule = baseAppRules.find((r) => r.conditionId === 'laps_secret_access');
    if (globalLapsRule && globalLapsRule.enabled) {
      if (recentGlobalBreakGlass) {
        await dispatchConditionAlert(
          'global-break-glass',
          'LAPS & BitLocker Vault',
          'Global MSP',
          globalLapsRule,
          `Emergency Break-Glass Vault Export triggered by '${recentGlobalBreakGlass.username || 'admin'}'`,
          globalPol?.psa_flap_grace_minutes || 15,
          null
        );
      } else {
        await autoResolveConditionState('global-break-glass', 'LAPS & BitLocker Vault', 'Global MSP', globalLapsRule, false, null);
      }
    }
  }

  for (const app of appliances) {
    if (globalMaintenanceSuppressed || (app.tenant_id && suppressedTenantIds.has(app.tenant_id))) {
      suppressedByMaintenance++;
      continue;
    }

    let rules = baseAppRules;
    if (app.tenant_id) {
      const cPol = clientPolByTarget.get(app.tenant_id);
      if (cPol?.alert_rules_json) rules = mergeAlertRules(rules, cPol.alert_rules_json);
    }
    if (app.site_id) {
      const sPol = sitePolByTarget.get(app.site_id);
      if (sPol?.alert_rules_json) rules = mergeAlertRules(rules, sPol.alert_rules_json);
    }

    const appRule = rules.find((r) => r.conditionId === 'specialty_appliance_state');
    if (!appRule || !appRule.enabled) continue;

    const isHealthy = /^(healthy|online|up|normal)$/i.test(String(app.status || '').trim());
    const vendorModel =
      [app.manufacturer || app.vendor, app.model].filter(Boolean).join(' ') ||
      app.vendor_model ||
      app.appliance_type ||
      'Appliance';
    if (!isHealthy) {
      await dispatchConditionAlert(
        app.id,
        app.name,
        app.tenant_name || 'Unassigned Client',
        appRule,
        `Specialty appliance (${vendorModel}) reported status: ${app.status}`,
        15,
        app.tenant_id,
        true
      );
    } else {
      await autoResolveConditionState(
        app.id,
        app.name,
        app.tenant_name || 'Unassigned Client',
        appRule,
        true,
        app.tenant_id
      );
    }
  }

  return {
    success: true,
    evaluatedDevices: activeDevices.length,
    evaluatedAppliances: appliances.length,
    suppressedByMaintenance,
    autoResolvedTickets,
    triggeredConditions,
    webUiNotificationsCreated,
    emailsDispatched,
    psaTicketsCreated
  };
}

mediaHub.registerPolicyHoldThemeResolver((deviceId: string) => {
  const eff = resolveEffectiveDevicePolicy(deviceId);
  return {
    blankScreenTheme: eff.blankScreenTheme,
    trayBrandName: eff.trayBrandName,
    trayIconUrl: eff.trayIconUrl
  };
});
