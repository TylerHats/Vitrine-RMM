import type { FastifyReply, FastifyRequest } from 'fastify';
import { db, getDbMetadataGeneration } from '../../db/index.js';
import { getAuthEpoch } from '../auth/index.js';

export type FeatureModuleKey =
  | 'backups'
  | 'virtualization'
  | 'network_topology'
  | 'documentation'
  | 'psa_ticketing'
  | 'guest_access'
  | 'shadow_it'
  | 'intel_amt';

export interface FeatureModuleDefinition {
  key: FeatureModuleKey;
  label: string;
  description: string;
  defaultEnabled: boolean;
  requiresSetupReview: boolean;
  setupWarning?: string;
}

export type EnabledModulesMap = Record<FeatureModuleKey, boolean>;

export const FEATURE_MODULE_DEFINITIONS: FeatureModuleDefinition[] = [
  {
    key: 'virtualization',
    label: 'Hypervisors & Virtualization',
    description: 'Monitor Proxmox VE, VMware vSphere/ESXi, and Hyper-V hosts and control VMs directly or via site relay agents.',
    defaultEnabled: true,
    requiresSetupReview: false
  },
  {
    key: 'network_topology',
    label: 'Network & Infrastructure',
    description: 'Discover local subnets, map switch connections, monitor network appliances, and manage server hardware (iDRAC, iLO, Redfish).',
    defaultEnabled: true,
    requiresSetupReview: false
  },
  {
    key: 'backups',
    label: 'Endpoint Backup & Recovery',
    description: 'Encrypted endpoint file and folder backup policies, shared or cloud storage targets, snapshot browsing, and file recovery.',
    defaultEnabled: false,
    requiresSetupReview: true,
    setupWarning: 'Before rolling out backup policies, configure an encrypted storage target (Host Path, SMB/NFS share, or Cloud Storage) and review retention schedules.'
  },
  {
    key: 'documentation',
    label: 'Runbooks & Knowledge Base',
    description: 'Built-in knowledge base, client runbooks, and standard operating procedures.',
    defaultEnabled: false,
    requiresSetupReview: false
  },
  {
    key: 'psa_ticketing',
    label: 'Built-In PSA Tickets & Time Tracking',
    description: 'Internal service desk ticket queue, triage notes, and technician billable time tracking.',
    defaultEnabled: false,
    requiresSetupReview: true,
    setupWarning: 'Review external PSA sync (ITFlow, HaloPSA, ConnectWise) and auto-close remediation rules so duplicate tickets are not opened.'
  },
  {
    key: 'guest_access',
    label: 'Guest & Third-Party Vendor Access Portal',
    description: 'Issue time-limited, token-scoped vendor/guest remote links with optional approval and MFA verification.',
    defaultEnabled: false,
    requiresSetupReview: true,
    setupWarning: 'Verify default guest link expiration settings, approval requirements, and audit logging before allowing technicians to invite external vendors.'
  },
  {
    key: 'shadow_it',
    label: 'Shadow IT & Rogue Tool Detection',
    description: 'Periodic audit of installed applications for unapproved utilities and unauthorized remote-access tools.',
    defaultEnabled: false,
    requiresSetupReview: true,
    setupWarning: 'Review your approved MSP remote-tool allowlist (e.g., ScreenConnect, TeamViewer) so authorized tools do not trigger false alerts.'
  },
  {
    key: 'intel_amt',
    label: 'Intel vPro / AMT Management',
    description: 'Out-of-band hardware power control, pre-boot BIOS console, and hardware KVM for Intel vPro endpoints.',
    defaultEnabled: false,
    requiresSetupReview: true,
    setupWarning: 'Configure the out-of-band server hostname, port, TLS certificate, and per-device hardware password policy in Settings before enabling.'
  }
];

export const DEFAULT_ENABLED_MODULES: EnabledModulesMap = FEATURE_MODULE_DEFINITIONS.reduce((acc, def) => {
  acc[def.key] = def.defaultEnabled;
  return acc;
}, {} as EnabledModulesMap);

export function parseEnabledModules(raw?: string | Record<string, unknown> | null): EnabledModulesMap {
  const result: EnabledModulesMap = { ...DEFAULT_ENABLED_MODULES };
  if (!raw) return result;
  let parsed: Record<string, unknown> | null = null;
  if (typeof raw === 'string') {
    try {
      const obj = JSON.parse(raw);
      if (obj && typeof obj === 'object' && !Array.isArray(obj)) {
        parsed = obj as Record<string, unknown>;
      }
    } catch {
      parsed = null;
    }
  } else if (typeof raw === 'object' && !Array.isArray(raw)) {
    parsed = raw;
  }
  if (!parsed) return result;
  for (const def of FEATURE_MODULE_DEFINITIONS) {
    if (Object.prototype.hasOwnProperty.call(parsed, def.key)) {
      result[def.key] = Boolean(parsed[def.key]);
    }
  }
  return result;
}

let cachedModulesEpochKey = '';
let cachedModulesSnapshot: EnabledModulesMap | null = null;

/**
 * Return parsed feature module flags cached by `${getAuthEpoch()}:${getDbMetadataGeneration()}`.
 */
export function getEnabledModules(): EnabledModulesMap {
  const epochKey = `${getAuthEpoch()}:${getDbMetadataGeneration()}`;
  if (cachedModulesEpochKey === epochKey && cachedModulesSnapshot) {
    return { ...cachedModulesSnapshot };
  }
  try {
    const row = db.prepare('SELECT enabled_modules_json FROM settings WHERE id = 1').get() as
      | { enabled_modules_json?: string | null }
      | undefined;
    if (row) {
      const parsed = parseEnabledModules(row.enabled_modules_json);
      cachedModulesSnapshot = parsed;
      cachedModulesEpochKey = epochKey;
      return { ...parsed };
    }
    return { ...DEFAULT_ENABLED_MODULES };
  } catch {
    return { ...DEFAULT_ENABLED_MODULES };
  }
}

export function isModuleEnabled(key: FeatureModuleKey): boolean {
  return getEnabledModules()[key] === true;
}

export function setEnabledModules(patch: Partial<Record<string, unknown>>): EnabledModulesMap {
  const current = getEnabledModules();
  const next: EnabledModulesMap = { ...current };
  for (const def of FEATURE_MODULE_DEFINITIONS) {
    if (Object.prototype.hasOwnProperty.call(patch, def.key) && patch[def.key] !== undefined) {
      next[def.key] = Boolean(patch[def.key]);
    }
  }
  db.prepare('UPDATE settings SET enabled_modules_json = ?, updated_at = CURRENT_TIMESTAMP WHERE id = 1').run(
    JSON.stringify(next)
  );
  return next;
}

export function isGlobalAdminUser(user?: { role?: string; base_tier?: string; is_api_key?: boolean } | null): boolean {
  if (!user || user.is_api_key) return false;
  const role = String(user.role || '').toLowerCase();
  const baseTier = String(user.base_tier || '').toLowerCase();
  return (
    role === 'msp_super_admin' ||
    role === 'super_admin' ||
    role === 'admin' ||
    baseTier === 'msp_super_admin' ||
    baseTier === 'super_admin'
  );
}

export function requireModuleEnabled(
  key: FeatureModuleKey,
  _request: FastifyRequest,
  reply: FastifyReply
): boolean {
  if (isModuleEnabled(key)) return true;
  const def = FEATURE_MODULE_DEFINITIONS.find((d) => d.key === key);
  reply.status(403).send({
    error: `The "${def?.label || key}" feature is currently disabled by your administrator.`,
    module: key,
    moduleDisabled: true
  });
  return false;
}
