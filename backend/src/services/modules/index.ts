import type { FastifyReply, FastifyRequest } from 'fastify';
import { db } from '../../db/index.js';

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
    label: 'Network, L2 Topology & Out-of-Band (Redfish)',
    description: 'SNMP Layer-2 switch port/VLAN/LLDP mapping, subnet discovery, network appliances, and relay-backed Dell iDRAC / HPE iLO / Redfish OOB servers.',
    defaultEnabled: true,
    requiresSetupReview: false
  },
  {
    key: 'backups',
    label: 'Endpoint Backup & Recovery',
    description: 'Automated restic-backed endpoint backup policies, shared NAS/SMB/host storage targets, snapshot browsing, and file recovery.',
    defaultEnabled: false,
    requiresSetupReview: true,
    setupWarning: 'Before rolling out backup policies, configure an encrypted storage target (Host Path, SMB/NFS share, or S3/B2) and review retention schedules.'
  },
  {
    key: 'documentation',
    label: 'Runbooks & Knowledge Base',
    description: 'Built-in technical wiki, client runbooks, and infrastructure SOP articles (disable if you use ITFlow/Hudu/IT Glue exclusively).',
    defaultEnabled: false,
    requiresSetupReview: false
  },
  {
    key: 'psa_ticketing',
    label: 'Built-In PSA Tickets & Time Tracking',
    description: 'Internal Vitrine service desk ticket queue, triage notes, and technician billable time tracking.',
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
    setupWarning: 'Verify guest link TTL defaults, approval requirements, and audit logging before allowing technicians to invite external vendors.'
  },
  {
    key: 'shadow_it',
    label: 'Shadow IT & Rogue Tool Detection',
    description: 'Lightweight periodic scan of user-writable directories and running processes for portable executables and unauthorized remote-access tools.',
    defaultEnabled: false,
    requiresSetupReview: true,
    setupWarning: 'Review your approved MSP remote-tool allowlist (e.g., ScreenConnect, TeamViewer) so authorized tools do not trigger false alerts.'
  },
  {
    key: 'intel_amt',
    label: 'Intel vPro / AMT Out-of-Band Engine',
    description: 'Native CIRA/MPS listener, WS-MAN power control, and hardware BIOS KVM/SOL for Intel vPro hardware.',
    defaultEnabled: false,
    requiresSetupReview: true,
    setupWarning: 'Enabling Intel AMT requires configuring a TLS CIRA MPS hostname/port, provisioning certificate policy, and unique per-device randomized MEBx passwords in the Vault before activation.'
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

export function getEnabledModules(): EnabledModulesMap {
  try {
    const row = db.prepare('SELECT enabled_modules_json FROM settings WHERE id = 1').get() as
      | { enabled_modules_json?: string | null }
      | undefined;
    return parseEnabledModules(row?.enabled_modules_json);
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

export function isGlobalAdminUser(user?: { role?: string; base_tier?: string } | null): boolean {
  const role = String(user?.role || '').toLowerCase();
  const baseTier = String(user?.base_tier || '').toLowerCase();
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
    error: `The "${def?.label || key}" module is disabled by the Global Administrator.`,
    module: key,
    moduleDisabled: true
  });
  return false;
}
