export type FeatureModuleKey =
  | 'backups'
  | 'virtualization'
  | 'network_topology'
  | 'documentation'
  | 'psa_ticketing'
  | 'guest_access'
  | 'shadow_it'
  | 'intel_amt';

export type EnabledModulesMap = Record<FeatureModuleKey, boolean>;

export interface FeatureModuleMeta {
  key: FeatureModuleKey;
  label: string;
  description: string;
  defaultEnabled: boolean;
  requiresSetupReview: boolean;
  setupWarning?: string;
}

export const FEATURE_MODULES: FeatureModuleMeta[] = [
  {
    key: 'virtualization',
    label: 'Hypervisors & Virtualization',
    description: 'Monitor Proxmox VE, VMware vSphere/ESXi, and Hyper-V hosts and manage VMs directly or through per-site relay agents.',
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
    setupWarning: 'Enabling Endpoint Backup unlocks backup policies and storage targets for technicians. Configure an encrypted storage target (Host Path, SMB/NFS share, or S3/B2) and review retention policies after enabling.'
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
    description: 'Internal Vitrine service desk queue, ticket notes, and billable technician time logs.',
    defaultEnabled: false,
    requiresSetupReview: true,
    setupWarning: 'Review external PSA integrations (ITFlow, HaloPSA, ConnectWise) and auto-close remediation rules after enabling so alerts route to the intended desk.'
  },
  {
    key: 'guest_access',
    label: 'Guest & Third-Party Vendor Access',
    description: 'Generate time-limited vendor/guest remote links scoped to selected devices or clients.',
    defaultEnabled: false,
    requiresSetupReview: true,
    setupWarning: 'Review default guest link expiration settings, session recording, and consent rules in Settings -> Security after enabling.'
  },
  {
    key: 'shadow_it',
    label: 'Shadow IT & Unauthorized Software',
    description: 'Lightweight periodic scan of user-writable directories and running processes for portable executables and unauthorized remote-access software.',
    defaultEnabled: false,
    requiresSetupReview: true,
    setupWarning: 'Review your approved software allowlist after enabling so legitimate tools are not flagged as Shadow IT.'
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

export const DEFAULT_ENABLED_MODULES: EnabledModulesMap = FEATURE_MODULES.reduce((acc, m) => {
  acc[m.key] = m.defaultEnabled;
  return acc;
}, {} as EnabledModulesMap);

export function resolveEnabledModules(
  raw?: Partial<Record<FeatureModuleKey, boolean>> | string | null
): EnabledModulesMap {
  const result: EnabledModulesMap = { ...DEFAULT_ENABLED_MODULES };
  if (!raw) return result;
  let obj: Record<string, unknown> | null = null;
  if (typeof raw === 'string') {
    try {
      const parsed = JSON.parse(raw);
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        obj = parsed;
      }
    } catch {
      obj = null;
    }
  } else if (typeof raw === 'object') {
    obj = raw as Record<string, unknown>;
  }
  if (!obj) return result;
  for (const m of FEATURE_MODULES) {
    if (Object.prototype.hasOwnProperty.call(obj, m.key)) {
      result[m.key] = Boolean(obj[m.key]);
    }
  }
  return result;
}
