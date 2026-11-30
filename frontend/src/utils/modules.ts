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
    label: 'Network, L2 Topology & Out-of-Band (Redfish)',
    description: 'SNMP Layer-2 switch port/VLAN/LLDP mapping, subnet scans, network appliances, and Dell iDRAC / HPE iLO / Redfish OOB servers.',
    defaultEnabled: true,
    requiresSetupReview: false
  },
  {
    key: 'backups',
    label: 'Endpoint Backup & Recovery',
    description: 'Restic endpoint backup policies, shared network/host storage targets, automated prerequisite setup, and file recovery.',
    defaultEnabled: false,
    requiresSetupReview: true,
    setupWarning: 'Enabling Endpoint Backup unlocks backup policies and storage targets for technicians. Configure an encrypted storage target (Host Path, SMB/NFS share, or S3/B2) and review retention policies after enabling.'
  },
  {
    key: 'documentation',
    label: 'Runbooks & Knowledge Base',
    description: 'Built-in wiki, client SOPs, and operational runbooks (leave disabled if using an external KB like ITFlow or Hudu).',
    defaultEnabled: false,
    requiresSetupReview: false
  },
  {
    key: 'psa_ticketing',
    label: 'Built-In PSA Tickets & Time Tracking',
    description: 'Internal Vitrine service desk queue, ticket notes, and billable technician time logs.',
    defaultEnabled: false,
    requiresSetupReview: true,
    setupWarning: 'Review external PSA integrations (ITFlow / HaloPSA / ConnectWise) and auto-close remediation rules after enabling so alerts route to the intended desk.'
  },
  {
    key: 'guest_access',
    label: 'Guest & Third-Party Vendor Access',
    description: 'Generate time-limited vendor/guest remote links scoped to selected devices or clients.',
    defaultEnabled: false,
    requiresSetupReview: true,
    setupWarning: 'Security Review Required: Enabling Guest / Vendor Access lets authorized staff create external access tokens. Review expiration policies, session recording, and consent rules in Settings -> Security.'
  },
  {
    key: 'shadow_it',
    label: 'Shadow IT & Rogue Tool Monitoring',
    description: 'Lightweight periodic scan of user-writable directories and running processes for portable EXEs and unauthorized remote-access software.',
    defaultEnabled: false,
    requiresSetupReview: true,
    setupWarning: 'Review your approved MSP remote-tool allowlist after enabling so legitimate tools are not flagged as Shadow IT.'
  },
  {
    key: 'intel_amt',
    label: 'Intel vPro / AMT Out-of-Band Engine',
    description: 'Opt-in native CIRA/MPS listener, WS-MAN out-of-band power control, and BIOS-level hardware KVM/SOL.',
    defaultEnabled: false,
    requiresSetupReview: true,
    setupWarning: 'Configuration Required: Before activating endpoints on Intel AMT, configure a CIRA MPS FQDN/port, provisioning certificate policy, and Vault-randomized per-device MEBx password generation in Settings -> Intel vPro / AMT.'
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
