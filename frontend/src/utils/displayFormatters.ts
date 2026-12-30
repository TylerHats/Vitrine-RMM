import { sanitizeSafeUrl } from './urlSafety.js';

export function formatTitleCaseEnum(raw?: string | null, fallback = 'Unknown'): string {
  const clean = String(raw || '').trim();
  if (!clean) return fallback;
  return clean
    .replace(/[_-]+/g, ' ')
    .replace(/\s+/g, ' ')
    .split(' ')
    .map((word) => (word ? word.charAt(0).toUpperCase() + word.slice(1).toLowerCase() : ''))
    .join(' ');
}

export function formatRoleLabel(role?: string | null): string {
  const norm = String(role || '').trim().toLowerCase();
  if (norm === 'msp_super_admin' || norm === 'super_admin' || norm === 'admin') return 'Super Admin';
  if (norm === 'technician') return 'Technician';
  if (norm === 'client_admin') return 'Client Admin';
  if (norm === 'auditor') return 'Auditor';
  return formatTitleCaseEnum(role, 'User');
}

export function formatDeviceStatus(status?: string | null): string {
  const norm = String(status || '').trim().toLowerCase();
  if (norm === 'online') return 'Online';
  if (norm === 'offline') return 'Offline';
  if (norm === 'isolated' || norm === 'quarantined') return 'Isolated';
  if (norm === 'pending') return 'Pending';
  if (norm === 'healthy') return 'Healthy';
  if (norm === 'warning' || norm === 'degraded') return 'Warning';
  return formatTitleCaseEnum(status, 'Unknown');
}

export function formatOsLabel(os?: string | null): string {
  const norm = String(os || '').trim().toLowerCase();
  if (norm === 'windows' || norm === 'win' || norm === 'win32') return 'Windows';
  if (norm === 'macos' || norm === 'darwin' || norm === 'osx') return 'macOS';
  if (norm === 'linux') return 'Linux';
  return formatTitleCaseEnum(os, 'Unknown');
}

export function formatLifecycleState(state?: string | null): string {
  const norm = String(state || '').trim().toLowerCase();
  if (!norm || norm === 'active') return 'Active';
  if (norm === 'pending_offboard') return 'Pending Offboard';
  if (norm === 'archived') return 'Archived';
  return formatTitleCaseEnum(state, 'Active');
}

export function formatPrivilegeLevel(level?: string | null): string {
  const norm = String(level || '').trim().toLowerCase();
  if (norm === 'system_service' || norm === 'system') return 'System Service';
  if (norm === 'elevated_admin' || norm === 'admin') return 'Administrator';
  if (norm === 'standard_user' || norm === 'user_standard' || norm === 'user') return 'Standard User';
  if (norm === 'uac_pending') return 'Awaiting User Approval';
  if (norm === 'pending_offline') return 'Queued (Offline)';
  if (norm === 'promoted_permanent') return 'Managed Agent';
  return formatTitleCaseEnum(level, 'Standard User');
}

export function formatMigrationStage(stage?: string | null): string {
  const norm = String(stage || '').trim().toLowerCase();
  if (norm === 'legacy_only') return 'Legacy Only';
  if (norm === 'dual_stack_unverified') return 'Needs Verification';
  if (norm === 'native_verified') return 'Verified (Ready for Cleanup)';
  if (norm === 'native_offline') return 'Native Agent (Offline)';
  if (norm === 'migrated_clean') return 'Migrated';
  return formatTitleCaseEnum(stage, 'Unknown');
}

export function formatLapsOffboardAction(action?: string | null): string {
  const norm = String(action || '').trim().toLowerCase();
  if (norm === 'remove_account') return 'Remove Account';
  if (norm === 'keep_account_rotate_final') return 'Rotate Final Password & Keep';
  if (norm === 'disable_account') return 'Disable Account';
  if (norm === 'keep_account_as_is') return 'Keep Unchanged';
  return formatTitleCaseEnum(action, 'Remove Account');
}

export function formatPolicyTier(tier?: string | null): string {
  const norm = String(tier || '').trim().toLowerCase();
  if (norm === 'global') return 'Global';
  if (norm === 'client') return 'Client';
  if (norm === 'site') return 'Site';
  if (norm === 'device') return 'Device';
  if (norm === 'role') return 'Role';
  if (norm === 'quicksupport') return 'QuickSupport';
  return formatTitleCaseEnum(tier, 'Global');
}

export function formatApplianceProtocol(proto?: string | null): string {
  const norm = String(proto || '').trim().toLowerCase();
  if (norm === 'ubiquiti_unifi_api' || norm === 'unifi') return 'Ubiquiti UniFi';
  if (norm === 'redfish_idrac_ilo_api' || norm === 'redfish') return 'Redfish (iDRAC / iLO)';
  if (norm === 'pfsense_opnsense_api') return 'pfSense / OPNsense';
  if (norm === 'synology_dsm_api') return 'Synology DSM';
  if (norm === 'proxmox_ve_api') return 'Proxmox VE';
  if (norm === 'generic_snmp_v3' || norm === 'snmpv3') return 'SNMPv3';
  if (norm === 'generic_snmp_v2c' || norm === 'snmpv2c') return 'SNMPv2c';
  if (norm === 'icmp_tcp_ping') return 'Network Probe';
  return formatTitleCaseEnum(proto, 'SNMP');
}

export function formatQuickSupportStatus(status?: string | null): string {
  const norm = String(status || '').trim().toLowerCase();
  if (norm === 'waiting' || norm === 'pending') return 'Waiting';
  if (norm === 'connected') return 'Connected';
  if (norm === 'active') return 'Active';
  if (norm === 'elevated') return 'Elevated';
  if (norm === 'promoted_permanent' || norm === 'installed_permanent') return 'Promoted to Managed Agent';
  if (norm === 'ended') return 'Ended';
  if (norm === 'expired') return 'Expired';
  if (norm === 'closed') return 'Closed';
  return formatTitleCaseEnum(status, 'Waiting');
}

export function formatRemoteModeLabel(mode?: string | null): string {
  const norm = String(mode || '').trim().toLowerCase();
  if (norm === 'ghost') return 'Ghost Session';
  if (norm === 'view_only') return 'View Only';
  if (norm === 'amt_kvm') return 'Intel vPro Hardware KVM';
  if (norm === 'amt_sol') return 'Intel vPro Serial Console';
  return 'Interactive Desktop';
}

export function formatConsentSkipReason(reason?: string | null): string {
  const norm = String(reason || '').trim().toLowerCase();
  if (norm === 'device_role_exempt') return 'Skipped for unattended server/infrastructure role';
  if (norm === 'login_screen_or_locked') return 'Skipped while workstation is locked or at login screen';
  if (norm === 'ghost_session_exempt') return 'Ghost Session exempt from user prompt';
  if (norm === 'policy_disabled') return 'Prompt disabled by policy';
  if (norm === 'reconnect_grace') return 'Prior user consent still active (reconnect grace window)';
  return formatTitleCaseEnum(reason, 'Bypassed');
}

export function formatWarrantyStatus(status?: string | null): string {
  const norm = String(status || '').trim().toLowerCase();
  if (norm === 'active') return 'Active';
  if (norm === 'expiring_soon' || norm === 'expiring soon') return 'Expiring Soon';
  if (norm === 'expired') return 'Expired';
  return 'Unknown';
}

export function sanitizeExternalUrl(raw?: string | null): string | null {
  return sanitizeSafeUrl(raw, true);
}

/**
 * OS version text for a device. Devices whose agent never sent an inventory
 * keep the server placeholder 'Unknown OS'; say why instead of showing that.
 */
export function formatOsVersion(osVersion?: string | null): string {
  const v = String(osVersion || '').trim();
  if (!v || /^unknown( os)?$/i.test(v)) return "Agent hasn't reported yet";
  return v;
}
