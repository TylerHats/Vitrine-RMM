import React, { useEffect, useRef, useState } from 'react';
import {
  Archive,
  Building,
  Edit3,
  KeyRound,
  LogOut,
  Mail,
  Plus,
  Shield,
  Trash2,
  Users
} from 'lucide-react';
import type { CustomRole, Site, Tenant } from '../../types/index.js';
import {
  createCustomRole,
  createSite,
  createTenant,
  createUser,
  deleteCustomRole,
  deleteSite,
  deleteUser,
  offboardTenant,
  reactivateTenant,
  resendUserInvite,
  resetUserMfa,
  revokeActiveSession,
  updateCustomRole,
  updateSite,
  updateSiteRelays,
  updateTenant,
  updateTenantRelays,
  updateUser
} from '../../services/api.js';
import { formatDeviceStatus, formatOsLabel, formatRoleLabel } from '../../utils/displayFormatters.js';
import { ALL_GRANULAR_PERMISSIONS } from '../../utils/permissions.js';
import {
  extractApiError,
  getErrorMessage,
  isAssignableTenant,
  isErrorMessage
} from './helpers.js';
import { SectionHeader } from './SectionHeader.js';
import type { UsersClientsTabProps } from './types.js';

export const UsersClientsTab: React.FC<UsersClientsTabProps> = ({
  users,
  tenants,
  customRoles,
  availablePermissions,
  activeSessions,
  currentSessionPrefix,
  relayConfig,
  refreshResources,
  requestConfirm,
  requestMfaRetry
}) => {
  const assignableTenants = tenants.filter(isAssignableTenant);

  const [newUserEmail, setNewUserEmail] = useState('');
  const [newUserName, setNewUserName] = useState('');
  const [newUserPassword, setNewUserPassword] = useState('');
  const [newUserSsoOnly, setNewUserSsoOnly] = useState(false);
  const [newUserRole, setNewUserRole] = useState<'super_admin' | 'technician' | 'client_admin' | 'auditor' | 'sso'>('technician');
  const [newUserCustomRoleId, setNewUserCustomRoleId] = useState('');
  const [newUserTenantId, setNewUserTenantId] = useState('');
  const [userNotice, setUserNotice] = useState<string | null>(null);
  const mfaResetNoticeTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    return () => {
      if (mfaResetNoticeTimerRef.current) clearTimeout(mfaResetNoticeTimerRef.current);
    };
  }, []);

  const clearUserNotice = () => {
    if (mfaResetNoticeTimerRef.current) {
      clearTimeout(mfaResetNoticeTimerRef.current);
      mfaResetNoticeTimerRef.current = null;
    }
    setUserNotice(null);
  };

  const handleResendInvite = async (userId: string, email: string) => {
    setUserNotice(null);
    try {
      const res = await resendUserInvite(userId);
      if (res.mfaRequired) {
        requestMfaRetry({
          title: `Step-Up MFA: Resend Invite to ${email}`,
          secretType: 'rbac_resend_invite',
          onVerified: () => handleResendInvite(userId, email)
        });
        return;
      }
      if (res.success) {
        setUserNotice(`✓ Invite email sent to ${email}.`);
      } else {
        setUserNotice(`Failed to send invite: ${res.error || 'Check SMTP settings.'}`);
      }
    } catch (err: unknown) {
      setUserNotice(`Failed to send invite: ${getErrorMessage(err)}`);
    }
  };

  const [editingUserId, setEditingUserId] = useState<string | null>(null);
  const [editUserRole, setEditUserRole] = useState<string>('technician');
  const [editUserCustomRoleId, setEditUserCustomRoleId] = useState<string>('');
  const [editUserTenantId, setEditUserTenantId] = useState<string>('');
  const [editUserPassword, setEditUserPassword] = useState<string>('');
  const [editUserSsoOnly, setEditUserSsoOnly] = useState<boolean>(false);
  const [showSessionsDrawer, setShowSessionsDrawer] = useState(false);

  const [newRoleName, setNewRoleName] = useState('');
  const [newRoleDesc, setNewRoleDesc] = useState('');
  const [newRolePerms, setNewRolePerms] = useState<string[]>(['devices:read', 'alerts:triage', 'docs:write']);
  const [roleNotice, setRoleNotice] = useState<string | null>(null);
  const [editingRoleId, setEditingRoleId] = useState<string | null>(null);
  const [editRoleName, setEditRoleName] = useState('');
  const [editRoleDesc, setEditRoleDesc] = useState('');
  const [editRoleTier, setEditRoleTier] = useState('technician');
  const [editRolePerms, setEditRolePerms] = useState<string[]>([]);

  const [newTenantName, setNewTenantName] = useState('');
  const [newTenantContact, setNewTenantContact] = useState('');
  const [newSiteTenantId, setNewSiteTenantId] = useState('');
  const [newSiteName, setNewSiteName] = useState('');
  const [newSiteSubnet, setNewSiteSubnet] = useState('');
  const [editingSiteId, setEditingSiteId] = useState<string | null>(null);
  const [editSiteName, setEditSiteName] = useState('');
  const [editSiteSubnet, setEditSiteSubnet] = useState('');
  const [pendingDeleteSite, setPendingDeleteSite] = useState<Site | null>(null);
  const [deletingSite, setDeletingSite] = useState(false);

  const handleSaveEditSite = async (siteId: string) => {
    if (!editSiteName.trim()) {
      setClientActionNotice('Error: Site name cannot be empty.');
      return;
    }
    setClientActionNotice(null);
    try {
      const res = await updateSite(siteId, {
        name: editSiteName.trim(),
        subnet: editSiteSubnet.trim()
      });
      if (res.success) {
        setEditingSiteId(null);
        setClientActionNotice(`✓ Updated site "${editSiteName.trim()}" (${editSiteSubnet.trim() || 'no subnet'}).`);
        await refreshResources(['tenants', 'relays']);
      } else {
        setClientActionNotice(`Error updating site: ${res.error || 'Unknown error'}`);
      }
    } catch (err: unknown) {
      setClientActionNotice(`Error updating site: ${getErrorMessage(err)}`);
    }
  };

  const executeDeleteSite = async (site: Site, mode: 'orphan' | 'offboard') => {
    setDeletingSite(true);
    setClientActionNotice(null);
    try {
      const res = await deleteSite(site.id, mode);
      if (res.mfaRequired) {
        setPendingDeleteSite(null);
        requestMfaRetry({
          title: `Step-Up MFA: Remove Site "${site.name}" & Offboard Agents`,
          secretType: 'tenant_offboard',
          onVerified: () => void executeDeleteSite(site, mode)
        });
        return;
      }
      if (res.success) {
        setPendingDeleteSite(null);
        setClientActionNotice(
          mode === 'offboard'
            ? `✓ Removed site "${site.name}" and initiated offboarding for ${res.affectedDevices ?? 0} endpoint(s).`
            : `✓ Removed site "${site.name}" (${res.affectedDevices ?? 0} endpoint(s) moved to client root).`
        );
        await refreshResources(['tenants', 'relays']);
      } else {
        setClientActionNotice(`Error removing site: ${res.error || 'Unknown error'}`);
      }
    } catch (err: unknown) {
      setClientActionNotice(`Error removing site: ${getErrorMessage(err)}`);
    } finally {
      setDeletingSite(false);
    }
  };

  const handleRequestDeleteSite = (site: Site) => {
    const devCount = Number(site.device_count ?? 0);
    if (devCount <= 0) {
      requestConfirm({
        title: `Remove Site "${site.name}"`,
        description: `Remove empty site "${site.name}" (${site.subnet || 'no subnet'})? No devices are currently assigned to this site.`,
        confirmLabel: 'Remove Site',
        variant: 'danger',
        onConfirm: () => executeDeleteSite(site, 'orphan')
      });
      return;
    }
    setPendingDeleteSite(site);
  };
  const [clientActionNotice, setClientActionNotice] = useState<string | null>(null);

  const [editingTenantId, setEditingTenantId] = useState<string | null>(null);
  const [editTenantName, setEditTenantName] = useState('');
  const [editTenantEmail, setEditTenantEmail] = useState('');
  const [editingRelayTenantId, setEditingRelayTenantId] = useState<string | null>(null);
  const [savingRelayId, setSavingRelayId] = useState<string | null>(null);
  const [busyAction, setBusyAction] = useState<string | null>(null);

  const effectiveSiteTenantId =
    newSiteTenantId && assignableTenants.some((t) => t.id === newSiteTenantId)
      ? newSiteTenantId
      : assignableTenants[0]?.id || '';

  const effectiveNewUserTenantId =
    newUserTenantId && assignableTenants.some((t) => t.id === newUserTenantId)
      ? newUserTenantId
      : assignableTenants[0]?.id || '';

  const permCatalog =
    availablePermissions.filter((p) => p.includes(':')).length > 0
      ? availablePermissions.filter((p) => p.includes(':'))
      : [...ALL_GRANULAR_PERMISSIONS];

  const handleAddUser = async () => {
    if (busyAction === 'add_user') return;
    setUserNotice(null);
    if (!newUserEmail.trim() || !newUserName.trim()) {
      setUserNotice('Error: Name and email address are required.');
      return;
    }
    const sendInvite = !newUserSsoOnly && newUserPassword.length === 0;
    if (!newUserSsoOnly && !sendInvite && newUserPassword.length < 10) {
      setUserNotice('Error: Initial password must be at least 10 characters (or leave it empty to email an invite).');
      return;
    }
    if (newUserRole === 'client_admin' && !effectiveNewUserTenantId) {
      setUserNotice('Error: Client Admin accounts must be scoped to an active Client organization.');
      return;
    }
    setBusyAction('add_user');
    try {
      const res = await createUser({
        username: newUserName.trim(),
        email: newUserEmail.trim(),
        ...(newUserSsoOnly
          ? { ssoOnly: true }
          : sendInvite
            ? { sendInvite: true }
            : { password: newUserPassword }),
        role: newUserRole,
        custom_role_id: newUserCustomRoleId || null,
        tenant_id: newUserRole === 'client_admin' ? effectiveNewUserTenantId : null
      });
      if (res.mfaRequired) {
        requestMfaRetry({
          title: 'Step-Up MFA: Provision RBAC Account',
          secretType: 'rbac_user_create',
          onVerified: () => handleAddUser()
        });
        return;
      }
      if (res.success !== false && res.user) {
        setNewUserEmail('');
        setNewUserName('');
        setNewUserPassword('');
        setNewUserSsoOnly(false);
        setNewUserCustomRoleId('');
        const invite = (res as { invite?: { sent: boolean; error?: string } }).invite;
        setUserNotice(
          newUserSsoOnly || res.user.sso_only
            ? `✓ Created SSO-only account ${res.user.email} (${formatRoleLabel(res.user.role)}). They can sign in via SSO once their verified email matches.`
            : invite
            ? invite.sent
              ? `✓ Created ${res.user.email} and emailed an invite to set their password.`
              : `Created ${res.user.email}, but the invite email was not sent (${invite.error || 'check SMTP settings'}).`
            : res.recoveryCodes?.length
            ? `✓ Created ${res.user.email} (${res.user.role}). Initial MFA Recovery Codes: ${res.recoveryCodes.join(', ')}`
            : `✓ Created ${res.user.email} (${res.user.role}).`
        );
        await refreshResources(['users', 'activeSessions']);
      } else if (res.approvalRequired) {
        setNewUserEmail('');
        setNewUserName('');
        setNewUserPassword('');
        setNewUserSsoOnly(false);
        setNewUserCustomRoleId('');
        setUserNotice(`⏳ ${res.message || 'User creation queued for Dual-Control approval.'}`);
      } else {
        setUserNotice(`Failed to create user: ${res.error || 'Unknown error'}`);
      }
    } catch (err: unknown) {
      setUserNotice(`Failed to create user: ${getErrorMessage(err)}`);
    } finally {
      setBusyAction(null);
    }
  };

  const handleSaveEditUser = async (userId: string) => {
    setUserNotice(null);
    if (editUserRole === 'client_admin' && !editUserTenantId) {
      setUserNotice('Error: Client Admin accounts must be scoped to a specific Client organization.');
      return;
    }
    const targetUser = users.find((x) => x.id === userId);
    const payload: {
      role?: string;
      custom_role_id?: string | null;
      tenant_id?: string | null;
      password?: string;
      ssoOnly?: boolean;
    } = {
      role: editUserRole,
      custom_role_id: editUserCustomRoleId || null,
      ...(editUserRole === 'sso' ? {} : { tenant_id: editUserRole === 'client_admin' ? editUserTenantId : null })
    };
    if (editUserSsoOnly) {
      payload.ssoOnly = true;
    } else if (targetUser?.sso_only && !editUserSsoOnly) {
      if (editUserPassword.trim().length < 10) {
        setUserNotice('Provide a password (10+ characters) when switching an SSO-only account to local password sign-in.');
        return;
      }
      payload.ssoOnly = false;
      payload.password = editUserPassword.trim();
    } else if (editUserPassword.trim()) {
      if (editUserPassword.trim().length < 10) {
        setUserNotice('New password must be at least 10 characters.');
        return;
      }
      payload.password = editUserPassword.trim();
    }
    try {
      const res = await updateUser(userId, payload);
      if (res.mfaRequired) {
        requestMfaRetry({
          title: 'Step-Up MFA: Modify RBAC User Account',
          secretType: 'rbac_user_update',
          onVerified: () => handleSaveEditUser(userId)
        });
        return;
      }
      if (res.success) {
        setEditingUserId(null);
        setEditUserPassword('');
        setUserNotice(`✓ Updated account role & permissions for ${res.user?.email || userId}.`);
        await refreshResources(['users', 'activeSessions']);
      } else if (res.approvalRequired) {
        setEditingUserId(null);
        setEditUserPassword('');
        setUserNotice(`⏳ ${res.message || 'User update queued for Dual-Control approval.'}`);
      } else {
        setUserNotice(`Failed to update user: ${res.error || 'Unknown error'}`);
      }
    } catch (err: unknown) {
      setUserNotice(`Failed to update user: ${getErrorMessage(err)}`);
    }
  };

  const executeResetUserMfa = async (userId: string, username: string) => {
    setUserNotice(null);
    try {
      const res = await resetUserMfa(userId);
      if (res.mfaRequired) {
        requestMfaRetry({
          title: `Step-Up MFA: Reset Authenticator for ${username}`,
          secretType: 'rbac_reset_mfa',
          onVerified: () => executeResetUserMfa(userId, username)
        });
        return;
      }
      if (res.success) {
        setUserNotice(
          `✓ Reset TOTP MFA for ${username}. New Secret: ${res.totpSecret || 'provisioned'} • Recovery Codes: ${(res.recoveryCodes || []).join(', ')}`
        );
        if (mfaResetNoticeTimerRef.current) clearTimeout(mfaResetNoticeTimerRef.current);
        mfaResetNoticeTimerRef.current = setTimeout(() => {
          setUserNotice((cur) => (cur && cur.includes('New Secret:') ? null : cur));
          mfaResetNoticeTimerRef.current = null;
        }, 5 * 60_000);
        await refreshResources(['users']);
      } else {
        setUserNotice(`Failed to reset MFA: ${res.error || 'Unknown error'}`);
      }
    } catch (err: unknown) {
      setUserNotice(`Failed to reset MFA: ${getErrorMessage(err)}`);
    }
  };

  const handleResetUserMfa = (userId: string, username: string) => {
    requestConfirm({
      title: `Reset TOTP MFA for "${username}"`,
      description: `Invalidates ${username}'s current authenticator secret and generates a fresh TOTP secret and single-use recovery codes. The user will need to re-enroll their authenticator app.`,
      confirmLabel: 'Reset User MFA',
      variant: 'warning',
      onConfirm: () => executeResetUserMfa(userId, username)
    });
  };

  const handleDeleteUser = (id: string, username: string) => {
    requestConfirm({
      title: `Delete User "${username}"`,
      description: `Permanently delete user account "${username}"? Active sessions for this account will stop working immediately.`,
      confirmLabel: 'Delete Account',
      variant: 'danger',
      onConfirm: async () => {
        setUserNotice(null);
        try {
          const res = await deleteUser(id);
          if (res.success === false || res.error) {
            setUserNotice(`Cannot delete user: ${res.error || 'Operation rejected by server.'}`);
            return;
          }
          setUserNotice('✓ User account removed.');
          await refreshResources(['users', 'activeSessions']);
        } catch (err: unknown) {
          setUserNotice(`Cannot delete user: ${getErrorMessage(err)}`);
        }
      }
    });
  };

  const executeOffboardClient = async (
    t: Tenant,
    mode: 'archive_preserve' | 'permanent_delete'
  ) => {
    setClientActionNotice(null);
    try {
      const res = await offboardTenant(t.id, {
        mode: mode === 'archive_preserve' ? 'archive_client' : 'delete_client_permanently',
        reason:
          mode === 'archive_preserve'
            ? 'Client offboarded to Data Archive Vault'
            : 'Explicit admin permanent client deletion'
      });
      if (res.mfaRequired) {
        requestMfaRetry({
          title:
            mode === 'archive_preserve'
              ? `Step-Up MFA: Offboard Client "${t.name}"`
              : `Step-Up MFA: Permanently Delete Client "${t.name}"`,
          secretType: 'tenant_offboard',
          onVerified: () => executeOffboardClient(t, mode)
        });
        return;
      }
      if (res.success) {
        setClientActionNotice(`✓ ${res.message}`);
        await refreshResources(['tenants', 'relays']);
      } else if (res.approvalRequired) {
        setClientActionNotice(`⏳ ${res.message || 'Client offboarding queued for Dual-Control approval.'}`);
      } else {
        setClientActionNotice(`Failed to offboard client: ${res.error || 'Unknown error'}`);
      }
    } catch (err: unknown) {
      setClientActionNotice(`Failed to offboard client: ${getErrorMessage(err)}`);
    }
  };

  const handleOffboardClient = (t: Tenant, mode: 'archive_preserve' | 'permanent_delete') => {
    const isArchive = mode === 'archive_preserve';
    requestConfirm({
      title: isArchive ? `Offboard "${t.name}" to Archive Vault` : `Permanently Delete "${t.name}"`,
      description: isArchive
        ? `Offboard client "${t.name}" into the Data Archive Vault? All endpoints, BitLocker recovery keys, LAPS history, and notes will be preserved in their last-known state while online agents cleanly uninstall.`
        : `PERMANENTLY DELETE client "${t.name}"? A decommission record will be stored so any offline agent that reconnects later will automatically uninstall itself, and all client records will be permanently purged.`,
      confirmLabel: isArchive ? 'Offboard to Archive' : 'Delete Client Permanently',
      variant: isArchive ? 'warning' : 'danger',
      onConfirm: () => executeOffboardClient(t, mode)
    });
  };

  const handleReactivateClient = async (t: Tenant) => {
    setClientActionNotice(null);
    try {
      const res = await reactivateTenant(t.id);
      if (res.success) {
        setClientActionNotice(`✓ ${res.message}`);
        await refreshResources(['tenants', 'relays']);
      } else {
        setClientActionNotice(`Failed to reactivate client: ${res.error || 'Unknown error'}`);
      }
    } catch (err: unknown) {
      setClientActionNotice(`Failed to reactivate client: ${getErrorMessage(err)}`);
    }
  };

  const handleAddTenant = async () => {
    if (busyAction === 'add_tenant') return;
    setClientActionNotice(null);
    if (!newTenantName.trim()) {
      setClientActionNotice('Error: Client organization name is required.');
      return;
    }
    setBusyAction('add_tenant');
    try {
      const res = await createTenant({
        name: newTenantName.trim(),
        contact_email: newTenantContact.trim()
      });
      if (res.success === false) {
        setClientActionNotice(`Failed to create client: ${res.error || 'Unknown error'}`);
        return;
      }
      setNewTenantName('');
      setNewTenantContact('');
      setClientActionNotice('✓ Client organization created.');
      await refreshResources(['tenants', 'relays']);
    } catch (err: unknown) {
      setClientActionNotice(`Failed to create client: ${getErrorMessage(err)}`);
    } finally {
      setBusyAction(null);
    }
  };

  const handleAddSite = async () => {
    if (busyAction === 'add_site') return;
    setClientActionNotice(null);
    if (!newSiteName.trim() || !effectiveSiteTenantId) {
      setClientActionNotice('Error: Select an active client organization and enter a site name.');
      return;
    }
    setBusyAction('add_site');
    try {
      const res = await createSite({
        tenant_id: effectiveSiteTenantId,
        name: newSiteName.trim(),
        subnet: newSiteSubnet.trim()
      });
      if (res.success === false) {
        setClientActionNotice(`Failed to create site: ${res.error || 'Unknown error'}`);
        return;
      }
      setNewSiteName('');
      setNewSiteSubnet('');
      setClientActionNotice('✓ Branch site created.');
      await refreshResources(['tenants', 'relays']);
    } catch (err: unknown) {
      setClientActionNotice(`Failed to create site: ${getErrorMessage(err)}`);
    } finally {
      setBusyAction(null);
    }
  };

  const handleSaveEditTenant = async (tenantId: string) => {
    setClientActionNotice(null);
    if (!editTenantName.trim()) {
      setClientActionNotice('Error: Client organization name is required.');
      return;
    }
    try {
      const res = await updateTenant(tenantId, {
        name: editTenantName.trim(),
        contact_email: editTenantEmail.trim()
      });
      if (res.success) {
        setEditingTenantId(null);
        setClientActionNotice(`✓ Updated client "${editTenantName.trim()}".`);
        await refreshResources(['tenants']);
      } else {
        setClientActionNotice(`Failed to update client: ${res.error || 'Unknown error'}`);
      }
    } catch (err: unknown) {
      setClientActionNotice(`Failed to update client: ${getErrorMessage(err)}`);
    }
  };

  const handleCreateCustomRole = async () => {
    if (busyAction === 'create_role') return;
    setRoleNotice(null);
    const validSelectedPerms = newRolePerms.filter(
      (p) => p.includes(':') && (permCatalog.includes(p) || (ALL_GRANULAR_PERMISSIONS as readonly string[]).includes(p))
    );
    if (!newRoleName.trim() || validSelectedPerms.length === 0) {
      setRoleNotice('Error: Role name and at least one permission are required.');
      return;
    }
    setBusyAction('create_role');
    try {
      const res = await createCustomRole({
        name: newRoleName.trim(),
        description: newRoleDesc.trim(),
        permissions: validSelectedPerms
      });
      if (res.success !== false) {
        setNewRoleName('');
        setNewRoleDesc('');
        setRoleNotice(`✓ Custom RBAC Role "${res.role?.name || newRoleName.trim()}" created.`);
        await refreshResources(['customRoles']);
      } else {
        setRoleNotice(`Failed to create role: ${res.error || 'Unknown error'}`);
      }
    } catch (err: unknown) {
      setRoleNotice(`Failed to create role: ${getErrorMessage(err)}`);
    } finally {
      setBusyAction(null);
    }
  };

  const handleSaveEditRole = async (role: CustomRole) => {
    setRoleNotice(null);
    if (!editRoleName.trim()) {
      setRoleNotice('Error: Role name is required.');
      return;
    }
    const isProtectedSuper = role.id === 'role-super-admin' || role.id === 'role-msp-super-admin';
    try {
      const res = await updateCustomRole(role.id, {
        name: editRoleName.trim(),
        description: editRoleDesc.trim(),
        ...(isProtectedSuper ? {} : { base_tier: editRoleTier, permissions: editRolePerms })
      });
      if (res.mfaRequired) {
        requestMfaRetry({
          title: `Step-Up MFA: Update Role "${role.name}"`,
          secretType: 'rbac_role_update',
          onVerified: () => handleSaveEditRole(role)
        });
        return;
      }
      if (res.success) {
        setEditingRoleId(null);
        setRoleNotice(res.note ? `✓ ${res.note}` : `✓ Updated role "${res.role?.name || editRoleName.trim()}".`);
        await refreshResources(['customRoles']);
      } else {
        setRoleNotice(`Failed to update role: ${res.error || 'Unknown error'}`);
      }
    } catch (err: unknown) {
      setRoleNotice(`Failed to update role: ${getErrorMessage(err)}`);
    }
  };

  const handleDeleteCustomRole = (cr: CustomRole) => {
    requestConfirm({
      title: `Delete Custom Role "${cr.name}"`,
      description: `Delete custom role "${cr.name}"? Users assigned to this role will fall back to their base role permissions.`,
      confirmLabel: 'Delete Role',
      variant: 'danger',
      onConfirm: async () => {
        setRoleNotice(null);
        try {
          const res = await deleteCustomRole(cr.id);
          if (!res.success) {
            setRoleNotice(`Failed to delete role: ${extractApiError(res)}`);
            return;
          }
          setRoleNotice(`✓ Deleted custom role "${cr.name}".`);
          await refreshResources(['customRoles']);
        } catch (err: unknown) {
          setRoleNotice(`Failed to delete role: ${getErrorMessage(err)}`);
        }
      }
    });
  };

  return (
    <>
      <SectionHeader
        title="1. Users, Clients & Roles"
        subtitle="Manage user accounts, role permissions, and client organizations."
        accentColor="var(--primary)"
      />

      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(460px, 1fr))', gap: '1.5rem' }}>
        {/* RBAC Technicians */}
        <div className="glass-card" style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.65rem', flexWrap: 'wrap' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.65rem' }}>
              <Users size={20} color="var(--primary)" />
              <div>
                <h3 style={{ fontSize: '1.05rem', fontWeight: 600, margin: 0 }}>Role-Based Access Control (RBAC)</h3>
                <span style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>Manage Super Admins, Technicians, Auditors &amp; Custom Roles</span>
              </div>
            </div>
            <button
              type="button"
              className="btn-glass"
              style={{ fontSize: '0.73rem', padding: '0.28rem 0.65rem' }}
              onClick={() => setShowSessionsDrawer(!showSessionsDrawer)}
            >
              <LogOut size={13} /> Active Sessions ({activeSessions.length})
            </button>
          </div>

          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(195px, 1fr))', gap: '0.5rem', alignItems: 'center' }}>
            <input
              type="text"
              className="glass-input"
              style={{ fontSize: '0.78rem' }}
              placeholder="Full Name"
              value={newUserName}
              onChange={(e) => setNewUserName(e.target.value)}
            />
            <input
              type="email"
              className="glass-input"
              style={{ fontSize: '0.78rem' }}
              placeholder="Email Address"
              value={newUserEmail}
              onChange={(e) => setNewUserEmail(e.target.value)}
            />
            <input
              type="password"
              className="glass-input"
              style={{
                fontSize: '0.78rem',
                opacity: newUserSsoOnly ? 0.5 : 1,
                cursor: newUserSsoOnly ? 'not-allowed' : undefined
              }}
              placeholder={newUserSsoOnly ? 'SSO-Only (disabled)' : 'Password (10+ chars) or blank'}
              title={
                newUserSsoOnly
                  ? 'Disabled — signs in with SSO only'
                  : 'Enter a password (10+ chars), or leave blank to email an invite'
              }
              disabled={newUserSsoOnly}
              value={newUserPassword}
              onChange={(e) => setNewUserPassword(e.target.value)}
            />
            <select
              className="glass-select"
              style={{ fontSize: '0.78rem' }}
              value={newUserRole}
              onChange={(e) => {
                const nextRole = e.target.value as 'super_admin' | 'technician' | 'client_admin' | 'auditor' | 'sso';
                setNewUserRole(nextRole);
                if (nextRole === 'sso' && newUserPassword === '') {
                  setNewUserSsoOnly(true);
                }
                if (nextRole === 'client_admin' && !newUserTenantId && assignableTenants[0]?.id) {
                  setNewUserTenantId(assignableTenants[0].id);
                }
              }}
            >
              <option value="technician">Technician</option>
              <option value="super_admin">MSP Super Admin</option>
              <option value="auditor">Read-Only Auditor</option>
              <option value="client_admin">Client Admin (Tenant Scoped)</option>
              <option value="sso">Managed by SSO</option>
            </select>
            <label
              style={{
                display: 'inline-flex',
                alignItems: 'center',
                gap: '0.45rem',
                fontSize: '0.76rem',
                color: 'var(--text-main)',
                cursor: 'pointer',
                gridColumn: '1 / -1'
              }}
            >
              <input
                type="checkbox"
                checked={newUserSsoOnly}
                onChange={(e) => {
                  const checked = e.target.checked;
                  setNewUserSsoOnly(checked);
                  if (checked) setNewUserPassword('');
                }}
              />
              <span>SSO-Only Account (no local password)</span>
            </label>
            {!newUserSsoOnly && (
              <div style={{ fontSize: '0.72rem', color: 'var(--text-dim)', gridColumn: '1 / -1' }}>
                Leave Password blank to email an invite link so the user can set their own password.
              </div>
            )}
            {newUserSsoOnly && (
              <div style={{ fontSize: '0.72rem', color: 'var(--text-dim)', gridColumn: '1 / -1' }}>
                Signs in through SSO only (matched by verified email). Local password sign-in, password invites, and local password resets are permanently blocked.
              </div>
            )}
            {newUserRole === 'sso' && (
              <div style={{ fontSize: '0.72rem', color: 'var(--text-dim)', gridColumn: '1 / -1' }}>
                SSO group rules choose this person&apos;s role when they first sign in with SSO. Until then the account is Read-Only Auditor, so it has no extra access.
              </div>
            )}
            {newUserRole !== 'sso' && (
              <div style={{ fontSize: '0.72rem', color: 'var(--text-dim)', gridColumn: '1 / -1' }}>
                A role you choose here is set by hand, and SSO groups will not change it. Pick &quot;Managed by SSO&quot; to let SSO group rules decide instead.
              </div>
            )}
            {customRoles.length > 0 && (
              <select
                className="glass-select"
                style={{ fontSize: '0.78rem' }}
                value={newUserCustomRoleId}
                onChange={(e) => setNewUserCustomRoleId(e.target.value)}
              >
                <option value="">Default Role Permissions</option>
                {customRoles.map((cr) => (
                  <option key={cr.id} value={cr.id}>
                    Custom: {cr.name}
                  </option>
                ))}
              </select>
            )}
            {newUserRole === 'client_admin' && (
              <select
                className="glass-select"
                style={{ fontSize: '0.78rem' }}
                value={effectiveNewUserTenantId}
                onChange={(e) => setNewUserTenantId(e.target.value)}
              >
                <option value="">-- Select Client --</option>
                {assignableTenants.map((t) => (
                  <option key={t.id} value={t.id}>
                    {t.name}
                  </option>
                ))}
              </select>
            )}
            <button type="button" className="btn-glass btn-primary" style={{ fontSize: '0.78rem', justifyContent: 'center' }} onClick={handleAddUser}>
              <Plus size={14} /> Add
            </button>
          </div>

          {userNotice && (
            <div
              style={{
                padding: '0.55rem 0.8rem',
                borderRadius: '6px',
                background: isErrorMessage(userNotice) ? 'rgba(239, 68, 68, 0.14)' : 'rgba(16, 185, 129, 0.12)',
                border: `1px solid ${isErrorMessage(userNotice) ? 'rgba(239, 68, 68, 0.35)' : 'rgba(16, 185, 129, 0.35)'}`,
                fontSize: '0.75rem',
                color: isErrorMessage(userNotice) ? 'var(--accent-danger)' : 'var(--accent-success)',
                wordBreak: 'break-word',
                display: 'flex',
                justifyContent: 'space-between',
                alignItems: 'center',
                gap: '0.6rem'
              }}
            >
              <span>{userNotice}</span>
              <button
                type="button"
                className="btn-glass"
                style={{ fontSize: '0.68rem', padding: '0.18rem 0.45rem', flexShrink: 0 }}
                onClick={clearUserNotice}
              >
                Dismiss
              </button>
            </div>
          )}

          {showSessionsDrawer && (
            <div style={{ padding: '0.65rem 0.85rem', borderRadius: '8px', background: 'rgba(148, 163, 184, 0.08)', border: '1px solid var(--glass-border)', display: 'flex', flexDirection: 'column', gap: '0.4rem', maxHeight: '160px', overflowY: 'auto' }}>
              <strong style={{ fontSize: '0.75rem', color: 'var(--primary)' }}>Active Authenticated Sessions</strong>
              {activeSessions.map((sess) => (
                <div key={sess.sessionPrefix} style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', fontSize: '0.72rem', gap: '0.5rem' }}>
                  <span>
                    <strong>{sess.username}</strong> ({formatRoleLabel(sess.role)}) • <code>{sess.sessionPrefix}</code>
                    {currentSessionPrefix === sess.sessionPrefix && (
                      <span style={{ color: 'var(--accent-success)', marginLeft: '0.35rem', fontWeight: 700 }}>(Current)</span>
                    )}
                    {sess.ipAddress ? ` • ${sess.ipAddress}` : ''}
                  </span>
                  <button
                    type="button"
                    className="btn-glass"
                    style={{ padding: '0.15rem 0.45rem', fontSize: '0.68rem', color: 'var(--accent-danger)' }}
                    onClick={() => {
                      requestConfirm({
                        title: 'Revoke Active Session',
                        description: `Revoke active session ${sess.sessionPrefix} for ${sess.username}? That device will be signed out immediately.`,
                        confirmLabel: 'Revoke Session',
                        variant: 'danger',
                        onConfirm: async () => {
                          try {
                            const res = await revokeActiveSession(sess.sessionPrefix);
                            if (!res.success) {
                              setUserNotice(`Failed to revoke session: ${extractApiError(res)}`);
                              return;
                            }
                            setUserNotice('✓ Active session revoked.');
                            await refreshResources(['activeSessions']);
                          } catch (err: unknown) {
                            setUserNotice(`Failed to revoke session: ${getErrorMessage(err)}`);
                          }
                        }
                      });
                    }}
                  >
                    Revoke
                  </button>
                </div>
              ))}
            </div>
          )}

          <div className="table-wrapper">
            <table className="glass-table">
              <thead>
                <tr>
                  <th>Name / Email</th>
                  <th>Role</th>
                  <th>Scope</th>
                  <th style={{ textAlign: 'right' }}>Action</th>
                </tr>
              </thead>
              <tbody>
                {users.map((u) => {
                  const editableTenants = tenants.filter(
                    (t) => isAssignableTenant(t) || t.id === editUserTenantId
                  );
                  return (
                    <React.Fragment key={u.id}>
                      <tr>
                        <td>
                          <div style={{ fontWeight: 600, fontSize: '0.8rem', display: 'flex', alignItems: 'center', gap: '0.4rem', flexWrap: 'wrap' }}>
                            <span>{u.username}</span>
                            {u.sso_only && (
                              <span
                                className="status-pill"
                                style={{
                                  fontSize: '0.62rem',
                                  padding: '0.1rem 0.4rem',
                                  background: 'rgba(0, 242, 254, 0.12)',
                                  border: '1px solid rgba(0, 242, 254, 0.35)',
                                  color: 'var(--primary)'
                                }}
                              >
                                SSO-Only
                              </span>
                            )}
                          </div>
                          <div style={{ fontSize: '0.7rem', color: 'var(--text-dim)' }}>{u.email}</div>
                        </td>
                        <td>
                          <span className="status-pill status-reboot" style={{ fontSize: '0.68rem' }}>
                            {formatRoleLabel(u.role)}
                          </span>
                          {u.custom_role_name && (
                            <div style={{ fontSize: '0.66rem', color: 'var(--primary)', marginTop: '0.15rem' }}>
                              +{u.custom_role_name}
                            </div>
                          )}
                          <div style={{ fontSize: '0.66rem', color: 'var(--text-dim)', marginTop: '0.15rem' }}>
                            {u.role_manual ? 'Set by hand (SSO groups ignored)' : 'Managed by SSO groups'}
                          </div>
                        </td>
                        <td>
                          <span style={{ fontSize: '0.72rem', color: 'var(--accent-success)' }}>
                            {u.tenant_name || 'Global MSP'}
                          </span>
                        </td>
                        <td style={{ textAlign: 'right' }}>
                          <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.3rem' }}>
                            <button
                              type="button"
                              className="btn-glass btn-icon"
                              title="Edit Role / Reset Password"
                              onClick={() => {
                                if (editingUserId === u.id) {
                                  setEditingUserId(null);
                                } else {
                                  setEditingUserId(u.id);
                                  setEditUserRole(u.role_manual ? u.role : 'sso');
                                  setEditUserCustomRoleId(u.custom_role_id || '');
                                  setEditUserTenantId(u.tenant_id || '');
                                  setEditUserPassword('');
                                  setEditUserSsoOnly(Boolean(u.sso_only));
                                }
                              }}
                            >
                              <Edit3 size={13} />
                            </button>
                            {!u.sso_only && (
                              <button
                                type="button"
                                className="btn-glass btn-icon"
                                title="Resend Invite / Password Setup Link"
                                onClick={() => void handleResendInvite(u.id, u.email)}
                              >
                                <Mail size={13} />
                              </button>
                            )}
                            {!u.sso_only && (
                              <button
                                type="button"
                                className="btn-glass btn-icon"
                                title="Reset User TOTP MFA"
                                onClick={() => handleResetUserMfa(u.id, u.username)}
                              >
                                <KeyRound size={13} color="var(--accent-warning)" />
                              </button>
                            )}
                            {users.length > 1 && (
                              <button
                                type="button"
                                className="btn-glass btn-icon"
                                onClick={() => handleDeleteUser(u.id, u.username)}
                                title="Remove Account"
                              >
                                <Trash2 size={13} color="var(--accent-danger)" />
                              </button>
                            )}
                          </div>
                        </td>
                      </tr>
                      {editingUserId === u.id && (
                        <tr>
                          <td colSpan={4} style={{ background: 'rgba(56, 189, 248, 0.06)' }}>
                            <div style={{ display: 'flex', gap: '0.45rem', flexWrap: 'wrap', alignItems: 'center' }}>
                              <select
                                className="glass-select"
                                style={{ width: 'auto', fontSize: '0.74rem' }}
                                value={editUserRole}
                                onChange={(e) => {
                                  const nextRole = e.target.value;
                                  setEditUserRole(nextRole);
                                  if (nextRole === 'client_admin' && !editUserTenantId && assignableTenants[0]?.id) {
                                    setEditUserTenantId(assignableTenants[0].id);
                                  }
                                }}
                              >
                                <option value="technician">Technician</option>
                                <option value="super_admin">MSP Super Admin</option>
                                <option value="auditor">Read-Only Auditor</option>
                                <option value="client_admin">Client Admin</option>
                                <option value="sso">Managed by SSO</option>
                              </select>
                              {editUserRole === 'sso' && (
                                <div style={{ fontSize: '0.7rem', color: 'var(--text-dim)', flexBasis: '100%' }}>
                                  SSO group rules choose this person&apos;s role on their next SSO sign-in. Until then they keep their current role.
                                </div>
                              )}
                              <select
                                className="glass-select"
                                style={{ width: 'auto', fontSize: '0.74rem' }}
                                value={editUserCustomRoleId}
                                onChange={(e) => setEditUserCustomRoleId(e.target.value)}
                              >
                                <option value="">Default Role Matrix</option>
                                {customRoles.map((cr) => (
                                  <option key={cr.id} value={cr.id}>
                                    Custom: {cr.name}
                                  </option>
                                ))}
                              </select>
                              {editUserRole === 'client_admin' && (
                                <select
                                  className="glass-select"
                                  style={{ width: 'auto', fontSize: '0.74rem' }}
                                  value={editUserTenantId}
                                  onChange={(e) => setEditUserTenantId(e.target.value)}
                                >
                                  <option value="">-- Client --</option>
                                  {editableTenants.map((t) => (
                                    <option key={t.id} value={t.id}>
                                      {t.name}
                                    </option>
                                  ))}
                                </select>
                              )}
                              <label
                                style={{
                                  display: 'inline-flex',
                                  alignItems: 'center',
                                  gap: '0.35rem',
                                  fontSize: '0.73rem',
                                  color: 'var(--text-main)',
                                  cursor: 'pointer'
                                }}
                              >
                                <input
                                  type="checkbox"
                                  checked={editUserSsoOnly}
                                  onChange={(e) => {
                                    const checked = e.target.checked;
                                    setEditUserSsoOnly(checked);
                                    if (checked) setEditUserPassword('');
                                  }}
                                />
                                <span>SSO-Only</span>
                              </label>
                              <input
                                type="password"
                                className="glass-input"
                                style={{
                                  flex: 1,
                                  minWidth: '140px',
                                  fontSize: '0.74rem',
                                  opacity: editUserSsoOnly ? 0.5 : 1,
                                  cursor: editUserSsoOnly ? 'not-allowed' : undefined
                                }}
                                disabled={editUserSsoOnly}
                                placeholder={
                                  editUserSsoOnly
                                    ? 'Disabled — SSO-only account'
                                    : u.sso_only
                                      ? 'Required: new password (10+ chars) to enable local sign-in'
                                      : 'Optional new password (10+ chars)'
                                }
                                value={editUserPassword}
                                onChange={(e) => setEditUserPassword(e.target.value)}
                              />
                              <button
                                type="button"
                                className="btn-glass btn-primary"
                                style={{ fontSize: '0.73rem', padding: '0.28rem 0.65rem' }}
                                onClick={() => handleSaveEditUser(u.id)}
                              >
                                Save
                              </button>
                            </div>
                          </td>
                        </tr>
                      )}
                    </React.Fragment>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>

        {/* Client Tenants & Sites Management */}
        <div className="glass-card" style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.65rem' }}>
            <Building size={20} color="#f59e0b" />
            <div>
              <h3 style={{ fontSize: '1.05rem', fontWeight: 600, margin: 0 }}>Client Tenants &amp; Branch Sites</h3>
              <span style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>Create multi-tenant organizations and branch subnets</span>
            </div>
          </div>

          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(175px, 1fr))', gap: '0.5rem', alignItems: 'center' }}>
            <input
              type="text"
              className="glass-input"
              style={{ fontSize: '0.78rem' }}
              placeholder="Organization Name"
              value={newTenantName}
              onChange={(e) => setNewTenantName(e.target.value)}
            />
            <input
              type="email"
              className="glass-input"
              style={{ fontSize: '0.78rem' }}
              placeholder="Primary Contact Email"
              value={newTenantContact}
              onChange={(e) => setNewTenantContact(e.target.value)}
            />
            <button type="button" className="btn-glass btn-primary" style={{ fontSize: '0.78rem', justifyContent: 'center' }} onClick={handleAddTenant}>
              <Plus size={14} /> Client
            </button>
          </div>

          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(150px, 1fr))', gap: '0.5rem', alignItems: 'center' }}>
            <select
              className="glass-select"
              style={{ fontSize: '0.78rem' }}
              value={effectiveSiteTenantId}
              onChange={(e) => setNewSiteTenantId(e.target.value)}
            >
              <option value="">-- Select Client --</option>
              {assignableTenants.map((t) => (
                <option key={t.id} value={t.id}>
                  {t.name}
                </option>
              ))}
            </select>
            <input
              type="text"
              className="glass-input"
              style={{ fontSize: '0.78rem' }}
              placeholder="Site Name"
              value={newSiteName}
              onChange={(e) => setNewSiteName(e.target.value)}
            />
            <input
              type="text"
              className="glass-input"
              style={{ fontSize: '0.78rem' }}
              placeholder="Subnet CIDR"
              value={newSiteSubnet}
              onChange={(e) => setNewSiteSubnet(e.target.value)}
            />
            <button type="button" className="btn-glass" style={{ fontSize: '0.78rem', justifyContent: 'center' }} onClick={handleAddSite}>
              <Plus size={14} /> Site
            </button>
          </div>

          {clientActionNotice && (
            <div
              style={{
                padding: '0.55rem 0.85rem',
                borderRadius: '6px',
                background: isErrorMessage(clientActionNotice)
                  ? 'rgba(239, 68, 68, 0.14)'
                  : 'rgba(16, 185, 129, 0.12)',
                border: `1px solid ${isErrorMessage(clientActionNotice) ? 'rgba(239, 68, 68, 0.35)' : 'rgba(16, 185, 129, 0.35)'}`,
                fontSize: '0.76rem',
                color: isErrorMessage(clientActionNotice) ? 'var(--accent-danger)' : 'var(--accent-success)'
              }}
            >
              {clientActionNotice}
            </div>
          )}

          <div style={{ maxHeight: '320px', overflowY: 'auto', display: 'flex', flexDirection: 'column', gap: '0.45rem' }}>
            {tenants.map((t) => {
              const isArchived = t.lifecycle_state === 'archived';
              const isSystemClient =
                t.id === 't-unassigned' ||
                t.id === 't-quicksupport' ||
                Boolean(t.is_system_sandbox);
              const relayTenant = relayConfig?.tenants?.find((rt) => rt.id === t.id);
              const tenantSites = relayConfig?.sites?.filter((rs) => rs.tenantId === t.id) || [];
              const tenantCandidates = (relayConfig?.candidates || []).filter((c) => c.tenantId === t.id);
              return (
                <div
                  key={t.id}
                  style={{
                    padding: '0.6rem 0.85rem',
                    borderRadius: '6px',
                    background: isArchived ? 'rgba(245, 158, 11, 0.06)' : 'rgba(148, 163, 184, 0.06)',
                    border: `1px solid ${isArchived ? 'rgba(245, 158, 11, 0.35)' : 'var(--glass-border)'}`,
                    fontSize: '0.78rem'
                  }}
                >
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', fontWeight: 600, gap: '0.5rem', flexWrap: 'wrap' }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', flexWrap: 'wrap' }}>
                      <span>{t.name}</span>
                      {isSystemClient ? (
                        <span className="status-pill" style={{ fontSize: '0.64rem', background: 'rgba(148, 163, 184, 0.16)', color: 'var(--text-muted)' }}>
                          Built-In Pool
                        </span>
                      ) : (
                        <span className={`status-pill ${isArchived ? 'status-reboot' : 'status-online'}`} style={{ fontSize: '0.64rem' }}>
                          {isArchived ? 'Archived Vault (Last State Preserved)' : 'Active'}
                        </span>
                      )}
                      {!isSystemClient && relayTenant?.resolved?.relayDeviceId && (
                        <span
                          className="status-pill"
                          style={{
                            fontSize: '0.64rem',
                            background: relayTenant.resolved.online ? 'rgba(56, 189, 248, 0.14)' : 'rgba(239, 68, 68, 0.14)',
                            color: relayTenant.resolved.online ? 'var(--primary)' : 'var(--accent-danger)'
                          }}
                        >
                          Relay: {relayTenant.resolved.hostname} ({relayTenant.resolved.online ? 'Online' : 'Offline'})
                        </span>
                      )}
                    </div>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '0.4rem' }}>
                      <span style={{ color: 'var(--primary)', fontSize: '0.74rem' }}>{t.device_count} devices</span>
                      {!isSystemClient && (
                        <>
                          <button
                            type="button"
                            className="btn-glass"
                            style={{ padding: '0.2rem 0.5rem', fontSize: '0.68rem', borderColor: 'rgba(56, 189, 248, 0.4)', color: 'var(--primary)' }}
                            onClick={() => setEditingRelayTenantId(editingRelayTenantId === t.id ? null : t.id)}
                            title="Configure Primary & Fallback Network Relay Agents for this Client and Sites"
                          >
                            Relays
                          </button>
                          {!isArchived ? (
                            <button
                              type="button"
                              className="btn-glass"
                              style={{ padding: '0.2rem 0.5rem', fontSize: '0.68rem', borderColor: 'rgba(245, 158, 11, 0.45)', color: 'var(--accent-warning)' }}
                              title="Offboard client while keeping its entire last-known state (BitLocker keys, LAPS history, notes) in the Data Archive"
                              onClick={() => handleOffboardClient(t, 'archive_preserve')}
                            >
                              <Archive size={11} /> Offboard to Archive
                            </button>
                          ) : (
                            <button
                              type="button"
                              className="btn-glass"
                              style={{ padding: '0.2rem 0.5rem', fontSize: '0.68rem', borderColor: 'rgba(16, 185, 129, 0.45)', color: 'var(--accent-success)' }}
                              title="Reactivate archived client organization"
                              onClick={() => handleReactivateClient(t)}
                            >
                              Reactivate
                            </button>
                          )}
                          <button
                            type="button"
                            className="btn-glass btn-icon"
                            title="Edit Client Organization"
                            onClick={() => {
                              if (editingTenantId === t.id) {
                                setEditingTenantId(null);
                              } else {
                                setEditingTenantId(t.id);
                                setEditTenantName(t.name || '');
                                setEditTenantEmail(t.contact_email || '');
                              }
                            }}
                          >
                            <Edit3 size={12} />
                          </button>
                          <button
                            type="button"
                            className="btn-glass btn-icon"
                            title="Permanently delete client and schedule automatic uninstallation for any offline agents that reconnect"
                            onClick={() => handleOffboardClient(t, 'permanent_delete')}
                          >
                            <Trash2 size={12} color="var(--accent-danger)" />
                          </button>
                        </>
                      )}
                    </div>
                  </div>
                  <div style={{ fontSize: '0.7rem', color: 'var(--text-dim)', marginTop: '0.25rem', display: 'flex', flexDirection: 'column', gap: '0.3rem' }}>
                    {t.contact_email && <div>{t.contact_email}</div>}
                    {(t.sites || []).length > 0 ? (
                      <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.35rem', alignItems: 'center' }}>
                        <span>Sites:</span>
                        {(t.sites || []).map((s) => (
                          editingSiteId === s.id ? (
                            <div key={s.id} style={{ display: 'inline-flex', alignItems: 'center', gap: '0.3rem', flexWrap: 'wrap', padding: '0.2rem 0.35rem', borderRadius: '6px', background: 'rgba(56, 189, 248, 0.08)', border: '1px solid rgba(56, 189, 248, 0.3)' }}>
                              <input
                                type="text"
                                className="glass-input"
                                value={editSiteName}
                                onChange={(e) => setEditSiteName(e.target.value)}
                                placeholder="Site name"
                                style={{ width: '120px', padding: '0.16rem 0.4rem', fontSize: '0.7rem' }}
                              />
                              <input
                                type="text"
                                className="glass-input"
                                value={editSiteSubnet}
                                onChange={(e) => setEditSiteSubnet(e.target.value)}
                                placeholder="Subnet CIDR"
                                style={{ width: '125px', padding: '0.16rem 0.4rem', fontSize: '0.7rem' }}
                              />
                              <button type="button" className="btn-glass btn-primary" style={{ padding: '0.14rem 0.45rem', fontSize: '0.68rem' }} onClick={() => void handleSaveEditSite(s.id)}>
                                Save
                              </button>
                              <button type="button" className="btn-glass" style={{ padding: '0.14rem 0.4rem', fontSize: '0.68rem' }} onClick={() => setEditingSiteId(null)}>
                                Cancel
                              </button>
                            </div>
                          ) : (
                            <span
                              key={s.id}
                              style={{
                                display: 'inline-flex',
                                alignItems: 'center',
                                gap: '0.3rem',
                                padding: '0.14rem 0.45rem',
                                borderRadius: '999px',
                                background: 'rgba(148, 163, 184, 0.1)',
                                border: '1px solid var(--glass-border)',
                                color: 'var(--text-main)',
                                fontSize: '0.69rem'
                              }}
                            >
                              <span>{s.name} ({s.subnet || 'No subnet'})</span>
                              {typeof s.device_count === 'number' && s.device_count > 0 && (
                                <span style={{ color: 'var(--primary)', fontSize: '0.65rem' }}>{s.device_count}</span>
                              )}
                              {!isSystemClient && (
                                <>
                                  <button
                                    type="button"
                                    title="Edit site name & subnet"
                                    style={{ background: 'none', border: 'none', color: 'var(--text-muted)', cursor: 'pointer', padding: 0, display: 'inline-flex' }}
                                    onClick={() => {
                                      setEditingSiteId(s.id);
                                      setEditSiteName(s.name || '');
                                      setEditSiteSubnet(s.subnet || '');
                                    }}
                                  >
                                    <Edit3 size={10} />
                                  </button>
                                  <button
                                    type="button"
                                    title="Remove site"
                                    style={{ background: 'none', border: 'none', color: 'var(--accent-danger)', cursor: 'pointer', padding: 0, display: 'inline-flex' }}
                                    onClick={() => handleRequestDeleteSite(s)}
                                  >
                                    <Trash2 size={10} />
                                  </button>
                                </>
                              )}
                            </span>
                          )
                        ))}
                      </div>
                    ) : (
                      !isSystemClient && <div>Sites: None</div>
                    )}
                  </div>
                  {editingTenantId === t.id && (
                    <div style={{ marginTop: '0.55rem', display: 'flex', gap: '0.45rem', flexWrap: 'wrap', paddingTop: '0.5rem', borderTop: '1px solid var(--glass-border)' }}>
                      <input
                        type="text"
                        className="glass-input"
                        style={{ flex: 1, fontSize: '0.74rem' }}
                        value={editTenantName}
                        onChange={(e) => setEditTenantName(e.target.value)}
                        placeholder="Client Name"
                      />
                      <input
                        type="email"
                        className="glass-input"
                        style={{ flex: 1, fontSize: '0.74rem' }}
                        value={editTenantEmail}
                        onChange={(e) => setEditTenantEmail(e.target.value)}
                        placeholder="Contact Email"
                      />
                      <button type="button" className="btn-glass btn-primary" style={{ fontSize: '0.72rem', padding: '0.28rem 0.6rem' }} onClick={() => handleSaveEditTenant(t.id)}>
                        Save
                      </button>
                      <button type="button" className="btn-glass" style={{ fontSize: '0.72rem', padding: '0.28rem 0.55rem' }} onClick={() => setEditingTenantId(null)}>
                        Cancel
                      </button>
                    </div>
                  )}
                  {editingRelayTenantId === t.id && (
                    <div style={{ marginTop: '0.6rem', paddingTop: '0.55rem', borderTop: '1px solid var(--glass-border)', display: 'flex', flexDirection: 'column', gap: '0.5rem' }}>
                      <div style={{ fontSize: '0.72rem', fontWeight: 600, color: 'var(--primary)' }}>
                        Client Default Relays ({t.name}) — Precedence: Site Primary → Site Fallback → Client Primary → Client Fallback
                      </div>
                      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(190px, 1fr))', gap: '0.45rem' }}>
                        <div>
                          <label style={{ fontSize: '0.68rem', color: 'var(--text-dim)', display: 'block', marginBottom: '0.15rem' }}>Client Primary Relay</label>
                          <select
                            className="glass-select"
                            style={{ fontSize: '0.72rem' }}
                            disabled={savingRelayId === t.id}
                            value={relayTenant?.primaryRelayDeviceId || ''}
                            onChange={async (e) => {
                              setSavingRelayId(t.id);
                              try {
                                const res = await updateTenantRelays(t.id, {
                                  primaryRelayDeviceId: e.target.value || null,
                                  fallbackRelayDeviceId: relayTenant?.fallbackRelayDeviceId || null
                                });
                                if (!res.success) {
                                  setClientActionNotice(`Failed: ${res.error || 'Unknown error'}`);
                                } else {
                                  setClientActionNotice(`✓ Updated primary relay for ${t.name}.`);
                                  await refreshResources(['relays']);
                                }
                              } catch (err: unknown) {
                                setClientActionNotice(`Failed to update primary relay: ${getErrorMessage(err)}`);
                              } finally {
                                setSavingRelayId(null);
                              }
                            }}
                          >
                            <option value="">-- Unassigned (Direct) --</option>
                            {tenantCandidates.map((c) => (
                              <option key={c.id} value={c.id}>
                                {c.hostname} — {c.ipAddress || formatOsLabel(c.osType)} ({formatDeviceStatus(c.status)})
                              </option>
                            ))}
                          </select>
                        </div>
                        <div>
                          <label style={{ fontSize: '0.68rem', color: 'var(--text-dim)', display: 'block', marginBottom: '0.15rem' }}>Client Fallback Relay</label>
                          <select
                            className="glass-select"
                            style={{ fontSize: '0.72rem' }}
                            disabled={savingRelayId === t.id}
                            value={relayTenant?.fallbackRelayDeviceId || ''}
                            onChange={async (e) => {
                              setSavingRelayId(t.id);
                              try {
                                const res = await updateTenantRelays(t.id, {
                                  primaryRelayDeviceId: relayTenant?.primaryRelayDeviceId || null,
                                  fallbackRelayDeviceId: e.target.value || null
                                });
                                if (!res.success) {
                                  setClientActionNotice(`Failed: ${res.error || 'Unknown error'}`);
                                } else {
                                  setClientActionNotice(`✓ Updated fallback relay for ${t.name}.`);
                                  await refreshResources(['relays']);
                                }
                              } catch (err: unknown) {
                                setClientActionNotice(`Failed to update fallback relay: ${getErrorMessage(err)}`);
                              } finally {
                                setSavingRelayId(null);
                              }
                            }}
                          >
                            <option value="">-- None --</option>
                            {tenantCandidates.map((c) => (
                              <option key={c.id} value={c.id}>
                                {c.hostname} — {c.ipAddress || formatOsLabel(c.osType)} ({formatDeviceStatus(c.status)})
                              </option>
                            ))}
                          </select>
                        </div>
                      </div>
                      {tenantSites.map((site) => (
                        <div key={site.id} style={{ padding: '0.4rem 0.55rem', borderRadius: '6px', background: 'rgba(148, 163, 184, 0.05)', display: 'grid', gridTemplateColumns: 'minmax(110px, 1fr) 1fr 1fr', gap: '0.45rem', alignItems: 'center' }}>
                          <span style={{ fontSize: '0.71rem', fontWeight: 600 }}>{site.name} ({site.subnet})</span>
                          <select
                            className="glass-select"
                            style={{ fontSize: '0.7rem' }}
                            disabled={savingRelayId === site.id}
                            value={site.primaryRelayDeviceId || ''}
                            onChange={async (e) => {
                              setSavingRelayId(site.id);
                              try {
                                const res = await updateSiteRelays(site.id, {
                                  primaryRelayDeviceId: e.target.value || null,
                                  fallbackRelayDeviceId: site.fallbackRelayDeviceId || null
                                });
                                if (!res.success) {
                                  setClientActionNotice(`Failed: ${res.error || 'Unknown error'}`);
                                } else {
                                  setClientActionNotice(`✓ Updated primary relay for site ${site.name}.`);
                                  await refreshResources(['relays']);
                                }
                              } catch (err: unknown) {
                                setClientActionNotice(`Failed to update site primary relay: ${getErrorMessage(err)}`);
                              } finally {
                                setSavingRelayId(null);
                              }
                            }}
                          >
                            <option value="">Site Primary: Inherit Client</option>
                            {tenantCandidates.map((c) => (
                              <option key={c.id} value={c.id}>{c.hostname} ({formatDeviceStatus(c.status)})</option>
                            ))}
                          </select>
                          <select
                            className="glass-select"
                            style={{ fontSize: '0.7rem' }}
                            disabled={savingRelayId === site.id}
                            value={site.fallbackRelayDeviceId || ''}
                            onChange={async (e) => {
                              setSavingRelayId(site.id);
                              try {
                                const res = await updateSiteRelays(site.id, {
                                  primaryRelayDeviceId: site.primaryRelayDeviceId || null,
                                  fallbackRelayDeviceId: e.target.value || null
                                });
                                if (!res.success) {
                                  setClientActionNotice(`Failed: ${res.error || 'Unknown error'}`);
                                } else {
                                  setClientActionNotice(`✓ Updated fallback relay for site ${site.name}.`);
                                  await refreshResources(['relays']);
                                }
                              } catch (err: unknown) {
                                setClientActionNotice(`Failed to update site fallback relay: ${getErrorMessage(err)}`);
                              } finally {
                                setSavingRelayId(null);
                              }
                            }}
                          >
                            <option value="">Site Fallback: None</option>
                            {tenantCandidates.map((c) => (
                              <option key={c.id} value={c.id}>{c.hostname} ({formatDeviceStatus(c.status)})</option>
                            ))}
                          </select>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </div>
      </div>

      {/* Built-In & Custom RBAC Role Matrix */}
      <div className="glass-card" style={{ display: 'flex', flexDirection: 'column', gap: '0.85rem' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.65rem' }}>
          <Shield size={20} color="var(--secondary)" />
          <div>
            <h3 style={{ fontSize: '1.05rem', fontWeight: 600, margin: 0 }}>Built-In &amp; Custom RBAC Role Matrix</h3>
            <span style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>
              Edit permissions on built-in system roles or create custom granular permission profiles ({customRoles.length} total roles)
            </span>
          </div>
        </div>

        <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap' }}>
          <input
            type="text"
            className="glass-input"
            style={{ flex: 1, fontSize: '0.76rem' }}
            placeholder="Role Name (e.g. Tier-1 NOC Analyst)"
            value={newRoleName}
            onChange={(e) => setNewRoleName(e.target.value)}
          />
          <input
            type="text"
            className="glass-input"
            style={{ flex: 1.2, fontSize: '0.76rem' }}
            placeholder="Description"
            value={newRoleDesc}
            onChange={(e) => setNewRoleDesc(e.target.value)}
          />
          <button type="button" className="btn-glass btn-primary" style={{ fontSize: '0.76rem' }} onClick={handleCreateCustomRole}>
            <Plus size={13} /> Create Role
          </button>
        </div>

        <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.35rem', maxHeight: '95px', overflowY: 'auto', padding: '0.45rem', borderRadius: '6px', background: 'rgba(148, 163, 184, 0.05)', border: '1px solid var(--glass-border)' }}>
          {permCatalog.map((perm) => {
            const checked = newRolePerms.includes(perm);
            return (
              <label key={perm} style={{ display: 'inline-flex', alignItems: 'center', gap: '0.3rem', fontSize: '0.7rem', padding: '0.15rem 0.45rem', borderRadius: '4px', background: checked ? 'rgba(167, 139, 250, 0.18)' : 'transparent', cursor: 'pointer' }}>
                <input
                  type="checkbox"
                  checked={checked}
                  onChange={(e) =>
                    setNewRolePerms((prev) =>
                      e.target.checked ? [...prev, perm] : prev.filter((p) => p !== perm)
                    )
                  }
                />
                <code>{perm}</code>
              </label>
            );
          })}
        </div>

        {roleNotice && (
          <div
            style={{
              fontSize: '0.74rem',
              color: isErrorMessage(roleNotice) ? 'var(--accent-danger)' : 'var(--accent-success)',
              padding: '0.45rem 0.7rem',
              borderRadius: '6px',
              background: isErrorMessage(roleNotice) ? 'rgba(239, 68, 68, 0.14)' : 'rgba(16, 185, 129, 0.12)',
              border: `1px solid ${isErrorMessage(roleNotice) ? 'rgba(239, 68, 68, 0.35)' : 'rgba(16, 185, 129, 0.35)'}`
            }}
          >
            {roleNotice}
          </div>
        )}

        <div style={{ display: 'flex', flexDirection: 'column', gap: '0.45rem', maxHeight: '340px', overflowY: 'auto' }}>
          {customRoles.map((cr) => {
            const isEditingThis = editingRoleId === cr.id;
            const isProtectedSuper = cr.id === 'role-super-admin' || cr.id === 'role-msp-super-admin';
            return (
              <div key={cr.id} style={{ padding: '0.55rem 0.75rem', borderRadius: '8px', background: 'rgba(148, 163, 184, 0.06)', border: '1px solid var(--glass-border)', fontSize: '0.76rem' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.5rem', flexWrap: 'wrap' }}>
                  <div>
                    <strong>{cr.name}</strong>{' '}
                    {cr.is_system && (
                      <span className="status-pill" style={{ fontSize: '0.62rem', background: 'rgba(56, 189, 248, 0.14)', color: 'var(--primary)', marginRight: '0.35rem' }}>
                        Built-in
                      </span>
                    )}
                    <span style={{ color: 'var(--text-dim)' }}>
                      ({formatRoleLabel(cr.base_tier || 'technician')} • {cr.permissions.length} {cr.permissions.length === 1 ? 'permission' : 'permissions'})
                    </span>
                    {cr.description && (
                      <div style={{ fontSize: '0.7rem', color: 'var(--text-muted)', marginTop: '0.15rem' }}>
                        {cr.description}
                      </div>
                    )}
                  </div>
                  <div style={{ display: 'flex', gap: '0.35rem', alignItems: 'center' }}>
                    <button
                      type="button"
                      className="btn-glass"
                      style={{ padding: '0.22rem 0.55rem', fontSize: '0.72rem' }}
                      onClick={() => {
                        if (isEditingThis) {
                          setEditingRoleId(null);
                        } else {
                          setEditingRoleId(cr.id);
                          setEditRoleName(cr.name);
                          setEditRoleDesc(cr.description || '');
                          setEditRoleTier(cr.base_tier || 'technician');
                          setEditRolePerms(isProtectedSuper ? [...ALL_GRANULAR_PERMISSIONS] : [...(cr.permissions || [])]);
                        }
                      }}
                    >
                      <Edit3 size={12} /> {isEditingThis ? 'Close' : 'Edit'}
                    </button>
                    {!cr.is_system && (
                      <button
                        type="button"
                        className="btn-glass btn-icon"
                        onClick={() => handleDeleteCustomRole(cr)}
                        title="Delete Custom Role"
                      >
                        <Trash2 size={12} color="var(--accent-danger)" />
                      </button>
                    )}
                  </div>
                </div>

                {isEditingThis && (
                  <div style={{ marginTop: '0.7rem', paddingTop: '0.65rem', borderTop: '1px solid var(--glass-border)', display: 'flex', flexDirection: 'column', gap: '0.6rem' }}>
                    <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap' }}>
                      <input
                        type="text"
                        className="glass-input"
                        style={{ flex: 1, fontSize: '0.75rem' }}
                        value={editRoleName}
                        onChange={(e) => setEditRoleName(e.target.value)}
                        placeholder="Role Name"
                      />
                      <input
                        type="text"
                        className="glass-input"
                        style={{ flex: 1.5, fontSize: '0.75rem' }}
                        value={editRoleDesc}
                        onChange={(e) => setEditRoleDesc(e.target.value)}
                        placeholder="Description"
                      />
                      {!isProtectedSuper && (
                        <select
                          className="glass-select"
                          style={{ width: 'auto', fontSize: '0.75rem' }}
                          value={editRoleTier}
                          onChange={(e) => setEditRoleTier(e.target.value)}
                        >
                          <option value="technician">Technician Tier</option>
                          <option value="auditor">Auditor Tier</option>
                          <option value="client_admin">Client Admin Tier</option>
                        </select>
                      )}
                    </div>

                    {isProtectedSuper ? (
                      <div style={{ fontSize: '0.72rem', color: 'var(--accent-warning)' }}>
                        Full administrative permissions are locked on the primary Super Admin role to prevent lockout; Name and Description are editable.
                      </div>
                    ) : (
                      <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.35rem', padding: '0.45rem', borderRadius: '6px', background: 'var(--surface-panel-muted)', border: '1px solid var(--glass-border)' }}>
                        {permCatalog.map((perm) => {
                          const checked = editRolePerms.includes(perm);
                          return (
                            <label key={perm} style={{ display: 'inline-flex', alignItems: 'center', gap: '0.3rem', fontSize: '0.69rem', padding: '0.15rem 0.45rem', borderRadius: '4px', background: checked ? 'rgba(167, 139, 250, 0.22)' : 'transparent', cursor: 'pointer' }}>
                              <input
                                type="checkbox"
                                checked={checked}
                                onChange={(e) =>
                                  setEditRolePerms((prev) =>
                                    e.target.checked ? [...prev, perm] : prev.filter((p) => p !== perm)
                                  )
                                }
                              />
                              <code>{perm}</code>
                            </label>
                          );
                        })}
                      </div>
                    )}

                    <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.45rem' }}>
                      <button type="button" className="btn-glass" style={{ fontSize: '0.73rem' }} onClick={() => setEditingRoleId(null)}>
                        Cancel
                      </button>
                      <button type="button" className="btn-glass btn-primary" style={{ fontSize: '0.73rem' }} onClick={() => handleSaveEditRole(cr)}>
                        Save Role Changes (MFA)
                      </button>
                    </div>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      </div>

      {pendingDeleteSite && (
        <div
          role="dialog"
          aria-modal="true"
          onClick={() => {
            if (!deletingSite) setPendingDeleteSite(null);
          }}
          style={{
            position: 'fixed',
            inset: 0,
            zIndex: 1300,
            background: 'rgba(2, 6, 23, 0.72)',
            backdropFilter: 'blur(6px)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            padding: '1rem'
          }}
        >
          <div
            className="glass-card"
            onClick={(e) => e.stopPropagation()}
            style={{ maxWidth: '460px', width: '100%', padding: '1.35rem', display: 'flex', flexDirection: 'column', gap: '0.9rem' }}
          >
            <h3 style={{ margin: 0, fontSize: '1.05rem', fontWeight: 700 }}>
              Remove Site &ldquo;{pendingDeleteSite.name}&rdquo;
            </h3>
            <p style={{ margin: 0, fontSize: '0.82rem', color: 'var(--text-muted)', lineHeight: 1.5 }}>
              This site currently has <strong>{pendingDeleteSite.device_count ?? 0}</strong> active endpoint(s).
              Choose whether to keep those agents under the client root (with no assigned site) or offboard and uninstall them:
            </p>
            <div style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem' }}>
              <button
                type="button"
                className="btn-glass btn-primary"
                disabled={deletingSite}
                onClick={() => void executeDeleteSite(pendingDeleteSite, 'orphan')}
                style={{ justifyContent: 'center' }}
              >
                Keep Agents (Move to Client Root)
              </button>
              <button
                type="button"
                className="btn-glass btn-danger"
                disabled={deletingSite}
                onClick={() => void executeDeleteSite(pendingDeleteSite, 'offboard')}
                style={{ justifyContent: 'center' }}
              >
                Offboard &amp; Uninstall Site Agents
              </button>
              <button
                type="button"
                className="btn-glass"
                disabled={deletingSite}
                onClick={() => setPendingDeleteSite(null)}
                style={{ justifyContent: 'center' }}
              >
                Cancel
              </button>
            </div>
          </div>
        </div>
      )}
    </>
  );
};
