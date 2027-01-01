import type { FastifyInstance } from 'fastify';
import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import { db, BRANDING_DIR_PATH } from '../../db/index.js';
import { deviceExecutor } from '../../services/agent/deviceExecutor.js';
import { agentSocketHub } from '../../services/agent/socketHub.js';
import { authenticateAgentRequest } from '../../services/agent/agentAuth.js';
import {
  resolveEffectiveDevicePolicy,
  resolveCacheBustedBrandingUrl,
  sanitizeEffectivePolicyForResponse,
  parsePolicyAlertRules,
  parsePolicyTrayMenuItems,
  parsePolicyBannerConfig,
  parsePolicyBlankScreenTheme,
  normalizeConsentTimeoutAction,
  normalizeChatArchiveMinRole,
  evaluateFleetAlertConditions
} from '../../services/policy/index.js';
import {
  encryptVaultSecret,
  decryptVaultSecret,
  maskSecretValue,
  isMaskedSecret
} from '../../services/vault/index.js';
import {
  checkRateLimit,
  isSuperAdminRole,
  isTechnicianOrAbove,
  canUserAccessTenant,
  getAllowedTenantIds,
  getActorUsername
} from '../../services/auth/index.js';
import {
  safeJsonParse,
  ensureDeviceTenantAccess,
  requireStepUpMfaIfEnforced,
  saveValidatedBrandingRasterImage,
  isValidOutboundHttpUrl,
  applyStrictNoCacheHeaders
} from './middleware.js';

export function registerPoliciesAndPatchesRoutes(server: FastifyInstance): void {
  // ============================================================================
  // Policies & 4-Tier Inheritance Hierarchy
  // ============================================================================
  const formatPolicyRowForResponse = (p: any) => ({
    ...p,
    is_active: p.tier === 'global' || p.tier === 'quicksupport' ? 1 : Number(p.is_active ?? 1),
    laps_static_password: maskSecretValue(p.laps_static_password),
    consent_skip_when_locked: Boolean(p.consent_skip_when_locked ?? 1),
    consent_skip_roles: safeJsonParse<string[]>(p.consent_skip_roles_json, ['Server', 'Domain Controller']),
    overrides: safeJsonParse<string[]>(p.overrides_json, []),
    alert_rules: parsePolicyAlertRules(p.alert_rules_json, p.tier, p.target_id),
    tray_menu_items: p.tray_menu_items_json ? parsePolicyTrayMenuItems(p.tray_menu_items_json) : null,
    banner_config: parsePolicyBannerConfig(p.banner_config_json),
    blank_screen_theme: p.blank_screen_theme_json ? parsePolicyBlankScreenTheme(p.blank_screen_theme_json) : null
  });

  const resolvePolicyTenantId = (tier?: string | null, targetId?: string | null): string | null => {
    if (!tier || tier === 'global' || tier === 'quicksupport') return null;
    if (tier === 'client') return targetId || null;
    if (tier === 'site' && targetId) {
      const s = db.prepare('SELECT tenant_id FROM sites WHERE id = ?').get(targetId) as { tenant_id?: string } | undefined;
      return s?.tenant_id || null;
    }
    if (tier === 'device' && targetId) {
      const d = db.prepare('SELECT tenant_id FROM devices WHERE id = ?').get(targetId) as { tenant_id?: string } | undefined;
      return d?.tenant_id || null;
    }
    return null;
  };

  server.get('/api/policies', async (request) => {
    const user = request.auth?.user;
    const rows = db
      .prepare(
        "SELECT * FROM policies ORDER BY CASE tier WHEN 'global' THEN 1 WHEN 'quicksupport' THEN 2 WHEN 'client' THEN 3 WHEN 'site' THEN 4 ELSE 5 END ASC"
      )
      .all() as any[];
    const visible = rows.filter((p) => {
      if (p.tier === 'global' || p.tier === 'quicksupport') return true;
      const pTenantId = resolvePolicyTenantId(p.tier, p.target_id);
      return pTenantId ? canUserAccessTenant(user, pTenantId) : isSuperAdminRole(user?.role);
    });
    return visible.map(formatPolicyRowForResponse);
  });

  const isValidTrayIconUrl = (rawUrl: string): boolean => {
    const trimmed = String(rawUrl || '').trim();
    if (!trimmed) return true;
    if (/[\x00-\x1f\x7f\\]/.test(trimmed)) return false;
    if (trimmed.startsWith('/branding/')) {
      if (trimmed.includes('..') || trimmed.startsWith('//')) return false;
      try {
        const parsed = new URL(trimmed, 'https://localhost.invalid');
        return parsed.origin === 'https://localhost.invalid' && parsed.pathname.startsWith('/branding/');
      } catch {
        return false;
      }
    }
    return isValidOutboundHttpUrl(trimmed);
  };

  const validatePolicyTrayUrls = (body: Record<string, any>): string | null => {
    if (body.tray_icon_url !== undefined && String(body.tray_icon_url || '').trim() !== '') {
      if (!isValidTrayIconUrl(String(body.tray_icon_url))) {
        return 'Invalid tray_icon_url: must use http://, https://, or /branding/.';
      }
    }
    if (body.tray_support_url !== undefined && String(body.tray_support_url || '').trim() !== '') {
      if (!isValidOutboundHttpUrl(String(body.tray_support_url))) {
        return 'Invalid tray_support_url: must use http:// or https://.';
      }
    }
    return null;
  };

  server.post('/api/policies/evaluate-conditions', async (request, reply) => {
    const rate = checkRateLimit(`eval-cond:${request.auth?.user?.id || request.ip}`, 10, 60_000);
    if (!rate.allowed) {
      return reply.status(429).send({
        error: `Too many condition evaluation requests. Retry in ${rate.retryAfterSec}s.`,
        retryAfterSec: rate.retryAfterSec
      });
    }
    const allowedTenants = getAllowedTenantIds(request.auth?.user);
    return await evaluateFleetAlertConditions(allowedTenants);
  });

  const OVERRIDABLE_POLICY_COLUMNS = [
    'telemetry_interval_sec',
    'require_remote_consent',
    'consent_timeout_sec',
    'consent_timeout_action',
    'consent_skip_when_locked',
    'consent_skip_roles_json',
    'auto_lock_on_disconnect',
    'chat_archive_min_role',
    'patch_schedule',
    'patch_reboot_enforcement',
    'self_healing_enabled',
    'max_snooze_hours',
    'force_reboot_after_snooze',
    'final_countdown_sec',
    'laps_enabled',
    'laps_auto_create_account',
    'laps_account_name',
    'laps_password_mode',
    'laps_password_length',
    'laps_complexity',
    'laps_passphrase_words',
    'laps_passphrase_separator',
    'laps_static_password',
    'laps_rotation_days',
    'laps_rotate_on_access',
    'laps_post_access_grace_hours',
    'laps_cleanup_old_account_on_rename',
    'laps_disable_builtin_sid500_admin',
    'laps_offboard_explicit_device_action',
    'laps_offboard_client_archived_action',
    'laps_offboard_client_deleted_action',
    'offboard_offline_auto_archive_days',
    'require_mfa_for_secrets',
    'telemetry_history_retention_days',
    'hardware_audit_enabled',
    'network_drift_detection_enabled',
    'self_healing_max_hourly_runs',
    'self_healing_alert_psa',
    'psa_flap_grace_minutes',
    'auto_patch_cve_min_cvss',
    'patch_ring',
    'patch_delay_days',
    'defender_managed',
    'bitlocker_enforced',
    'backup_policy_id',
    'os_patch_approval_json',
    'third_party_patch_approval_json',
    'required_software_json',
    'defender_policy_json',
    'tray_brand_name',
    'tray_icon_url',
    'tray_theme_mode',
    'tray_enabled',
    'tray_tooltip',
    'tray_support_url',
    'tray_support_phone',
    'tray_support_email',
    'tray_menu_items_json',
    'banner_config_json',
    'blank_screen_theme_json',
    'companion_auto_deploy'
  ];

  const normalizePolicyJsonField = (objVal: unknown, strVal: unknown, fallback: string): string => {
    if (objVal !== undefined) {
      return typeof objVal === 'string' ? objVal : JSON.stringify(objVal);
    }
    if (strVal !== undefined && strVal !== null) {
      return String(strVal);
    }
    return fallback;
  };

  server.post('/api/policies', async (request, reply) => {
    const body = (request.body || {}) as Record<string, any>;
    const tier = String(body.tier || 'client').trim().toLowerCase();
    if (!['global', 'role', 'client', 'site', 'device'].includes(tier)) {
      return reply.status(400).send({ error: `Invalid policy tier '${tier}'.` });
    }
    if ((tier === 'global' || tier === 'role') && !isSuperAdminRole(request.auth?.user.role)) {
      return reply.status(403).send({ error: 'Only MSP Super Admins can create global or role policies.' });
    }
    if (tier !== 'global' && tier !== 'role') {
      const targetTenantId = resolvePolicyTenantId(tier, body.target_id);
      if (!targetTenantId || !canUserAccessTenant(request.auth?.user, targetTenantId)) {
        return reply.status(403).send({ error: 'Forbidden for target policy scope.' });
      }
    }

    const weakensSecurity =
      body.require_mfa_for_secrets === false ||
      body.require_mfa_for_secrets === 0 ||
      (body.laps_static_password !== undefined &&
        !isMaskedSecret(String(body.laps_static_password)) &&
        String(body.laps_static_password).trim() !== '') ||
      body.laps_offboard_client_deleted_action !== undefined;
    if (weakensSecurity && !requireStepUpMfaIfEnforced(request, reply, null)) {
      return reply;
    }

    const trayUrlErr = validatePolicyTrayUrls(body);
    if (trayUrlErr) {
      return reply.status(400).send({ error: trayUrlErr });
    }

    const id = `pol-${crypto.randomUUID().slice(0, 8)}`;

    if (body.consent_skip_roles !== undefined && body.consent_skip_roles_json === undefined) {
      body.consent_skip_roles_json = JSON.stringify(
        Array.isArray(body.consent_skip_roles)
          ? body.consent_skip_roles.map((r: any) => String(r || '').trim()).filter(Boolean)
          : safeJsonParse<string[]>(String(body.consent_skip_roles || '[]'), ['Server', 'Domain Controller'])
      );
    }
    if (body.os_patch_approval !== undefined && body.os_patch_approval_json === undefined) {
      body.os_patch_approval_json = JSON.stringify(body.os_patch_approval);
    }
    if (body.third_party_patch_approval !== undefined && body.third_party_patch_approval_json === undefined) {
      body.third_party_patch_approval_json = JSON.stringify(body.third_party_patch_approval);
    }
    if (body.required_software !== undefined && body.required_software_json === undefined) {
      body.required_software_json = JSON.stringify(body.required_software);
    }
    if (body.defender_policy !== undefined && body.defender_policy_json === undefined) {
      body.defender_policy_json = JSON.stringify(body.defender_policy);
    }
    if (body.tray_menu_items !== undefined && body.tray_menu_items_json === undefined) {
      body.tray_menu_items_json = JSON.stringify(parsePolicyTrayMenuItems(JSON.stringify(body.tray_menu_items)));
    }
    if (body.banner_config !== undefined && body.banner_config_json === undefined) {
      body.banner_config_json = JSON.stringify(parsePolicyBannerConfig(JSON.stringify(body.banner_config)));
    }
    if (body.blank_screen_theme !== undefined && body.blank_screen_theme_json === undefined) {
      body.blank_screen_theme_json =
        body.blank_screen_theme === null
          ? null
          : JSON.stringify(parsePolicyBlankScreenTheme(JSON.stringify(body.blank_screen_theme)));
    }

    const explicitOverrides: string[] = Array.isArray(body.overrides)
      ? body.overrides
      : OVERRIDABLE_POLICY_COLUMNS.filter((col) => body[col] !== undefined);

    const staticPass =
      body.laps_static_password && !isMaskedSecret(String(body.laps_static_password))
        ? encryptVaultSecret(String(body.laps_static_password))
        : '';

    const alertRulesJson =
      body.alert_rules !== undefined
        ? JSON.stringify(body.alert_rules)
        : body.alert_rules_json !== undefined
          ? body.alert_rules_json
          : null;

    const trayMenuItemsJson =
      body.tray_menu_items_json !== undefined ? String(body.tray_menu_items_json) : null;

    const bannerConfigJson =
      body.banner_config_json !== undefined ? String(body.banner_config_json) : null;

    const blankScreenThemeJson =
      body.blank_screen_theme_json !== undefined
        ? body.blank_screen_theme_json === null
          ? null
          : String(body.blank_screen_theme_json)
        : null;

    const postDefenderVal = body.defender_managed ?? body.managed_defender_enabled;
    const postBitlockerVal = body.bitlocker_enforced ?? body.bitlocker_enforcement;
    const consentSkipRolesJson =
      body.consent_skip_roles_json !== undefined
        ? String(body.consent_skip_roles_json)
        : '["Server","Domain Controller"]';

    const isActivePost =
      tier === 'global' || tier === 'quicksupport'
        ? 1
        : body.is_active === true || body.is_active === 1
          ? 1
          : 0;

    db.prepare(`
      INSERT INTO policies (
        id, name, tier, target_id, is_active, telemetry_interval_sec, require_remote_consent,
        consent_timeout_sec, consent_timeout_action, consent_skip_when_locked, consent_skip_roles_json,
        auto_lock_on_disconnect, chat_archive_min_role, patch_schedule, patch_reboot_enforcement, self_healing_enabled,
        max_snooze_hours, force_reboot_after_snooze, final_countdown_sec,
        laps_enabled, laps_auto_create_account, laps_account_name, laps_password_mode,
        laps_password_length, laps_complexity, laps_passphrase_words, laps_passphrase_separator,
        laps_static_password, laps_rotation_days, laps_rotate_on_access, laps_post_access_grace_hours,
        laps_cleanup_old_account_on_rename, laps_disable_builtin_sid500_admin,
        laps_offboard_explicit_device_action, laps_offboard_client_archived_action,
        laps_offboard_client_deleted_action, offboard_offline_auto_archive_days,
        require_mfa_for_secrets, telemetry_history_retention_days,
        hardware_audit_enabled, network_drift_detection_enabled,
        self_healing_max_hourly_runs, self_healing_alert_psa,
        psa_flap_grace_minutes, auto_patch_cve_min_cvss,
        patch_ring, patch_delay_days, defender_managed, bitlocker_enforced, backup_policy_id,
        os_patch_approval_json, third_party_patch_approval_json, required_software_json, defender_policy_json,
        tray_brand_name, tray_icon_url, tray_theme_mode, tray_enabled,
        tray_tooltip, tray_support_url, tray_support_phone, tray_support_email,
        tray_menu_items_json, banner_config_json, blank_screen_theme_json, companion_auto_deploy,
        overrides_json, alert_rules_json
      ) VALUES (
        ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
      )
    `).run(
      id,
      body.name || 'Custom Tier Policy',
      tier,
      tier === 'global' ? null : body.target_id || null,
      isActivePost,
      Number(body.telemetry_interval_sec ?? 30),
      body.require_remote_consent !== undefined ? (body.require_remote_consent ? 1 : 0) : 1,
      Number(body.consent_timeout_sec ?? 30),
      normalizeConsentTimeoutAction(body.consent_timeout_action),
      body.consent_skip_when_locked !== undefined ? (body.consent_skip_when_locked ? 1 : 0) : 1,
      consentSkipRolesJson,
      body.auto_lock_on_disconnect !== undefined ? (body.auto_lock_on_disconnect ? 1 : 0) : 1,
      normalizeChatArchiveMinRole(body.chat_archive_min_role),
      body.patch_schedule || 'Tuesdays @ 02:00 AM',
      body.patch_reboot_enforcement || 'Prompt 4h, then force reboot',
      body.self_healing_enabled !== undefined ? (body.self_healing_enabled ? 1 : 0) : 1,
      Number(body.max_snooze_hours ?? 8),
      body.force_reboot_after_snooze !== undefined ? (body.force_reboot_after_snooze ? 1 : 0) : 1,
      Number(body.final_countdown_sec ?? 300),
      body.laps_enabled !== undefined ? (body.laps_enabled ? 1 : 0) : 1,
      body.laps_auto_create_account !== undefined ? (body.laps_auto_create_account ? 1 : 0) : 1,
      body.laps_account_name || 'LocalAdmin',
      body.laps_password_mode || 'random',
      Number(body.laps_password_length ?? 20),
      body.laps_complexity || 'alphanumeric_symbols',
      Number(body.laps_passphrase_words ?? 5),
      body.laps_passphrase_separator || '-',
      staticPass,
      Number(body.laps_rotation_days ?? 30),
      body.laps_rotate_on_access !== undefined ? (body.laps_rotate_on_access ? 1 : 0) : 1,
      Number(body.laps_post_access_grace_hours ?? 2),
      body.laps_cleanup_old_account_on_rename || 'disable',
      body.laps_disable_builtin_sid500_admin !== undefined ? (body.laps_disable_builtin_sid500_admin ? 1 : 0) : 1,
      body.laps_offboard_explicit_device_action || 'remove_account',
      body.laps_offboard_client_archived_action || 'keep_account_rotate_final',
      body.laps_offboard_client_deleted_action || 'remove_account',
      Number(body.offboard_offline_auto_archive_days ?? 14),
      body.require_mfa_for_secrets !== undefined ? (body.require_mfa_for_secrets ? 1 : 0) : 1,
      Number(body.telemetry_history_retention_days ?? 90),
      body.hardware_audit_enabled !== undefined ? (body.hardware_audit_enabled ? 1 : 0) : 1,
      body.network_drift_detection_enabled !== undefined ? (body.network_drift_detection_enabled ? 1 : 0) : 1,
      Number(body.self_healing_max_hourly_runs ?? 3),
      body.self_healing_alert_psa !== undefined ? (body.self_healing_alert_psa ? 1 : 0) : 1,
      Number(body.psa_flap_grace_minutes ?? 15),
      Number(body.auto_patch_cve_min_cvss ?? 8.0),
      String(body.patch_ring || 'production'),
      Number(body.patch_delay_days ?? 0),
      postDefenderVal !== undefined ? (postDefenderVal ? 1 : 0) : 1,
      postBitlockerVal !== undefined ? (postBitlockerVal ? 1 : 0) : 0,
      body.backup_policy_id || null,
      normalizePolicyJsonField(body.os_patch_approval, body.os_patch_approval_json, '{}'),
      normalizePolicyJsonField(body.third_party_patch_approval, body.third_party_patch_approval_json, '{}'),
      normalizePolicyJsonField(body.required_software, body.required_software_json, '[]'),
      normalizePolicyJsonField(body.defender_policy, body.defender_policy_json, '{}'),
      String(body.tray_brand_name || ''),
      String(body.tray_icon_url || ''),
      String(body.tray_theme_mode || ''),
      body.tray_enabled !== undefined ? (body.tray_enabled ? 1 : 0) : 1,
      String(body.tray_tooltip || ''),
      String(body.tray_support_url || ''),
      String(body.tray_support_phone || ''),
      String(body.tray_support_email || ''),
      trayMenuItemsJson,
      bannerConfigJson,
      blankScreenThemeJson,
      body.companion_auto_deploy !== undefined ? (body.companion_auto_deploy ? 1 : 0) : 0,
      JSON.stringify(explicitOverrides),
      alertRulesJson
    );

    const saved = db.prepare('SELECT * FROM policies WHERE id = ?').get(id) as any;
    const trayPushCount = agentSocketHub.broadcastTrayConfigForScope({ tier, targetId: body.target_id || null });
    return { success: true, policy: formatPolicyRowForResponse(saved), trayPushCount };
  });

  server.delete('/api/policies/:id', async (request, reply) => {
    const { id } = request.params as { id: string };
    const existing = db.prepare('SELECT tier, target_id FROM policies WHERE id = ?').get(id) as
      | { tier?: string; target_id?: string | null }
      | undefined;
    if (!existing) {
      return reply.status(404).send({ success: false, error: 'Policy not found' });
    }
    if (id === 'pol-global' || existing.tier === 'global') {
      return reply.status(400).send({ success: false, error: 'Cannot delete the Global MSP Baseline policy' });
    }
    if (id === 'pol-quicksupport' || existing.tier === 'quicksupport') {
      return reply.status(400).send({ success: false, error: 'Cannot delete the built-in QuickSupport branding profile' });
    }
    if (existing.tier === 'role') {
      if (!isSuperAdminRole(request.auth?.user.role)) {
        return reply.status(403).send({ success: false, error: 'Only MSP Super Admins can delete role-tier policies.' });
      }
    } else {
      const existingTenant = resolvePolicyTenantId(existing.tier, existing.target_id);
      if (existingTenant ? !canUserAccessTenant(request.auth?.user, existingTenant) : !isSuperAdminRole(request.auth?.user.role)) {
        return reply.status(403).send({ success: false, error: 'Forbidden for target policy scope.' });
      }
    }
    db.prepare('DELETE FROM policies WHERE id = ?').run(id);
    const trayPushCount = agentSocketHub.broadcastTrayConfigForScope({
      tier: existing.tier || 'global',
      targetId: existing.target_id || null
    });
    return { success: true, trayPushCount };
  });

  server.get('/api/policies/effective/:deviceId', async (request, reply) => {
    const { deviceId } = request.params as { deviceId: string };
    if (!ensureDeviceTenantAccess(request, reply, deviceId).allowed) return reply;
    return sanitizeEffectivePolicyForResponse(resolveEffectiveDevicePolicy(deviceId));
  });

  server.put('/api/policies/:id', async (request, reply) => {
    const { id } = request.params as { id: string };
    const body = (request.body || {}) as Record<string, any>;
    const existing = db.prepare('SELECT * FROM policies WHERE id = ?').get(id) as any;
    if (!existing) {
      return reply.status(404).send({ success: false, error: 'Policy not found' });
    }

    if ((existing.tier === 'global' || existing.tier === 'quicksupport' || existing.tier === 'role') && !isSuperAdminRole(request.auth?.user.role)) {
      return reply.status(403).send({ success: false, error: 'Only MSP Super Admins can modify global, QuickSupport, or role policies.' });
    }
    if (existing.tier !== 'global' && existing.tier !== 'quicksupport' && existing.tier !== 'role') {
      const existingTenant = resolvePolicyTenantId(existing.tier, existing.target_id);
      if (existingTenant ? !canUserAccessTenant(request.auth?.user, existingTenant) : !isSuperAdminRole(request.auth?.user.role)) {
        return reply.status(403).send({ success: false, error: 'Forbidden for target policy scope.' });
      }
    }

    const nextTier = body.tier !== undefined ? String(body.tier).trim().toLowerCase() : String(existing.tier || 'client').toLowerCase();
    const nextTargetId = body.target_id !== undefined ? body.target_id : existing.target_id;
    const existingTier = String(existing.tier || '').toLowerCase();
    if (
      (existingTier === 'global' || existingTier === 'quicksupport') &&
      (nextTier !== existingTier || (body.target_id !== undefined && String(body.target_id || '') !== String(existing.target_id || '')))
    ) {
      return reply.status(400).send({ success: false, error: 'Base Global and QuickSupport policies cannot change tier or target.' });
    }
    if (existingTier !== 'global' && existingTier !== 'quicksupport' && (nextTier === 'global' || nextTier === 'quicksupport')) {
      return reply.status(400).send({ success: false, error: 'Cannot change a custom policy into a base Global or QuickSupport policy.' });
    }
    if (nextTier !== 'global' && nextTier !== 'quicksupport' && !String(nextTargetId || '').trim()) {
      return reply.status(400).send({ success: false, error: 'A target scope is required for non-global policies.' });
    }
    if (!['global', 'quicksupport', 'role', 'client', 'site', 'device'].includes(nextTier)) {
      return reply.status(400).send({ success: false, error: `Invalid policy tier '${nextTier}'.` });
    }
    if ((nextTier === 'global' || nextTier === 'quicksupport' || nextTier === 'role') && !isSuperAdminRole(request.auth?.user.role)) {
      return reply.status(403).send({ success: false, error: 'Only MSP Super Admins can target global, QuickSupport, or role policy tiers.' });
    }
    if (nextTier !== 'global' && nextTier !== 'quicksupport' && nextTier !== 'role') {
      const nextTenant = resolvePolicyTenantId(nextTier, nextTargetId);
      const isUnchangedScope = nextTier === String(existing.tier || '').toLowerCase() && nextTargetId === existing.target_id;
      if (nextTenant ? !canUserAccessTenant(request.auth?.user, nextTenant) : !(isUnchangedScope && isSuperAdminRole(request.auth?.user.role))) {
        return reply.status(403).send({ success: false, error: 'Forbidden for target policy scope.' });
      }
    }

    const incomingStaticPass =
      body.laps_static_password !== undefined ? String(body.laps_static_password).trim() : '';
    const existingPlainStaticPass = existing.laps_static_password
      ? decryptVaultSecret(existing.laps_static_password)
      : '';
    const changingStaticPass =
      body.laps_static_password !== undefined &&
      !isMaskedSecret(incomingStaticPass) &&
      incomingStaticPass !== '' &&
      incomingStaticPass !== existingPlainStaticPass;

    // Require Step-Up MFA before weakening MFA enforcement or changing LAPS static password / offboard rules
    const weakensSecurity =
      (body.require_mfa_for_secrets === false || body.require_mfa_for_secrets === 0) ||
      changingStaticPass ||
      body.laps_offboard_client_deleted_action !== undefined;
    if (weakensSecurity && !requireStepUpMfaIfEnforced(request, reply, null)) {
      return reply;
    }

    const trayUrlErr = validatePolicyTrayUrls(body);
    if (trayUrlErr) {
      return reply.status(400).send({ success: false, error: trayUrlErr });
    }

    const prevOverrides = new Set<string>(safeJsonParse<string[]>(existing.overrides_json, []));
    const normalizedTrayMenuJson =
      body.tray_menu_items !== undefined
        ? body.tray_menu_items === null
          ? null
          : JSON.stringify(parsePolicyTrayMenuItems(JSON.stringify(body.tray_menu_items)))
        : body.tray_menu_items_json !== undefined
          ? body.tray_menu_items_json
          : undefined;
    if (normalizedTrayMenuJson !== undefined) {
      body.tray_menu_items_json = normalizedTrayMenuJson;
    }
    const normalizedBannerConfigJson =
      body.banner_config !== undefined
        ? body.banner_config === null
          ? null
          : JSON.stringify(parsePolicyBannerConfig(JSON.stringify(body.banner_config)))
        : body.banner_config_json !== undefined
          ? body.banner_config_json
          : undefined;
    if (normalizedBannerConfigJson !== undefined) {
      body.banner_config_json = normalizedBannerConfigJson;
    }
    if (body.blank_screen_theme !== undefined && body.blank_screen_theme_json === undefined) {
      body.blank_screen_theme_json =
        body.blank_screen_theme === null
          ? null
          : JSON.stringify(parsePolicyBlankScreenTheme(JSON.stringify(body.blank_screen_theme)));
    }
    if (body.consent_skip_roles !== undefined && body.consent_skip_roles_json === undefined) {
      body.consent_skip_roles_json = JSON.stringify(
        Array.isArray(body.consent_skip_roles)
          ? body.consent_skip_roles.map((r: any) => String(r || '').trim()).filter(Boolean)
          : safeJsonParse<string[]>(String(body.consent_skip_roles || '[]'), ['Server', 'Domain Controller'])
      );
    }
    if (body.os_patch_approval !== undefined && body.os_patch_approval_json === undefined) {
      body.os_patch_approval_json = JSON.stringify(body.os_patch_approval);
    }
    if (body.third_party_patch_approval !== undefined && body.third_party_patch_approval_json === undefined) {
      body.third_party_patch_approval_json = JSON.stringify(body.third_party_patch_approval);
    }
    if (body.required_software !== undefined && body.required_software_json === undefined) {
      body.required_software_json = JSON.stringify(body.required_software);
    }
    if (body.defender_policy !== undefined && body.defender_policy_json === undefined) {
      body.defender_policy_json = JSON.stringify(body.defender_policy);
    }
    const newlyChanged = new Set<string>();
    for (const col of OVERRIDABLE_POLICY_COLUMNS) {
      if (col === 'laps_static_password') {
        const raw = body[col] !== undefined ? String(body[col]) : '';
        if (body[col] !== undefined && !isMaskedSecret(raw) && body[col] !== existing[col]) {
          prevOverrides.add(col);
          newlyChanged.add(col);
        }
        continue;
      }
      if (body[col] !== undefined && body[col] !== existing[col]) {
        if (body[col] !== null || (Array.isArray(body.overrides) && body.overrides.includes(col))) {
          prevOverrides.add(col);
          newlyChanged.add(col);
        } else {
          prevOverrides.delete(col);
        }
      }
    }
    const mergedOverrides =
      Array.isArray(body.overrides) && body.overridesExplicit === true
        ? Array.from(new Set(body.overrides.map((c: any) => String(c || '').trim()).filter(Boolean)))
        : Array.isArray(body.overrides)
          ? Array.from(
              new Set([
                ...body.overrides,
                ...(['tray_menu_items_json', 'banner_config_json', 'blank_screen_theme_json', 'laps_static_password'].filter((k) =>
                  newlyChanged.has(k)
                ))
              ])
            )
          : Array.from(prevOverrides);

    let staticPass = existing.laps_static_password ?? '';
    if (body.laps_static_password !== undefined) {
      const raw = String(body.laps_static_password);
      if (!isMaskedSecret(raw)) {
        staticPass = raw ? encryptVaultSecret(raw) : '';
      }
    }

    const updated = {
      name: body.name ?? existing.name,
      tier: nextTier,
      target_id: nextTier === 'global' ? null : nextTargetId,
      telemetry_interval_sec: body.telemetry_interval_sec ?? existing.telemetry_interval_sec,
      require_remote_consent:
        body.require_remote_consent !== undefined ? (body.require_remote_consent ? 1 : 0) : existing.require_remote_consent,
      consent_timeout_sec: body.consent_timeout_sec ?? existing.consent_timeout_sec,
      consent_timeout_action: normalizeConsentTimeoutAction(body.consent_timeout_action ?? existing.consent_timeout_action),
      consent_skip_when_locked:
        body.consent_skip_when_locked !== undefined
          ? (body.consent_skip_when_locked ? 1 : 0)
          : existing.consent_skip_when_locked ?? 1,
      consent_skip_roles_json:
        body.consent_skip_roles_json !== undefined
          ? String(body.consent_skip_roles_json)
          : existing.consent_skip_roles_json ?? '["Server","Domain Controller"]',
      auto_lock_on_disconnect:
        body.auto_lock_on_disconnect !== undefined ? (body.auto_lock_on_disconnect ? 1 : 0) : existing.auto_lock_on_disconnect,
      chat_archive_min_role:
        body.chat_archive_min_role !== undefined
          ? normalizeChatArchiveMinRole(body.chat_archive_min_role)
          : normalizeChatArchiveMinRole(existing.chat_archive_min_role),
      patch_schedule: body.patch_schedule ?? existing.patch_schedule,
      patch_reboot_enforcement: body.patch_reboot_enforcement ?? existing.patch_reboot_enforcement,
      self_healing_enabled:
        body.self_healing_enabled !== undefined ? (body.self_healing_enabled ? 1 : 0) : existing.self_healing_enabled,
      max_snooze_hours: body.max_snooze_hours !== undefined ? Number(body.max_snooze_hours) : existing.max_snooze_hours,
      force_reboot_after_snooze:
        body.force_reboot_after_snooze !== undefined
          ? (body.force_reboot_after_snooze ? 1 : 0)
          : existing.force_reboot_after_snooze,
      final_countdown_sec:
        body.final_countdown_sec !== undefined ? Number(body.final_countdown_sec) : existing.final_countdown_sec,
      laps_enabled: body.laps_enabled !== undefined ? (body.laps_enabled ? 1 : 0) : existing.laps_enabled,
      laps_auto_create_account:
        body.laps_auto_create_account !== undefined
          ? (body.laps_auto_create_account ? 1 : 0)
          : existing.laps_auto_create_account ?? 1,
      laps_account_name: body.laps_account_name ?? existing.laps_account_name,
      laps_password_mode: body.laps_password_mode ?? existing.laps_password_mode ?? 'random',
      laps_password_length:
        body.laps_password_length !== undefined ? Number(body.laps_password_length) : existing.laps_password_length,
      laps_complexity: body.laps_complexity ?? existing.laps_complexity,
      laps_passphrase_words:
        body.laps_passphrase_words !== undefined ? Number(body.laps_passphrase_words) : existing.laps_passphrase_words ?? 5,
      laps_passphrase_separator: body.laps_passphrase_separator ?? existing.laps_passphrase_separator ?? '-',
      laps_static_password: staticPass,
      laps_rotation_days:
        body.laps_rotation_days !== undefined ? Number(body.laps_rotation_days) : existing.laps_rotation_days,
      laps_rotate_on_access:
        body.laps_rotate_on_access !== undefined ? (body.laps_rotate_on_access ? 1 : 0) : existing.laps_rotate_on_access,
      laps_post_access_grace_hours:
        body.laps_post_access_grace_hours !== undefined
          ? Number(body.laps_post_access_grace_hours)
          : existing.laps_post_access_grace_hours,
      laps_cleanup_old_account_on_rename:
        body.laps_cleanup_old_account_on_rename ?? existing.laps_cleanup_old_account_on_rename ?? 'disable',
      laps_disable_builtin_sid500_admin:
        body.laps_disable_builtin_sid500_admin !== undefined
          ? (body.laps_disable_builtin_sid500_admin ? 1 : 0)
          : existing.laps_disable_builtin_sid500_admin ?? 1,
      laps_offboard_explicit_device_action:
        body.laps_offboard_explicit_device_action ?? existing.laps_offboard_explicit_device_action ?? 'remove_account',
      laps_offboard_client_archived_action:
        body.laps_offboard_client_archived_action ??
        existing.laps_offboard_client_archived_action ??
        'keep_account_rotate_final',
      laps_offboard_client_deleted_action:
        body.laps_offboard_client_deleted_action ?? existing.laps_offboard_client_deleted_action ?? 'remove_account',
      offboard_offline_auto_archive_days:
        body.offboard_offline_auto_archive_days !== undefined
          ? Number(body.offboard_offline_auto_archive_days)
          : existing.offboard_offline_auto_archive_days ?? 14,
      require_mfa_for_secrets:
        body.require_mfa_for_secrets !== undefined ? (body.require_mfa_for_secrets ? 1 : 0) : existing.require_mfa_for_secrets,
      telemetry_history_retention_days:
        body.telemetry_history_retention_days !== undefined
          ? Number(body.telemetry_history_retention_days)
          : existing.telemetry_history_retention_days,
      hardware_audit_enabled:
        body.hardware_audit_enabled !== undefined ? (body.hardware_audit_enabled ? 1 : 0) : existing.hardware_audit_enabled,
      network_drift_detection_enabled:
        body.network_drift_detection_enabled !== undefined
          ? (body.network_drift_detection_enabled ? 1 : 0)
          : existing.network_drift_detection_enabled,
      self_healing_max_hourly_runs:
        body.self_healing_max_hourly_runs !== undefined
          ? Number(body.self_healing_max_hourly_runs)
          : existing.self_healing_max_hourly_runs,
      self_healing_alert_psa:
        body.self_healing_alert_psa !== undefined ? (body.self_healing_alert_psa ? 1 : 0) : existing.self_healing_alert_psa,
      psa_flap_grace_minutes:
        body.psa_flap_grace_minutes !== undefined
          ? Number(body.psa_flap_grace_minutes)
          : existing.psa_flap_grace_minutes ?? 15,
      auto_patch_cve_min_cvss:
        body.auto_patch_cve_min_cvss !== undefined
          ? Number(body.auto_patch_cve_min_cvss)
          : existing.auto_patch_cve_min_cvss ?? 8.0,
      os_patch_approval_json:
        body.os_patch_approval_json !== undefined
          ? String(body.os_patch_approval_json)
          : existing.os_patch_approval_json ?? '{}',
      third_party_patch_approval_json:
        body.third_party_patch_approval_json !== undefined
          ? String(body.third_party_patch_approval_json)
          : existing.third_party_patch_approval_json ?? '{}',
      required_software_json:
        body.required_software_json !== undefined
          ? String(body.required_software_json)
          : existing.required_software_json ?? '[]',
      defender_policy_json:
        body.defender_policy_json !== undefined
          ? String(body.defender_policy_json)
          : existing.defender_policy_json ?? '{}',
      overrides_json: JSON.stringify(mergedOverrides),
      alert_rules_json:
        body.alert_rules !== undefined
          ? JSON.stringify(body.alert_rules)
          : body.alert_rules_json !== undefined
            ? body.alert_rules_json
            : existing.alert_rules_json ?? null
    };

    db.prepare(`
      UPDATE policies SET
        name = ?, tier = ?, target_id = ?, telemetry_interval_sec = ?,
        require_remote_consent = ?, consent_timeout_sec = ?, consent_timeout_action = ?,
        consent_skip_when_locked = ?, consent_skip_roles_json = ?,
        auto_lock_on_disconnect = ?, chat_archive_min_role = ?, patch_schedule = ?, patch_reboot_enforcement = ?,
        self_healing_enabled = ?, max_snooze_hours = ?, force_reboot_after_snooze = ?,
        final_countdown_sec = ?, laps_enabled = ?, laps_auto_create_account = ?,
        laps_account_name = ?, laps_password_mode = ?, laps_password_length = ?,
        laps_complexity = ?, laps_passphrase_words = ?, laps_passphrase_separator = ?,
        laps_static_password = ?, laps_rotation_days = ?, laps_rotate_on_access = ?,
        laps_post_access_grace_hours = ?, laps_cleanup_old_account_on_rename = ?,
        laps_disable_builtin_sid500_admin = ?, laps_offboard_explicit_device_action = ?,
        laps_offboard_client_archived_action = ?, laps_offboard_client_deleted_action = ?,
        offboard_offline_auto_archive_days = ?, require_mfa_for_secrets = ?,
        telemetry_history_retention_days = ?, hardware_audit_enabled = ?,
        network_drift_detection_enabled = ?, self_healing_max_hourly_runs = ?,
        self_healing_alert_psa = ?, psa_flap_grace_minutes = ?, auto_patch_cve_min_cvss = ?,
        os_patch_approval_json = ?, third_party_patch_approval_json = ?,
        required_software_json = ?, defender_policy_json = ?,
        overrides_json = ?, alert_rules_json = ?
      WHERE id = ?
    `).run(
      updated.name,
      updated.tier,
      updated.target_id,
      updated.telemetry_interval_sec,
      updated.require_remote_consent,
      updated.consent_timeout_sec,
      updated.consent_timeout_action,
      updated.consent_skip_when_locked,
      updated.consent_skip_roles_json,
      updated.auto_lock_on_disconnect,
      updated.chat_archive_min_role,
      updated.patch_schedule,
      updated.patch_reboot_enforcement,
      updated.self_healing_enabled,
      updated.max_snooze_hours,
      updated.force_reboot_after_snooze,
      updated.final_countdown_sec,
      updated.laps_enabled,
      updated.laps_auto_create_account,
      updated.laps_account_name,
      updated.laps_password_mode,
      updated.laps_password_length,
      updated.laps_complexity,
      updated.laps_passphrase_words,
      updated.laps_passphrase_separator,
      updated.laps_static_password,
      updated.laps_rotation_days,
      updated.laps_rotate_on_access,
      updated.laps_post_access_grace_hours,
      updated.laps_cleanup_old_account_on_rename,
      updated.laps_disable_builtin_sid500_admin,
      updated.laps_offboard_explicit_device_action,
      updated.laps_offboard_client_archived_action,
      updated.laps_offboard_client_deleted_action,
      updated.offboard_offline_auto_archive_days,
      updated.require_mfa_for_secrets,
      updated.telemetry_history_retention_days,
      updated.hardware_audit_enabled,
      updated.network_drift_detection_enabled,
      updated.self_healing_max_hourly_runs,
      updated.self_healing_alert_psa,
      updated.psa_flap_grace_minutes,
      updated.auto_patch_cve_min_cvss,
      updated.os_patch_approval_json,
      updated.third_party_patch_approval_json,
      updated.required_software_json,
      updated.defender_policy_json,
      updated.overrides_json,
      updated.alert_rules_json,
      id
    );

    if (body.is_active !== undefined && existingTier !== 'global' && existingTier !== 'quicksupport') {
      const nextActive = body.is_active === true || body.is_active === 1 ? 1 : 0;
      db.prepare('UPDATE policies SET is_active = ? WHERE id = ?').run(nextActive, id);
    }

    const defenderVal = body.defender_managed ?? body.managed_defender_enabled;
    const bitlockerVal = body.bitlocker_enforced ?? body.bitlocker_enforcement;
    if (
      body.patch_ring !== undefined ||
      body.patch_delay_days !== undefined ||
      defenderVal !== undefined ||
      bitlockerVal !== undefined ||
      body.backup_policy_id !== undefined ||
      body.tray_brand_name !== undefined ||
      body.tray_icon_url !== undefined ||
      body.tray_theme_mode !== undefined ||
      body.tray_enabled !== undefined ||
      body.tray_tooltip !== undefined ||
      body.tray_support_url !== undefined ||
      body.tray_support_phone !== undefined ||
      body.tray_support_email !== undefined ||
      body.tray_menu_items !== undefined ||
      body.tray_menu_items_json !== undefined ||
      body.banner_config !== undefined ||
      body.banner_config_json !== undefined ||
      body.blank_screen_theme !== undefined ||
      body.blank_screen_theme_json !== undefined ||
      body.companion_auto_deploy !== undefined
    ) {
      db.prepare(`
        UPDATE policies SET
          patch_ring = COALESCE(?, patch_ring),
          patch_delay_days = COALESCE(?, patch_delay_days),
          defender_managed = COALESCE(?, defender_managed),
          bitlocker_enforced = COALESCE(?, bitlocker_enforced),
          backup_policy_id = ?,
          tray_brand_name = COALESCE(?, tray_brand_name),
          tray_icon_url = COALESCE(?, tray_icon_url),
          tray_theme_mode = COALESCE(?, tray_theme_mode),
          tray_enabled = COALESCE(?, tray_enabled),
          tray_tooltip = COALESCE(?, tray_tooltip),
          tray_support_url = COALESCE(?, tray_support_url),
          tray_support_phone = COALESCE(?, tray_support_phone),
          tray_support_email = COALESCE(?, tray_support_email),
          tray_menu_items_json = ?,
          banner_config_json = ?,
          blank_screen_theme_json = ?,
          companion_auto_deploy = COALESCE(?, companion_auto_deploy)
        WHERE id = ?
      `).run(
        body.patch_ring ?? null,
        body.patch_delay_days != null ? Number(body.patch_delay_days) : null,
        defenderVal != null ? (defenderVal ? 1 : 0) : null,
        bitlockerVal != null ? (bitlockerVal ? 1 : 0) : null,
        body.backup_policy_id !== undefined ? body.backup_policy_id : existing.backup_policy_id ?? null,
        body.tray_brand_name !== undefined ? String(body.tray_brand_name) : null,
        body.tray_icon_url !== undefined ? String(body.tray_icon_url) : null,
        body.tray_theme_mode !== undefined ? String(body.tray_theme_mode) : null,
        body.tray_enabled !== undefined ? (body.tray_enabled ? 1 : 0) : null,
        body.tray_tooltip !== undefined ? String(body.tray_tooltip) : null,
        body.tray_support_url !== undefined ? String(body.tray_support_url) : null,
        body.tray_support_phone !== undefined ? String(body.tray_support_phone) : null,
        body.tray_support_email !== undefined ? String(body.tray_support_email) : null,
        body.tray_menu_items_json !== undefined ? body.tray_menu_items_json : existing.tray_menu_items_json ?? null,
        body.banner_config_json !== undefined ? body.banner_config_json : existing.banner_config_json ?? null,
        body.blank_screen_theme_json !== undefined
          ? body.blank_screen_theme_json
          : existing.blank_screen_theme_json ?? null,
        body.companion_auto_deploy !== undefined ? (body.companion_auto_deploy ? 1 : 0) : null,
        id
      );
    }

    const savedRow = db.prepare('SELECT * FROM policies WHERE id = ?').get(id) as any;
    let trayPushCount = agentSocketHub.broadcastTrayConfigForScope({
      tier: updated.tier,
      targetId: updated.target_id || null
    });
    if (
      String(existing.tier || '') !== String(updated.tier || '') ||
      String(existing.target_id || '') !== String(updated.target_id || '')
    ) {
      trayPushCount += agentSocketHub.broadcastTrayConfigForScope({
        tier: existing.tier || 'global',
        targetId: existing.target_id || null
      });
    }
    return {
      success: true,
      policy: formatPolicyRowForResponse(savedRow),
      trayPushCount
    };
  });

  server.post('/api/policies/:id/clone', async (request, reply) => {
    const { id } = request.params as { id: string };
    if (!isTechnicianOrAbove(request.auth?.user.role)) {
      return reply.status(403).send({ success: false, error: 'Technician role required to clone policies.' });
    }
    const source = db.prepare('SELECT * FROM policies WHERE id = ?').get(id) as any;
    if (!source) {
      return reply.status(404).send({ success: false, error: 'Source policy not found.' });
    }
    const srcTier = String(source.tier || '').toLowerCase();
    if (srcTier !== 'global' && srcTier !== 'quicksupport' && srcTier !== 'role') {
      const srcTenant = resolvePolicyTenantId(srcTier, source.target_id);
      if (srcTenant && !canUserAccessTenant(request.auth?.user, srcTenant)) {
        return reply.status(403).send({ success: false, error: 'Forbidden for source policy scope.' });
      }
    }

    const body = (request.body || {}) as {
      name?: string;
      tier?: string;
      target_id?: string;
      overrides?: string[];
    };
    const nextName = String(body.name || `${source.name} (Copy)`).trim();
    if (!nextName) {
      return reply.status(400).send({ success: false, error: 'Policy name is required.' });
    }
    const nextTier = String(body.tier || (srcTier === 'global' || srcTier === 'quicksupport' ? 'client' : srcTier))
      .trim()
      .toLowerCase();
    if (!['client', 'site', 'role', 'device'].includes(nextTier)) {
      return reply.status(400).send({ success: false, error: 'Cloned policies must target client, site, role, or device.' });
    }
    const nextTargetId = String(body.target_id || '').trim();
    if (!nextTargetId) {
      return reply.status(400).send({ success: false, error: 'Target scope is required for cloned policy.' });
    }
    if (nextTier === 'role' && !isSuperAdminRole(request.auth?.user.role)) {
      return reply.status(403).send({ success: false, error: 'Only MSP Super Admins can create role-tier policies.' });
    }
    if (nextTier !== 'role') {
      const destTenant = resolvePolicyTenantId(nextTier, nextTargetId);
      if (!destTenant || !canUserAccessTenant(request.auth?.user, destTenant)) {
        return reply.status(403).send({ success: false, error: 'Forbidden for target policy scope.' });
      }
    }

    const overridesJson = Array.isArray(body.overrides)
      ? JSON.stringify(Array.from(new Set(body.overrides.map((c) => String(c || '').trim()).filter(Boolean))))
      : srcTier === 'global' || srcTier === 'quicksupport'
        ? '[]'
        : String(source.overrides_json || '[]');

    const newId = `pol-${crypto.randomUUID().slice(0, 8)}`;
    const cols = (db.prepare('PRAGMA table_info(policies)').all() as Array<{ name: string }>).map((c) => c.name);
    const copyRow: Record<string, any> = { ...source };
    copyRow.id = newId;
    copyRow.name = nextName;
    copyRow.tier = nextTier;
    copyRow.target_id = nextTargetId;
    copyRow.overrides_json = overridesJson;
    if (cols.includes('is_active')) copyRow.is_active = 0;
    if (cols.includes('created_at')) delete copyRow.created_at;
    if (cols.includes('updated_at')) delete copyRow.updated_at;

    const insertCols = cols.filter((c) => Object.prototype.hasOwnProperty.call(copyRow, c));
    db.prepare(
      `INSERT INTO policies (${insertCols.join(', ')}) VALUES (${insertCols.map(() => '?').join(', ')})`
    ).run(...insertCols.map((c) => copyRow[c]));

    db.prepare(`
      INSERT INTO audit_logs (id, username, device_id, action, details)
      VALUES (?, ?, NULL, 'Policy Cloned', ?)
    `).run(
      `aud-polc-${crypto.randomUUID().slice(0, 8)}`,
      getActorUsername(request),
      `Cloned policy "${source.name}" (${id}) to "${nextName}" (${newId}, tier=${nextTier}, target=${nextTargetId}).`
    );

    const clonedRow = db.prepare('SELECT * FROM policies WHERE id = ?').get(newId) as any;
    return {
      success: true,
      id: newId,
      policy: formatPolicyRowForResponse(clonedRow)
    };
  });

  server.post('/api/policies/:id/tray-icon', async (request, reply) => {
    const { id } = request.params as { id: string };
    const existing = db.prepare('SELECT * FROM policies WHERE id = ?').get(id) as any;
    if (!existing) {
      return reply.status(404).send({ error: 'Policy not found' });
    }
    if ((existing.tier === 'global' || existing.tier === 'quicksupport' || existing.tier === 'role') && !isSuperAdminRole(request.auth?.user.role)) {
      return reply.status(403).send({ error: 'Only MSP Super Admins can modify Global, QuickSupport, or Role policy icons.' });
    }
    if (existing.tier !== 'global' && existing.tier !== 'quicksupport' && existing.tier !== 'role') {
      const existingTenant = resolvePolicyTenantId(existing.tier, existing.target_id);
      if (existingTenant ? !canUserAccessTenant(request.auth?.user, existingTenant) : !isSuperAdminRole(request.auth?.user.role)) {
        return reply.status(403).send({ error: 'Forbidden for target policy scope.' });
      }
    }

    const body = (request.body || {}) as { filename?: string; base64Data?: string };
    const trayUrlErr = validatePolicyTrayUrls(body);
    if (trayUrlErr) {
      return reply.status(400).send({ success: false, error: trayUrlErr });
    }

    const saved = saveValidatedBrandingRasterImage(body.base64Data, `policy-${id}`);
    if (!saved.ok) {
      return reply.status(saved.status).send({ error: saved.error });
    }

    const prevOverrides = new Set<string>(safeJsonParse<string[]>(existing.overrides_json, []));
    prevOverrides.add('tray_icon_url');
    const bustedUrl = resolveCacheBustedBrandingUrl(saved.url);
    db.prepare('UPDATE policies SET tray_icon_url = ?, overrides_json = ? WHERE id = ?').run(
      bustedUrl,
      JSON.stringify(Array.from(prevOverrides)),
      id
    );
    const trayPushCount = agentSocketHub.broadcastTrayConfigForScope({
      tier: existing.tier || 'global',
      targetId: existing.target_id || null
    });
    return { success: true, tray_icon_url: bustedUrl, trayPushCount };
  });

  const holdThemesDir = path.join(BRANDING_DIR_PATH, 'hold-themes');
  const validatePolicyHoldScope = (request: any, reply: any, existing: any): boolean => {
    if ((existing.tier === 'global' || existing.tier === 'quicksupport' || existing.tier === 'role') && !isSuperAdminRole(request.auth?.user.role)) {
      reply.status(403).send({ error: 'Only MSP Super Admins can modify Global, QuickSupport, or Role hold themes.' });
      return false;
    }
    if (existing.tier !== 'global' && existing.tier !== 'quicksupport' && existing.tier !== 'role') {
      const existingTenant = resolvePolicyTenantId(existing.tier, existing.target_id);
      if (existingTenant ? !canUserAccessTenant(request.auth?.user, existingTenant) : !isSuperAdminRole(request.auth?.user.role)) {
        reply.status(403).send({ error: 'Forbidden for target policy scope.' });
        return false;
      }
    }
    return true;
  };

  server.post(
    '/api/policies/:id/hold-theme-video',
    { bodyLimit: 32 * 1024 * 1024 },
    async (request, reply) => {
      const { id } = request.params as { id: string };
      const existing = db.prepare('SELECT * FROM policies WHERE id = ?').get(id) as any;
      if (!existing) {
        return reply.status(404).send({ error: 'Policy not found' });
      }
      if (!validatePolicyHoldScope(request, reply, existing)) return;

      let buf: Buffer | null = null;
      let rawFilename = '';
      if (Buffer.isBuffer(request.body)) {
        buf = request.body;
        rawFilename = String(request.headers['x-filename'] || 'hold-theme.mp4');
      } else if (request.body && typeof request.body === 'object') {
        const b = request.body as { filename?: string; base64Data?: string };
        rawFilename = String(b.filename || 'hold-theme.mp4');
        const cleaned = String(b.base64Data || '').replace(/^data:[^;]+;base64,/i, '').trim();
        if (cleaned) buf = Buffer.from(cleaned, 'base64');
      }

      if (!buf || buf.length < 16 || buf.length > 25 * 1024 * 1024) {
        return reply.status(400).send({ error: 'Video clip must be between 16 bytes and 25 MB.' });
      }

      // Verify strict container magic bytes (MP4 ftyp OR WebM EBML)
      const isMp4 = buf.length >= 8 && buf.subarray(4, 8).toString('ascii') === 'ftyp';
      const isWebm = buf.length >= 4 && buf[0] === 0x1a && buf[1] === 0x45 && buf[2] === 0xdf && buf[3] === 0xa3;
      if (!isMp4 && !isWebm) {
        return reply.status(400).send({ error: 'Unsupported video format. Upload an MP4 (H.264/AAC) or WebM video clip.' });
      }

      const ext = isMp4 ? '.mp4' : '.webm';
      const sha256 = crypto.createHash('sha256').update(buf).digest('hex');
      const policyHash = crypto.createHash('sha256').update(String(existing.id)).digest('hex').slice(0, 12);
      const outFilename = `ht-${policyHash}-${sha256.slice(0, 12)}${ext}`;
      let decodedRawName = rawFilename || `hold-theme${ext}`;
      try {
        decodedRawName = decodeURIComponent(decodedRawName);
      } catch {
        // Keep raw filename if not valid percent-encoding
      }
      const displayName =
        path
          .basename(decodedRawName)
          .replace(/[^a-zA-Z0-9._-]/g, '')
          .slice(0, 100) || `hold-theme${ext}`;

      const resolvedRoot = path.resolve(holdThemesDir);
      fs.mkdirSync(resolvedRoot, { recursive: true, mode: 0o755 });
      const prevTheme = existing.blank_screen_theme_json
        ? parsePolicyBlankScreenTheme(existing.blank_screen_theme_json)
        : parsePolicyBlankScreenTheme(null);
      if (prevTheme.videoUrl) {
        const oldName = path.basename(prevTheme.videoUrl);
        if (oldName && oldName !== outFilename && /^ht-[a-zA-Z0-9._-]+\.(mp4|webm)$/.test(oldName)) {
          const oldPath = path.resolve(resolvedRoot, oldName);
          if (oldPath.startsWith(resolvedRoot + path.sep)) {
            try {
              fs.unlinkSync(oldPath);
            } catch {}
          }
        }
      }

      const outPath = path.resolve(resolvedRoot, outFilename);
      const tmpPath = path.resolve(resolvedRoot, `${outFilename}.${crypto.randomUUID().slice(0, 8)}.tmp`);
      if (!outPath.startsWith(resolvedRoot + path.sep) || !tmpPath.startsWith(resolvedRoot + path.sep)) {
        return reply.status(400).send({ error: 'Invalid hold theme output path.' });
      }
      await fs.promises.writeFile(tmpPath, buf, { mode: 0o644 });
      await fs.promises.rename(tmpPath, outPath);

      const videoUrl = `/api/hold-themes/media/${outFilename}`;
      const nextTheme = {
        ...prevTheme,
        mode: 'video' as const,
        videoUrl,
        videoSha256: sha256,
        videoFilename: displayName
      };
      const prevOverrides = new Set<string>(safeJsonParse<string[]>(existing.overrides_json, []));
      prevOverrides.add('blank_screen_theme_json');

      db.prepare('UPDATE policies SET blank_screen_theme_json = ?, overrides_json = ? WHERE id = ?').run(
        JSON.stringify(nextTheme),
        JSON.stringify(Array.from(prevOverrides)),
        id
      );

      return {
        success: true,
        videoUrl,
        videoSha256: sha256,
        videoFilename: displayName,
        sizeBytes: buf.length,
        blank_screen_theme: nextTheme
      };
    }
  );

  server.delete('/api/policies/:id/hold-theme-video', async (request, reply) => {
    const { id } = request.params as { id: string };
    const existing = db.prepare('SELECT * FROM policies WHERE id = ?').get(id) as any;
    if (!existing) {
      return reply.status(404).send({ error: 'Policy not found' });
    }
    if (!validatePolicyHoldScope(request, reply, existing)) return;

    const prevTheme = existing.blank_screen_theme_json
      ? parsePolicyBlankScreenTheme(existing.blank_screen_theme_json)
      : parsePolicyBlankScreenTheme(null);
    if (prevTheme.videoUrl) {
      const oldName = path.basename(prevTheme.videoUrl);
      if (/^ht-[a-zA-Z0-9._-]+\.(mp4|webm)$/.test(oldName)) {
        try {
          fs.unlinkSync(path.join(holdThemesDir, oldName));
        } catch {}
      }
    }

    const nextTheme = {
      ...prevTheme,
      mode: prevTheme.mode === 'video' ? ('branded_message' as const) : prevTheme.mode,
      videoUrl: '',
      videoSha256: '',
      videoFilename: ''
    };
    db.prepare('UPDATE policies SET blank_screen_theme_json = ? WHERE id = ?').run(JSON.stringify(nextTheme), id);
    return { success: true, blank_screen_theme: nextTheme };
  });

  server.get('/api/hold-themes/media/:filename', async (request, reply) => {
    // Allow authenticated console users (after MFA enrollment) OR active enrolled devices presenting x-vitrine-agent-token
    const agentAuth = authenticateAgentRequest(request, { allowArchived: false });
    if (!request.auth && !agentAuth.valid) {
      return reply.status(401).send({ error: 'Authentication or valid device token required.' });
    }
    if (!agentAuth.valid && request.auth?.mfaEnrollmentOnly) {
      return reply.status(403).send({
        error: 'Initial MFA enrollment verification is required before accessing protected resources.',
        code: 'MFA_ENROLLMENT_REQUIRED'
      });
    }

    const { filename } = request.params as { filename: string };
    if (!/^ht-[a-zA-Z0-9._-]+\.(mp4|webm)$/.test(String(filename || ''))) {
      return reply.status(400).send({ error: 'Invalid hold theme media filename.' });
    }
    const resolvedRoot = path.resolve(holdThemesDir);
    const resolvedFile = path.resolve(resolvedRoot, filename);
    if (!resolvedFile.startsWith(resolvedRoot + path.sep) || !fs.existsSync(resolvedFile)) {
      return reply.status(404).send({ error: 'Hold theme video not found.' });
    }

    // Enforce tenant ownership of the policy referencing this hold-theme video clip (fail closed for orphaned files)
    const expectedUrl = `/api/hold-themes/media/${filename}`;
    const escapedUrlLike = expectedUrl.replace(/[\\%_]/g, '\\$&');
    const ownerPolicies = db
      .prepare("SELECT id, tier, target_id FROM policies WHERE blank_screen_theme_json LIKE ? ESCAPE '\\'")
      .all(`%${escapedUrlLike}%`) as Array<{ id: string; tier: string; target_id: string | null }>;
    if (ownerPolicies.length === 0) {
      return reply.status(404).send({ error: 'Hold theme video is not associated with any active policy.' });
    }
    const isSharedScope = ownerPolicies.some(
      (p) => p.tier === 'global' || p.tier === 'role' || p.tier === 'quicksupport'
    );
    if (!isSharedScope) {
      const ownerTenantIds = new Set<string>();
      for (const p of ownerPolicies) {
        const tid = resolvePolicyTenantId(p.tier, p.target_id);
        if (tid) ownerTenantIds.add(tid);
      }
      if (agentAuth.valid) {
        const devTenantId = String(agentAuth.device?.tenant_id || '');
        if (!devTenantId || !ownerTenantIds.has(devTenantId)) {
          return reply.status(403).send({ error: 'Forbidden: hold theme media belongs to another client tenant.' });
        }
      } else if (request.auth?.user) {
        const allowed = Array.from(ownerTenantIds).some((tid) => canUserAccessTenant(request.auth?.user, tid));
        if (!allowed) {
          return reply.status(403).send({ error: 'Forbidden: hold theme media belongs to another client tenant.' });
        }
      }
    }

    const stat = fs.statSync(resolvedFile);
    const mime = filename.endsWith('.webm') ? 'video/webm' : 'video/mp4';
    reply.header('Content-Type', mime);
    reply.header('Accept-Ranges', 'bytes');
    applyStrictNoCacheHeaders(reply);
    reply.header('X-Content-Type-Options', 'nosniff');

    const rangeHdr = String(request.headers.range || '').trim();
    if (rangeHdr.startsWith('bytes=')) {
      const m = /^bytes=(\d*)-(\d*)$/.exec(rangeHdr);
      if (m) {
        const start = m[1] ? Number(m[1]) : 0;
        const end = m[2] ? Math.min(stat.size - 1, Number(m[2])) : stat.size - 1;
        if (Number.isFinite(start) && Number.isFinite(end) && start >= 0 && start <= end && start < stat.size) {
          reply.status(206);
          reply.header('Content-Range', `bytes ${start}-${end}/${stat.size}`);
          reply.header('Content-Length', String(end - start + 1));
          return reply.send(fs.createReadStream(resolvedFile, { start, end }));
        }
      }
      return reply.status(416).header('Content-Range', `bytes */${stat.size}`).send();
    }

    reply.header('Content-Length', String(stat.size));
    return reply.send(fs.createReadStream(resolvedFile));
  });

  // ============================================================================
  // Patches, OS Updates & KB Blocklist (Tenant-Scoped)
  // ============================================================================
  const loadBlacklistEntries = () => {
    return db
      .prepare("SELECT UPPER(COALESCE(NULLIF(kb_or_pkg_id, ''), kb_id)) as kb, tenant_id FROM kb_blacklist")
      .all() as Array<{ kb: string; tenant_id: string | null }>;
  };

  const isKbBlockedForTenant = (
    blacklist: Array<{ kb: string; tenant_id: string | null }>,
    kbId?: string | null,
    tenantId?: string | null
  ): boolean => {
    if (!kbId) return false;
    const upper = kbId.toUpperCase();
    return blacklist.some((b) => b.kb === upper && (b.tenant_id == null || (tenantId != null && b.tenant_id === tenantId)));
  };

  server.get('/api/patches/blacklist', async (request, reply) => {
    const user = request.auth?.user;
    const query = (request.query || {}) as { tenant_id?: string };
    if (query.tenant_id && query.tenant_id !== 'all') {
      if (!canUserAccessTenant(user, query.tenant_id)) {
        return reply.status(403).send({ error: 'Forbidden for target tenant scope.' });
      }
    }

    const rows = db.prepare('SELECT * FROM kb_blacklist ORDER BY created_at DESC').all() as any[];
    return rows
      .filter((r) => {
        if (query.tenant_id && query.tenant_id !== 'all') {
          return r.tenant_id == null || r.tenant_id === query.tenant_id;
        }
        return r.tenant_id ? canUserAccessTenant(user, r.tenant_id) : true;
      })
      .map((r) => ({
        ...r,
        kb_or_pkg_id: r.kb_or_pkg_id || r.kb_id || '',
        kb_id: r.kb_id || r.kb_or_pkg_id || ''
      }));
  });

  server.post('/api/patches/blacklist', async (request, reply) => {
    const user = request.auth?.user;
    const body = (request.body || {}) as {
      kb_or_pkg_id?: string;
      kb_or_package?: string;
      kb_id?: string;
      platform?: string;
      title?: string;
      reason?: string;
      tenant_id?: string | null;
    };
    const kbId = String(body.kb_or_pkg_id || body.kb_or_package || body.kb_id || '').trim().toUpperCase();
    if (!kbId || kbId.startsWith('-')) {
      return reply.status(400).send({ error: 'Valid KB or package identifier is required.' });
    }
    const targetTenantId = body.tenant_id && body.tenant_id !== 'all' ? String(body.tenant_id).trim() : null;
    if (targetTenantId ? !canUserAccessTenant(user, targetTenantId) : !isSuperAdminRole(user?.role)) {
      return reply.status(403).send({ error: 'Forbidden for target blocklist tenant scope.' });
    }

    const id = `kbbl-${crypto.randomUUID().slice(0, 8)}`;
    db.prepare(`
      INSERT INTO kb_blacklist (id, kb_or_pkg_id, kb_id, platform, title, reason, tenant_id, created_by)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      id,
      kbId,
      kbId,
      body.platform || 'all',
      body.title || '',
      body.reason || 'Blocked by MSP patch policy',
      targetTenantId,
      getActorUsername(request)
    );

    if (targetTenantId) {
      db.prepare(
        "UPDATE patches SET status = 'Blocked' WHERE UPPER(kb_id) = ? AND device_id IN (SELECT id FROM devices WHERE tenant_id = ?)"
      ).run(kbId, targetTenantId);
    } else {
      db.prepare("UPDATE patches SET status = 'Blocked' WHERE UPPER(kb_id) = ?").run(kbId);
    }

    const saved = db.prepare('SELECT * FROM kb_blacklist WHERE id = ?').get(id) as any;
    return {
      success: true,
      entry: { ...saved, kb_or_pkg_id: saved.kb_or_pkg_id || kbId, kb_id: saved.kb_id || kbId }
    };
  });

  server.delete('/api/patches/blacklist/:id', async (request, reply) => {
    const { id } = request.params as { id: string };
    const user = request.auth?.user;
    const row = db
      .prepare('SELECT id, kb_or_pkg_id, kb_id, tenant_id FROM kb_blacklist WHERE id = ?')
      .get(id) as { id: string; kb_or_pkg_id?: string; kb_id?: string; tenant_id?: string | null } | undefined;
    if (!row) {
      return reply.status(404).send({ error: 'Blocklist entry not found.' });
    }
    if (row.tenant_id ? !canUserAccessTenant(user, row.tenant_id) : !isSuperAdminRole(user?.role)) {
      return reply.status(403).send({ error: 'Forbidden for target blocklist entry.' });
    }

    db.prepare('DELETE FROM kb_blacklist WHERE id = ?').run(id);
    const targetKb = row.kb_or_pkg_id || row.kb_id;
    if (targetKb) {
      const kbUpper = targetKb.toUpperCase();
      if (row.tenant_id) {
        const stillBlocked = db
          .prepare(
            "SELECT id FROM kb_blacklist WHERE UPPER(COALESCE(NULLIF(kb_or_pkg_id, ''), kb_id)) = ? AND (tenant_id IS NULL OR tenant_id = ?) LIMIT 1"
          )
          .get(kbUpper, row.tenant_id);
        if (!stillBlocked) {
          db.prepare(
            "UPDATE patches SET status = 'Pending' WHERE UPPER(kb_id) = ? AND status = 'Blocked' AND device_id IN (SELECT id FROM devices WHERE tenant_id = ?)"
          ).run(kbUpper, row.tenant_id);
        }
      } else {
        db.prepare(`
          UPDATE patches SET status = 'Pending'
          WHERE UPPER(kb_id) = ?
            AND status = 'Blocked'
            AND NOT EXISTS (
              SELECT 1 FROM kb_blacklist bl
              JOIN devices d ON patches.device_id = d.id
              WHERE UPPER(COALESCE(NULLIF(bl.kb_or_pkg_id, ''), bl.kb_id)) = UPPER(patches.kb_id)
                AND (bl.tenant_id IS NULL OR bl.tenant_id = d.tenant_id)
            )
        `).run(kbUpper);
      }
    }
    return { success: true };
  });

  server.get('/api/patches', async (request) => {
    const user = request.auth?.user;
    const allowedTenants = getAllowedTenantIds(user);
    if (allowedTenants !== null && allowedTenants.length === 0) {
      return [];
    }
    const query = (request.query || {}) as { limit?: string; offset?: string; tenantId?: string };
    const requestedTenantId = query.tenantId && query.tenantId !== 'all' ? String(query.tenantId).trim() : null;
    if (requestedTenantId && !canUserAccessTenant(user, requestedTenantId)) {
      return [];
    }
    const hasPagination = query.limit !== undefined || query.offset !== undefined;
    const parsedLimit = hasPagination
      ? Math.min(2000, Math.max(1, parseInt(String(query.limit || '500'), 10) || 500))
      : null;
    const parsedOffset = hasPagination ? Math.max(0, parseInt(String(query.offset || '0'), 10) || 0) : 0;
    const limitClause = parsedLimit !== null ? ' LIMIT ? OFFSET ?' : '';
    const where: string[] = [];
    const params: any[] = [];
    if (allowedTenants !== null) {
      where.push(`d.tenant_id IN (${allowedTenants.map(() => '?').join(',')})`);
      params.push(...allowedTenants);
    }
    if (requestedTenantId) {
      where.push('d.tenant_id = ?');
      params.push(requestedTenantId);
    }
    const whereSql = where.length > 0 ? `WHERE ${where.join(' AND ')}` : '';
    if (parsedLimit !== null) params.push(parsedLimit, parsedOffset);
    const rows = db
      .prepare(`
        SELECT p.*, d.hostname, d.tenant_id
        FROM patches p
        JOIN devices d ON p.device_id = d.id
        ${whereSql}
        ORDER BY p.release_date DESC${limitClause}
      `)
      .all(...params) as any[];
    return rows.filter((r) => canUserAccessTenant(user, r.tenant_id));
  });

  const dispatchPatchInstallToEndpoint = async (patch: { id: string; device_id?: string | null; kb_id?: string | null; os_type?: string | null }) => {
    if (!patch.device_id) return null;
    const safeKb = String(patch.kb_id || '').replace(/[^a-zA-Z0-9._+-]/g, '');
    if (!safeKb || safeKb.startsWith('-')) {
      return null;
    }
    const cmd =
      patch.os_type === 'windows'
        ? `if (Get-Command Install-WindowsUpdate -ErrorAction SilentlyContinue) { Install-WindowsUpdate -KBArticleID '${safeKb}' -AcceptAll -IgnoreReboot } else { UsoClient StartInstall }`
        : patch.os_type === 'macos'
          ? `softwareupdate -i -- '${safeKb}'`
          : `if command -v apt-get >/dev/null 2>&1; then DEBIAN_FRONTEND=noninteractive apt-get install --only-upgrade -y -- '${safeKb}'; elif command -v dnf >/dev/null 2>&1; then dnf update -y -- '${safeKb}'; elif command -v yum >/dev/null 2>&1; then yum update -y -- '${safeKb}'; elif command -v pacman >/dev/null 2>&1; then pacman -S --noconfirm -- '${safeKb}'; else echo 'No supported package manager found for update install' >&2; exit 127; fi`;
    const liveResult = await deviceExecutor.executeCommandOnNode(patch.device_id, cmd, {
      runAs: 'system',
      shell: patch.os_type === 'windows' ? 'powershell' : 'bash',
      timeoutMs: 20_000
    });
    if (liveResult.live && liveResult.exitCode === 0) {
      db.prepare("UPDATE patches SET status = 'Installed' WHERE id = ?").run(patch.id);
    }
    return liveResult;
  };

  server.post('/api/patches/:id/approve', async (request, reply) => {
    const { id } = request.params as { id: string };
    const patch = db
      .prepare('SELECT p.*, d.tenant_id, d.os_type, d.hostname FROM patches p JOIN devices d ON p.device_id = d.id WHERE p.id = ?')
      .get(id) as any;
    if (!patch) return reply.status(404).send({ error: 'Patch not found' });
    if (!canUserAccessTenant(request.auth?.user, patch.tenant_id)) {
      return reply.status(403).send({ error: 'Forbidden' });
    }

    const safeKbCheck = String(patch.kb_id || '').replace(/[^a-zA-Z0-9._+-]/g, '');
    if (!safeKbCheck || safeKbCheck.startsWith('-') || String(patch.kb_id || '').trim().startsWith('-')) {
      return reply.status(400).send({ error: 'Invalid KB or package identifier.' });
    }

    const blocked = db
      .prepare("SELECT id FROM kb_blacklist WHERE UPPER(COALESCE(NULLIF(kb_or_pkg_id, ''), kb_id)) = UPPER(?) AND (tenant_id IS NULL OR tenant_id = ?) LIMIT 1")
      .get(patch.kb_id || '', patch.tenant_id);
    if (blocked) {
      return reply.status(409).send({ error: `Update ${patch.kb_id} is on the KB Blocklist and cannot be approved.` });
    }

    db.prepare("UPDATE patches SET status = 'Approved' WHERE id = ?").run(id);
    const liveResult = await dispatchPatchInstallToEndpoint(patch);
    return { success: true, liveDispatched: Boolean(liveResult?.live) };
  });

  server.post('/api/patches/approve-bulk', async (request) => {
    const body = (request.body || {}) as { patchIds?: string[] };
    const ids = Array.isArray(body.patchIds) ? body.patchIds : [];
    const blacklist = loadBlacklistEntries();
    const stmt = db.prepare("UPDATE patches SET status = 'Approved' WHERE id = ?");
    let approvedCount = 0;
    let dispatchedCount = 0;
    for (const pid of ids) {
      const p = db
        .prepare('SELECT p.id, p.device_id, p.kb_id, d.tenant_id, d.os_type FROM patches p JOIN devices d ON p.device_id = d.id WHERE p.id = ?')
        .get(pid) as { id: string; device_id: string; kb_id?: string; tenant_id?: string; os_type?: string } | undefined;
      if (!p || !canUserAccessTenant(request.auth?.user, p.tenant_id)) continue;
      const safeKbCheck = String(p.kb_id || '').replace(/[^a-zA-Z0-9._+-]/g, '');
      if (!safeKbCheck || safeKbCheck.startsWith('-') || String(p.kb_id || '').trim().startsWith('-')) continue;
      if (isKbBlockedForTenant(blacklist, p.kb_id, p.tenant_id)) continue;
      stmt.run(pid);
      approvedCount++;
      const dispatchRes = await dispatchPatchInstallToEndpoint(p);
      if (dispatchRes?.live) dispatchedCount++;
    }
    return { success: true, approvedCount, dispatchedCount };
  });

  server.post('/api/patches/scan', async (request) => {
    const body = (request.body || {}) as { deviceIds?: string[]; tenantId?: string };
    const requestedIds = Array.isArray(body.deviceIds) ? body.deviceIds.filter(Boolean) : [];
    const requestedTenantId = body.tenantId && body.tenantId !== 'all' ? String(body.tenantId).trim() : null;
    const where: string[] = [
      "COALESCE(lifecycle_state, 'active') = 'active'",
      'COALESCE(companion_installed, 0) = 1'
    ];
    const params: any[] = [];
    if (requestedIds.length > 0) {
      where.push(`id IN (${requestedIds.map(() => '?').join(',')})`);
      params.push(...requestedIds);
    }
    if (requestedTenantId) {
      where.push('tenant_id = ?');
      params.push(requestedTenantId);
    }
    const rawTargetDevices = db
      .prepare(`SELECT id, tenant_id, hostname, os_type, status FROM devices WHERE ${where.join(' AND ')}`)
      .all(...params) as any[];
    const targetDevices = rawTargetDevices.filter((d) => canUserAccessTenant(request.auth?.user, d.tenant_id));
    const blacklist = loadBlacklistEntries();
    const actor = getActorUsername(request);

    let dispatchedProbes = 0;
    let queuedOffline = 0;
    let discoveredCount = 0;

    const onlineDevices = targetDevices.filter((d) => d.status === 'online');
    const offlineDevices = targetDevices.filter((d) => d.status !== 'online');

    const CONCURRENCY = 4;
    for (let i = 0; i < onlineDevices.length; i += CONCURRENCY) {
      const batch = onlineDevices.slice(i, i + CONCURRENCY);
      await Promise.all(
        batch.map(async (d) => {
          const scanCmd =
            d.os_type === 'windows'
              ? `$s = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher().Search("IsInstalled=0"); foreach ($u in $s.Updates) { $kb = if ($u.KBArticleIDs.Count -gt 0) { "KB" + $u.KBArticleIDs.Item(0) } else { "WU-" + $u.Identity.UpdateID.Substring(0,6) }; Write-Output "$kb|$($u.Title)|$($u.MsrcSeverity)" }`
              : d.os_type === 'macos'
                ? `softwareupdate -l 2>&1`
                : `if command -v apt >/dev/null 2>&1; then apt list --upgradable 2>/dev/null | tail -n +2 | head -n 40 | awk '{print "APT|" $0}'; elif command -v dnf >/dev/null 2>&1; then dnf check-update -q 2>/dev/null | head -n 40 | awk 'NF>=2{print "RPM|" $0}'; elif command -v yum >/dev/null 2>&1; then yum check-update -q 2>/dev/null | head -n 40 | awk 'NF>=2{print "RPM|" $0}'; elif command -v pacman >/dev/null 2>&1; then pacman -Qu 2>/dev/null | head -n 40 | awk '{print "PAC|" $0}'; fi`;

          const res = await deviceExecutor.executeCommandOnNode(d.id, scanCmd, {
            runAs: 'system',
            shell: d.os_type === 'windows' ? 'powershell' : 'bash',
            timeoutMs: 45_000
          });
          if (!res.live) return;
          dispatchedProbes++;
          const lines = res.output.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
          const upsertDiscoveredPatch = (kbId: string, title: string, category: string, severity: string, cvss: number | null = null) => {
            if (!kbId || kbId.startsWith('-')) return;
            const existing = db.prepare('SELECT id FROM patches WHERE device_id = ? AND kb_id = ? LIMIT 1').get(d.id, kbId);
            if (!existing) {
              const status = isKbBlockedForTenant(blacklist, kbId, d.tenant_id) ? 'Blocked' : 'Pending';
              db.prepare(`
                INSERT INTO patches (id, device_id, kb_id, title, category, severity, cvss_score, status, release_date)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, date('now'))
              `).run(`pat-${crypto.randomUUID().slice(0, 8)}`, d.id, kbId, title, category, severity, cvss, status);
              discoveredCount++;
            }
          };

          if (d.os_type === 'macos') {
            for (let idx = 0; idx < lines.length; idx++) {
              const line = lines[idx];
              if (line.startsWith('* Label:')) {
                const label = line.slice('* Label:'.length).trim();
                const nextLine = lines[idx + 1] || '';
                const rec = /Recommended:\s*YES/i.test(nextLine);
                upsertDiscoveredPatch(label, label, 'macOS Software Update', rec ? 'Recommended' : 'Optional');
              } else if (line.startsWith('* ') && !line.startsWith('* Label:')) {
                const pkgLabel = line.slice(2).trim();
                if (pkgLabel && !/^no new software/i.test(pkgLabel)) {
                  upsertDiscoveredPatch(pkgLabel, pkgLabel, 'macOS Software Update', 'Unclassified');
                }
              }
            }
            return;
          }

          for (const line of lines) {
            if (d.os_type === 'linux') {
              if (line.startsWith('APT|') || (!line.startsWith('RPM|') && !line.startsWith('PAC|') && line.includes('/'))) {
                const raw = line.startsWith('APT|') ? line.slice(4).trim() : line;
                const pkgName = raw.split('/')[0].trim();
                const verPart = raw.split(/\s+/)[1] || 'latest';
                const suites = (raw.split(/\s+/)[0].split('/')[1] || '').toLowerCase();
                const isSec = suites.split(',').some((suite) => /(^|-)security$/.test(suite.trim()));
                if (!pkgName || pkgName === 'Listing...') continue;
                upsertDiscoveredPatch(
                  pkgName,
                  `${pkgName} -> ${verPart}`,
                  isSec ? 'Security Update' : 'Package Upgrade',
                  isSec ? 'Security' : 'Unclassified'
                );
              } else if (line.startsWith('RPM|')) {
                const parts = line.slice(4).trim().split(/\s+/);
                const pkgName = (parts[0] || '').replace(/\.[^.]+$/, '');
                const verPart = parts[1] || 'latest';
                if (!pkgName || pkgName.startsWith('Obsoleting')) continue;
                upsertDiscoveredPatch(pkgName, `${pkgName} -> ${verPart}`, 'RPM Package Upgrade', 'Unclassified');
              } else if (line.startsWith('PAC|')) {
                const parts = line.slice(4).trim().split(/\s+/);
                const pkgName = parts[0] || '';
                const verPart = parts[parts.length - 1] || 'latest';
                if (!pkgName) continue;
                upsertDiscoveredPatch(pkgName, `${pkgName} -> ${verPart}`, 'Package Upgrade', 'Unclassified');
              }
            } else if (d.os_type === 'windows' && line.includes('|')) {
              const [kb, title, sev] = line.split('|');
              if (!kb || !title) continue;
              upsertDiscoveredPatch(
                kb.trim(),
                title.trim(),
                'Security Update',
                sev?.trim() || 'Unclassified'
              );
            }
          }
        })
      );
    }

    for (const d of offlineDevices) {
      const existingQueued = db
        .prepare("SELECT id FROM agent_tasks WHERE device_id = ? AND task_type = 'patch_scan' AND status IN ('queued', 'dispatched') LIMIT 1")
        .get(d.id);
      if (existingQueued) continue;
      const scanCmd =
        d.os_type === 'windows'
          ? `$s = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher().Search("IsInstalled=0"); foreach ($u in $s.Updates) { $kb = if ($u.KBArticleIDs.Count -gt 0) { "KB" + $u.KBArticleIDs.Item(0) } else { "WU-" + $u.Identity.UpdateID.Substring(0,6) }; Write-Output "$kb|$($u.Title)|$($u.MsrcSeverity)" }`
          : d.os_type === 'macos'
            ? `softwareupdate -l 2>&1`
            : `if command -v apt >/dev/null 2>&1; then apt list --upgradable 2>/dev/null | tail -n +2 | head -n 40 | awk '{print "APT|" $0}'; elif command -v dnf >/dev/null 2>&1; then dnf check-update -q 2>/dev/null | head -n 40 | awk 'NF>=2{print "RPM|" $0}'; elif command -v yum >/dev/null 2>&1; then yum check-update -q 2>/dev/null | head -n 40 | awk 'NF>=2{print "RPM|" $0}'; elif command -v pacman >/dev/null 2>&1; then pacman -Qu 2>/dev/null | head -n 40 | awk '{print "PAC|" $0}'; fi`;
      db.prepare(`
        INSERT INTO agent_tasks (id, device_id, tenant_id, task_type, payload_json, created_by, status)
        VALUES (?, ?, ?, 'patch_scan', ?, ?, 'queued')
      `).run(
        `task-${crypto.randomUUID().slice(0, 8)}`,
        d.id,
        d.tenant_id || null,
        JSON.stringify({ name: 'OS Patch Scan', cmd: scanCmd, shell: d.os_type === 'windows' ? 'powershell' : 'bash' }),
        actor
      );
      queuedOffline++;
    }

    db.prepare(`
      INSERT INTO audit_logs (id, username, action, details)
      VALUES (?, ?, 'Fleet Patch Scan Triggered', ?)
    `).run(
      `aud-pscan-${crypto.randomUUID()}`,
      getActorUsername(request),
      `Evaluated patch catalog across ${targetDevices.length} endpoint(s) (${dispatchedProbes} live probe(s), ${discoveredCount} new update(s)).`
    );

    const visiblePatches = (
      requestedTenantId
        ? (db
            .prepare('SELECT p.*, d.hostname, d.tenant_id FROM patches p JOIN devices d ON p.device_id = d.id WHERE d.tenant_id = ? ORDER BY p.release_date DESC')
            .all(requestedTenantId) as any[])
        : (db
            .prepare('SELECT p.*, d.hostname, d.tenant_id FROM patches p JOIN devices d ON p.device_id = d.id ORDER BY p.release_date DESC')
            .all() as any[])
    ).filter((p) => canUserAccessTenant(request.auth?.user, p.tenant_id));

    return {
      success: true,
      scannedDevices: targetDevices.length,
      dispatchedProbes,
      queuedOffline,
      discoveredCount,
      patches: visiblePatches
    };
  });

  server.post('/api/patches/:id/rollback', async (request, reply) => {
    const { id } = request.params as { id: string };
    const patch = db
      .prepare('SELECT p.*, d.hostname, d.os_type, d.tenant_id FROM patches p JOIN devices d ON p.device_id = d.id WHERE p.id = ?')
      .get(id) as any;
    if (!patch) return reply.status(404).send({ error: 'Patch not found' });
    if (!canUserAccessTenant(request.auth?.user, patch.tenant_id)) {
      return reply.status(403).send({ error: 'Forbidden' });
    }

    const rawKb = String(patch.kb_id || '').trim();
    const safeKb = rawKb.replace(/^KB/i, '').replace(/[^a-zA-Z0-9._+-]/g, '');
    const safeLinuxPkg = rawKb.replace(/[^a-zA-Z0-9._+-]/g, '');
    if (!safeLinuxPkg || rawKb.startsWith('-') || safeKb.startsWith('-') || safeLinuxPkg.startsWith('-')) {
      return reply.status(400).send({ error: 'Invalid KB or package identifier for rollback.' });
    }

    const rollbackCmd =
      patch.os_type === 'windows'
        ? `wusa.exe /uninstall /kb:${safeKb} /quiet /norestart`
        : patch.os_type === 'macos'
          ? `echo "macOS system updates require APFS Time Machine / ASR snapshot rollback." >&2; exit 2`
          : `if command -v dnf >/dev/null 2>&1; then dnf history undo last -y; elif command -v yum >/dev/null 2>&1; then yum history undo last -y; elif command -v apt-get >/dev/null 2>&1; then apt-get install -y --allow-downgrades -- '${safeLinuxPkg}'; elif command -v pacman >/dev/null 2>&1; then echo "Arch Linux requires cached package file or snapshot rollback for ${safeLinuxPkg}." >&2; exit 2; else echo "No supported package manager found." >&2; exit 127; fi`;
    const execRes = await deviceExecutor.executeCommandOnNode(patch.device_id, rollbackCmd, {
      runAs: 'system',
      shell: patch.os_type === 'windows' ? 'powershell' : 'bash',
      timeoutMs: 15_000
    });

    if (execRes.live && execRes.exitCode !== 0) {
      return reply.status(502).send({
        success: false,
        exitCode: execRes.exitCode,
        error: execRes.output || `Rollback failed for ${patch.kb_id || id} (exit ${execRes.exitCode}).`
      });
    }

    db.prepare("UPDATE patches SET status = 'Rollback Pending' WHERE id = ?").run(id);
    db.prepare(`
      INSERT INTO audit_logs (id, username, device_id, action, details)
      VALUES (?, ?, ?, 'Patch Rollback Initiated', ?)
    `).run(
      `aud-rb-${crypto.randomUUID()}`,
      getActorUsername(request),
      patch.device_id,
      `Triggered rollback/uninstall for ${patch.kb_id} (${patch.title})`
    );

    return {
      success: true,
      liveDispatched: Boolean(execRes.live),
      message: execRes.live
        ? `Rollback executed on ${patch.hostname} for ${patch.kb_id || id}.`
        : `Rollback job queued for ${patch.kb_id || id}`
    };
  });
}
