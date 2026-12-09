import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import crypto from 'crypto';
import { db, seedDemoDataset } from '../../db/index.js';
import { meshBridge } from '../../services/meshcentral/index.js';
import { agentSocketHub } from '../../services/agent/socketHub.js';
import { resolveCacheBustedBrandingUrl } from '../../services/policy/index.js';
import { rotateLapsPasswordVerifiedAsync } from '../../services/laps/index.js';
import { amtMpsServer } from '../../services/amt/mpsServer.js';
import {
  getEnabledModules,
  setEnabledModules,
  parseEnabledModules,
  FEATURE_MODULE_DEFINITIONS
} from '../../services/modules/index.js';
import { executeGlobalSearch } from '../../services/search/index.js';
import {
  encryptVaultSecret,
  decryptVaultSecret,
  isMaskedSecret,
  hashPasswordScryptAsync,
  generateRandomBase32,
  validateOutboundHostSafety
} from '../../services/vault/index.js';
import { generateQrCodeSvg } from '../../services/auth/qrcode.js';
import {
  isSuperAdminRole,
  canUserAccessTenant,
  getAllowedTenantIds,
  getActorUsername,
  generateOneTimeRecoveryCodes,
  getOrEnrollUserMfaDetails,
  normalizeAndValidateRole,
  revokeUserSessions,
  bumpAuthEpoch
} from '../../services/auth/index.js';
import {
  resolveSafeRequestOriginParts,
  isValidHttpOrBrandingLogoUrl,
  isValidOutboundHttpUrl,
  sanitizeSettingsRowForResponse,
  sanitizeUserRowForResponse,
  requireStepUpMfaIfEnforced,
  saveValidatedBrandingRasterImage,
  invalidateSecurityHeaderCaches
} from './middleware.js';

export function registerSettingsAndUsersRoutes(server: FastifyInstance): void {
  // ============================================================================
  // Settings, Custom Branding Logo Upload & Opt-In Lab Demo Dataset
  // ============================================================================
  server.get('/api/settings', async () => {
    const row = db.prepare('SELECT * FROM settings WHERE id = 1').get() as any;
    return sanitizeSettingsRowForResponse(row);
  });

  // ============================================================================
  // Feature Modules & Deep Global Search
  // ============================================================================
  server.get('/api/modules', async () => {
    return {
      modules: FEATURE_MODULE_DEFINITIONS,
      enabled: getEnabledModules()
    };
  });

  const validateIntelAmtPrerequisites = (cfg: Record<string, any>): string[] => {
    const missingPrerequisites: string[] = [];
    if (!String(cfg.amt_mps_fqdn || '').trim()) missingPrerequisites.push('Server Hostname');
    const port = Number(cfg.amt_mps_port || 0);
    if (!Number.isFinite(port) || port < 1 || port > 65535) missingPrerequisites.push('TLS Port (1-65535)');
    if (!String(cfg.amt_mps_tls_cert_pem || '').trim()) missingPrerequisites.push('TLS Certificate');
    if (!String(cfg.amt_mps_tls_key_encrypted || '').trim()) missingPrerequisites.push('TLS Private Key');
    if (Number(cfg.amt_randomize_mebx_passwords || 0) !== 1) missingPrerequisites.push('Per-Device Randomized Passwords');
    return missingPrerequisites;
  };

  const handleUpdateModules = async (request: FastifyRequest, reply: FastifyReply) => {
    const body = (request.body || {}) as Record<string, unknown>;
    const patch = (body.enabled && typeof body.enabled === 'object' ? body.enabled : body) as Record<string, unknown>;

    if (patch.intel_amt === true) {
      const cfg = (db
        .prepare(
          'SELECT amt_mps_fqdn, amt_mps_port, amt_mps_tls_cert_pem, amt_mps_tls_key_encrypted, amt_randomize_mebx_passwords FROM settings WHERE id = 1'
        )
        .get() || {}) as Record<string, any>;
      const missingPrerequisites = validateIntelAmtPrerequisites(cfg);

      if (missingPrerequisites.length > 0) {
        return reply.status(400).send({
          success: false,
          error: `Intel AMT module cannot be enabled until all security prerequisites are configured: ${missingPrerequisites.join(', ')}`,
          missingPrerequisites
        });
      }
    }

    const updated = setEnabledModules(patch);
    amtMpsServer.syncFromDatabase();
    db.prepare(`
      INSERT INTO audit_logs (id, username, action, details)
      VALUES (?, ?, 'Feature Modules Updated', ?)
    `).run(`aud-mod-${crypto.randomUUID()}`, getActorUsername(request), JSON.stringify(updated));
    return { success: true, enabled: updated };
  };
  server.put('/api/modules', handleUpdateModules);
  server.post('/api/modules', handleUpdateModules);

  server.get('/api/search', async (request) => {
    const q = request.query as { q?: string; tenantId?: string; limit?: string };
    const user = request.auth?.user;
    return executeGlobalSearch({
      query: q.q || '',
      tenantId: q.tenantId || null,
      allowedTenants: getAllowedTenantIds(user),
      isClientAdmin: user?.role === 'client_admin',
      limit: q.limit ? Number(q.limit) : 50
    });
  });

  const handleSaveSettings = async (request: FastifyRequest, reply: FastifyReply) => {
    const body = (request.body || {}) as Record<string, any>;
    const current = (db.prepare('SELECT * FROM settings WHERE id = 1').get() || {}) as Record<string, any>;

    if (
      Boolean(current.is_onboarded) &&
      (body.is_onboarded === false || body.is_onboarded === 0 || body.oobe_completed === false || body.oobe_completed === 0)
    ) {
      return reply.status(403).send({ error: 'Initial onboarding cannot be reverted once completed.' });
    }

    if (body.brand_logo_url !== undefined && String(body.brand_logo_url || '').trim() !== '') {
      if (!isValidHttpOrBrandingLogoUrl(String(body.brand_logo_url))) {
        return reply.status(400).send({
          error: 'Invalid brand_logo_url: must start with /branding/ or https://.'
        });
      }
    }

    const outboundUrlFields: Array<{ field: string; label: string; allowLoopback: boolean }> = [
      {
        field: 'itflow_url',
        label: 'ITFlow URL',
        allowLoopback: process.env.VITRINE_ALLOW_LOOPBACK_INTEGRATIONS === 'true'
      },
      {
        field: 'meshcentral_url',
        label: 'MeshCentral URL',
        allowLoopback: true
      },
      {
        field: 'code_signing_url',
        label: 'Code Signing URL',
        allowLoopback: true
      },
      {
        field: 'backup_offsite_endpoint',
        label: 'Backup Offsite Endpoint URL',
        allowLoopback: process.env.VITRINE_ALLOW_LOOPBACK_INTEGRATIONS === 'true'
      },
      {
        field: 'oidc_issuer_url',
        label: 'OIDC Issuer URL',
        allowLoopback: process.env.VITRINE_ALLOW_LOOPBACK_INTEGRATIONS === 'true'
      }
    ];

    for (const cfg of outboundUrlFields) {
      if (body[cfg.field] !== undefined && String(body[cfg.field] || '').trim() !== '') {
        const cleanUrl = String(body[cfg.field]).trim();
        if (!isValidOutboundHttpUrl(cleanUrl)) {
          return reply.status(400).send({ error: `Invalid ${cfg.label}: must use http:// or https://.` });
        }
        const safety = await validateOutboundHostSafety(cleanUrl, {
          allowLoopback: cfg.allowLoopback,
          allowPrivateLan: true
        });
        if (!safety.safe) {
          return reply.status(400).send({
            error: safety.reason || `${cfg.label} is not permitted by outbound security policy.`
          });
        }
      }
    }

    const hasPlainSettingChanged = (col: string): boolean => {
      if (body[col] === undefined || body[col] === null) return false;
      return String(body[col]).trim() !== String(current[col] ?? '').trim();
    };

    const hasBoolSettingChanged = (col: string): boolean => {
      if (body[col] === undefined || body[col] === null) return false;
      return Boolean(body[col]) !== Boolean(current[col]);
    };

    const hasNumSettingChanged = (col: string): boolean => {
      if (body[col] === undefined || body[col] === null || body[col] === '') return false;
      return Number(body[col]) !== Number(current[col] ?? 0);
    };

    const hasSecretSettingChanged = (col: string): boolean => {
      if (body[col] === undefined || body[col] === null) return false;
      const incoming = String(body[col]).trim();
      if (isMaskedSecret(incoming)) return false;
      const existingPlain = current[col] ? decryptVaultSecret(current[col]) : '';
      return incoming !== existingPlain;
    };

    const hasAmtKeyChanged = (): boolean => {
      if (body.amt_mps_tls_key === undefined || body.amt_mps_tls_key === null) return false;
      const incoming = String(body.amt_mps_tls_key).trim();
      if (!incoming || isMaskedSecret(incoming)) return false;
      const existingPlain = current.amt_mps_tls_key_encrypted ? decryptVaultSecret(current.amt_mps_tls_key_encrypted) : '';
      return incoming !== existingPlain;
    };

    const hasAliasSecretChanged = (bodyKeys: string[], encCol: string): boolean => {
      for (const bk of bodyKeys) {
        if (body[bk] !== undefined && body[bk] !== null) {
          const incoming = String(body[bk]).trim();
          if (isMaskedSecret(incoming)) continue;
          const existingPlain = current[encCol] ? decryptVaultSecret(current[encCol]) : '';
          if (incoming !== existingPlain) return true;
        }
      }
      return false;
    };

    const hasModulesChanged = (): boolean => {
      const rawMod = body.enabled_modules !== undefined ? body.enabled_modules : body.enabled_modules_json;
      if (rawMod === undefined) return false;
      return JSON.stringify(parseEnabledModules(rawMod)) !== JSON.stringify(parseEnabledModules(current.enabled_modules_json));
    };

    // Require Step-Up MFA when critical security settings actually change after OOBE is complete
    const mutatingCriticalSecurity =
      Boolean(current.is_onboarded) &&
      (hasBoolSettingChanged('oidc_enabled') ||
        hasPlainSettingChanged('oidc_issuer_url') ||
        hasPlainSettingChanged('oidc_client_id') ||
        hasSecretSettingChanged('oidc_client_secret') ||
        hasSecretSettingChanged('agent_enrollment_secret') ||
        hasPlainSettingChanged('meshcentral_url') ||
        hasSecretSettingChanged('meshcentral_api_token') ||
        hasBoolSettingChanged('meshcentral_allow_self_signed') ||
        hasPlainSettingChanged('code_signing_url') ||
        hasSecretSettingChanged('code_signing_api_key') ||
        hasBoolSettingChanged('code_signing_enabled') ||
        hasBoolSettingChanged('code_signing_strict_verify') ||
        hasBoolSettingChanged('code_signing_allow_self_signed') ||
        hasSecretSettingChanged('psa_webhook_secret') ||
        hasPlainSettingChanged('backup_offsite_endpoint') ||
        hasSecretSettingChanged('backup_offsite_secret_key') ||
        hasSecretSettingChanged('backup_encryption_passphrase') ||
        hasPlainSettingChanged('custom_domain') ||
        hasPlainSettingChanged('quicksupport_custom_domain') ||
        hasNumSettingChanged('session_timeout_min') ||
        hasNumSettingChanged('session_idle_timeout_min') ||
        hasPlainSettingChanged('smtp_host') ||
        hasNumSettingChanged('smtp_port') ||
        hasPlainSettingChanged('smtp_user') ||
        hasSecretSettingChanged('smtp_pass') ||
        hasPlainSettingChanged('smtp_from') ||
        hasBoolSettingChanged('smtp_tls') ||
        hasPlainSettingChanged('itflow_url') ||
        hasSecretSettingChanged('itflow_api_key') ||
        hasBoolSettingChanged('itflow_enabled') ||
        hasBoolSettingChanged('itflow_allow_self_signed') ||
        hasBoolSettingChanged('itflow_setup_completed') ||
        hasNumSettingChanged('itflow_sync_interval_min') ||
        hasPlainSettingChanged('itflow_config_json') ||
        hasModulesChanged() ||
        hasPlainSettingChanged('amt_mps_fqdn') ||
        hasNumSettingChanged('amt_mps_port') ||
        hasPlainSettingChanged('amt_mps_tls_cert_pem') ||
        hasAmtKeyChanged() ||
        hasBoolSettingChanged('amt_randomize_mebx_passwords') ||
        hasPlainSettingChanged('installer_download_role') ||
        hasBoolSettingChanged('session_recording_enabled') ||
        hasBoolSettingChanged('session_recording_stealth_for_techs') ||
        hasPlainSettingChanged('warranty_dell_client_id') ||
        hasPlainSettingChanged('dell_warranty_client_id') ||
        hasAliasSecretChanged(['warranty_dell_client_secret', 'dell_warranty_client_secret'], 'warranty_dell_client_secret_encrypted') ||
        hasAliasSecretChanged(['warranty_lenovo_api_key', 'lenovo_warranty_api_key'], 'warranty_lenovo_api_key_encrypted') ||
        hasAliasSecretChanged(['warranty_hp_api_key', 'hp_warranty_api_key'], 'warranty_hp_api_key_encrypted') ||
        hasAliasSecretChanged(['warranty_hp_api_secret', 'hp_warranty_api_secret'], 'warranty_hp_api_secret_encrypted') ||
        hasBoolSettingChanged('quicksupport_require_tech_code') ||
        (body.backup_encryption_enabled !== undefined &&
          Boolean(body.backup_encryption_enabled) === false &&
          Boolean(current.backup_encryption_enabled)));

    if (mutatingCriticalSecurity && !requireStepUpMfaIfEnforced(request, reply, null)) {
      return reply;
    }

    const nextModulesCandidate =
      body.enabled_modules !== undefined
        ? parseEnabledModules(body.enabled_modules)
        : body.enabled_modules_json !== undefined
          ? parseEnabledModules(body.enabled_modules_json)
          : null;
    if (nextModulesCandidate?.intel_amt === true && !parseEnabledModules(current.enabled_modules_json).intel_amt) {
      const mergedAmtCfg = {
        amt_mps_fqdn: body.amt_mps_fqdn !== undefined ? body.amt_mps_fqdn : current.amt_mps_fqdn,
        amt_mps_port: body.amt_mps_port != null ? Number(body.amt_mps_port) : current.amt_mps_port,
        amt_mps_tls_cert_pem:
          body.amt_mps_tls_cert_pem !== undefined ? body.amt_mps_tls_cert_pem : current.amt_mps_tls_cert_pem,
        amt_mps_tls_key_encrypted:
          body.amt_mps_tls_key !== undefined && String(body.amt_mps_tls_key).trim() && !isMaskedSecret(String(body.amt_mps_tls_key).trim())
            ? 'configured'
            : current.amt_mps_tls_key_encrypted,
        amt_randomize_mebx_passwords:
          body.amt_randomize_mebx_passwords != null
            ? body.amt_randomize_mebx_passwords
              ? 1
              : 0
            : current.amt_randomize_mebx_passwords
      };
      const missingPrerequisites = validateIntelAmtPrerequisites(mergedAmtCfg);
      if (missingPrerequisites.length > 0) {
        return reply.status(400).send({
          success: false,
          error: `Intel AMT module cannot be enabled until all security prerequisites are configured: ${missingPrerequisites.join(', ')}`,
          missingPrerequisites
        });
      }
    }

    const resolveSecretUpdate = (col: string): string | null => {
      if (body[col] === undefined || body[col] === null) return null;
      const strVal = String(body[col]).trim();
      if (isMaskedSecret(strVal)) {
        return current[col] ?? '';
      }
      if (strVal === '') return '';
      return encryptVaultSecret(strVal);
    };

    const resolveAliasSecretUpdate = (plainKey: string, encCol: string): string | null => {
      const incoming = body[plainKey] !== undefined ? body[plainKey] : body[encCol];
      if (incoming === undefined || incoming === null) return null;
      const strVal = String(incoming).trim();
      if (isMaskedSecret(strVal)) {
        return current[encCol] ?? '';
      }
      if (strVal === '') return '';
      return encryptVaultSecret(strVal);
    };

    const extPromptVal =
      body.mesh_external_delete_prompt !== undefined
        ? body.mesh_external_delete_prompt === 'auto_unassigned' || body.mesh_external_delete_prompt === 0
          ? 0
          : 1
        : null;

    // Only transition is_onboarded when explicitly requested (OOBE completion) so intermediate saves never skip OOBE!
    const nextIsOnboarded =
      body.is_onboarded !== undefined
        ? body.is_onboarded
          ? 1
          : 0
        : body.oobe_completed !== undefined
          ? body.oobe_completed
            ? 1
            : current.is_onboarded
          : null;

    const resolvedOidcEnabled =
      body.oidc_enabled != null
        ? body.oidc_enabled
          ? 1
          : 0
        : body.oidc_issuer_url !== undefined || body.oidc_client_id !== undefined
          ? String(body.oidc_issuer_url ?? current.oidc_issuer_url ?? '').trim() &&
            String(body.oidc_client_id ?? current.oidc_client_id ?? '').trim()
            ? 1
            : 0
          : null;

    const customBackupPassSet = Boolean(
      body.backup_encryption_passphrase &&
        !isMaskedSecret(String(body.backup_encryption_passphrase)) &&
        String(body.backup_encryption_passphrase).trim().length > 0
    );
    const resolvedBackupAck =
      body.backup_key_acknowledged != null
        ? body.backup_key_acknowledged
          ? 1
          : 0
        : customBackupPassSet
          ? 1
          : null;

    db.prepare(`
      UPDATE settings SET
        brand_name = COALESCE(?, brand_name),
        brand_logo_url = COALESCE(?, brand_logo_url),
        primary_color = COALESCE(?, primary_color),
        glass_blur_level = COALESCE(?, glass_blur_level),
        custom_domain = COALESCE(?, custom_domain),
        meshcentral_url = COALESCE(?, meshcentral_url),
        meshcentral_api_token = COALESCE(?, meshcentral_api_token),
        meshcentral_allow_self_signed = COALESCE(?, meshcentral_allow_self_signed),
        smtp_host = COALESCE(?, smtp_host),
        smtp_port = COALESCE(?, smtp_port),
        smtp_user = COALESCE(?, smtp_user),
        smtp_pass = COALESCE(?, smtp_pass),
        smtp_from = COALESCE(?, smtp_from),
        smtp_tls = COALESCE(?, smtp_tls),
        high_priority_email_recipients = COALESCE(?, high_priority_email_recipients),
        digest_enabled = COALESCE(?, digest_enabled),
        digest_schedule = COALESCE(?, digest_schedule),
        digest_recipients = COALESCE(?, digest_recipients),
        itflow_url = COALESCE(?, itflow_url),
        itflow_api_key = COALESCE(?, itflow_api_key),
        oidc_enabled = COALESCE(?, oidc_enabled),
        oidc_issuer_url = COALESCE(?, oidc_issuer_url),
        oidc_client_id = COALESCE(?, oidc_client_id),
        oidc_client_secret = COALESCE(?, oidc_client_secret),
        psa_webhook_secret = COALESCE(?, psa_webhook_secret),
        agent_enrollment_secret = COALESCE(?, agent_enrollment_secret),
        code_signing_url = COALESCE(?, code_signing_url),
        code_signing_api_key = COALESCE(?, code_signing_api_key),
        code_signing_enabled = COALESCE(?, code_signing_enabled),
        code_signing_auth_mode = COALESCE(?, code_signing_auth_mode),
        code_signing_custom_header = COALESCE(?, code_signing_custom_header),
        code_signing_timeout_ms = COALESCE(?, code_signing_timeout_ms),
        code_signing_allow_self_signed = COALESCE(?, code_signing_allow_self_signed),
        code_signing_auto_resign_on_update = COALESCE(?, code_signing_auto_resign_on_update),
        code_signing_sign_scripts = COALESCE(?, code_signing_sign_scripts),
        code_signing_sign_agents = COALESCE(?, code_signing_sign_agents),
        code_signing_sign_assemblies = COALESCE(?, code_signing_sign_assemblies),
        code_signing_sign_ms2_binary = COALESCE(?, code_signing_sign_ms2_binary),
        code_signing_strict_verify = COALESCE(?, code_signing_strict_verify),
        enabled_modules_json = COALESCE(?, enabled_modules_json),
        installer_download_role = COALESCE(?, installer_download_role),
        installer_require_ticket = COALESCE(?, installer_require_ticket),
        installer_gui_style = COALESCE(?, installer_gui_style),
        installer_service_name = COALESCE(?, installer_service_name),
        installer_welcome_text = COALESCE(?, installer_welcome_text),
        session_recording_enabled = COALESCE(?, session_recording_enabled),
        session_recording_retention_days = COALESCE(?, session_recording_retention_days),
        session_recording_quality = COALESCE(?, session_recording_quality),
        session_recording_visual_indicator = COALESCE(?, session_recording_visual_indicator),
        session_recording_stealth_for_techs = COALESCE(?, session_recording_stealth_for_techs),
        maintenance_auto_clear_hours = COALESCE(?, maintenance_auto_clear_hours),
        mesh_sync_enabled = COALESCE(?, mesh_sync_enabled),
        mesh_client_delete_action = COALESCE(?, mesh_client_delete_action),
        mesh_external_delete_prompt = COALESCE(?, mesh_external_delete_prompt),
        oobe_completed = COALESCE(?, oobe_completed),
        is_onboarded = COALESCE(?, is_onboarded),
        theme_mode = COALESCE(?, theme_mode),
        tray_theme_mode = COALESCE(?, tray_theme_mode),
        quicksupport_enabled = COALESCE(?, quicksupport_enabled),
        quicksupport_require_tech_code = COALESCE(?, quicksupport_require_tech_code),
        quicksupport_custom_domain = COALESCE(?, quicksupport_custom_domain),
        quicksupport_url_path = COALESCE(?, quicksupport_url_path),
        tls_mode = COALESCE(?, tls_mode),
        reverse_proxy_type = COALESCE(?, reverse_proxy_type),
        letsencrypt_email = COALESCE(?, letsencrypt_email),
        update_channel = COALESCE(?, update_channel),
        update_auto_backup = COALESCE(?, update_auto_backup),
        update_auto_rollback = COALESCE(?, update_auto_rollback),
        update_auto_push_agents = COALESCE(?, update_auto_push_agents),
        update_notify_webui = COALESCE(?, update_notify_webui),
        update_notify_email = COALESCE(?, update_notify_email),
        update_create_psa_ticket = COALESCE(?, update_create_psa_ticket),
        backup_schedule_enabled = COALESCE(?, backup_schedule_enabled),
        backup_schedule_frequency = COALESCE(?, backup_schedule_frequency),
        backup_schedule_time = COALESCE(?, backup_schedule_time),
        backup_retention_count = COALESCE(?, backup_retention_count),
        backup_max_storage_mb = COALESCE(?, backup_max_storage_mb),
        backup_include_branding = COALESCE(?, backup_include_branding),
        backup_include_mesh_config = COALESCE(?, backup_include_mesh_config),
        backup_encryption_enabled = COALESCE(?, backup_encryption_enabled),
        backup_encryption_passphrase = COALESCE(?, backup_encryption_passphrase),
        backup_key_acknowledged = COALESCE(?, backup_key_acknowledged),
        backup_offsite_enabled = COALESCE(?, backup_offsite_enabled),
        backup_offsite_provider = COALESCE(?, backup_offsite_provider),
        backup_offsite_endpoint = COALESCE(?, backup_offsite_endpoint),
        backup_offsite_bucket = COALESCE(?, backup_offsite_bucket),
        backup_offsite_region = COALESCE(?, backup_offsite_region),
        backup_offsite_access_key = COALESCE(?, backup_offsite_access_key),
        backup_offsite_secret_key = COALESCE(?, backup_offsite_secret_key),
        patch_auto_approve_third_party = COALESCE(?, patch_auto_approve_third_party),
        patch_canary_delay_days = COALESCE(?, patch_canary_delay_days),
        oobe_auto_deploy_companion = COALESCE(?, oobe_auto_deploy_companion),
        oobe_enforce_laps_on_import = COALESCE(?, oobe_enforce_laps_on_import),
        oobe_lock_signed_updates = COALESCE(?, oobe_lock_signed_updates),
        session_idle_timeout_min = COALESCE(?, session_idle_timeout_min),
        session_timeout_min = COALESCE(?, session_timeout_min),
        amt_mps_fqdn = COALESCE(?, amt_mps_fqdn),
        amt_mps_port = COALESCE(?, amt_mps_port),
        amt_mps_tls_cert_pem = COALESCE(?, amt_mps_tls_cert_pem),
        amt_mps_tls_key_encrypted = COALESCE(?, amt_mps_tls_key_encrypted),
        amt_randomize_mebx_passwords = COALESCE(?, amt_randomize_mebx_passwords),
        itflow_allow_self_signed = COALESCE(?, itflow_allow_self_signed),
        warranty_dell_client_id = COALESCE(?, warranty_dell_client_id),
        warranty_dell_client_secret_encrypted = COALESCE(?, warranty_dell_client_secret_encrypted),
        warranty_lenovo_api_key_encrypted = COALESCE(?, warranty_lenovo_api_key_encrypted),
        warranty_hp_api_key_encrypted = COALESCE(?, warranty_hp_api_key_encrypted),
        warranty_hp_api_secret_encrypted = COALESCE(?, warranty_hp_api_secret_encrypted),
        updated_at = CURRENT_TIMESTAMP
      WHERE id = 1
    `).run(
      body.brand_name ?? null,
      body.brand_logo_url ?? null,
      body.primary_color ?? null,
      body.glass_blur_level ?? null,
      body.custom_domain ?? null,
      body.meshcentral_url ?? null,
      resolveSecretUpdate('meshcentral_api_token'),
      body.meshcentral_allow_self_signed != null ? (body.meshcentral_allow_self_signed ? 1 : 0) : null,
      body.smtp_host ?? null,
      body.smtp_port != null ? Number(body.smtp_port) : null,
      body.smtp_user ?? null,
      resolveSecretUpdate('smtp_pass'),
      body.smtp_from ?? null,
      body.smtp_tls != null ? (body.smtp_tls ? 1 : 0) : null,
      body.high_priority_email_recipients !== undefined ? String(body.high_priority_email_recipients || '').trim() : null,
      body.digest_enabled != null ? (body.digest_enabled ? 1 : 0) : null,
      body.digest_schedule !== undefined ? String(body.digest_schedule || 'daily').trim() : null,
      body.digest_recipients !== undefined ? String(body.digest_recipients || '').trim() : null,
      body.itflow_url ?? null,
      resolveSecretUpdate('itflow_api_key'),
      resolvedOidcEnabled,
      body.oidc_issuer_url ?? null,
      body.oidc_client_id ?? null,
      resolveSecretUpdate('oidc_client_secret'),
      resolveSecretUpdate('psa_webhook_secret'),
      resolveSecretUpdate('agent_enrollment_secret'),
      body.code_signing_url ?? null,
      resolveSecretUpdate('code_signing_api_key'),
      body.code_signing_enabled != null ? (body.code_signing_enabled ? 1 : 0) : null,
      body.code_signing_auth_mode !== undefined ? String(body.code_signing_auth_mode).trim() : null,
      body.code_signing_custom_header !== undefined ? String(body.code_signing_custom_header).trim() : null,
      body.code_signing_timeout_ms != null && Number.isFinite(Number(body.code_signing_timeout_ms))
        ? Math.max(3000, Math.min(180000, Number(body.code_signing_timeout_ms)))
        : null,
      body.code_signing_allow_self_signed != null ? (body.code_signing_allow_self_signed ? 1 : 0) : null,
      body.code_signing_auto_resign_on_update != null ? (body.code_signing_auto_resign_on_update ? 1 : 0) : null,
      body.code_signing_sign_scripts != null ? (body.code_signing_sign_scripts ? 1 : 0) : null,
      body.code_signing_sign_agents != null ? (body.code_signing_sign_agents ? 1 : 0) : null,
      body.code_signing_sign_assemblies != null ? (body.code_signing_sign_assemblies ? 1 : 0) : null,
      body.code_signing_sign_ms2_binary != null ? (body.code_signing_sign_ms2_binary ? 1 : 0) : null,
      body.code_signing_strict_verify != null ? (body.code_signing_strict_verify ? 1 : 0) : null,
      body.enabled_modules !== undefined
        ? JSON.stringify(parseEnabledModules(body.enabled_modules))
        : body.enabled_modules_json !== undefined
          ? JSON.stringify(parseEnabledModules(body.enabled_modules_json))
          : null,
      body.installer_download_role ?? null,
      body.installer_require_ticket != null ? (body.installer_require_ticket ? 1 : 0) : null,
      body.installer_gui_style ?? null,
      body.installer_service_name ?? null,
      body.installer_welcome_text ?? null,
      body.session_recording_enabled != null ? (body.session_recording_enabled ? 1 : 0) : null,
      body.session_recording_retention_days != null ? Number(body.session_recording_retention_days) : null,
      body.session_recording_quality ?? null,
      body.session_recording_visual_indicator != null ? (body.session_recording_visual_indicator ? 1 : 0) : null,
      body.session_recording_stealth_for_techs != null ? (body.session_recording_stealth_for_techs ? 1 : 0) : null,
      body.maintenance_auto_clear_hours != null ? Number(body.maintenance_auto_clear_hours) : null,
      body.mesh_sync_enabled != null ? (body.mesh_sync_enabled ? 1 : 0) : null,
      body.mesh_client_delete_action ?? null,
      extPromptVal,
      body.oobe_completed != null ? (body.oobe_completed ? 1 : 0) : null,
      nextIsOnboarded,
      body.theme_mode ?? null,
      body.tray_theme_mode ?? null,
      body.quicksupport_enabled != null ? (body.quicksupport_enabled ? 1 : 0) : null,
      body.quicksupport_require_tech_code != null ? (body.quicksupport_require_tech_code ? 1 : 0) : null,
      body.quicksupport_custom_domain ?? null,
      body.quicksupport_url_path ?? null,
      body.tls_mode ?? null,
      body.reverse_proxy_type ?? null,
      body.letsencrypt_email ?? null,
      body.update_channel ?? null,
      body.update_auto_backup != null ? (body.update_auto_backup ? 1 : 0) : null,
      body.update_auto_rollback != null ? (body.update_auto_rollback ? 1 : 0) : null,
      body.update_auto_push_agents != null ? (body.update_auto_push_agents ? 1 : 0) : null,
      body.update_notify_webui != null ? (body.update_notify_webui ? 1 : 0) : null,
      body.update_notify_email != null ? (body.update_notify_email ? 1 : 0) : null,
      body.update_create_psa_ticket != null ? (body.update_create_psa_ticket ? 1 : 0) : null,
      body.backup_schedule_enabled != null ? (body.backup_schedule_enabled ? 1 : 0) : null,
      body.backup_schedule_frequency ?? null,
      body.backup_schedule_time ?? null,
      body.backup_retention_count != null ? Number(body.backup_retention_count) : null,
      body.backup_max_storage_mb != null ? Number(body.backup_max_storage_mb) : null,
      body.backup_include_branding != null ? (body.backup_include_branding ? 1 : 0) : null,
      body.backup_include_mesh_config != null ? (body.backup_include_mesh_config ? 1 : 0) : null,
      body.backup_encryption_enabled != null ? (body.backup_encryption_enabled ? 1 : 0) : null,
      resolveSecretUpdate('backup_encryption_passphrase'),
      resolvedBackupAck,
      body.backup_offsite_enabled != null ? (body.backup_offsite_enabled ? 1 : 0) : null,
      body.backup_offsite_provider ?? null,
      body.backup_offsite_endpoint ?? null,
      body.backup_offsite_bucket ?? null,
      body.backup_offsite_region ?? null,
      resolveSecretUpdate('backup_offsite_access_key'),
      resolveSecretUpdate('backup_offsite_secret_key'),
      body.patch_auto_approve_third_party != null ? (body.patch_auto_approve_third_party ? 1 : 0) : null,
      body.patch_canary_delay_days != null ? Number(body.patch_canary_delay_days) : null,
      body.oobe_auto_deploy_companion != null ? (body.oobe_auto_deploy_companion ? 1 : 0) : null,
      body.oobe_enforce_laps_on_import != null ? (body.oobe_enforce_laps_on_import ? 1 : 0) : null,
      body.oobe_lock_signed_updates != null ? (body.oobe_lock_signed_updates ? 1 : 0) : null,
      body.session_idle_timeout_min != null && Number.isFinite(Number(body.session_idle_timeout_min))
        ? Math.max(1, Math.min(43_200, Number(body.session_idle_timeout_min)))
        : null,
      body.session_timeout_min != null && Number.isFinite(Number(body.session_timeout_min))
        ? Math.max(1, Math.min(43_200, Number(body.session_timeout_min)))
        : null,
      body.amt_mps_fqdn !== undefined ? String(body.amt_mps_fqdn || '').trim() : null,
      body.amt_mps_port != null && Number.isFinite(Number(body.amt_mps_port))
        ? Math.max(1, Math.min(65535, Number(body.amt_mps_port)))
        : null,
      body.amt_mps_tls_cert_pem !== undefined ? String(body.amt_mps_tls_cert_pem || '').trim() : null,
      body.amt_mps_tls_key !== undefined && String(body.amt_mps_tls_key).trim() && !isMaskedSecret(String(body.amt_mps_tls_key).trim())
        ? encryptVaultSecret(String(body.amt_mps_tls_key).trim())
        : null,
      body.amt_randomize_mebx_passwords != null ? (body.amt_randomize_mebx_passwords ? 1 : 0) : null,
      body.itflow_allow_self_signed != null ? (body.itflow_allow_self_signed ? 1 : 0) : null,
      body.warranty_dell_client_id !== undefined ? String(body.warranty_dell_client_id || '').trim() : null,
      resolveAliasSecretUpdate('warranty_dell_client_secret', 'warranty_dell_client_secret_encrypted'),
      resolveAliasSecretUpdate('warranty_lenovo_api_key', 'warranty_lenovo_api_key_encrypted'),
      resolveAliasSecretUpdate('warranty_hp_api_key', 'warranty_hp_api_key_encrypted'),
      resolveAliasSecretUpdate('warranty_hp_api_secret', 'warranty_hp_api_secret_encrypted')
    );

    amtMpsServer.syncFromDatabase();

    await meshBridge.reconnectAndWait(3500);

    db.prepare(`
      INSERT INTO audit_logs (id, username, action, details)
      VALUES (?, ?, 'System Settings Updated', 'Control plane configuration saved')
    `).run(`aud-set-${crypto.randomUUID()}`, getActorUsername(request));

    const updated = db.prepare('SELECT * FROM settings WHERE id = 1').get() as any;
    const wasOnboarded = Boolean(current.oobe_completed || current.is_onboarded);
    const nowOnboarded = Boolean(updated?.oobe_completed || updated?.is_onboarded);

    if (!wasOnboarded && nowOnboarded) {
      const { proto: protoHdr, host: hostHdr } = resolveSafeRequestOriginParts(request);
      const customDom = String(updated?.custom_domain || '').trim();
      const reqOrigin = customDom
        ? customDom.startsWith('http')
          ? customDom
          : `https://${customDom}`
        : hostHdr
          ? `${protoHdr}://${hostHdr}`
          : undefined;

      void (async () => {
        try {
          if (!meshBridge.getStatus().connected) {
            await meshBridge.reconnectAndWait(3500);
          }
          if (updated?.oobe_auto_deploy_companion) {
            const pendingDevs = db
              .prepare(`
                SELECT id FROM devices
                WHERE COALESCE(lifecycle_state, 'active') = 'active'
                  AND status = 'online'
                  AND mesh_node_id IS NOT NULL
                  AND COALESCE(companion_installed, 0) = 0
                  AND COALESCE(companion_deploy_pending, 0) = 1
              `)
              .all() as Array<{ id: string }>;
            for (const d of pendingDevs) {
              try {
                await meshBridge.deployCompanionOverMesh(d.id, reqOrigin);
              } catch {}
            }
          }
          if (updated?.oobe_enforce_laps_on_import) {
            const unprovisionedLapsDevs = db
              .prepare(`
                SELECT d.id FROM devices d
                LEFT JOIN laps_vault v ON v.device_id = d.id
                WHERE COALESCE(d.lifecycle_state, 'active') = 'active'
                  AND d.status = 'online'
                  AND d.mesh_node_id IS NOT NULL
                  AND v.device_id IS NULL
              `)
              .all() as Array<{ id: string }>;
            for (const d of unprovisionedLapsDevs) {
              try {
                await rotateLapsPasswordVerifiedAsync(d.id, { reveal: false, actorUsername: 'oobe-rollout' });
              } catch {}
            }
          }
        } catch {}
      })();
    }

    invalidateSecurityHeaderCaches();
    if (
      body.brand_name !== undefined ||
      body.brand_logo_url !== undefined ||
      body.tray_theme_mode !== undefined
    ) {
      agentSocketHub.broadcastTrayConfigForScope({ tier: 'global' });
    }
    return { success: true, settings: sanitizeSettingsRowForResponse(updated) };
  };
  server.post('/api/settings', handleSaveSettings);
  server.put('/api/settings', handleSaveSettings);

  server.post('/api/settings/logo', async (request, reply) => {
    const body = (request.body || {}) as { filename?: string; base64Data?: string };
    const saved = saveValidatedBrandingRasterImage(body.base64Data, 'custom-logo');
    if (!saved.ok) {
      return reply.status(saved.status).send({ error: saved.error });
    }
    const bustedUrl = resolveCacheBustedBrandingUrl(saved.url);
    db.prepare('UPDATE settings SET brand_logo_url = ?, updated_at = CURRENT_TIMESTAMP WHERE id = 1').run(bustedUrl);
    const trayPushCount = agentSocketHub.broadcastTrayConfigForScope({ tier: 'global' });
    return { success: true, brand_logo_url: bustedUrl, trayPushCount };
  });

  server.post('/api/demo/seed', async (request, reply) => {
    if (process.env.NODE_ENV === 'production' || process.env.ENABLE_LAB_DEMO !== 'true') {
      return reply.status(404).send({ error: 'Not found' });
    }
    seedDemoDataset();
    db.prepare(`
      INSERT INTO audit_logs (id, username, action, details)
      VALUES (?, ?, 'Lab Demo Dataset Loaded', 'Seeded sample MSP clients and endpoints')
    `).run(`aud-seed-${crypto.randomUUID()}`, getActorUsername(request));
    return { success: true };
  });

  // ============================================================================
  // RBAC Users & Technicians Management
  // ============================================================================
  server.get('/api/users', async () => {
    const rows = db
      .prepare(`
        SELECT u.*, t.name as tenant_name
        FROM users u
        LEFT JOIN tenants t ON u.tenant_id = t.id
        ORDER BY u.created_at ASC
      `)
      .all() as any[];
    return rows.map(sanitizeUserRowForResponse);
  });

  server.post('/api/users', async (request, reply) => {
    if (!requireStepUpMfaIfEnforced(request, reply, null)) {
      return reply;
    }
    const body = (request.body || {}) as {
      username?: string;
      email?: string;
      password?: string;
      role?: string;
      custom_role_id?: string | null;
      tenant_id?: string | null;
    };
    const username = String(body.username || '').trim();
    const email = String(body.email || '').trim().toLowerCase();
    let role: string;
    try {
      role = normalizeAndValidateRole(body.role || 'technician');
    } catch (err: any) {
      return reply.status(400).send({
        error: err?.message || 'Invalid user role selected.'
      });
    }

    if (!username || !email || !email.includes('@')) {
      return reply.status(400).send({ error: 'Valid username and email are required.' });
    }
    if (!body.password || body.password.length < 10) {
      return reply.status(400).send({ error: 'User password must be at least 10 characters.' });
    }
    const cleanTenantId = body.tenant_id ? String(body.tenant_id).trim() : '';
    if (role === 'client_admin' && !cleanTenantId) {
      return reply.status(400).send({ error: 'Client Admin accounts must be scoped to a specific Client tenant.' });
    }

    const id = `u-${crypto.randomUUID().slice(0, 8)}`;
    const passwordHash = await hashPasswordScryptAsync(body.password);
    const rawBase32 = generateRandomBase32(20);
    const totpSecret = encryptVaultSecret(rawBase32);
    const { plaintextCodes, hashedCodes } = generateOneTimeRecoveryCodes(8);

    try {
      db.prepare(`
        INSERT INTO users (id, username, email, role, custom_role_id, tenant_id, password_hash, totp_secret, totp_enabled, recovery_codes_json)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
      `).run(
        id,
        username,
        email,
        role,
        body.custom_role_id || null,
        isSuperAdminRole(role) ? null : cleanTenantId || null,
        passwordHash,
        totpSecret,
        JSON.stringify(hashedCodes)
      );
    } catch (err: any) {
      return reply.status(409).send({ error: `Username or email already exists: ${err?.message || ''}` });
    }

    db.prepare(`
      INSERT INTO audit_logs (id, username, device_id, action, details)
      VALUES (?, ?, NULL, 'RBAC User Created', ?)
    `).run(
      `aud-usr-${crypto.randomUUID()}`,
      getActorUsername(request),
      `Created user '${username}' (${role})`
    );

    const created = db.prepare('SELECT * FROM users WHERE id = ?').get(id);
    return {
      success: true,
      user: sanitizeUserRowForResponse(created),
      recoveryCodes: plaintextCodes
    };
  });

  server.put('/api/users/:id', async (request, reply) => {
    if (!requireStepUpMfaIfEnforced(request, reply, null)) {
      return reply;
    }
    const { id } = request.params as { id: string };
    const body = (request.body || {}) as {
      role?: string;
      custom_role_id?: string | null;
      tenant_id?: string | null;
      password?: string;
      email?: string;
    };
    const existing = db.prepare('SELECT * FROM users WHERE id = ?').get(id) as any;
    if (!existing) return reply.status(404).send({ error: 'User not found' });

    if (body.password !== undefined && body.password !== '' && body.password.length < 10) {
      return reply.status(400).send({ error: 'User password must be at least 10 characters.' });
    }

    let nextRole = existing.role;
    if (body.role !== undefined) {
      try {
        nextRole = normalizeAndValidateRole(body.role);
      } catch (err: any) {
        return reply.status(400).send({
          error: err?.message || 'Invalid user role selected.'
        });
      }
    }

    if (isSuperAdminRole(existing.role) && !isSuperAdminRole(nextRole)) {
      const adminCount = (
        db
          .prepare("SELECT COUNT(*) as c FROM users WHERE role IN ('msp_super_admin', 'super_admin', 'admin')")
          .get() as { c: number }
      ).c;
      if (adminCount <= 1) {
        return reply.status(400).send({ error: 'Cannot demote the last MSP Super Admin account.' });
      }
    }

    const nextTenantId = isSuperAdminRole(nextRole)
      ? null
      : body.tenant_id !== undefined
        ? String(body.tenant_id || '').trim() || null
        : existing.tenant_id || null;
    if (nextRole === 'client_admin' && !nextTenantId) {
      return reply.status(400).send({ error: 'Client Admin accounts must be scoped to a specific Client tenant.' });
    }

    const nextEmail = body.email !== undefined ? body.email.trim().toLowerCase() : null;
    if (body.email !== undefined && (!nextEmail || !nextEmail.includes('@'))) {
      return reply.status(400).send({ error: 'Valid email address is required.' });
    }
    const emailChanged =
      nextEmail !== null && nextEmail !== String(existing.email || '').trim().toLowerCase();

    const nextCustomRoleId =
      body.custom_role_id !== undefined ? body.custom_role_id || null : existing.custom_role_id ?? null;

    const nextPassHash =
      body.password && body.password.length >= 10 ? await hashPasswordScryptAsync(body.password) : null;

    try {
      db.prepare(`
        UPDATE users
        SET role = ?,
            custom_role_id = ?,
            email = COALESCE(?, email),
            oidc_issuer = CASE WHEN ? = 1 THEN NULL ELSE oidc_issuer END,
            oidc_sub = CASE WHEN ? = 1 THEN NULL ELSE oidc_sub END,
            tenant_id = ?,
            password_hash = COALESCE(?, password_hash),
            password_changed_at = CASE WHEN ? IS NOT NULL THEN CURRENT_TIMESTAMP ELSE password_changed_at END
        WHERE id = ?
      `).run(
        nextRole,
        nextCustomRoleId,
        nextEmail,
        emailChanged ? 1 : 0,
        emailChanged ? 1 : 0,
        nextTenantId,
        nextPassHash,
        nextPassHash,
        id
      );
    } catch (err: any) {
      return reply.status(409).send({ error: `Username or email already exists: ${err?.message || ''}` });
    }

    // Revoke active sessions immediately if password, role, custom role, email, or tenant scope changed
    if (
      nextPassHash ||
      nextRole !== existing.role ||
      nextTenantId !== (existing.tenant_id ?? null) ||
      nextCustomRoleId !== (existing.custom_role_id ?? null) ||
      emailChanged
    ) {
      revokeUserSessions(id);
      bumpAuthEpoch();
    }

    db.prepare(`
      INSERT INTO audit_logs (id, username, action, details)
      VALUES (?, ?, 'RBAC User Updated', ?)
    `).run(`aud-uedit-${crypto.randomUUID()}`, getActorUsername(request), `Updated user '${existing.username}' (${nextRole})`);

    return {
      success: true,
      user: sanitizeUserRowForResponse(db.prepare('SELECT * FROM users WHERE id = ?').get(id))
    };
  });

  server.post('/api/users/:id/reset-mfa', async (request, reply) => {
    if (!requireStepUpMfaIfEnforced(request, reply, null)) {
      return reply;
    }
    const { id } = request.params as { id: string };
    const existing = db.prepare('SELECT * FROM users WHERE id = ?').get(id) as any;
    if (!existing) return reply.status(404).send({ error: 'User not found' });

    const details = getOrEnrollUserMfaDetails(id, { resetEnrollment: true, callerMfaVerified: true });
    revokeUserSessions(id);
    bumpAuthEpoch();

    db.prepare(`
      INSERT INTO audit_logs (id, username, action, details)
      VALUES (?, ?, 'User MFA Reset by Admin', ?)
    `).run(`aud-mfar-${crypto.randomUUID()}`, getActorUsername(request), `Reset TOTP & recovery codes for '${existing.username}'`);

    return {
      success: true,
      totpSecret: details.totpSecret,
      otpAuthUri: details.otpAuthUri,
      qrSvg: details.qrCodeSvg || (details.otpAuthUri ? generateQrCodeSvg(details.otpAuthUri) : null),
      recoveryCodes: details.newRecoveryCodes || []
    };
  });

  server.delete('/api/users/:id', async (request, reply) => {
    if (!requireStepUpMfaIfEnforced(request, reply, null)) {
      return reply;
    }
    const { id } = request.params as { id: string };
    if (request.auth?.user.id === id) {
      return reply.status(400).send({ error: 'Cannot delete your currently signed-in account.' });
    }
    const target = db.prepare('SELECT id, username, role FROM users WHERE id = ?').get(id) as any;
    if (!target) return reply.status(404).send({ error: 'User not found' });

    if (isSuperAdminRole(target.role)) {
      const adminCount = (
        db
          .prepare("SELECT COUNT(*) as c FROM users WHERE role IN ('msp_super_admin', 'super_admin', 'admin')")
          .get() as { c: number }
      ).c;
      if (adminCount <= 1) {
        return reply.status(400).send({ error: 'Cannot delete the last MSP Super Admin account.' });
      }
    }

    db.prepare('DELETE FROM auth_sessions WHERE user_id = ?').run(id);
    bumpAuthEpoch();
    db.prepare('DELETE FROM users WHERE id = ?').run(id);
    db.prepare(`
      INSERT INTO audit_logs (id, username, action, details)
      VALUES (?, ?, 'RBAC User Deleted', ?)
    `).run(`aud-udel-${crypto.randomUUID()}`, getActorUsername(request), `Deleted user '${target.username}'`);
    return { success: true };
  });

  // ============================================================================
  // Tenants & Sites (Tenant-Scoped for Client Admins)
  // ============================================================================
  server.get('/api/tenants', async (request) => {
    const user = request.auth?.user;
    const allowedTenants = getAllowedTenantIds(user);
    if (allowedTenants !== null && allowedTenants.length === 0) {
      return [];
    }

    const query = (request.query || {}) as { includeSandbox?: string };
    const includeSandbox = query.includeSandbox === '1' || query.includeSandbox === 'true';
    const sandboxClause = includeSandbox ? '' : ' AND COALESCE(t.is_system_sandbox, 0) = 0';

    const rawTenants = (allowedTenants !== null
      ? db
          .prepare(`
            SELECT t.*, (SELECT COUNT(*) FROM devices d WHERE d.tenant_id = t.id) as computed_device_count
            FROM tenants t
            WHERE t.id IN (${allowedTenants.map(() => '?').join(',')})${sandboxClause}
            ORDER BY t.name ASC
          `)
          .all(...allowedTenants)
      : db
          .prepare(`
            SELECT t.*, (SELECT COUNT(*) FROM devices d WHERE d.tenant_id = t.id) as computed_device_count
            FROM tenants t
            WHERE 1=1${sandboxClause}
            ORDER BY t.name ASC
          `)
          .all()) as any[];

    const tenants = rawTenants.filter((t) => canUserAccessTenant(user, t.id));

    const allSites = db.prepare('SELECT * FROM sites ORDER BY name ASC').all() as any[];
    const sitesByTenant = new Map<string, any[]>();
    for (const s of allSites) {
      const list = sitesByTenant.get(s.tenant_id) || [];
      list.push(s);
      sitesByTenant.set(s.tenant_id, list);
    }

    for (const t of tenants) {
      t.device_count = t.computed_device_count ?? t.device_count;
      t.sites = sitesByTenant.get(t.id) || [];
    }
    return tenants;
  });

  server.post('/api/tenants', async (request, reply) => {
    const body = (request.body || {}) as {
      name?: string;
      contact_email?: string;
      subnet?: string;
      site_name?: string;
    };
    const cleanName = String(body.name || '').trim();
    if (!cleanName) {
      return reply.status(400).send({ error: 'Client organization name is required.' });
    }
    const baseSlug =
      cleanName
        .toLowerCase()
        .replace(/[^a-z0-9]/g, '-')
        .replace(/-+/g, '-')
        .replace(/^-|-$/g, '') || 'client';
    const slug = `${baseSlug}-${crypto.randomUUID().slice(0, 4)}`;
    const id = `t-${slug}`;
    db.prepare(`
      INSERT INTO tenants (id, name, slug, contact_email, device_count)
      VALUES (?, ?, ?, ?, 0)
    `).run(id, cleanName, slug, body.contact_email || `ops@${baseSlug}.local`);

    const siteId = `s-${slug}-hq`;
    db.prepare(`
      INSERT INTO sites (id, tenant_id, name, subnet)
      VALUES (?, ?, ?, ?)
    `).run(siteId, id, body.site_name || 'Primary HQ Office', body.subnet || '10.100.10.0/24');

    return { success: true, id, siteId };
  });

  server.put('/api/tenants/:id', async (request, reply) => {
    const { id } = request.params as { id: string };
    const existing = db.prepare('SELECT * FROM tenants WHERE id = ?').get(id) as any;
    if (!existing) return reply.status(404).send({ error: 'Tenant not found.' });

    const body = (request.body || {}) as {
      name?: string;
      contact_email?: string;
      offline_auto_archive_days?: number;
    };

    const nextName = body.name !== undefined ? String(body.name).trim() : existing.name;
    if (!nextName) return reply.status(400).send({ error: 'Client organization name cannot be empty.' });

    const nextEmail =
      body.contact_email !== undefined ? String(body.contact_email).trim() : existing.contact_email;
    const nextArchiveDays =
      body.offline_auto_archive_days != null && Number.isFinite(Number(body.offline_auto_archive_days))
        ? Math.max(1, Number(body.offline_auto_archive_days))
        : existing.offline_auto_archive_days;

    db.prepare(`
      UPDATE tenants
      SET name = ?, contact_email = ?, offline_auto_archive_days = COALESCE(?, offline_auto_archive_days)
      WHERE id = ?
    `).run(nextName, nextEmail, nextArchiveDays ?? null, id);

    return { success: true, tenant: db.prepare('SELECT * FROM tenants WHERE id = ?').get(id) };
  });

  server.post('/api/sites', async (request, reply) => {
    const body = (request.body || {}) as { tenant_id?: string; name?: string; subnet?: string };
    const tenantId = String(body.tenant_id || '').trim();
    if (!tenantId || !body.name?.trim()) {
      return reply.status(400).send({ error: 'Client and site name are required.' });
    }
    const tenantRow = db.prepare('SELECT id FROM tenants WHERE id = ?').get(tenantId) as { id: string } | undefined;
    if (!tenantRow) {
      return reply.status(404).send({ error: 'Client organization not found.' });
    }
    const id = `s-${crypto.randomUUID().slice(0, 8)}`;
    db.prepare(`
      INSERT INTO sites (id, tenant_id, name, subnet)
      VALUES (?, ?, ?, ?)
    `).run(id, tenantId, body.name.trim(), body.subnet || '192.168.1.0/24');
    return { success: true, id };
  });
}
