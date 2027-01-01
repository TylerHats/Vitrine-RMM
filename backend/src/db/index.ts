import Database from 'better-sqlite3';
import path from 'path';
import fs from 'fs';
import crypto from 'crypto';
import { execFileSync } from 'child_process';
import { fileURLToPath } from 'url';
import {
  encryptVaultSecret,
  decryptVaultSecret,
  decryptLegacySeedSecretForMigration,
  isEncryptedVaultSecret,
  generateRandomBase32,
  hashPasswordScrypt,
  computeAgentTokenHash,
  computeLegacyAgentTokenHash
} from '../services/vault/index.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

// ============================================================================
// Persistent Data & Branding Directory Resolution
// ============================================================================
function resolveDataDir(): string {
  if (process.env.DATA_DIR && process.env.DATA_DIR.trim()) {
    const explicit = path.resolve(process.env.DATA_DIR.trim());
    if (!fs.existsSync(explicit)) {
      fs.mkdirSync(explicit, { recursive: true, mode: 0o700 });
    }
    return explicit;
  }

  const candidates = [
    path.resolve(process.cwd(), 'data'),
    path.resolve(process.cwd(), '../data'),
    path.resolve(__dirname, '../../../data'),
    path.resolve(__dirname, '../../data')
  ];

  const found = candidates.find((p) => fs.existsSync(p)) || candidates[0];
  if (!fs.existsSync(found)) {
    fs.mkdirSync(found, { recursive: true, mode: 0o700 });
  }
  return found;
}

function resolveBrandingDir(): string {
  let found: string;
  if (process.env.BRANDING_DIR && process.env.BRANDING_DIR.trim()) {
    found = path.resolve(process.env.BRANDING_DIR.trim());
  } else {
    const candidates = [
      path.resolve(__dirname, '../../../branding'),
      path.resolve(__dirname, '../../branding'),
      path.resolve(process.cwd(), 'branding'),
      path.resolve(process.cwd(), '../branding')
    ];
    found = candidates.find((p) => fs.existsSync(p)) || candidates[0];
  }

  if (!fs.existsSync(found)) {
    fs.mkdirSync(found, { recursive: true, mode: 0o755 });
  }

  // If branding directory is an empty bind-mount (e.g. Docker first boot), seed default logo
  const targetLogo = path.join(found, 'logo.png');
  if (!fs.existsSync(targetLogo)) {
    const fallbackLogos = [
      path.resolve('/app/branding-defaults/logo.png'),
      path.resolve(__dirname, '../../../branding-defaults/logo.png'),
      path.resolve(__dirname, '../../frontend/dist/logo.png'),
      path.resolve(__dirname, '../../../frontend/public/logo.png'),
      path.resolve(process.cwd(), '../frontend/public/logo.png')
    ];
    const sourceLogo = fallbackLogos.find((p) => fs.existsSync(p));
    if (sourceLogo) {
      try {
        fs.copyFileSync(sourceLogo, targetLogo);
      } catch {
        // Non-fatal if read-only mount
      }
    }
  }

  return found;
}

const DATA_DIR = resolveDataDir();
const BRANDING_DIR = resolveBrandingDir();
const RECORDINGS_DIR = path.join(DATA_DIR, 'recordings');
const PACKAGES_DIR = path.join(DATA_DIR, 'packages');
const TMP_DIR = path.join(DATA_DIR, 'tmp');
for (const subDir of [RECORDINGS_DIR, PACKAGES_DIR, TMP_DIR]) {
  if (!fs.existsSync(subDir)) {
    try {
      fs.mkdirSync(subDir, { recursive: true, mode: 0o700 });
    } catch {
      // Non-fatal on read-only test mount
    }
  }
}
const DB_PATH = path.join(DATA_DIR, 'vitrine.db');

export const DATA_DIR_PATH = DATA_DIR;
export const BRANDING_DIR_PATH = BRANDING_DIR;
export const RECORDINGS_DIR_PATH = RECORDINGS_DIR;
export const PACKAGES_DIR_PATH = PACKAGES_DIR;
export const TMP_DIR_PATH = TMP_DIR;
export const DB_FILE_PATH = DB_PATH;
export const APP_VERSION = '3.8.1';
export const APP_SCHEMA_VERSION = 25;
export const QUICKSUPPORT_SANDBOX_TENANT_ID = 't-quicksupport';

function detectInstalledCommit(): string {
  if (process.env.VITRINE_GIT_COMMIT && process.env.VITRINE_GIT_COMMIT.trim()) {
    return process.env.VITRINE_GIT_COMMIT.trim().slice(0, 12);
  }
  const gitCandidates = [
    path.resolve(__dirname, '../../..'),
    path.resolve(__dirname, '../../../..')
  ];
  for (const gitRoot of gitCandidates) {
    try {
      if (fs.existsSync(path.join(gitRoot, '.git'))) {
        const sha = execFileSync(
          'git',
          ['-c', `safe.directory=${gitRoot}`, 'rev-parse', '--short', 'HEAD'],
          {
            cwd: gitRoot,
            stdio: ['ignore', 'pipe', 'ignore'],
            timeout: 2000
          }
        )
          .toString('utf8')
          .trim();
        if (sha) return sha.slice(0, 12);
      }
    } catch {
      // Git binary or repo unavailable
    }
  }
  const metaCandidates = [
    path.join(DATA_DIR, 'install-meta.json'),
    path.resolve(__dirname, '../../install-meta.json'),
    path.resolve(__dirname, '../../../install-meta.json')
  ];
  for (const metaPath of metaCandidates) {
    if (fs.existsSync(metaPath)) {
      try {
        const meta = JSON.parse(fs.readFileSync(metaPath, 'utf8'));
        const candidate = String(meta?.installed_commit || meta?.commit || '').trim();
        if (candidate && candidate !== 'release-build') {
          return candidate.slice(0, 12);
        }
      } catch {
        // Ignore malformed metadata
      }
    }
  }
  return `v${APP_VERSION}`;
}

export const APP_INSTALLED_COMMIT = detectInstalledCommit();

export function isRunningInDocker(): boolean {
  if (
    process.env.CONTAINER === 'true' ||
    process.env.VITRINE_DOCKER === '1' ||
    process.env.VITRINE_DOCKER === 'true'
  ) {
    return true;
  }
  try {
    if (fs.existsSync('/.dockerenv') || fs.existsSync('/run/.containerenv')) return true;
  } catch {
    // Ignore
  }
  return false;
}

// ============================================================================
// Reconnectable SQLite Singleton Proxy (Enables Live Atomic DB Restore)
// ============================================================================
function openConfiguredDatabase(filePath: string): Database.Database {
  const handle = new Database(filePath);
  handle.pragma('journal_mode = WAL');
  handle.pragma('foreign_keys = ON');
  handle.pragma('busy_timeout = 5000');
  handle.pragma('synchronous = NORMAL');
  handle.pragma('cache_size = -64000');
  handle.pragma('temp_store = MEMORY');
  handle.pragma('mmap_size = 268435456');
  return handle;
}

let activeDb: Database.Database = openConfiguredDatabase(DB_PATH);
let auditRowSealerFn: ((rowid: number | bigint) => void) | null = null;
let dbMetadataGeneration = 1;

export function getDbMetadataGeneration(): number {
  return dbMetadataGeneration;
}

export function registerAuditRowSealer(fn: (rowid: number | bigint) => void): void {
  auditRowSealerFn = fn;
}

export const db: Database.Database = new Proxy({} as Database.Database, {
  get(_target, prop, _receiver) {
    if (prop === 'prepare') {
      return (sql: string) => {
        const stmt = activeDb.prepare(sql);
        const touchesCachedMeta = /^\s*(INSERT|UPDATE|DELETE|REPLACE)\b[\s\S]*?\b(settings|custom_roles)\b/i.test(sql);
        const sealsAudit = Boolean(auditRowSealerFn && /^\s*INSERT\b[\s\S]*?\bINTO\s+audit_logs\b/i.test(sql));
        if (sealsAudit || touchesCachedMeta) {
          const origRun = stmt.run.bind(stmt);
          (stmt as any).run = (...args: any[]) => {
            const runAndSeal = () => {
              const info = origRun(...args);
              if (touchesCachedMeta) {
                dbMetadataGeneration++;
              }
              if (sealsAudit && info && info.changes > 0 && info.lastInsertRowid != null) {
                auditRowSealerFn?.(info.lastInsertRowid);
              }
              return info;
            };
            if (sealsAudit && !activeDb.inTransaction) {
              return activeDb.transaction(runAndSeal).immediate();
            }
            return runAndSeal();
          };
        }
        return stmt;
      };
    }
    const val = (activeDb as any)[prop];
    return typeof val === 'function' ? val.bind(activeDb) : val;
  },
  set(_target, prop, value) {
    (activeDb as any)[prop] = value;
    return true;
  }
});

export function getRawDatabaseHandle(): Database.Database {
  return activeDb;
}

export function closeDatabase(): void {
  try {
    if (activeDb && activeDb.open) {
      try {
        activeDb.pragma('wal_checkpoint(TRUNCATE)');
      } catch {
        // Ignore checkpoint error on closing
      }
      activeDb.close();
    }
  } catch {
    // Ignore already closed
  }
}

export function reopenDatabase(): Database.Database {
  closeDatabase();
  activeDb = openConfiguredDatabase(DB_PATH);
  dbMetadataGeneration++;
  return activeDb;
}

// ============================================================================
// Schema Initialization & Forward Migrations
// ============================================================================
export function initDatabase() {
  db.exec(`
    CREATE TABLE IF NOT EXISTS settings (
      id INTEGER PRIMARY KEY CHECK (id = 1),
      is_onboarded INTEGER NOT NULL DEFAULT 0,
      brand_name TEXT NOT NULL DEFAULT 'Vitrine RMM',
      brand_logo_url TEXT NOT NULL DEFAULT '/branding/logo.png',
      primary_color TEXT NOT NULL DEFAULT '#00f2fe',
      glass_blur_level TEXT NOT NULL DEFAULT 'high',
      custom_domain TEXT NOT NULL DEFAULT '',
      meshcentral_url TEXT NOT NULL DEFAULT 'https://127.0.0.1:443',
      meshcentral_api_token TEXT NOT NULL DEFAULT '',
      meshcentral_connected INTEGER NOT NULL DEFAULT 0,
      smtp_host TEXT NOT NULL DEFAULT '',
      smtp_port INTEGER NOT NULL DEFAULT 587,
      smtp_user TEXT NOT NULL DEFAULT '',
      smtp_pass TEXT NOT NULL DEFAULT '',
      smtp_from TEXT NOT NULL DEFAULT 'alerts@vitrine.local',
      smtp_tls INTEGER NOT NULL DEFAULT 1,
      itflow_url TEXT NOT NULL DEFAULT '',
      itflow_api_key TEXT NOT NULL DEFAULT '',
      oidc_enabled INTEGER NOT NULL DEFAULT 0,
      oidc_issuer_url TEXT NOT NULL DEFAULT '',
      oidc_client_id TEXT NOT NULL DEFAULT '',
      updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS tenants (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      slug TEXT NOT NULL UNIQUE,
      contact_email TEXT NOT NULL,
      device_count INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS sites (
      id TEXT PRIMARY KEY,
      tenant_id TEXT NOT NULL,
      name TEXT NOT NULL,
      subnet TEXT NOT NULL,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY,
      username TEXT NOT NULL UNIQUE,
      email TEXT NOT NULL UNIQUE,
      role TEXT NOT NULL DEFAULT 'msp_super_admin',
      tenant_id TEXT,
      password_hash TEXT,
      totp_secret TEXT,
      totp_enabled INTEGER NOT NULL DEFAULT 0,
      last_totp_step INTEGER,
      recovery_codes_json TEXT,
      last_login_at TEXT,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS auth_sessions (
      token_hash TEXT PRIMARY KEY,
      user_id TEXT NOT NULL,
      expires_at TEXT NOT NULL,
      mfa_verified_until TEXT,
      ip_address TEXT,
      user_agent TEXT,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS devices (
      id TEXT PRIMARY KEY,
      mesh_node_id TEXT NOT NULL,
      tenant_id TEXT NOT NULL,
      site_id TEXT,
      hostname TEXT NOT NULL,
      os_type TEXT NOT NULL DEFAULT 'windows',
      os_version TEXT NOT NULL DEFAULT 'Unknown OS',
      os_build TEXT NOT NULL DEFAULT '',
      ip_address TEXT NOT NULL DEFAULT '0.0.0.0',
      mac_address TEXT NOT NULL DEFAULT '00:00:00:00:00:00',
      status TEXT NOT NULL DEFAULT 'online',
      device_role TEXT NOT NULL DEFAULT 'Workstation',
      manufacturer TEXT NOT NULL DEFAULT '',
      model TEXT NOT NULL DEFAULT '',
      cpu_model TEXT NOT NULL DEFAULT 'Generic CPU',
      cpu_cores INTEGER NOT NULL DEFAULT 8,
      cpu_usage REAL NOT NULL DEFAULT 0.0,
      ram_total_gb REAL NOT NULL DEFAULT 16.0,
      ram_used_gb REAL NOT NULL DEFAULT 0.0,
      disk_total_gb REAL NOT NULL DEFAULT 512.0,
      disk_free_gb REAL NOT NULL DEFAULT 400.0,
      smart_status TEXT NOT NULL DEFAULT 'Unknown',
      bitlocker_status TEXT NOT NULL DEFAULT 'Unknown',
      bitlocker_key TEXT NOT NULL DEFAULT '',
      tpm_version TEXT NOT NULL DEFAULT '',
      bios_version TEXT NOT NULL DEFAULT '',
      serial_number TEXT NOT NULL DEFAULT '',
      edr_name TEXT NOT NULL DEFAULT '',
      edr_status TEXT NOT NULL DEFAULT 'Unknown',
      pending_reboot INTEGER NOT NULL DEFAULT 0,
      pending_reboot_since TEXT,
      quarantined INTEGER NOT NULL DEFAULT 0,
      intel_amt_enabled INTEGER NOT NULL DEFAULT 0,
      agent_auth_token TEXT,
      last_seen TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS policies (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      tier TEXT NOT NULL DEFAULT 'global',
      target_id TEXT,
      telemetry_interval_sec INTEGER NOT NULL DEFAULT 30,
      require_remote_consent INTEGER NOT NULL DEFAULT 1,
      consent_timeout_sec INTEGER NOT NULL DEFAULT 30,
      consent_timeout_action TEXT NOT NULL DEFAULT 'cancel',
      auto_lock_on_disconnect INTEGER NOT NULL DEFAULT 1,
      patch_schedule TEXT NOT NULL DEFAULT 'Tuesdays @ 02:00 AM',
      patch_reboot_enforcement TEXT NOT NULL DEFAULT 'Prompt 4h, then force reboot',
      self_healing_enabled INTEGER NOT NULL DEFAULT 1,
      overrides_json TEXT,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS laps_vault (
      device_id TEXT PRIMARY KEY,
      account_name TEXT NOT NULL DEFAULT 'LocalAdmin',
      encrypted_password TEXT NOT NULL,
      iv TEXT NOT NULL,
      expires_at TEXT NOT NULL,
      last_rotated TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY (device_id) REFERENCES devices(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS patches (
      id TEXT PRIMARY KEY,
      device_id TEXT NOT NULL,
      title TEXT NOT NULL,
      kb_id TEXT NOT NULL,
      category TEXT NOT NULL,
      severity TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'Pending',
      release_date TEXT NOT NULL,
      FOREIGN KEY (device_id) REFERENCES devices(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS scripts (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      description TEXT NOT NULL,
      language TEXT NOT NULL DEFAULT 'powershell',
      code TEXT NOT NULL,
      category TEXT NOT NULL DEFAULT 'Remediation',
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS script_executions (
      id TEXT PRIMARY KEY,
      script_id TEXT NOT NULL,
      script_name TEXT NOT NULL,
      device_id TEXT NOT NULL,
      hostname TEXT NOT NULL,
      run_as TEXT NOT NULL DEFAULT 'system',
      params_json TEXT,
      status TEXT NOT NULL DEFAULT 'Completed',
      exit_code INTEGER NOT NULL DEFAULT 0,
      output TEXT NOT NULL,
      triggered_by TEXT NOT NULL,
      executed_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS self_healing_monitors (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      condition_type TEXT NOT NULL,
      condition_value TEXT NOT NULL,
      remediation_script_id TEXT NOT NULL,
      cooldown_min INTEGER NOT NULL DEFAULT 15,
      alert_on_failure INTEGER NOT NULL DEFAULT 1,
      enabled INTEGER NOT NULL DEFAULT 1
    );

    CREATE TABLE IF NOT EXISTS audit_logs (
      id TEXT PRIMARY KEY,
      username TEXT NOT NULL,
      device_id TEXT,
      action TEXT NOT NULL,
      details TEXT NOT NULL,
      seq_num INTEGER,
      prev_hash TEXT NOT NULL DEFAULT '',
      row_hash TEXT NOT NULL DEFAULT '',
      timestamp TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS script_versions (
      id TEXT PRIMARY KEY,
      script_id TEXT NOT NULL,
      version_number INTEGER NOT NULL,
      name TEXT NOT NULL DEFAULT '',
      language TEXT NOT NULL DEFAULT 'powershell',
      code TEXT NOT NULL,
      change_note TEXT NOT NULL DEFAULT '',
      created_by TEXT NOT NULL DEFAULT 'system',
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY (script_id) REFERENCES scripts(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS psa_tickets (
      id TEXT PRIMARY KEY,
      ticket_number TEXT NOT NULL,
      title TEXT NOT NULL,
      client_name TEXT NOT NULL,
      device_id TEXT,
      status TEXT NOT NULL DEFAULT 'Open',
      priority TEXT NOT NULL DEFAULT 'High',
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS custom_field_definitions (
      id TEXT PRIMARY KEY,
      key TEXT NOT NULL UNIQUE,
      label TEXT NOT NULL,
      category TEXT NOT NULL DEFAULT 'Custom',
      field_type TEXT NOT NULL DEFAULT 'text',
      scope TEXT NOT NULL DEFAULT 'device',
      options TEXT,
      description TEXT,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS custom_field_values (
      id TEXT PRIMARY KEY,
      field_id TEXT NOT NULL,
      entity_id TEXT NOT NULL,
      value TEXT,
      updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY (field_id) REFERENCES custom_field_definitions(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS maintenance_windows (
      id TEXT PRIMARY KEY,
      device_id TEXT,
      tenant_id TEXT,
      title TEXT NOT NULL,
      start_time TEXT NOT NULL,
      end_time TEXT NOT NULL,
      is_active INTEGER NOT NULL DEFAULT 1,
      suppress_alerts INTEGER NOT NULL DEFAULT 1,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS session_recordings (
      id TEXT PRIMARY KEY,
      device_id TEXT NOT NULL,
      technician TEXT NOT NULL DEFAULT 'admin',
      duration_sec INTEGER NOT NULL DEFAULT 0,
      file_path TEXT NOT NULL,
      file_size_mb REAL NOT NULL DEFAULT 0.0,
      sha256_hash TEXT,
      is_ghost_session INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY (device_id) REFERENCES devices(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS chat_messages (
      id TEXT PRIMARY KEY,
      device_id TEXT NOT NULL,
      sender TEXT NOT NULL,
      sender_role TEXT NOT NULL DEFAULT 'technician',
      message TEXT NOT NULL,
      read_status INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY (device_id) REFERENCES devices(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS oem_warranties (
      device_id TEXT PRIMARY KEY,
      serial_number TEXT NOT NULL,
      manufacturer TEXT NOT NULL,
      purchase_date TEXT,
      warranty_expiration TEXT,
      service_level TEXT,
      status TEXT NOT NULL DEFAULT 'Active',
      last_checked TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY (device_id) REFERENCES devices(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS notifications (
      id TEXT PRIMARY KEY,
      tenant_id TEXT,
      type TEXT NOT NULL,
      title TEXT NOT NULL,
      message TEXT NOT NULL,
      severity TEXT NOT NULL DEFAULT 'info',
      actions_json TEXT,
      is_read INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS hardware_history (
      id TEXT PRIMARY KEY,
      device_id TEXT NOT NULL,
      change_type TEXT NOT NULL,
      description TEXT NOT NULL,
      vendor_id TEXT,
      device_id_pci TEXT,
      acknowledged INTEGER NOT NULL DEFAULT 0,
      timestamp TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY (device_id) REFERENCES devices(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS network_history (
      id TEXT PRIMARY KEY,
      device_id TEXT NOT NULL,
      ssid TEXT,
      bssid TEXT,
      gateway_ip TEXT,
      gateway_mac TEXT,
      subnet TEXT,
      local_ip TEXT,
      interface_name TEXT,
      connected_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      disconnected_at TEXT,
      is_flagged_drift INTEGER NOT NULL DEFAULT 0,
      FOREIGN KEY (device_id) REFERENCES devices(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS guest_access_grants (
      id TEXT PRIMARY KEY,
      vendor_name TEXT NOT NULL,
      contact_email TEXT,
      temp_username TEXT NOT NULL,
      temp_password TEXT NOT NULL,
      password_hash TEXT,
      device_ids_json TEXT NOT NULL,
      can_remote_screen INTEGER NOT NULL DEFAULT 1,
      can_ghost_session INTEGER NOT NULL DEFAULT 0,
      can_view_telemetry INTEGER NOT NULL DEFAULT 1,
      can_view_hardware INTEGER NOT NULL DEFAULT 1,
      can_view_custom_fields INTEGER NOT NULL DEFAULT 0,
      can_run_scripts INTEGER NOT NULL DEFAULT 0,
      expires_at TEXT NOT NULL,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      status TEXT NOT NULL DEFAULT 'active'
    );

    CREATE TABLE IF NOT EXISTS smart_groups (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      description TEXT,
      tenant_id TEXT,
      criteria_json TEXT NOT NULL,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS software_inventory (
      id TEXT PRIMARY KEY,
      device_id TEXT NOT NULL,
      name TEXT NOT NULL,
      version TEXT NOT NULL,
      publisher TEXT,
      install_date TEXT,
      cve_count INTEGER NOT NULL DEFAULT 0,
      highest_cvss REAL NOT NULL DEFAULT 0.0,
      cve_list_json TEXT,
      auto_patchable INTEGER NOT NULL DEFAULT 1,
      FOREIGN KEY (device_id) REFERENCES devices(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS installer_audit_log (
      id TEXT PRIMARY KEY,
      token_id TEXT NOT NULL,
      tenant_id TEXT NOT NULL,
      site_id TEXT,
      device_role TEXT NOT NULL DEFAULT 'workstation',
      technician TEXT NOT NULL,
      ticket_number TEXT,
      platform TEXT NOT NULL DEFAULT 'windows',
      expires_at TEXT,
      downloaded_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      redeemed_at TEXT,
      redeemed_device_id TEXT
    );

    CREATE TABLE IF NOT EXISTS remediation_logs (
      id TEXT PRIMARY KEY,
      monitor_id TEXT NOT NULL,
      monitor_name TEXT NOT NULL,
      device_id TEXT NOT NULL,
      hostname TEXT NOT NULL,
      script_id TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'Success',
      output TEXT NOT NULL,
      executed_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS virtualization_hosts (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      host_type TEXT NOT NULL,
      ip_address TEXT NOT NULL DEFAULT '',
      api_port INTEGER NOT NULL DEFAULT 8006,
      api_username TEXT,
      api_token_encrypted TEXT,
      status TEXT NOT NULL DEFAULT 'Online',
      cpu_usage_pct REAL NOT NULL DEFAULT 0.0,
      ram_usage_gb REAL NOT NULL DEFAULT 0.0,
      ram_total_gb REAL NOT NULL DEFAULT 64.0,
      storage_free_tb REAL NOT NULL DEFAULT 1.0,
      storage_total_tb REAL NOT NULL DEFAULT 2.0
    );

    CREATE TABLE IF NOT EXISTS virtualization_vms (
      id TEXT PRIMARY KEY,
      host_id TEXT NOT NULL,
      vmid INTEGER NOT NULL,
      name TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'Running',
      os TEXT NOT NULL,
      cpu INTEGER NOT NULL DEFAULT 4,
      ram_gb INTEGER NOT NULL DEFAULT 8,
      last_snapshot TEXT,
      FOREIGN KEY (host_id) REFERENCES virtualization_hosts(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS topology_ports (
      id TEXT PRIMARY KEY,
      switch_name TEXT NOT NULL,
      switch_ip TEXT NOT NULL,
      port TEXT NOT NULL,
      vlan INTEGER NOT NULL DEFAULT 1,
      status TEXT NOT NULL DEFAULT 'Up',
      speed TEXT NOT NULL DEFAULT '1000 Mbps',
      lldp_neighbor TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS topology_subnets (
      id TEXT PRIMARY KEY,
      subnet TEXT NOT NULL,
      probe_host TEXT NOT NULL,
      total_discovered INTEGER NOT NULL DEFAULT 0,
      unmanaged INTEGER NOT NULL DEFAULT 0,
      last_scanned TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS device_notes (
      id TEXT PRIMARY KEY,
      device_id TEXT NOT NULL,
      author TEXT NOT NULL DEFAULT 'admin',
      content TEXT NOT NULL,
      is_pinned INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY (device_id) REFERENCES devices(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS network_appliances (
      id TEXT PRIMARY KEY,
      tenant_id TEXT NOT NULL,
      site_id TEXT,
      name TEXT NOT NULL,
      appliance_type TEXT NOT NULL,
      vendor_model TEXT NOT NULL,
      ip_address TEXT NOT NULL,
      mac_address TEXT NOT NULL,
      snmp_version TEXT NOT NULL DEFAULT 'v3',
      probe_device_id TEXT NOT NULL,
      probe_hostname TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'Healthy',
      uptime_days REAL NOT NULL DEFAULT 0.0,
      latency_ms REAL NOT NULL DEFAULT 0.0,
      packet_loss_pct REAL NOT NULL DEFAULT 0.0,
      cpu_pct REAL NOT NULL DEFAULT 0.0,
      memory_pct REAL NOT NULL DEFAULT 0.0,
      metrics_json TEXT NOT NULL DEFAULT '{}',
      alert_summary TEXT,
      last_polled TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS mesh_servers (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      url TEXT NOT NULL,
      api_token TEXT NOT NULL DEFAULT '',
      is_primary INTEGER NOT NULL DEFAULT 0,
      status TEXT NOT NULL DEFAULT 'Disconnected',
      local_config_path TEXT,
      agent_service_name TEXT NOT NULL DEFAULT 'VitrineAgent',
      agent_display_name TEXT NOT NULL DEFAULT 'Vitrine RMM Remote Engine',
      agent_custom_text TEXT NOT NULL DEFAULT 'Managed by Enterprise IT Support',
      keep_agents_signed INTEGER NOT NULL DEFAULT 1,
      auto_push_companion INTEGER NOT NULL DEFAULT 1,
      discovered_groups_count INTEGER NOT NULL DEFAULT 0,
      discovered_agents_count INTEGER NOT NULL DEFAULT 0,
      last_synced TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS system_backups (
      id TEXT PRIMARY KEY,
      filename TEXT NOT NULL,
      file_path TEXT NOT NULL,
      size_bytes INTEGER NOT NULL DEFAULT 0,
      trigger_type TEXT NOT NULL DEFAULT 'manual',
      app_version TEXT NOT NULL DEFAULT '3.8.1',
      git_commit TEXT NOT NULL DEFAULT 'v3.8.1',
      db_schema_version INTEGER NOT NULL DEFAULT 24,
      sha256_hash TEXT NOT NULL,
      includes_branding INTEGER NOT NULL DEFAULT 1,
      includes_mesh_config INTEGER NOT NULL DEFAULT 1,
      notes TEXT,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS system_updates (
      id TEXT PRIMARY KEY,
      channel TEXT NOT NULL DEFAULT 'stable',
      from_version TEXT NOT NULL,
      to_version TEXT NOT NULL,
      from_commit TEXT NOT NULL,
      to_commit TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'completed',
      backup_id TEXT,
      error_log TEXT,
      release_notes TEXT,
      executed_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS quicksupport_sessions (
      id TEXT PRIMARY KEY,
      session_code TEXT NOT NULL UNIQUE,
      client_name TEXT NOT NULL,
      tenant_id TEXT,
      mesh_server_id TEXT DEFAULT 'ms2-primary',
      status TEXT NOT NULL DEFAULT 'waiting',
      privilege_level TEXT NOT NULL DEFAULT 'standard_user',
      platform TEXT NOT NULL DEFAULT 'windows',
      hostname TEXT,
      username TEXT,
      code_signed INTEGER NOT NULL DEFAULT 0,
      expires_at TEXT NOT NULL,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS deleted_tenants_tombstones (
      tenant_id TEXT PRIMARY KEY,
      tenant_name TEXT NOT NULL,
      slug TEXT NOT NULL,
      mesh_group_id TEXT,
      laps_offboard_action TEXT NOT NULL DEFAULT 'remove_account',
      deleted_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS deleted_tenant_device_tombstones (
      device_id TEXT PRIMARY KEY,
      mesh_node_id TEXT,
      hostname TEXT NOT NULL,
      tenant_id TEXT NOT NULL,
      tenant_name TEXT NOT NULL,
      laps_action TEXT NOT NULL DEFAULT 'remove_account',
      laps_account_name TEXT NOT NULL DEFAULT 'LocalAdmin',
      os_type TEXT NOT NULL DEFAULT 'windows',
      quiet_offboarded_at TEXT,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS agent_tasks (
      id TEXT PRIMARY KEY,
      device_id TEXT NOT NULL,
      task_type TEXT NOT NULL,
      payload_json TEXT NOT NULL DEFAULT '{}',
      status TEXT NOT NULL DEFAULT 'queued',
      exit_code INTEGER,
      stdout TEXT NOT NULL DEFAULT '',
      stderr TEXT NOT NULL DEFAULT '',
      result_json TEXT,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      completed_at TEXT,
      FOREIGN KEY (device_id) REFERENCES devices(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS scheduled_automations (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      description TEXT NOT NULL DEFAULT '',
      script_id TEXT NOT NULL,
      trigger_type TEXT NOT NULL DEFAULT 'cron',
      cron_expression TEXT NOT NULL DEFAULT '0 2 * * *',
      target_type TEXT NOT NULL DEFAULT 'global',
      target_id TEXT,
      run_as TEXT NOT NULL DEFAULT 'system',
      params_json TEXT NOT NULL DEFAULT '{}',
      enabled INTEGER NOT NULL DEFAULT 1,
      last_run_at TEXT,
      next_run_at TEXT,
      last_status TEXT,
      created_by TEXT NOT NULL DEFAULT 'admin',
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS software_packages (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      vendor TEXT NOT NULL DEFAULT '',
      version TEXT NOT NULL DEFAULT 'latest',
      platform TEXT NOT NULL DEFAULT 'windows',
      package_type TEXT NOT NULL DEFAULT 'winget',
      package_identifier TEXT NOT NULL,
      download_url TEXT NOT NULL DEFAULT '',
      local_file_path TEXT NOT NULL DEFAULT '',
      sha256_hash TEXT NOT NULL DEFAULT '',
      install_args TEXT NOT NULL DEFAULT '',
      uninstall_args TEXT NOT NULL DEFAULT '',
      detection_rule TEXT NOT NULL DEFAULT '',
      category TEXT NOT NULL DEFAULT 'Productivity',
      is_required_baseline INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS software_deployments (
      id TEXT PRIMARY KEY,
      package_id TEXT NOT NULL,
      package_name TEXT NOT NULL,
      device_id TEXT NOT NULL,
      hostname TEXT NOT NULL,
      action TEXT NOT NULL DEFAULT 'install',
      status TEXT NOT NULL DEFAULT 'queued',
      output TEXT NOT NULL DEFAULT '',
      triggered_by TEXT NOT NULL DEFAULT 'admin',
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      completed_at TEXT,
      FOREIGN KEY (device_id) REFERENCES devices(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS kb_blacklist (
      id TEXT PRIMARY KEY,
      kb_or_pkg_id TEXT NOT NULL,
      platform TEXT NOT NULL DEFAULT 'all',
      reason TEXT NOT NULL DEFAULT '',
      tenant_id TEXT,
      created_by TEXT NOT NULL DEFAULT 'admin',
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS alert_incidents (
      id TEXT PRIMARY KEY,
      tenant_id TEXT,
      device_id TEXT,
      appliance_id TEXT,
      entity_name TEXT NOT NULL,
      condition_id TEXT NOT NULL,
      title TEXT NOT NULL,
      detail TEXT NOT NULL,
      severity TEXT NOT NULL DEFAULT 'warning',
      status TEXT NOT NULL DEFAULT 'open',
      assigned_to TEXT,
      snoozed_until TEXT,
      psa_ticket_id TEXT,
      metric_snapshot_json TEXT NOT NULL DEFAULT '{}',
      triggered_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      acknowledged_at TEXT,
      resolved_at TEXT
    );

    CREATE TABLE IF NOT EXISTS notification_channels (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      channel_type TEXT NOT NULL DEFAULT 'slack',
      webhook_url_encrypted TEXT NOT NULL DEFAULT '',
      signing_secret_encrypted TEXT NOT NULL DEFAULT '',
      min_severity TEXT NOT NULL DEFAULT 'warning',
      tenant_id TEXT,
      events_json TEXT NOT NULL DEFAULT '["alert","self_healing","offboard","security"]',
      enabled INTEGER NOT NULL DEFAULT 1,
      last_triggered_at TEXT,
      last_status TEXT,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS documentation_articles (
      id TEXT PRIMARY KEY,
      tenant_id TEXT,
      site_id TEXT,
      device_id TEXT,
      title TEXT NOT NULL,
      category TEXT NOT NULL DEFAULT 'runbook',
      content_markdown TEXT NOT NULL DEFAULT '',
      checklist_json TEXT NOT NULL DEFAULT '[]',
      tags_json TEXT NOT NULL DEFAULT '[]',
      expires_at TEXT,
      is_pinned INTEGER NOT NULL DEFAULT 0,
      author TEXT NOT NULL DEFAULT 'admin',
      updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS custom_roles (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL UNIQUE,
      description TEXT NOT NULL DEFAULT '',
      base_tier TEXT NOT NULL DEFAULT 'technician',
      permissions_json TEXT NOT NULL DEFAULT '[]',
      allowed_tenant_ids_json TEXT NOT NULL DEFAULT '[]',
      is_system INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS api_keys (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      key_prefix TEXT NOT NULL,
      key_hash TEXT NOT NULL UNIQUE,
      scopes_json TEXT NOT NULL DEFAULT '["read:devices","read:alerts"]',
      tenant_id TEXT,
      created_by TEXT NOT NULL DEFAULT 'admin',
      expires_at TEXT,
      last_used_at TEXT,
      revoked_at TEXT,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS psa_integrations (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      provider TEXT NOT NULL DEFAULT 'itflow',
      base_url TEXT NOT NULL,
      client_id TEXT NOT NULL DEFAULT '',
      api_secret_encrypted TEXT NOT NULL DEFAULT '',
      default_board TEXT NOT NULL DEFAULT 'Service Desk',
      two_way_sync INTEGER NOT NULL DEFAULT 1,
      auto_time_entry INTEGER NOT NULL DEFAULT 1,
      enabled INTEGER NOT NULL DEFAULT 1,
      last_synced_at TEXT,
      last_status TEXT,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS psa_time_entries (
      id TEXT PRIMARY KEY,
      ticket_id TEXT NOT NULL,
      technician TEXT NOT NULL,
      minutes INTEGER NOT NULL DEFAULT 15,
      work_type TEXT NOT NULL DEFAULT 'Remote Support',
      notes TEXT NOT NULL DEFAULT '',
      billable INTEGER NOT NULL DEFAULT 1,
      synced_external INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY (ticket_id) REFERENCES psa_tickets(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS backup_policies (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      engine TEXT NOT NULL DEFAULT 'restic',
      target_repo TEXT NOT NULL DEFAULT '',
      schedule_cron TEXT NOT NULL DEFAULT '0 1 * * *',
      include_paths_json TEXT NOT NULL DEFAULT '["/etc","/home","C:\\\\Users"]',
      exclude_paths_json TEXT NOT NULL DEFAULT '["*.tmp","node_modules"]',
      retention_days INTEGER NOT NULL DEFAULT 30,
      encryption_enabled INTEGER NOT NULL DEFAULT 1,
      tenant_id TEXT,
      enabled INTEGER NOT NULL DEFAULT 1,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS device_backup_jobs (
      id TEXT PRIMARY KEY,
      device_id TEXT NOT NULL,
      policy_id TEXT,
      engine TEXT NOT NULL DEFAULT 'restic',
      status TEXT NOT NULL DEFAULT 'Completed',
      size_gb REAL NOT NULL DEFAULT 0.0,
      duration_sec INTEGER NOT NULL DEFAULT 0,
      snapshot_id TEXT NOT NULL DEFAULT '',
      details TEXT NOT NULL DEFAULT '',
      executed_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY (device_id) REFERENCES devices(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS device_telemetry_history (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      device_id TEXT NOT NULL,
      cpu_usage REAL NOT NULL DEFAULT 0,
      ram_used_gb REAL NOT NULL DEFAULT 0,
      ram_total_gb REAL NOT NULL DEFAULT 0,
      disk_used_pct REAL NOT NULL DEFAULT 0,
      disk_free_gb REAL NOT NULL DEFAULT 0,
      disk_total_gb REAL NOT NULL DEFAULT 0,
      net_rx_mbps REAL NOT NULL DEFAULT 0,
      net_tx_mbps REAL NOT NULL DEFAULT 0,
      recorded_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY (device_id) REFERENCES devices(id) ON DELETE CASCADE
    );

    CREATE INDEX IF NOT EXISTS idx_telemetry_history_device_time
      ON device_telemetry_history (device_id, recorded_at DESC);

    CREATE TABLE IF NOT EXISTS itflow_tenant_mappings (
      tenant_id TEXT PRIMARY KEY,
      itflow_client_id INTEGER,
      itflow_client_name TEXT,
      itflow_default_location_id INTEGER,
      sync_enabled INTEGER NOT NULL DEFAULT 0,
      auto_created INTEGER NOT NULL DEFAULT 0,
      last_synced_at TEXT,
      updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS itflow_site_mappings (
      site_id TEXT PRIMARY KEY,
      tenant_id TEXT NOT NULL,
      itflow_client_id INTEGER NOT NULL,
      itflow_location_id INTEGER,
      itflow_location_name TEXT,
      updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY (site_id) REFERENCES sites(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS itflow_asset_links (
      device_id TEXT PRIMARY KEY,
      itflow_client_id INTEGER NOT NULL,
      itflow_asset_id INTEGER NOT NULL,
      last_payload_hash TEXT NOT NULL DEFAULT '',
      last_synced_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      last_error TEXT,
      FOREIGN KEY (device_id) REFERENCES devices(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS psa_ticket_notes (
      id TEXT PRIMARY KEY,
      ticket_id TEXT NOT NULL,
      author TEXT NOT NULL,
      note_type TEXT NOT NULL DEFAULT 'Internal',
      body TEXT NOT NULL,
      time_worked_sec INTEGER NOT NULL DEFAULT 0,
      synced_external INTEGER NOT NULL DEFAULT 0,
      external_reply_id TEXT,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY (ticket_id) REFERENCES psa_tickets(id) ON DELETE CASCADE
    );
  `);

  runDatabaseMigrations();

  // Ensure initial settings record exists with per-instance random secrets
  const settingsCount = (db.prepare('SELECT COUNT(*) as count FROM settings').get() as { count: number }).count;
  if (settingsCount === 0) {
    const generatedTotp = encryptVaultSecret(generateRandomBase32(20));
    const generatedWebhookSecret = encryptVaultSecret(crypto.randomBytes(24).toString('hex'));
    const generatedAgentSecret = encryptVaultSecret(crypto.randomBytes(24).toString('hex'));
    const generatedBackupPass = encryptVaultSecret(crypto.randomBytes(24).toString('base64url'));

    db.prepare(`
      INSERT INTO settings (
        id, is_onboarded, oobe_completed, brand_name, brand_logo_url, primary_color, glass_blur_level,
        meshcentral_connected, code_signing_enabled, code_signing_url, totp_secret,
        psa_webhook_secret, agent_enrollment_secret, backup_encryption_passphrase,
        backup_offsite_enabled, backup_offsite_access_key, backup_offsite_secret_key,
        installed_version, installed_commit, db_schema_version
      )
      VALUES (
        1, 0, 0, 'Vitrine RMM', '/branding/logo.png', '#00f2fe', 'high',
        0, 0, '', ?,
        ?, ?, ?,
        0, '', '',
        ?, ?, ?
      )
    `).run(
      generatedTotp,
      generatedWebhookSecret,
      generatedAgentSecret,
      generatedBackupPass,
      APP_VERSION,
      APP_INSTALLED_COMMIT,
      APP_SCHEMA_VERSION
    );
  }

  // Reset stale live WebSocket flags on startup after any prior unclean termination
  try {
    db.prepare('UPDATE devices SET ws_connected = 0 WHERE ws_connected != 0').run();
  } catch {
    // Non-fatal on initial boot
  }

  // Always seed essential baseline policies, standard custom field definitions, and built-in RMM scripts
  seedProductionBaseline();
}

export function ensureQuickSupportSandboxTenant(): string {
  const existing = db
    .prepare('SELECT id FROM tenants WHERE id = ? LIMIT 1')
    .get(QUICKSUPPORT_SANDBOX_TENANT_ID) as { id: string } | undefined;
  if (!existing) {
    db.prepare(`
      INSERT INTO tenants (id, name, slug, contact_email, device_count, lifecycle_state, is_system_sandbox)
      VALUES (?, 'QuickSupport (Ad-Hoc)', 'quicksupport-adhoc', 'quicksupport@vitrine.local', 0, 'active', 1)
    `).run(QUICKSUPPORT_SANDBOX_TENANT_ID);
  }
  return QUICKSUPPORT_SANDBOX_TENANT_ID;
}

export const PENDING_ASSIGNMENT_TENANT_ID = 't-pending-assignment';

// Holding client for QuickSupport sessions a tech made permanent without picking a client.
// Admins move these devices to the right client afterwards.
export function ensurePendingAssignmentTenant(): string {
  const existing = db
    .prepare('SELECT id FROM tenants WHERE id = ? LIMIT 1')
    .get(PENDING_ASSIGNMENT_TENANT_ID) as { id: string } | undefined;
  if (!existing) {
    db.prepare(`
      INSERT INTO tenants (id, name, slug, contact_email, device_count, lifecycle_state, is_system_sandbox)
      VALUES (?, 'Pending Assignment', 'pending-assignment', 'pending@vitrine.local', 0, 'active', 0)
    `).run(PENDING_ASSIGNMENT_TENANT_ID);
  }
  return PENDING_ASSIGNMENT_TENANT_ID;
}

export function ensureDefaultClientTenant(): string {
  const firstActive = db
    .prepare(
      "SELECT id FROM tenants WHERE COALESCE(is_system_sandbox, 0) = 0 AND COALESCE(lifecycle_state, 'active') != 'deleted' ORDER BY created_at ASC LIMIT 1"
    )
    .get() as { id: string } | undefined;
  if (firstActive?.id) return firstActive.id;

  const existingDefault = db
    .prepare('SELECT id FROM tenants WHERE id = ? LIMIT 1')
    .get('default') as { id: string } | undefined;
  if (!existingDefault) {
    const tombstoned = db
      .prepare('SELECT 1 FROM deleted_tenants_tombstones WHERE tenant_id = ? LIMIT 1')
      .get('default');
    if (!tombstoned) {
      db.prepare(`
        INSERT OR IGNORE INTO tenants (id, name, slug, contact_email, device_count, lifecycle_state, is_system_sandbox)
        VALUES ('default', 'Default Organization', 'default', 'ops@vitrine.local', 0, 'active', 0)
      `).run();
    }
  }
  return 'default';
}

let devicesFtsAvailable = false;

export function isDevicesFtsAvailable(): boolean {
  return devicesFtsAvailable;
}

export function syncDeviceFtsIndex(deviceId?: string): void {
  if (!devicesFtsAvailable) return;
  try {
    if (deviceId) {
      db.prepare('DELETE FROM devices_fts WHERE device_id = ?').run(deviceId);
      db.prepare(`
        INSERT INTO devices_fts (
          device_id, hostname, ip_address, public_ip, mac_address, serial_number,
          manufacturer, model, os_version, logged_in_user, tags_json
        )
        SELECT id, COALESCE(hostname,''), COALESCE(ip_address,''), COALESCE(public_ip,''),
               COALESCE(mac_address,''), COALESCE(serial_number,''), COALESCE(manufacturer,''),
               COALESCE(model,''), COALESCE(os_version,''), COALESCE(logged_in_user,''), COALESCE(tags_json,'')
        FROM devices WHERE id = ?
      `).run(deviceId);
      return;
    }
    const tx = db.transaction(() => {
      db.exec('DELETE FROM devices_fts');
      db.exec(`
        INSERT INTO devices_fts (
          device_id, hostname, ip_address, public_ip, mac_address, serial_number,
          manufacturer, model, os_version, logged_in_user, tags_json
        )
        SELECT id, COALESCE(hostname,''), COALESCE(ip_address,''), COALESCE(public_ip,''),
               COALESCE(mac_address,''), COALESCE(serial_number,''), COALESCE(manufacturer,''),
               COALESCE(model,''), COALESCE(os_version,''), COALESCE(logged_in_user,''), COALESCE(tags_json,'')
        FROM devices
      `);
    });
    tx();
  } catch {
    // Non-fatal if FTS table unavailable
  }
}

function initDevicesFtsSchema(): void {
  try {
    db.exec(`
      CREATE VIRTUAL TABLE IF NOT EXISTS devices_fts USING fts5(
        device_id UNINDEXED,
        hostname,
        ip_address,
        public_ip,
        mac_address,
        serial_number,
        manufacturer,
        model,
        os_version,
        logged_in_user,
        tags_json,
        tokenize="unicode61 tokenchars '-.:_/'"
      );

      CREATE TRIGGER IF NOT EXISTS devices_fts_ai AFTER INSERT ON devices BEGIN
        INSERT INTO devices_fts (
          device_id, hostname, ip_address, public_ip, mac_address, serial_number,
          manufacturer, model, os_version, logged_in_user, tags_json
        ) VALUES (
          NEW.id, COALESCE(NEW.hostname,''), COALESCE(NEW.ip_address,''), COALESCE(NEW.public_ip,''),
          COALESCE(NEW.mac_address,''), COALESCE(NEW.serial_number,''), COALESCE(NEW.manufacturer,''),
          COALESCE(NEW.model,''), COALESCE(NEW.os_version,''), COALESCE(NEW.logged_in_user,''), COALESCE(NEW.tags_json,'')
        );
      END;

      CREATE TRIGGER IF NOT EXISTS devices_fts_ad AFTER DELETE ON devices BEGIN
        DELETE FROM devices_fts WHERE device_id = OLD.id;
      END;

      DROP TRIGGER IF EXISTS devices_fts_au;
      CREATE TRIGGER IF NOT EXISTS devices_fts_au AFTER UPDATE OF
        hostname, ip_address, public_ip, mac_address, serial_number,
        manufacturer, model, os_version, logged_in_user, tags_json
      ON devices
      WHEN
        OLD.hostname IS NOT NEW.hostname OR
        OLD.ip_address IS NOT NEW.ip_address OR
        OLD.public_ip IS NOT NEW.public_ip OR
        OLD.mac_address IS NOT NEW.mac_address OR
        OLD.serial_number IS NOT NEW.serial_number OR
        OLD.manufacturer IS NOT NEW.manufacturer OR
        OLD.model IS NOT NEW.model OR
        OLD.os_version IS NOT NEW.os_version OR
        OLD.logged_in_user IS NOT NEW.logged_in_user OR
        OLD.tags_json IS NOT NEW.tags_json
      BEGIN
        DELETE FROM devices_fts WHERE device_id = OLD.id;
        INSERT INTO devices_fts (
          device_id, hostname, ip_address, public_ip, mac_address, serial_number,
          manufacturer, model, os_version, logged_in_user, tags_json
        ) VALUES (
          NEW.id, COALESCE(NEW.hostname,''), COALESCE(NEW.ip_address,''), COALESCE(NEW.public_ip,''),
          COALESCE(NEW.mac_address,''), COALESCE(NEW.serial_number,''), COALESCE(NEW.manufacturer,''),
          COALESCE(NEW.model,''), COALESCE(NEW.os_version,''), COALESCE(NEW.logged_in_user,''), COALESCE(NEW.tags_json,'')
        );
      END;
    `);
    devicesFtsAvailable = true;
    const ftsCount = (db.prepare('SELECT COUNT(*) as c FROM devices_fts').get() as { c: number })?.c || 0;
    const devCount = (db.prepare('SELECT COUNT(*) as c FROM devices').get() as { c: number })?.c || 0;
    if (ftsCount === 0 && devCount > 0) {
      syncDeviceFtsIndex();
    }
  } catch {
    devicesFtsAvailable = false;
  }
}

/**
 * Older schemas defaulted every device to TPM 2.0 / SMART "Healthy" and enrollment
 * filled 8 GB RAM / 256 GB disk / 128 GB free / 4 cores when the agent sent nothing.
 * Those placeholders surfaced as real data (dashboard, alerts, QBRs, PSA assets).
 * Reset them to "not reported" where nothing ever reported a real value:
 *  - SMART: only the deep scan sets smart_status, and it always stores smart_details_json.
 *  - TPM: Vitrine-enrolled devices (not MeshCentral imports) with no TPM in hardware details.
 *  - RAM/disk/cores: the exact enrollment placeholder set on devices with no telemetry history.
 * Safe to run on every start; real values never match these conditions.
 */
export function clearFabricatedHardwareDefaults(): void {
  try {
    db.exec(`UPDATE devices SET smart_status = 'Unknown'
              WHERE smart_status = 'Healthy' AND COALESCE(smart_details_json, '[]') IN ('[]', '')`);
  } catch {}
  try {
    db.exec(`UPDATE devices SET tpm_version = ''
              WHERE tpm_version = '2.0'
                AND mesh_node_id = 'node//' || id
                AND COALESCE(json_extract(hardware_details_json, '$.system.tpmVersion'), '') = ''`);
  } catch {}
  try {
    db.exec(`UPDATE devices SET ram_total_gb = 0, disk_total_gb = 0, disk_free_gb = 0,
                    cpu_cores = CASE WHEN cpu_cores = 4 THEN 0 ELSE cpu_cores END
              WHERE ram_total_gb = 8 AND disk_total_gb = 256 AND disk_free_gb = 128
                AND NOT EXISTS (SELECT 1 FROM device_telemetry_history t WHERE t.device_id = devices.id)`);
  } catch {}
  // Patch scans used to store invented CVSS constants (no CVE source behind them).
  try {
    db.exec(`UPDATE patches SET cvss_score = NULL
              WHERE cve_id IS NULL AND cvss_score IN (9.1, 7.5, 7.2, 5.0, 4.5, 4.2)`);
  } catch {}
}

export function runDatabaseMigrations() {
  const safeAddColumn = (table: string, columnDef: string) => {
    try {
      db.exec(`ALTER TABLE ${table} ADD COLUMN ${columnDef}`);
    } catch (err: any) {
      const msg = String(err?.message || '');
      if (!/duplicate column name/i.test(msg)) {
        throw err;
      }
    }
  };

  // User authentication, MFA, OIDC & RBAC columns
  safeAddColumn('users', 'password_hash TEXT');
  safeAddColumn('users', 'totp_secret TEXT');
  safeAddColumn('users', 'totp_enabled INTEGER NOT NULL DEFAULT 0');
  safeAddColumn('users', 'totp_confirmed_at TEXT');
  safeAddColumn('users', 'last_totp_step INTEGER');
  safeAddColumn('users', 'recovery_codes_json TEXT');
  safeAddColumn('users', 'last_login_at TEXT');
  safeAddColumn('users', 'oidc_issuer TEXT');
  safeAddColumn('users', 'oidc_sub TEXT');
  safeAddColumn('users', 'custom_role_id TEXT');
  safeAddColumn('users', 'password_changed_at TEXT');

  // Backfill totp_confirmed_at for legacy users who already completed at least one TOTP step
  try {
    db.exec('UPDATE users SET totp_confirmed_at = COALESCE(totp_confirmed_at, last_login_at, created_at) WHERE last_totp_step IS NOT NULL AND totp_confirmed_at IS NULL');
  } catch {
    // Ignore if empty
  }

  // Clear stale unconfirmed local TOTP flags on legacy passwordless SSO-linked users (never touches local invited users with oidc_sub IS NULL)
  try {
    db.exec(
      "UPDATE users SET totp_enabled = 0, totp_secret = NULL, recovery_codes_json = NULL WHERE (password_hash IS NULL OR password_hash = '') AND oidc_sub IS NOT NULL AND oidc_sub != '' AND totp_enabled = 1 AND totp_confirmed_at IS NULL"
    );
  } catch {
    // Ignore if empty
  }

  // Device extended columns (strict SQLite single-quoted constant defaults)
  safeAddColumn('devices', 'maintenance_until TEXT');
  safeAddColumn('devices', 'warranty_expiration TEXT');
  safeAddColumn('devices', 'enrolled_at TEXT');
  try {
    db.exec('UPDATE devices SET enrolled_at = COALESCE(enrolled_at, created_at, CURRENT_TIMESTAMP) WHERE enrolled_at IS NULL');
  } catch {
    // Ignore if empty
  }
  safeAddColumn('devices', 'intel_amt_reachable INTEGER NOT NULL DEFAULT 0');
  safeAddColumn('devices', 'wol_supported INTEGER NOT NULL DEFAULT 1');
  safeAddColumn('devices', "wol_status TEXT NOT NULL DEFAULT 'Not Configured'");
  safeAddColumn('devices', 'wol_configured_at DATETIME');
  try {
    db.exec(`
      UPDATE devices
      SET wol_status = 'Not Configured'
      WHERE wol_status = 'Enabled' AND wol_configured_at IS NULL
    `);
  } catch {
    // Ignore if empty
  }
  safeAddColumn('devices', 'amt_supported INTEGER NOT NULL DEFAULT 0');
  safeAddColumn('device_telemetry_history', 'volumes_json TEXT');
  safeAddColumn('device_telemetry_history', 'nics_json TEXT');
  safeAddColumn('devices', "public_ipv6 TEXT NOT NULL DEFAULT ''");
  safeAddColumn('devices', 'amt_provisioned INTEGER NOT NULL DEFAULT 0');
  safeAddColumn('devices', "amt_version TEXT NOT NULL DEFAULT ''");
  safeAddColumn('devices', "mesh_server_id TEXT NOT NULL DEFAULT 'ms2-primary'");
  safeAddColumn('devices', "agent_privilege_mode TEXT NOT NULL DEFAULT 'system_service'");
  safeAddColumn('devices', 'companion_installed INTEGER NOT NULL DEFAULT 1');
  safeAddColumn('devices', 'agent_code_signed INTEGER NOT NULL DEFAULT 1');
  safeAddColumn('devices', "manufacturer TEXT NOT NULL DEFAULT ''");
  safeAddColumn('devices', "model TEXT NOT NULL DEFAULT ''");
  safeAddColumn('devices', 'pending_reboot_since TEXT');
  safeAddColumn('devices', 'agent_auth_token TEXT');
  safeAddColumn('devices', "lifecycle_state TEXT NOT NULL DEFAULT 'active'");
  safeAddColumn('devices', 'offboard_queued_at TEXT');
  safeAddColumn('devices', 'offboarded_at TEXT');
  safeAddColumn('devices', 'offboard_reason TEXT');
  safeAddColumn('devices', 'offboard_trigger_source TEXT');
  safeAddColumn('devices', 'offboard_laps_action_taken TEXT');
  safeAddColumn('devices', 'resurrected_at TEXT');
  safeAddColumn('devices', 'resurrect_count INTEGER NOT NULL DEFAULT 0');
  safeAddColumn('devices', 'last_patch_scan TEXT');
  safeAddColumn('devices', "patch_ring TEXT NOT NULL DEFAULT 'production'");
  safeAddColumn('devices', "edr_policy_json TEXT NOT NULL DEFAULT '{}'");
  safeAddColumn('devices', 'av_last_scan TEXT');
  safeAddColumn('devices', "tags_json TEXT NOT NULL DEFAULT '[]'");
  safeAddColumn('devices', "mdm_compliance_status TEXT NOT NULL DEFAULT 'Unmanaged'");
  safeAddColumn('devices', "mdm_provider TEXT NOT NULL DEFAULT ''");
  safeAddColumn('devices', 'screen_locked INTEGER NOT NULL DEFAULT 0');
  safeAddColumn('devices', 'at_login_screen INTEGER NOT NULL DEFAULT 0');
  safeAddColumn('devices', "event_log_alerts_json TEXT NOT NULL DEFAULT '[]'");
  safeAddColumn('audit_logs', 'seq_num INTEGER');
  safeAddColumn('audit_logs', "prev_hash TEXT NOT NULL DEFAULT ''");
  safeAddColumn('audit_logs', "row_hash TEXT NOT NULL DEFAULT ''");
  safeAddColumn('scripts', "custom_field_key TEXT NOT NULL DEFAULT ''");
  safeAddColumn('scripts', "custom_field_mode TEXT NOT NULL DEFAULT 'none'");
  safeAddColumn('scripts', "custom_field_pattern TEXT NOT NULL DEFAULT ''");
  safeAddColumn('settings', "high_priority_email_recipients TEXT NOT NULL DEFAULT ''");
  safeAddColumn('settings', 'digest_enabled INTEGER NOT NULL DEFAULT 0');
  safeAddColumn('settings', "digest_schedule TEXT NOT NULL DEFAULT 'daily'");
  safeAddColumn('settings', "digest_recipients TEXT NOT NULL DEFAULT ''");
  safeAddColumn('settings', "digest_last_sent_at TEXT NOT NULL DEFAULT ''");
  safeAddColumn('alert_incidents', "external_psa_provider TEXT NOT NULL DEFAULT ''");
  safeAddColumn('alert_incidents', "external_psa_ticket_id TEXT NOT NULL DEFAULT ''");
  safeAddColumn('psa_integrations', 'auto_close_on_resolve INTEGER NOT NULL DEFAULT 1');
  safeAddColumn('devices', "last_backup_status TEXT NOT NULL DEFAULT 'Unconfigured'");
  safeAddColumn('devices', 'last_backup_at TEXT');
  safeAddColumn('devices', "companion_version TEXT NOT NULL DEFAULT '3.8.1'");
  safeAddColumn('devices', 'logged_in_user TEXT');
  safeAddColumn('devices', 'reboot_required INTEGER NOT NULL DEFAULT 0');
  safeAddColumn('devices', 'reboot_schedule_json TEXT');
  safeAddColumn('devices', 'reboot_schedule_next_run_at TEXT');
  safeAddColumn('devices', 'reboot_schedule_last_run_at TEXT');
  safeAddColumn('devices', 'uptime_seconds INTEGER NOT NULL DEFAULT 0');
  safeAddColumn('devices', 'device_role_manual INTEGER NOT NULL DEFAULT 0');
  safeAddColumn('devices', "public_ip TEXT NOT NULL DEFAULT ''");
  safeAddColumn('devices', 'ws_connected INTEGER NOT NULL DEFAULT 0');
  safeAddColumn('devices', "agent_transport TEXT NOT NULL DEFAULT 'http'");
  safeAddColumn('devices', "agent_binary_variant TEXT NOT NULL DEFAULT ''");

  // PSA Tickets & Notes + ITFlow Extended Settings
  safeAddColumn('psa_tickets', "description TEXT NOT NULL DEFAULT ''");
  safeAddColumn('psa_tickets', 'external_provider TEXT');
  safeAddColumn('psa_tickets', 'external_ticket_id TEXT');
  safeAddColumn('psa_tickets', 'external_client_id INTEGER');
  safeAddColumn('psa_tickets', 'external_asset_id INTEGER');
  safeAddColumn('psa_tickets', 'updated_at TEXT');

  safeAddColumn('settings', 'itflow_enabled INTEGER NOT NULL DEFAULT 0');
  safeAddColumn('settings', 'itflow_setup_completed INTEGER NOT NULL DEFAULT 0');
  safeAddColumn('settings', 'itflow_sync_interval_min INTEGER NOT NULL DEFAULT 60');
  safeAddColumn('settings', 'itflow_last_asset_sync_at TEXT');
  safeAddColumn('settings', 'itflow_last_asset_sync_summary TEXT');
  safeAddColumn('settings', "itflow_config_json TEXT NOT NULL DEFAULT '{}'");

  // Patches, Hardware & Network History
  safeAddColumn('patches', 'cve_id TEXT');
  safeAddColumn('patches', 'cvss_score REAL');
  safeAddColumn('patches', 'is_blacklisted INTEGER NOT NULL DEFAULT 0');
  safeAddColumn('patches', "ring TEXT NOT NULL DEFAULT 'production'");
  safeAddColumn('patches', "source_type TEXT NOT NULL DEFAULT 'os'");
  safeAddColumn('hardware_history', 'acknowledged INTEGER NOT NULL DEFAULT 0');
  safeAddColumn('network_history', 'local_ip TEXT');
  safeAddColumn('network_history', 'public_ip TEXT');

  // Tenants & Scripts
  safeAddColumn('tenants', 'mesh_group_id TEXT');
  safeAddColumn('tenants', "mesh_server_id TEXT NOT NULL DEFAULT 'ms2-primary'");
  safeAddColumn('tenants', "lifecycle_state TEXT NOT NULL DEFAULT 'active'");
  safeAddColumn('tenants', 'archived_at TEXT');
  safeAddColumn('tenants', 'offboard_reason TEXT');
  safeAddColumn('tenants', 'offline_auto_archive_days INTEGER NOT NULL DEFAULT 14');

  safeAddColumn('scripts', 'enabled INTEGER NOT NULL DEFAULT 1');
  safeAddColumn('scripts', "required_role TEXT NOT NULL DEFAULT 'technician'");
  safeAddColumn('scripts', 'is_builtin INTEGER NOT NULL DEFAULT 0');
  safeAddColumn('scripts', 'tenant_id TEXT DEFAULT NULL');
  safeAddColumn('scripts', "os_type TEXT NOT NULL DEFAULT 'all'");
  safeAddColumn('scripts', "parameters_schema_json TEXT NOT NULL DEFAULT '[]'");
  safeAddColumn('scripts', 'timeout_sec INTEGER NOT NULL DEFAULT 300');

  // Policy & LAPS extended columns + explicit override tracking
  safeAddColumn('policies', 'overrides_json TEXT');
  safeAddColumn('policies', 'max_snooze_hours INTEGER NOT NULL DEFAULT 8');
  safeAddColumn('policies', 'force_reboot_after_snooze INTEGER NOT NULL DEFAULT 1');
  safeAddColumn('policies', 'final_countdown_sec INTEGER NOT NULL DEFAULT 300');
  safeAddColumn('policies', 'laps_enabled INTEGER NOT NULL DEFAULT 1');
  safeAddColumn('policies', 'laps_auto_create_account INTEGER NOT NULL DEFAULT 1');
  safeAddColumn('policies', "laps_account_name TEXT NOT NULL DEFAULT 'LocalAdmin'");
  safeAddColumn('policies', "laps_password_mode TEXT NOT NULL DEFAULT 'random'");
  safeAddColumn('policies', 'laps_password_length INTEGER NOT NULL DEFAULT 20');
  safeAddColumn('policies', "laps_complexity TEXT NOT NULL DEFAULT 'alphanumeric_symbols'");
  safeAddColumn('policies', 'laps_passphrase_words INTEGER NOT NULL DEFAULT 5');
  safeAddColumn('policies', "laps_passphrase_separator TEXT NOT NULL DEFAULT '-'");
  safeAddColumn('policies', "laps_static_password TEXT NOT NULL DEFAULT ''");
  safeAddColumn('policies', 'laps_rotation_days INTEGER NOT NULL DEFAULT 30');
  safeAddColumn('policies', 'laps_rotate_on_access INTEGER NOT NULL DEFAULT 1');
  safeAddColumn('policies', 'laps_post_access_grace_hours INTEGER NOT NULL DEFAULT 2');
  safeAddColumn('policies', 'require_mfa_for_secrets INTEGER NOT NULL DEFAULT 1');
  safeAddColumn('policies', 'telemetry_history_retention_days INTEGER NOT NULL DEFAULT 90');
  safeAddColumn('policies', 'hardware_audit_enabled INTEGER NOT NULL DEFAULT 1');
  safeAddColumn('policies', 'network_drift_detection_enabled INTEGER NOT NULL DEFAULT 1');
  safeAddColumn('policies', 'self_healing_max_hourly_runs INTEGER NOT NULL DEFAULT 3');
  safeAddColumn('policies', 'self_healing_alert_psa INTEGER NOT NULL DEFAULT 1');
  safeAddColumn('policies', 'psa_flap_grace_minutes INTEGER NOT NULL DEFAULT 15');
  safeAddColumn('policies', 'auto_patch_cve_min_cvss REAL NOT NULL DEFAULT 8.0');
  safeAddColumn('policies', "laps_cleanup_old_account_on_rename TEXT NOT NULL DEFAULT 'disable'");
  safeAddColumn('policies', 'laps_disable_builtin_sid500_admin INTEGER NOT NULL DEFAULT 1');
  safeAddColumn('policies', "laps_offboard_explicit_device_action TEXT NOT NULL DEFAULT 'remove_account'");
  safeAddColumn('policies', "laps_offboard_client_archived_action TEXT NOT NULL DEFAULT 'keep_account_rotate_final'");
  safeAddColumn('policies', "laps_offboard_client_deleted_action TEXT NOT NULL DEFAULT 'remove_account'");
  safeAddColumn('policies', 'offboard_offline_auto_archive_days INTEGER NOT NULL DEFAULT 14');
  safeAddColumn('policies', 'alert_rules_json TEXT');
  safeAddColumn('policies', 'os_patch_approval_json TEXT');
  safeAddColumn('policies', 'third_party_patch_approval_json TEXT');
  safeAddColumn('policies', 'required_software_json TEXT');
  safeAddColumn('policies', 'defender_policy_json TEXT');
  safeAddColumn('policies', "patch_ring TEXT NOT NULL DEFAULT 'production'");
  safeAddColumn('policies', 'patch_delay_days INTEGER NOT NULL DEFAULT 0');
  safeAddColumn('policies', 'defender_managed INTEGER NOT NULL DEFAULT 1');
  safeAddColumn('policies', 'bitlocker_enforced INTEGER NOT NULL DEFAULT 1');
  safeAddColumn('policies', 'backup_policy_id TEXT');
  safeAddColumn('policies', 'blank_screen_theme_json TEXT');
  safeAddColumn('kb_blacklist', "kb_id TEXT NOT NULL DEFAULT ''");
  safeAddColumn('kb_blacklist', "title TEXT NOT NULL DEFAULT ''");

  // Settings extended columns
  safeAddColumn('settings', "code_signing_url TEXT NOT NULL DEFAULT ''");
  safeAddColumn('settings', "code_signing_auth_mode TEXT NOT NULL DEFAULT 'none'");
  safeAddColumn('settings', "code_signing_custom_header TEXT NOT NULL DEFAULT 'X-API-Key'");
  safeAddColumn('settings', 'code_signing_timeout_ms INTEGER NOT NULL DEFAULT 30000');
  safeAddColumn('settings', 'code_signing_allow_self_signed INTEGER NOT NULL DEFAULT 0');
  safeAddColumn('settings', 'code_signing_auto_resign_on_update INTEGER NOT NULL DEFAULT 1');
  safeAddColumn('settings', "last_signed_app_version TEXT NOT NULL DEFAULT ''");
  safeAddColumn('settings', 'enabled_modules_json TEXT');
  safeAddColumn('settings', 'session_recording_enabled INTEGER NOT NULL DEFAULT 1');
  safeAddColumn('settings', 'session_recording_retention_days INTEGER NOT NULL DEFAULT 90');
  safeAddColumn('settings', "session_recording_quality TEXT NOT NULL DEFAULT 'high'");
  safeAddColumn('settings', 'session_recording_visual_indicator INTEGER NOT NULL DEFAULT 1');
  safeAddColumn('settings', 'mesh_sync_enabled INTEGER NOT NULL DEFAULT 1');
  safeAddColumn('settings', "mesh_client_delete_action TEXT NOT NULL DEFAULT 'move_to_unassigned'");
  safeAddColumn('settings', 'mesh_external_delete_prompt INTEGER NOT NULL DEFAULT 1');
  safeAddColumn('settings', 'code_signing_enabled INTEGER NOT NULL DEFAULT 0');
  safeAddColumn('settings', 'code_signing_sign_scripts INTEGER NOT NULL DEFAULT 1');
  safeAddColumn('settings', 'code_signing_sign_agents INTEGER NOT NULL DEFAULT 1');
  safeAddColumn('settings', 'code_signing_sign_assemblies INTEGER NOT NULL DEFAULT 1');
  safeAddColumn('settings', 'code_signing_sign_ms2_binary INTEGER NOT NULL DEFAULT 1');
  safeAddColumn('settings', 'code_signing_strict_verify INTEGER NOT NULL DEFAULT 1');
  safeAddColumn('settings', "installer_download_role TEXT NOT NULL DEFAULT 'technician'");
  safeAddColumn('settings', 'installer_require_ticket INTEGER NOT NULL DEFAULT 0');
  safeAddColumn('settings', "installer_gui_style TEXT NOT NULL DEFAULT 'modern_glass'");
  safeAddColumn('settings', "installer_service_name TEXT NOT NULL DEFAULT 'VitrineAgent'");
  safeAddColumn('settings', "installer_welcome_text TEXT NOT NULL DEFAULT 'Installing Enterprise IT Support & Endpoint Protection'");
  safeAddColumn('settings', 'session_recording_stealth_for_techs INTEGER NOT NULL DEFAULT 0');
  safeAddColumn('settings', 'maintenance_auto_clear_hours INTEGER NOT NULL DEFAULT 24');
  safeAddColumn('settings', "totp_secret TEXT NOT NULL DEFAULT ''");
  safeAddColumn('settings', 'oobe_completed INTEGER NOT NULL DEFAULT 0');
  safeAddColumn('settings', "theme_mode TEXT NOT NULL DEFAULT 'system'");
  safeAddColumn('settings', "tray_theme_mode TEXT NOT NULL DEFAULT 'system'");
  safeAddColumn('settings', 'quicksupport_enabled INTEGER NOT NULL DEFAULT 1');
  safeAddColumn('settings', "quicksupport_custom_domain TEXT NOT NULL DEFAULT ''");
  safeAddColumn('settings', "quicksupport_url_path TEXT NOT NULL DEFAULT '/remote'");
  safeAddColumn('settings', "tls_mode TEXT NOT NULL DEFAULT 'reverse_proxy'");
  safeAddColumn('settings', "reverse_proxy_type TEXT NOT NULL DEFAULT 'nginx'");
  safeAddColumn('settings', "letsencrypt_email TEXT NOT NULL DEFAULT ''");
  safeAddColumn('settings', "update_channel TEXT NOT NULL DEFAULT 'stable'");
  safeAddColumn('settings', "agent_slots_config_json TEXT NOT NULL DEFAULT '{}'");
  safeAddColumn('settings', "installed_version TEXT NOT NULL DEFAULT '3.8.1'");
  safeAddColumn('settings', "installed_commit TEXT NOT NULL DEFAULT 'v3.8.1'");
  safeAddColumn('settings', 'db_schema_version INTEGER NOT NULL DEFAULT 24');
  safeAddColumn('settings', 'update_auto_backup INTEGER NOT NULL DEFAULT 1');
  safeAddColumn('settings', 'update_auto_rollback INTEGER NOT NULL DEFAULT 1');
  safeAddColumn('settings', 'update_notify_webui INTEGER NOT NULL DEFAULT 1');
  safeAddColumn('settings', 'update_notify_email INTEGER NOT NULL DEFAULT 0');
  safeAddColumn('settings', 'update_create_psa_ticket INTEGER NOT NULL DEFAULT 0');
  safeAddColumn('settings', 'backup_schedule_enabled INTEGER NOT NULL DEFAULT 1');
  safeAddColumn('settings', "backup_schedule_frequency TEXT NOT NULL DEFAULT 'daily'");
  safeAddColumn('settings', "backup_schedule_time TEXT NOT NULL DEFAULT '03:00'");
  safeAddColumn('settings', 'backup_retention_count INTEGER NOT NULL DEFAULT 14');
  safeAddColumn('settings', 'backup_max_storage_mb INTEGER NOT NULL DEFAULT 2048');
  safeAddColumn('settings', 'backup_include_branding INTEGER NOT NULL DEFAULT 1');
  safeAddColumn('settings', 'backup_include_mesh_config INTEGER NOT NULL DEFAULT 1');
  safeAddColumn('settings', 'backup_encryption_enabled INTEGER NOT NULL DEFAULT 1');
  safeAddColumn('settings', "backup_encryption_passphrase TEXT NOT NULL DEFAULT ''");
  safeAddColumn('settings', 'backup_offsite_enabled INTEGER NOT NULL DEFAULT 0');
  safeAddColumn('settings', "backup_offsite_provider TEXT NOT NULL DEFAULT 's3'");
  safeAddColumn('settings', "backup_offsite_endpoint TEXT NOT NULL DEFAULT ''");
  safeAddColumn('settings', "backup_offsite_bucket TEXT NOT NULL DEFAULT ''");
  safeAddColumn('settings', "backup_offsite_access_key TEXT NOT NULL DEFAULT ''");
  safeAddColumn('settings', "backup_offsite_secret_key TEXT NOT NULL DEFAULT ''");
  safeAddColumn('settings', "oidc_client_secret TEXT NOT NULL DEFAULT ''");
  safeAddColumn('settings', "psa_webhook_secret TEXT NOT NULL DEFAULT ''");
  safeAddColumn('settings', "agent_enrollment_secret TEXT NOT NULL DEFAULT ''");
  safeAddColumn('settings', 'patch_auto_approve_third_party INTEGER NOT NULL DEFAULT 1');
  safeAddColumn('settings', 'patch_canary_delay_days INTEGER NOT NULL DEFAULT 3');
  safeAddColumn('settings', 'backup_key_acknowledged INTEGER NOT NULL DEFAULT 0');
  safeAddColumn('notifications', 'tenant_id TEXT');

  // Installer, Guest, Backup, Recordings, Tombstones, LAPS, Appliances & Virtualization extended columns
  safeAddColumn('installer_audit_log', "platform TEXT NOT NULL DEFAULT 'windows'");
  safeAddColumn('installer_audit_log', 'expires_at TEXT');
  safeAddColumn('installer_audit_log', 'max_uses INTEGER NOT NULL DEFAULT 1');
  safeAddColumn('installer_audit_log', 'use_count INTEGER NOT NULL DEFAULT 0');
  safeAddColumn('guest_access_grants', 'password_hash TEXT');
  safeAddColumn('system_backups', 'encrypted INTEGER NOT NULL DEFAULT 0');
  safeAddColumn('system_backups', 'offsite_synced INTEGER NOT NULL DEFAULT 0');
  safeAddColumn('system_backups', "offsite_location TEXT NOT NULL DEFAULT 'local-only'");
  safeAddColumn('session_recordings', 'video_path TEXT');
  safeAddColumn('session_recordings', "mime_type TEXT NOT NULL DEFAULT 'video/webm'");
  safeAddColumn('session_recordings', 'file_size_bytes INTEGER NOT NULL DEFAULT 0');
  safeAddColumn('deleted_tenant_device_tombstones', "laps_account_name TEXT NOT NULL DEFAULT 'LocalAdmin'");
  safeAddColumn('deleted_tenant_device_tombstones', "os_type TEXT NOT NULL DEFAULT 'windows'");

  safeAddColumn('laps_vault', 'previous_account_name TEXT');
  safeAddColumn('laps_vault', 'previous_encrypted_password TEXT');
  safeAddColumn('laps_vault', 'previous_iv TEXT');
  safeAddColumn('laps_vault', 'sid500_builtin_disabled INTEGER NOT NULL DEFAULT 1');
  safeAddColumn('laps_vault', 'rotation_pending_online INTEGER NOT NULL DEFAULT 0');
  safeAddColumn('laps_vault', 'pending_rotation_reason TEXT');
  safeAddColumn('laps_vault', 'pending_account_name TEXT');

  safeAddColumn('network_appliances', "integration_protocol TEXT NOT NULL DEFAULT 'generic_snmp_v3'");
  safeAddColumn('network_appliances', 'vendor_api_endpoint TEXT');
  safeAddColumn('network_appliances', 'vendor_api_token_masked TEXT');
  safeAddColumn('network_appliances', 'vendor_api_token_encrypted TEXT');
  safeAddColumn('network_appliances', 'snmp_community_encrypted TEXT');
  safeAddColumn('network_appliances', 'snmp_v3_user TEXT');
  safeAddColumn('network_appliances', "snmp_v3_auth_proto TEXT DEFAULT 'SHA'");
  safeAddColumn('network_appliances', 'snmp_v3_auth_key_encrypted TEXT');
  safeAddColumn('network_appliances', "snmp_v3_priv_proto TEXT DEFAULT 'AES'");
  safeAddColumn('network_appliances', 'snmp_v3_priv_key_encrypted TEXT');
  safeAddColumn('network_appliances', 'snmp_port INTEGER NOT NULL DEFAULT 161');
  safeAddColumn('network_appliances', 'manufacturer TEXT');
  safeAddColumn('network_appliances', 'model TEXT');

  safeAddColumn('virtualization_hosts', 'tenant_id TEXT');
  safeAddColumn('virtualization_hosts', 'api_port INTEGER NOT NULL DEFAULT 8006');
  safeAddColumn('virtualization_hosts', 'api_username TEXT');
  safeAddColumn('virtualization_hosts', 'api_token_encrypted TEXT');
  safeAddColumn('virtualization_hosts', 'allow_self_signed INTEGER NOT NULL DEFAULT 0');
  safeAddColumn('virtualization_hosts', 'tls_fingerprint_sha256 TEXT');
  safeAddColumn('virtualization_hosts', 'linked_device_id TEXT');
  safeAddColumn('virtualization_vms', 'node_name TEXT');
  safeAddColumn('virtualization_vms', 'moref_id TEXT');

  // Extended parity & telemetry columns across new and existing tables
  safeAddColumn('script_executions', "triggered_by TEXT NOT NULL DEFAULT 'admin'");
  safeAddColumn('script_executions', "stdout TEXT NOT NULL DEFAULT ''");
  safeAddColumn('script_executions', "stderr TEXT NOT NULL DEFAULT ''");
  safeAddColumn('script_executions', 'duration_ms INTEGER NOT NULL DEFAULT 0');

  safeAddColumn('agent_tasks', 'tenant_id TEXT');
  safeAddColumn('agent_tasks', 'dispatched_at TEXT');

  safeAddColumn('scheduled_automations', "cron_expr TEXT NOT NULL DEFAULT '0 3 * * *'");
  safeAddColumn('scheduled_automations', "parameters_json TEXT NOT NULL DEFAULT '{}'");
  safeAddColumn('scheduled_automations', 'missed_run_catchup INTEGER NOT NULL DEFAULT 1');
  safeAddColumn('scheduled_automations', 'tenant_id TEXT');
  safeAddColumn('scheduled_automations', 'run_count INTEGER NOT NULL DEFAULT 0');
  safeAddColumn('scheduled_automations', "schedule_type TEXT NOT NULL DEFAULT 'cron'");

  safeAddColumn('software_packages', "os_type TEXT NOT NULL DEFAULT 'windows'");
  safeAddColumn('software_packages', "package_manager TEXT NOT NULL DEFAULT 'winget'");
  safeAddColumn('software_packages', 'installer_url TEXT');
  safeAddColumn('software_deployments', 'exit_code INTEGER');

  safeAddColumn('alert_incidents', "first_seen_at TEXT NOT NULL DEFAULT '1970-01-01T00:00:00Z'");
  safeAddColumn('alert_incidents', "last_seen_at TEXT NOT NULL DEFAULT '1970-01-01T00:00:00Z'");
  safeAddColumn('alert_incidents', 'acknowledged_by TEXT');
  safeAddColumn('alert_incidents', 'psa_ticket_number TEXT');
  safeAddColumn('alert_incidents', 'occurrence_count INTEGER NOT NULL DEFAULT 1');

  safeAddColumn('notification_channels', 'routing_key_encrypted TEXT');
  safeAddColumn('notification_channels', 'secret_encrypted TEXT');

  safeAddColumn('documentation_articles', 'encrypted_secrets_json TEXT');
  safeAddColumn('documentation_articles', 'linked_script_id TEXT');
  safeAddColumn('documentation_articles', 'version INTEGER NOT NULL DEFAULT 1');
  safeAddColumn('documentation_articles', 'last_edited_by TEXT');

  safeAddColumn('psa_integrations', 'api_key_encrypted TEXT');
  safeAddColumn('psa_integrations', 'client_secret_encrypted TEXT');
  safeAddColumn('psa_integrations', 'auto_sync_tickets INTEGER NOT NULL DEFAULT 1');
  safeAddColumn('psa_integrations', 'auto_sync_assets INTEGER NOT NULL DEFAULT 0');
  safeAddColumn('psa_time_entries', 'minutes_spent INTEGER NOT NULL DEFAULT 15');

  safeAddColumn('backup_policies', "repository_url TEXT NOT NULL DEFAULT ''");
  safeAddColumn('backup_policies', 'repository_password_encrypted TEXT');
  safeAddColumn('device_backup_jobs', "hostname TEXT NOT NULL DEFAULT ''");
  safeAddColumn('device_backup_jobs', 'bytes_processed INTEGER NOT NULL DEFAULT 0');
  safeAddColumn('device_backup_jobs', "output TEXT NOT NULL DEFAULT ''");
  safeAddColumn('device_backup_jobs', "started_at TEXT NOT NULL DEFAULT '1970-01-01T00:00:00Z'");
  safeAddColumn('device_backup_jobs', 'completed_at TEXT');

  safeAddColumn('network_appliances', 'firmware_version TEXT');
  safeAddColumn('network_appliances', 'uptime_hours REAL NOT NULL DEFAULT 0.0');
  safeAddColumn('network_appliances', 'cpu_usage REAL NOT NULL DEFAULT 0.0');
  safeAddColumn('network_appliances', 'temperature_c REAL NOT NULL DEFAULT 0.0');
  safeAddColumn('network_appliances', 'snmp_v3_username TEXT');
  safeAddColumn('network_appliances', "snmp_v3_auth_protocol TEXT DEFAULT 'SHA'");
  safeAddColumn('network_appliances', 'api_token_encrypted TEXT');
  safeAddColumn('network_appliances', "vendor TEXT NOT NULL DEFAULT ''");

  safeAddColumn('api_keys', "role TEXT NOT NULL DEFAULT 'technician'");

  // Additional parity, TLS, S3 region, code-signing auth, retention & tombstone columns
  safeAddColumn('settings', 'meshcentral_allow_self_signed INTEGER NOT NULL DEFAULT 0');
  safeAddColumn('settings', "backup_offsite_region TEXT NOT NULL DEFAULT 'us-east-1'");
  safeAddColumn('settings', "code_signing_api_key TEXT NOT NULL DEFAULT ''");
  safeAddColumn('policies', 'session_recording_retention_days INTEGER NOT NULL DEFAULT 90');
  safeAddColumn('psa_integrations', 'last_error TEXT');
  safeAddColumn('notification_channels', 'last_error TEXT');
  safeAddColumn('backup_policies', 'last_run_at TEXT');
  safeAddColumn('deleted_tenant_device_tombstones', 'agent_token_hash TEXT');
  safeAddColumn('agent_tasks', "stdout TEXT NOT NULL DEFAULT ''");
  safeAddColumn('agent_tasks', "stderr TEXT NOT NULL DEFAULT ''");

  // 4-tier policy branding & agent tray popup menu customization + MS2/OOBE sync state
  safeAddColumn('policies', "tray_brand_name TEXT NOT NULL DEFAULT ''");
  safeAddColumn('policies', "tray_icon_url TEXT NOT NULL DEFAULT ''");
  safeAddColumn('policies', "tray_theme_mode TEXT NOT NULL DEFAULT ''");
  safeAddColumn('policies', 'tray_enabled INTEGER NOT NULL DEFAULT 1');
  safeAddColumn('policies', "tray_tooltip TEXT NOT NULL DEFAULT ''");
  safeAddColumn('policies', "tray_support_url TEXT NOT NULL DEFAULT ''");
  safeAddColumn('policies', "tray_support_phone TEXT NOT NULL DEFAULT ''");
  safeAddColumn('policies', "tray_support_email TEXT NOT NULL DEFAULT ''");
  safeAddColumn('policies', 'tray_menu_items_json TEXT');
  safeAddColumn('policies', 'companion_auto_deploy INTEGER NOT NULL DEFAULT 0');
  safeAddColumn('devices', 'companion_deploy_pending INTEGER NOT NULL DEFAULT 0');
  safeAddColumn('devices', "logged_in_user TEXT NOT NULL DEFAULT ''");
  safeAddColumn('devices', "hardware_details_json TEXT NOT NULL DEFAULT '{}'");
  safeAddColumn('devices', 'net_rx_mbps REAL NOT NULL DEFAULT 0.0');
  safeAddColumn('devices', 'net_tx_mbps REAL NOT NULL DEFAULT 0.0');
  safeAddColumn('mesh_servers', 'allow_self_signed INTEGER NOT NULL DEFAULT 0');
  safeAddColumn('settings', 'oobe_auto_deploy_companion INTEGER NOT NULL DEFAULT 0');
  safeAddColumn('settings', 'oobe_enforce_laps_on_import INTEGER NOT NULL DEFAULT 0');
  safeAddColumn('settings', 'oobe_lock_signed_updates INTEGER NOT NULL DEFAULT 0');
  safeAddColumn('settings', 'session_idle_timeout_min INTEGER NOT NULL DEFAULT 720');
  safeAddColumn('settings', 'session_timeout_min INTEGER NOT NULL DEFAULT 720');
  safeAddColumn('self_healing_monitors', 'tenant_id TEXT');
  safeAddColumn('custom_field_definitions', 'tenant_id TEXT');

  // Relay Agents, Topology Links & Redfish OOB columns
  safeAddColumn('tenants', 'primary_relay_device_id TEXT');
  safeAddColumn('tenants', 'fallback_relay_device_id TEXT');
  safeAddColumn('sites', 'primary_relay_device_id TEXT');
  safeAddColumn('sites', 'fallback_relay_device_id TEXT');
  safeAddColumn('network_appliances', 'relay_device_id TEXT');
  safeAddColumn('network_appliances', 'redfish_enabled INTEGER NOT NULL DEFAULT 0');
  safeAddColumn('network_appliances', "redfish_url TEXT NOT NULL DEFAULT ''");
  safeAddColumn('network_appliances', "redfish_username TEXT NOT NULL DEFAULT ''");
  safeAddColumn('network_appliances', 'redfish_password_encrypted TEXT');
  safeAddColumn('network_appliances', "redfish_metrics_json TEXT NOT NULL DEFAULT '{}'");
  safeAddColumn('virtualization_hosts', 'relay_device_id TEXT');
  db.exec(`
    CREATE TABLE IF NOT EXISTS network_topology_links (
      id TEXT PRIMARY KEY,
      tenant_id TEXT NOT NULL,
      source_device_id TEXT,
      source_name TEXT NOT NULL,
      source_ip TEXT NOT NULL DEFAULT '',
      source_port TEXT NOT NULL DEFAULT '',
      target_name TEXT NOT NULL,
      target_ip TEXT NOT NULL DEFAULT '',
      target_mac TEXT NOT NULL DEFAULT '',
      target_port TEXT NOT NULL DEFAULT '',
      protocol TEXT NOT NULL DEFAULT 'lldp',
      vlan INTEGER,
      speed_mbps INTEGER,
      discovered_via_relay_id TEXT,
      discovered_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );
  `);

  // Dynamic Notice & Reboot Banner configuration and endpoint ack telemetry
  safeAddColumn('policies', 'banner_config_json TEXT');
  db.exec(`
    CREATE TABLE IF NOT EXISTS device_banner_acks (
      id TEXT PRIMARY KEY,
      device_id TEXT NOT NULL,
      notice_id TEXT NOT NULL,
      banner_type TEXT NOT NULL DEFAULT 'notice',
      action TEXT NOT NULL,
      snooze_minutes INTEGER NOT NULL DEFAULT 0,
      acknowledged_by TEXT NOT NULL DEFAULT '',
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );
  `);

  // Milestone 6: OS keys, SMART, Drivers, AV/EDR, Uninstall commands, Shadow IT, Backups & QBR Schedules
  safeAddColumn('devices', 'os_product_key_encrypted TEXT');
  safeAddColumn('devices', "smart_details_json TEXT NOT NULL DEFAULT '[]'");
  safeAddColumn('devices', "av_products_json TEXT NOT NULL DEFAULT '[]'");
  safeAddColumn('devices', "oem_drivers_json TEXT NOT NULL DEFAULT '[]'");
  safeAddColumn('devices', "oem_updates_json TEXT NOT NULL DEFAULT '[]'");
  safeAddColumn('devices', "oem_tool_status_json TEXT NOT NULL DEFAULT '{}'");
  safeAddColumn('devices', "pending_reboot_reasons_json TEXT NOT NULL DEFAULT '[]'");
  safeAddColumn('software_inventory', "uninstall_command TEXT NOT NULL DEFAULT ''");
  safeAddColumn('software_inventory', "package_manager TEXT NOT NULL DEFAULT ''");
  safeAddColumn('self_healing_monitors', 'max_retries INTEGER NOT NULL DEFAULT 2');
  safeAddColumn('self_healing_monitors', 'verify_after_sec INTEGER NOT NULL DEFAULT 15');
  db.exec(`
    CREATE TABLE IF NOT EXISTS shadow_it_detections (
      id TEXT PRIMARY KEY,
      tenant_id TEXT,
      device_id TEXT NOT NULL,
      app_name TEXT NOT NULL,
      category TEXT NOT NULL DEFAULT 'remote_access',
      source TEXT NOT NULL DEFAULT 'software_inventory',
      risk_level TEXT NOT NULL DEFAULT 'medium',
      detected_path TEXT NOT NULL DEFAULT '',
      status TEXT NOT NULL DEFAULT 'detected',
      first_seen TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      last_seen TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS backup_storage_targets (
      id TEXT PRIMARY KEY,
      tenant_id TEXT,
      name TEXT NOT NULL,
      target_type TEXT NOT NULL DEFAULT 'local',
      endpoint_or_path TEXT NOT NULL,
      bucket_or_share TEXT NOT NULL DEFAULT '',
      username TEXT NOT NULL DEFAULT '',
      secret_encrypted TEXT,
      restic_password_encrypted TEXT,
      retention_daily INTEGER NOT NULL DEFAULT 7,
      retention_weekly INTEGER NOT NULL DEFAULT 4,
      status TEXT NOT NULL DEFAULT 'Ready',
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS qbr_schedules (
      id TEXT PRIMARY KEY,
      tenant_id TEXT,
      recipients_csv TEXT NOT NULL,
      frequency TEXT NOT NULL DEFAULT 'monthly',
      last_sent_at TEXT,
      enabled INTEGER NOT NULL DEFAULT 1,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );
  `);

  // Milestone 9: Opt-In Intel AMT / vPro OOB MPS & Randomized MEBx Passwords
  safeAddColumn('settings', "amt_mps_fqdn TEXT NOT NULL DEFAULT ''");
  safeAddColumn('settings', 'amt_mps_port INTEGER NOT NULL DEFAULT 4433');
  safeAddColumn('settings', "amt_mps_tls_cert_pem TEXT NOT NULL DEFAULT ''");
  safeAddColumn('settings', 'amt_mps_tls_key_encrypted TEXT');
  safeAddColumn('settings', 'amt_randomize_mebx_passwords INTEGER NOT NULL DEFAULT 0');
  safeAddColumn('devices', 'amt_mebx_password_encrypted TEXT');

  // v3.1.0 Schema v20: O(1) Token Hash, AMT UUID, Real Consent Workflows, OEM Warranty Settings & Tenant Scopes
  safeAddColumn('devices', 'agent_token_hash TEXT');
  safeAddColumn('devices', 'amt_uuid TEXT');
  safeAddColumn('devices', 'warranty_purchase_date TEXT');
  safeAddColumn('devices', 'warranty_status TEXT');
  safeAddColumn('devices', 'warranty_source TEXT');
  safeAddColumn('devices', 'warranty_notes TEXT');
  safeAddColumn('devices', 'warranty_checked_at TEXT');
  safeAddColumn('quicksupport_sessions', 'device_id TEXT');
  safeAddColumn('quicksupport_sessions', 'created_by TEXT');
  safeAddColumn('settings', 'itflow_allow_self_signed INTEGER NOT NULL DEFAULT 0');
  safeAddColumn('settings', "warranty_dell_client_id TEXT NOT NULL DEFAULT ''");
  safeAddColumn('settings', 'warranty_dell_client_secret_encrypted TEXT');
  safeAddColumn('settings', 'warranty_lenovo_api_key_encrypted TEXT');
  safeAddColumn('settings', 'warranty_hp_api_key_encrypted TEXT');
  safeAddColumn('settings', 'warranty_hp_api_secret_encrypted TEXT');
  safeAddColumn('policies', 'consent_skip_when_locked INTEGER NOT NULL DEFAULT 1');
  safeAddColumn('policies', "consent_skip_roles_json TEXT NOT NULL DEFAULT '[\"Server\",\"Domain Controller\"]'");
  safeAddColumn('software_packages', 'tenant_id TEXT');
  safeAddColumn('psa_tickets', 'tenant_id TEXT');
  safeAddColumn('topology_ports', 'tenant_id TEXT');
  safeAddColumn('device_backup_jobs', "snapshot_id TEXT NOT NULL DEFAULT ''");
  safeAddColumn('virtualization_hosts', 'allow_self_signed INTEGER NOT NULL DEFAULT 0');
  safeAddColumn('network_appliances', 'redfish_allow_self_signed INTEGER NOT NULL DEFAULT 0');

  db.exec(`
    CREATE TABLE IF NOT EXISTS remote_consent_requests (
      id TEXT PRIMARY KEY,
      device_id TEXT NOT NULL,
      requested_by TEXT NOT NULL,
      session_mode TEXT NOT NULL DEFAULT 'interactive',
      status TEXT NOT NULL DEFAULT 'pending',
      reason TEXT NOT NULL DEFAULT '',
      timeout_sec INTEGER NOT NULL DEFAULT 30,
      timeout_action TEXT NOT NULL DEFAULT 'deny',
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      expires_at TEXT NOT NULL,
      responded_at TEXT,
      responded_by TEXT,
      consumed_at TEXT,
      consumed_by TEXT
    );
  `);

  // v3.2.0 Schema v21: Scripts/Tasks columns, QuickSupport tenant isolation, Consent single-use & Token hashing
  safeAddColumn('scripts', 'updated_at TEXT');
  safeAddColumn('agent_tasks', 'created_by TEXT');
  safeAddColumn('settings', 'quicksupport_require_tech_code INTEGER NOT NULL DEFAULT 1');
  safeAddColumn('settings', 'update_auto_push_agents INTEGER NOT NULL DEFAULT 1');
  safeAddColumn('devices', "device_scope TEXT NOT NULL DEFAULT 'standard'");
  safeAddColumn('quicksupport_sessions', 'promote_authorized_until TEXT');
  safeAddColumn('quicksupport_sessions', 'promoted_device_id TEXT');
  safeAddColumn('devices', 'agent_protocol_version INTEGER NOT NULL DEFAULT 1');
  safeAddColumn('devices', 'tray_version TEXT');
  safeAddColumn('devices', 'last_ota_status TEXT');
  safeAddColumn('devices', 'last_ota_at TEXT');
  safeAddColumn('devices', 'last_ota_error TEXT');

  // OSV.dev vulnerability matching (services/vulnerability/osv.ts)
  safeAddColumn('devices', 'os_release_id TEXT');
  safeAddColumn('devices', 'os_release_version_id TEXT');
  safeAddColumn('software_inventory', 'source_name TEXT');
  safeAddColumn('software_inventory', 'source_version TEXT');
  safeAddColumn('software_inventory', "cve_check_status TEXT NOT NULL DEFAULT 'not_checked'");
  safeAddColumn('software_inventory', 'cve_check_note TEXT');
  safeAddColumn('software_inventory', 'cve_checked_at TEXT');
  safeAddColumn('software_inventory', 'cve_ecosystem TEXT');
  safeAddColumn('software_inventory', 'cve_details_json TEXT');
  safeAddColumn('settings', 'osv_checks_enabled INTEGER NOT NULL DEFAULT 1');
  // SSO: how a session signed in (password or oidc) and the id_token kept for RP-initiated logout.
  safeAddColumn('auth_sessions', "auth_method TEXT NOT NULL DEFAULT 'password'");
  safeAddColumn('auth_sessions', 'oidc_id_token TEXT');
  // SSO: map IdP groups/claims to Vitrine roles.
  safeAddColumn('settings', 'oidc_role_mapping_enabled INTEGER NOT NULL DEFAULT 0');
  safeAddColumn('settings', 'oidc_role_mapping_json TEXT');
  safeAddColumn('settings', "oidc_role_mapping_no_match TEXT NOT NULL DEFAULT 'keep'");
  safeAddColumn('settings', 'oidc_rp_logout_enabled INTEGER NOT NULL DEFAULT 1');
  // 1 = a super admin set this person's role by hand, so SSO group mapping must not change it.
  safeAddColumn('users', 'role_manual INTEGER NOT NULL DEFAULT 0');
  safeAddColumn('settings', 'oidc_jit_enabled INTEGER NOT NULL DEFAULT 0');
  safeAddColumn('settings', 'oidc_stepup_window_min INTEGER NOT NULL DEFAULT 5');
  // One-time links for password reset and user invites (only a SHA-256 of the token is stored).
  db.exec(`
    CREATE TABLE IF NOT EXISTS user_email_tokens (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL,
      purpose TEXT NOT NULL,
      token_hash TEXT NOT NULL UNIQUE,
      expires_at TEXT NOT NULL,
      used_at TEXT,
      created_by TEXT,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    );
    CREATE INDEX IF NOT EXISTS idx_user_email_tokens_user ON user_email_tokens(user_id, purpose);
  `);
  db.exec(`
    CREATE TABLE IF NOT EXISTS osv_query_cache (
      cache_key TEXT PRIMARY KEY,
      ecosystem TEXT NOT NULL,
      name TEXT NOT NULL,
      version TEXT NOT NULL,
      vulns_json TEXT NOT NULL DEFAULT '[]',
      checked_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS osv_vuln_cache (
      id TEXT PRIMARY KEY,
      modified TEXT,
      data_json TEXT NOT NULL,
      fetched_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_soft_inv_cve_checked ON software_inventory(cve_checked_at);
  `);
  // CVE numbers that were never produced by a real check are cleared, so only OSV results remain.
  try {
    db.exec(`UPDATE software_inventory SET cve_count = 0, highest_cvss = 0.0, cve_list_json = '[]'
              WHERE cve_checked_at IS NULL AND (cve_count != 0 OR highest_cvss != 0)`);
  } catch {}
  safeAddColumn('tenants', 'is_system_sandbox INTEGER NOT NULL DEFAULT 0');
  safeAddColumn('installer_audit_log', 'token_prefix TEXT');
  safeAddColumn('installer_audit_log', 'token_hash TEXT');
  safeAddColumn('remote_consent_requests', 'consumed_at TEXT');
  safeAddColumn('remote_consent_requests', 'consumed_by TEXT');

  db.exec(`
    CREATE TABLE IF NOT EXISTS agent_update_policies (
      id TEXT PRIMARY KEY,
      scope_tier TEXT NOT NULL DEFAULT 'global',
      target_id TEXT,
      mode TEXT NOT NULL DEFAULT 'scheduled_window',
      update_tray INTEGER NOT NULL DEFAULT 1,
      auto_rollback INTEGER NOT NULL DEFAULT 1,
      allow_newer_agents INTEGER NOT NULL DEFAULT 1,
      pinned_version TEXT,
      window_days_json TEXT NOT NULL DEFAULT '["sun","mon","tue","wed","thu","fri","sat"]',
      window_start_utc TEXT NOT NULL DEFAULT '02:00',
      window_end_utc TEXT NOT NULL DEFAULT '05:00',
      updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      UNIQUE(scope_tier, target_id)
    );
  `);

  // v3.2.1 Schema v22: Subnet tenant scope, Script/Rule Dual-Control approvals, External SIEM & Audit Anchoring, FTS5 Search
  safeAddColumn('topology_subnets', 'tenant_id TEXT');
  safeAddColumn('scripts', "approval_mode TEXT NOT NULL DEFAULT 'inherit'");
  safeAddColumn('scripts', 'approval_required_count INTEGER NOT NULL DEFAULT 1');

  safeAddColumn('settings', 'siem_enabled INTEGER NOT NULL DEFAULT 0');
  safeAddColumn('settings', "siem_endpoint_url TEXT NOT NULL DEFAULT ''");
  safeAddColumn('settings', 'siem_auth_header_encrypted TEXT');
  safeAddColumn('settings', "siem_format TEXT NOT NULL DEFAULT 'json'");
  safeAddColumn('settings', 'siem_allow_self_signed INTEGER NOT NULL DEFAULT 0');
  safeAddColumn('settings', 'audit_anchor_enabled INTEGER NOT NULL DEFAULT 0');
  safeAddColumn('settings', "audit_anchor_url TEXT NOT NULL DEFAULT ''");
  safeAddColumn('settings', 'audit_anchor_auth_encrypted TEXT');
  safeAddColumn('settings', 'audit_anchor_interval_min INTEGER NOT NULL DEFAULT 60');
  safeAddColumn('settings', 'last_audit_anchor_at TEXT');
  safeAddColumn('settings', 'last_audit_anchor_hash TEXT');
  safeAddColumn('settings', 'last_audit_anchor_seq INTEGER');
  safeAddColumn('settings', 'last_audit_anchor_status TEXT');
  safeAddColumn('settings', 'tls_cert_pin_enabled INTEGER NOT NULL DEFAULT 0');
  safeAddColumn('settings', "tls_cert_pin_sha256 TEXT NOT NULL DEFAULT ''");
  safeAddColumn('settings', "tls_cert_pin_backup_sha256 TEXT NOT NULL DEFAULT ''");

  // Schema v24: Passkeys (WebAuthn), SCIM 2.0 Provisioning, CIS L1 Benchmarks, JIT Admin Elevation, H.264 Media Streaming
  safeAddColumn('users', 'active INTEGER NOT NULL DEFAULT 1');
  safeAddColumn('users', 'display_name TEXT');
  safeAddColumn('users', 'scim_external_id TEXT');

  safeAddColumn('settings', 'scim_enabled INTEGER NOT NULL DEFAULT 0');
  safeAddColumn('settings', 'scim_token_hash TEXT');
  safeAddColumn('settings', "scim_token_prefix TEXT NOT NULL DEFAULT ''");
  safeAddColumn('settings', 'scim_token_created_at TEXT');
  safeAddColumn('settings', "scim_default_role TEXT NOT NULL DEFAULT 'technician'");
  safeAddColumn('settings', 'scim_default_tenant_id TEXT');
  safeAddColumn('settings', 'passkeys_enabled INTEGER NOT NULL DEFAULT 1');
  safeAddColumn('settings', 'h264_streaming_enabled INTEGER NOT NULL DEFAULT 1');
  safeAddColumn('settings', "oidc_stepup_acr_values TEXT NOT NULL DEFAULT ''");
  safeAddColumn('settings', "media_hw_accel_mode TEXT NOT NULL DEFAULT 'auto'");
  safeAddColumn('settings', "media_preferred_codec TEXT NOT NULL DEFAULT 'auto'");

  safeAddColumn('devices', 'cis_score_pct REAL');
  safeAddColumn('devices', 'cis_last_scan_at TEXT');
  safeAddColumn('devices', 'cis_benchmark_id TEXT');
  safeAddColumn('devices', 'cis_failed_count INTEGER NOT NULL DEFAULT 0');

  db.exec(`
    CREATE TABLE IF NOT EXISTS user_passkeys (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      name TEXT NOT NULL DEFAULT 'Passkey',
      public_key_b64 TEXT NOT NULL,
      counter INTEGER NOT NULL DEFAULT 0,
      device_type TEXT NOT NULL DEFAULT 'singleDevice',
      backed_up INTEGER NOT NULL DEFAULT 0,
      transports_json TEXT,
      last_used_at TEXT,
      created_at TEXT NOT NULL DEFAULT (datetime('now'))
    );

    CREATE TABLE IF NOT EXISTS webauthn_challenges (
      id TEXT PRIMARY KEY,
      challenge TEXT NOT NULL,
      purpose TEXT NOT NULL,
      user_id TEXT,
      rp_id TEXT NOT NULL,
      origin TEXT NOT NULL,
      expires_at TEXT NOT NULL,
      created_at TEXT NOT NULL DEFAULT (datetime('now'))
    );

    CREATE TABLE IF NOT EXISTS scim_groups (
      id TEXT PRIMARY KEY,
      external_id TEXT,
      display_name TEXT NOT NULL UNIQUE,
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      updated_at TEXT NOT NULL DEFAULT (datetime('now'))
    );

    CREATE TABLE IF NOT EXISTS scim_group_members (
      group_id TEXT NOT NULL REFERENCES scim_groups(id) ON DELETE CASCADE,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      PRIMARY KEY (group_id, user_id)
    );

    CREATE TABLE IF NOT EXISTS cis_scan_runs (
      id TEXT PRIMARY KEY,
      device_id TEXT NOT NULL,
      tenant_id TEXT NOT NULL,
      benchmark_id TEXT NOT NULL,
      benchmark_version TEXT NOT NULL,
      os_family TEXT NOT NULL,
      task_id TEXT,
      status TEXT NOT NULL DEFAULT 'queued',
      total_checks INTEGER NOT NULL DEFAULT 0,
      passed_checks INTEGER NOT NULL DEFAULT 0,
      failed_checks INTEGER NOT NULL DEFAULT 0,
      warn_checks INTEGER NOT NULL DEFAULT 0,
      skipped_checks INTEGER NOT NULL DEFAULT 0,
      score_pct REAL,
      triggered_by TEXT,
      started_at TEXT NOT NULL DEFAULT (datetime('now')),
      completed_at TEXT,
      error_message TEXT
    );

    CREATE TABLE IF NOT EXISTS cis_check_results (
      id TEXT PRIMARY KEY,
      run_id TEXT NOT NULL REFERENCES cis_scan_runs(id) ON DELETE CASCADE,
      device_id TEXT NOT NULL,
      control_id TEXT NOT NULL,
      title TEXT NOT NULL,
      section TEXT NOT NULL,
      level INTEGER NOT NULL DEFAULT 1,
      status TEXT NOT NULL,
      observed_value TEXT,
      expected_value TEXT,
      remediation_hint TEXT,
      created_at TEXT NOT NULL DEFAULT (datetime('now'))
    );

    CREATE TABLE IF NOT EXISTS jit_elevation_grants (
      id TEXT PRIMARY KEY,
      device_id TEXT NOT NULL,
      tenant_id TEXT NOT NULL,
      target_username TEXT NOT NULL,
      os_family TEXT NOT NULL,
      duration_minutes INTEGER NOT NULL,
      reason TEXT NOT NULL,
      requested_by TEXT NOT NULL,
      approved_by TEXT,
      approval_request_id TEXT,
      status TEXT NOT NULL DEFAULT 'pending_dispatch',
      was_already_admin INTEGER NOT NULL DEFAULT 0,
      grant_task_id TEXT,
      revoke_task_id TEXT,
      granted_at TEXT,
      expires_at TEXT NOT NULL,
      revoked_at TEXT,
      revoked_by TEXT,
      revoke_reason TEXT,
      error_message TEXT,
      created_at TEXT NOT NULL DEFAULT (datetime('now'))
    );
  `);

  db.exec(`
    CREATE TABLE IF NOT EXISTS audit_chain_anchors (
      id TEXT PRIMARY KEY,
      seq_num INTEGER NOT NULL,
      head_hash TEXT NOT NULL,
      total_rows INTEGER NOT NULL,
      destination TEXT NOT NULL,
      status TEXT NOT NULL,
      receipt_json TEXT,
      error_message TEXT,
      created_by TEXT NOT NULL,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS approval_rules (
      action_key TEXT PRIMARY KEY,
      label TEXT NOT NULL,
      description TEXT NOT NULL DEFAULT '',
      category TEXT NOT NULL DEFAULT 'admin_action',
      enabled INTEGER NOT NULL DEFAULT 0,
      approval_mode TEXT NOT NULL DEFAULT 'none',
      required_approvals INTEGER NOT NULL DEFAULT 1,
      expiry_minutes INTEGER NOT NULL DEFAULT 60,
      min_target_count INTEGER NOT NULL DEFAULT 1,
      updated_by TEXT,
      updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS approval_requests (
      id TEXT PRIMARY KEY,
      action_key TEXT NOT NULL,
      script_id TEXT,
      target_summary TEXT NOT NULL,
      payload_json TEXT NOT NULL,
      payload_sha256 TEXT NOT NULL,
      approval_mode TEXT NOT NULL,
      required_approvals INTEGER NOT NULL,
      requester_user_id TEXT NOT NULL,
      requester_username TEXT NOT NULL,
      requester_role TEXT NOT NULL,
      tenant_id TEXT,
      status TEXT NOT NULL DEFAULT 'pending',
      approvals_json TEXT NOT NULL DEFAULT '[]',
      execution_result_json TEXT,
      expires_at TEXT NOT NULL,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      executed_at TEXT
    );
  `);

  const defaultApprovalRules: Array<[string, string, string, string, number]> = [
    [
      'bulk_script_run',
      'Bulk Script Execution',
      'Require peer approval when dispatching a script across multiple devices or smart groups.',
      'admin_action',
      2
    ],
    [
      'script_run_default',
      'Default Script Execution',
      'Fallback approval policy for individual script executions when a script inherits global policy.',
      'admin_action',
      1
    ],
    [
      'laps_reveal_export',
      'Break-Glass LAPS & Recovery Key Reveal',
      'Require peer approval before decrypting and viewing local admin passwords or BitLocker recovery keys.',
      'admin_action',
      1
    ],
    [
      'device_offboard',
      'Device & Client Offboarding',
      'Require peer approval before offboarding, archiving, or deleting endpoints or client tenants.',
      'admin_action',
      1
    ],
    [
      'backup_restore',
      'System Database & Vault Restore',
      'Super-Admin-only action: require multiple Super Admins before overwriting the live SQLite database and vault key.',
      'super_admin_only',
      1
    ],
    [
      'dual_control_config',
      'Dual-Control Policy Changes',
      'Super-Admin-only action: require multiple Super Admins to modify Dual-Control approval rules or weaken script policies.',
      'super_admin_only',
      1
    ],
    [
      'updater_apply',
      'System Self-Update & Channel Apply',
      'Super-Admin-only action: require multiple Super Admins before applying control-plane server updates.',
      'super_admin_only',
      1
    ],
    [
      'user_role_elevation',
      'Super Admin Creation & Role Elevation',
      'Super-Admin-only action: require multiple Super Admins before creating or promoting an MSP Super Admin account.',
      'super_admin_only',
      1
    ],
    [
      'jit_admin_elevation',
      'Just-In-Time Endpoint Admin Elevation',
      'Require peer approval before granting time-boxed local administrator rights to a user account on an endpoint.',
      'admin_action',
      1
    ]
  ];
  const insertDefaultRule = db.prepare(`
    INSERT OR IGNORE INTO approval_rules (
      action_key, label, description, category, enabled, approval_mode, required_approvals, expiry_minutes, min_target_count
    ) VALUES (?, ?, ?, ?, 0, 'none', 1, 60, ?)
  `);
  for (const [k, label, desc, cat, minCount] of defaultApprovalRules) {
    insertDefaultRule.run(k, label, desc, cat, minCount);
  }

  safeAddColumn('settings', 'cve_nvd_api_key_encrypted TEXT');
  safeAddColumn('settings', 'warranty_ms_tenant_id TEXT');
  safeAddColumn('settings', 'warranty_ms_client_id TEXT');
  safeAddColumn('settings', 'warranty_ms_client_secret_encrypted TEXT');

  safeAddColumn('software_inventory', 'available_version TEXT');
  safeAddColumn('software_inventory', 'update_provider TEXT');
  safeAddColumn('software_inventory', 'silent_uninstall_supported INTEGER NOT NULL DEFAULT 0');
  safeAddColumn('software_inventory', 'cve_source TEXT');
  safeAddColumn('software_inventory', 'kev_count INTEGER NOT NULL DEFAULT 0');

  safeAddColumn('network_history', 'connection_type TEXT');
  safeAddColumn('network_history', "approval_status TEXT NOT NULL DEFAULT 'unrated'");
  safeAddColumn('network_history', 'approved_by TEXT');
  safeAddColumn('network_history', 'approved_at DATETIME');

  safeAddColumn('chat_messages', 'attachment_name TEXT');
  safeAddColumn('chat_messages', 'attachment_mime TEXT');
  safeAddColumn('chat_messages', 'attachment_size INTEGER');
  safeAddColumn('chat_messages', 'attachment_data_path TEXT');
  safeAddColumn('chat_messages', 'attachment_kind TEXT');

  safeAddColumn('policies', "chat_archive_min_role TEXT NOT NULL DEFAULT 'technician'");
  safeAddColumn('policies', 'is_active INTEGER NOT NULL DEFAULT 1');
  safeAddColumn('users', "preferences_json TEXT NOT NULL DEFAULT '{}'");

  db.exec(`
    CREATE TABLE IF NOT EXISTS device_chat_archives (
      id TEXT PRIMARY KEY,
      device_id TEXT NOT NULL,
      tenant_id TEXT,
      cleared_by TEXT NOT NULL,
      cleared_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      started_at TEXT,
      ended_at TEXT,
      message_count INTEGER NOT NULL DEFAULT 0,
      messages_json TEXT NOT NULL,
      FOREIGN KEY (device_id) REFERENCES devices(id) ON DELETE CASCADE
    );

    CREATE INDEX IF NOT EXISTS idx_device_chat_archives_device
      ON device_chat_archives(device_id, cleared_at DESC);

    CREATE TABLE IF NOT EXISTS mesh_migration_queue (
      device_id TEXT PRIMARY KEY,
      mesh_node_id TEXT NOT NULL,
      tenant_id TEXT,
      status TEXT NOT NULL DEFAULT 'pending_online',
      attempts INTEGER NOT NULL DEFAULT 0,
      last_attempt_at DATETIME,
      last_error TEXT,
      created_by TEXT,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY (device_id) REFERENCES devices(id) ON DELETE CASCADE
    );

    CREATE INDEX IF NOT EXISTS idx_mesh_migration_queue_status
      ON mesh_migration_queue(status, updated_at);

    CREATE TABLE IF NOT EXISTS nvd_cpe_cache (
      cache_key TEXT PRIMARY KEY,
      vulns_json TEXT NOT NULL,
      checked_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS device_availability_events (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      device_id TEXT NOT NULL,
      state TEXT NOT NULL CHECK(state IN ('online', 'offline')),
      recorded_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );

    CREATE INDEX IF NOT EXISTS idx_device_avail_dev_ts
      ON device_availability_events (device_id, recorded_at DESC);

    CREATE TABLE IF NOT EXISTS alert_condition_breach_state (
      device_id TEXT NOT NULL,
      condition_id TEXT NOT NULL,
      first_breached_at TEXT NOT NULL,
      consecutive_breaches INTEGER NOT NULL DEFAULT 1,
      last_checked_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      PRIMARY KEY (device_id, condition_id)
    );
  `);

  initDevicesFtsSchema();

  // Deduplicate custom_field_values & software_inventory before enforcing UNIQUE constraints
  try {
    db.exec(`
      DELETE FROM custom_field_values
      WHERE rowid NOT IN (
        SELECT MAX(rowid) FROM custom_field_values GROUP BY field_id, entity_id
      );
      CREATE UNIQUE INDEX IF NOT EXISTS idx_custom_field_values_unique
      ON custom_field_values(field_id, entity_id);
    `);
  } catch {
    // Ignore if table empty or index exists
  }

  try {
    db.exec(`
      DELETE FROM software_inventory
      WHERE rowid NOT IN (
        SELECT MAX(rowid) FROM software_inventory GROUP BY device_id, LOWER(name)
      );
      CREATE UNIQUE INDEX IF NOT EXISTS idx_software_inv_device_name
      ON software_inventory(device_id, name COLLATE NOCASE);
    `);
  } catch {
    // Fallback non-unique index if constraint cannot be applied
    try {
      db.exec('CREATE INDEX IF NOT EXISTS idx_software_inv_device_id ON software_inventory(device_id);');
    } catch {}
  }

  // Secondary Performance & Security Lookup Indexes (Schema v20)
  const schemaIndexes = [
    'CREATE UNIQUE INDEX IF NOT EXISTS idx_devices_agent_token_hash ON devices(agent_token_hash) WHERE agent_token_hash IS NOT NULL',
    'CREATE INDEX IF NOT EXISTS idx_devices_tenant_lifecycle ON devices(tenant_id, lifecycle_state, status)',
    'CREATE INDEX IF NOT EXISTS idx_devices_mesh_node ON devices(mesh_node_id)',
    'CREATE INDEX IF NOT EXISTS idx_devices_amt_uuid ON devices(amt_uuid)',
    'CREATE INDEX IF NOT EXISTS idx_patches_device_status ON patches(device_id, status)',
    'CREATE INDEX IF NOT EXISTS idx_agent_tasks_device_status ON agent_tasks(device_id, status, created_at)',
    'CREATE INDEX IF NOT EXISTS idx_audit_logs_seq ON audit_logs(seq_num DESC, rowid DESC)',
    'CREATE INDEX IF NOT EXISTS idx_audit_logs_ts ON audit_logs(timestamp DESC)',
    'CREATE INDEX IF NOT EXISTS idx_audit_logs_device_action ON audit_logs(device_id, action, timestamp)',
    'CREATE INDEX IF NOT EXISTS idx_alert_incidents_cond_dev ON alert_incidents(status, condition_id, device_id)',
    'CREATE INDEX IF NOT EXISTS idx_alert_incidents_cond_app ON alert_incidents(status, condition_id, appliance_id)',
    'CREATE INDEX IF NOT EXISTS idx_alert_incidents_tenant ON alert_incidents(tenant_id, status, last_seen_at DESC)',
    'CREATE INDEX IF NOT EXISTS idx_network_history_device ON network_history(device_id, connected_at DESC)',
    'CREATE INDEX IF NOT EXISTS idx_hardware_history_device ON hardware_history(device_id, acknowledged, timestamp DESC)',
    'CREATE INDEX IF NOT EXISTS idx_chat_messages_device ON chat_messages(device_id, sender_role, read_status)',
    'CREATE INDEX IF NOT EXISTS idx_remediation_logs_dev ON remediation_logs(device_id, monitor_id, executed_at)',
    'CREATE INDEX IF NOT EXISTS idx_psa_tickets_dev_status ON psa_tickets(device_id, status)',
    'CREATE INDEX IF NOT EXISTS idx_psa_tickets_tenant_status ON psa_tickets(tenant_id, status)',
    'CREATE INDEX IF NOT EXISTS idx_maint_windows_active ON maintenance_windows(is_active, start_time, end_time)',
    'CREATE INDEX IF NOT EXISTS idx_telemetry_recorded_at ON device_telemetry_history(recorded_at)',
    'CREATE INDEX IF NOT EXISTS idx_banner_acks_device ON device_banner_acks(device_id, created_at DESC)',
    'CREATE INDEX IF NOT EXISTS idx_script_versions_script ON script_versions(script_id, version_number DESC)',
    'CREATE INDEX IF NOT EXISTS idx_shadow_it_device ON shadow_it_detections(device_id, app_name)',
    'CREATE INDEX IF NOT EXISTS idx_installer_audit_token ON installer_audit_log(token_id)',
    'CREATE INDEX IF NOT EXISTS idx_installer_audit_hash ON installer_audit_log(token_hash)',
    'CREATE INDEX IF NOT EXISTS idx_auth_sessions_user ON auth_sessions(user_id, expires_at)',
    'CREATE INDEX IF NOT EXISTS idx_auth_sessions_exp ON auth_sessions(expires_at)',
    'CREATE INDEX IF NOT EXISTS idx_consent_req_device ON remote_consent_requests(device_id, status, expires_at)',
    'CREATE INDEX IF NOT EXISTS idx_cfv_entity_id ON custom_field_values(entity_id)',
    'CREATE INDEX IF NOT EXISTS idx_cfd_lower_key ON custom_field_definitions(LOWER(key))',
    'CREATE INDEX IF NOT EXISTS idx_policies_tier_target ON policies(tier, target_id)',
    'CREATE INDEX IF NOT EXISTS idx_laps_pending_exp ON laps_vault(rotation_pending_online, expires_at)',
    'CREATE INDEX IF NOT EXISTS idx_backup_jobs_started_status ON device_backup_jobs(started_at, status)',
    'CREATE INDEX IF NOT EXISTS idx_software_inv_cve_hot ON software_inventory(cve_check_status, cve_count, highest_cvss DESC)',
    "CREATE INDEX IF NOT EXISTS idx_patches_open_cvss ON patches(cvss_score DESC) WHERE status != 'Installed' AND COALESCE(is_blacklisted, 0) = 0 AND COALESCE(cvss_score, 0) > 0",
    'CREATE INDEX IF NOT EXISTS idx_hardware_history_unack ON hardware_history(timestamp DESC) WHERE COALESCE(acknowledged, 0) = 0',
    'CREATE INDEX IF NOT EXISTS idx_network_history_drift ON network_history(connected_at DESC) WHERE is_flagged_drift = 1 AND disconnected_at IS NULL',
    'CREATE INDEX IF NOT EXISTS idx_psa_ext_lookup ON psa_tickets(external_provider, external_ticket_id, updated_at)',
    'CREATE INDEX IF NOT EXISTS idx_soft_inv_lower_name ON software_inventory(LOWER(name))',
    'CREATE INDEX IF NOT EXISTS idx_net_app_tenant_ip ON network_appliances(tenant_id, ip_address)',
    'CREATE INDEX IF NOT EXISTS idx_topology_ports_tenant ON topology_ports(tenant_id)',
    'CREATE INDEX IF NOT EXISTS idx_topology_subnets_tenant ON topology_subnets(tenant_id)',
    'CREATE INDEX IF NOT EXISTS idx_approval_requests_status ON approval_requests(status, action_key, created_at DESC)',
    'CREATE INDEX IF NOT EXISTS idx_audit_chain_anchors_created ON audit_chain_anchors(created_at DESC)',
    'CREATE INDEX IF NOT EXISTS idx_device_notes_device_id ON device_notes(device_id)',
    'CREATE INDEX IF NOT EXISTS idx_agent_update_policies_scope ON agent_update_policies(scope_tier, target_id)',
    'CREATE INDEX IF NOT EXISTS idx_user_passkeys_user_id ON user_passkeys(user_id)',
    'CREATE INDEX IF NOT EXISTS idx_webauthn_challenges_exp ON webauthn_challenges(expires_at)',
    'CREATE INDEX IF NOT EXISTS idx_users_scim_external_id ON users(scim_external_id)',
    'CREATE INDEX IF NOT EXISTS idx_cis_scan_runs_dev ON cis_scan_runs(device_id, started_at DESC)',
    'CREATE INDEX IF NOT EXISTS idx_cis_check_results_run ON cis_check_results(run_id)',
    'CREATE INDEX IF NOT EXISTS idx_jit_grants_device_status ON jit_elevation_grants(device_id, status)',
    'CREATE INDEX IF NOT EXISTS idx_jit_grants_active_exp ON jit_elevation_grants(status, expires_at)',
    'CREATE INDEX IF NOT EXISTS idx_sw_deployments_dev_created ON software_deployments(device_id, created_at DESC)',
    'CREATE INDEX IF NOT EXISTS idx_script_exec_dev_at ON script_executions(device_id, executed_at DESC)',
    'CREATE INDEX IF NOT EXISTS idx_script_exec_script_at ON script_executions(script_id, executed_at DESC)',
    'CREATE INDEX IF NOT EXISTS idx_session_rec_dev_created ON session_recordings(device_id, created_at DESC)',
    'CREATE INDEX IF NOT EXISTS idx_psa_notes_ticket_created ON psa_ticket_notes(ticket_id, created_at ASC)',
    'CREATE INDEX IF NOT EXISTS idx_notifications_tenant_read ON notifications(tenant_id, is_read, created_at DESC)',
    'CREATE INDEX IF NOT EXISTS idx_qs_sessions_dev ON quicksupport_sessions(device_id)',
    'CREATE INDEX IF NOT EXISTS idx_virt_vms_host_vmid ON virtualization_vms(host_id, vmid)',
    'CREATE INDEX IF NOT EXISTS idx_devices_tenant_host_lower ON devices(tenant_id, LOWER(hostname))',
    'CREATE INDEX IF NOT EXISTS idx_users_lower_email ON users(LOWER(email))',
    'CREATE INDEX IF NOT EXISTS idx_users_oidc_pair ON users(oidc_issuer, oidc_sub)',
    'CREATE INDEX IF NOT EXISTS idx_tombstones_token_hash ON deleted_tenant_device_tombstones(agent_token_hash)'
  ];
  for (const idxSql of schemaIndexes) {
    try {
      db.exec(idxSql);
    } catch {
      // Non-fatal if already present
    }
  }
  try {
    db.exec("UPDATE device_telemetry_history SET recorded_at = REPLACE(recorded_at, ' ', 'T') || 'Z' WHERE recorded_at LIKE '% %'");
  } catch {}

  // Synchronize runtime binary version/commit and migrate plaintext secrets to AES-256-GCM vault
  migrateSecretsAndRuntimeMetadata();

  clearFabricatedHardwareDefaults();
}

function runMigrationStep(stepName: string, fn: () => void): void {
  try {
    fn();
  } catch (err: any) {
    console.error(`[db:migrate:${stepName}] Migration step failed:`, err?.message || err);
  }
}

function migrateSecretsAndRuntimeMetadata() {
  runMigrationStep('settings_and_secrets', () => {
    const settings = db.prepare('SELECT * FROM settings WHERE id = 1').get() as any;
    if (!settings) return;

    db.prepare(`
      UPDATE settings
      SET installed_version = ?,
          installed_commit = ?,
          db_schema_version = ?
      WHERE id = 1
    `).run(APP_VERSION, APP_INSTALLED_COMMIT, APP_SCHEMA_VERSION);

    const secretColumns = [
      'meshcentral_api_token',
      'smtp_pass',
      'itflow_api_key',
      'totp_secret',
      'backup_encryption_passphrase',
      'backup_offsite_access_key',
      'backup_offsite_secret_key',
      'oidc_client_secret',
      'psa_webhook_secret',
      'agent_enrollment_secret',
      'code_signing_api_key',
      'warranty_dell_client_secret_encrypted',
      'warranty_lenovo_api_key_encrypted',
      'warranty_hp_api_key_encrypted',
      'warranty_hp_api_secret_encrypted',
      'warranty_ms_client_secret_encrypted',
      'cve_nvd_api_key_encrypted',
      'siem_auth_header_encrypted',
      'audit_anchor_auth_encrypted'
    ];

    for (const col of secretColumns) {
      let rawVal = settings[col];
      if (col === 'totp_secret' && (!rawVal || rawVal === 'JBSWY3DPEHPK3PXP')) {
        rawVal = generateRandomBase32(20);
      }
      if (col === 'psa_webhook_secret' && !rawVal) {
        rawVal = crypto.randomBytes(24).toString('hex');
      }
      if (col === 'agent_enrollment_secret' && !rawVal) {
        rawVal = crypto.randomBytes(24).toString('hex');
      }
      if (col === 'backup_encryption_passphrase' && !rawVal) {
        rawVal = crypto.randomBytes(24).toString('base64url');
      }
      if (col === 'backup_offsite_access_key' && rawVal === 'AKIAVITRINERMMVAULT') {
        rawVal = '';
      }
      if (rawVal && !isEncryptedVaultSecret(rawVal)) {
        db.prepare(`UPDATE settings SET ${col} = ? WHERE id = 1`).run(encryptVaultSecret(rawVal));
      } else if (rawVal === '' && col === 'backup_offsite_access_key') {
        db.prepare(`UPDATE settings SET ${col} = '' WHERE id = 1`).run();
      }
    }

    if (settings.code_signing_url === 'http://10.10.10.20:5000' && !settings.oobe_completed) {
      db.prepare("UPDATE settings SET code_signing_enabled = 0, code_signing_url = '' WHERE id = 1").run();
    }
  });

  runMigrationStep('bitlocker_keys', () => {
    const devices = db
      .prepare("SELECT id, bitlocker_key FROM devices WHERE bitlocker_key IS NOT NULL AND bitlocker_key != ''")
      .all() as Array<{ id: string; bitlocker_key: string }>;
    for (const dev of devices) {
      if (!isEncryptedVaultSecret(dev.bitlocker_key)) {
        db.prepare('UPDATE devices SET bitlocker_key = ? WHERE id = ?').run(encryptVaultSecret(dev.bitlocker_key), dev.id);
      }
    }
  });

  runMigrationStep('legacy_laps_seed_reencryption', () => {
    const lapsRows = db
      .prepare("SELECT device_id, encrypted_password, previous_encrypted_password FROM laps_vault WHERE encrypted_password IS NOT NULL AND encrypted_password != ''")
      .all() as Array<{ device_id: string; encrypted_password: string; previous_encrypted_password?: string | null }>;
    for (const lr of lapsRows) {
      if (!isEncryptedVaultSecret(lr.encrypted_password)) {
        const legacyPlain = decryptLegacySeedSecretForMigration(lr.encrypted_password);
        if (legacyPlain !== null) {
          db.prepare('UPDATE laps_vault SET encrypted_password = ? WHERE device_id = ?').run(
            encryptVaultSecret(legacyPlain),
            lr.device_id
          );
        }
      }
      if (lr.previous_encrypted_password && !isEncryptedVaultSecret(lr.previous_encrypted_password)) {
        const prevPlain = decryptLegacySeedSecretForMigration(lr.previous_encrypted_password);
        if (prevPlain !== null) {
          db.prepare('UPDATE laps_vault SET previous_encrypted_password = ? WHERE device_id = ?').run(
            encryptVaultSecret(prevPlain),
            lr.device_id
          );
        }
      }
    }
  });

  runMigrationStep('policy_laps_passwords', () => {
    const policies = db
      .prepare("SELECT id, laps_static_password FROM policies WHERE laps_static_password IS NOT NULL AND laps_static_password != ''")
      .all() as Array<{ id: string; laps_static_password: string }>;
    for (const pol of policies) {
      if (!isEncryptedVaultSecret(pol.laps_static_password)) {
        db.prepare('UPDATE policies SET laps_static_password = ? WHERE id = ?').run(
          encryptVaultSecret(pol.laps_static_password),
          pol.id
        );
      }
    }
  });

  runMigrationStep('mesh_server_tokens', () => {
    const meshServers = db
      .prepare("SELECT id, api_token FROM mesh_servers WHERE api_token IS NOT NULL AND api_token != ''")
      .all() as Array<{ id: string; api_token: string }>;
    for (const ms of meshServers) {
      if (!isEncryptedVaultSecret(ms.api_token)) {
        db.prepare('UPDATE mesh_servers SET api_token = ? WHERE id = ?').run(encryptVaultSecret(ms.api_token), ms.id);
      }
    }
  });

  runMigrationStep('secret_custom_fields', () => {
    const secretFieldVals = db
      .prepare(`
        SELECT v.id, v.value
        FROM custom_field_values v
        JOIN custom_field_definitions d ON v.field_id = d.id
        WHERE d.field_type = 'secret' AND v.value IS NOT NULL AND v.value != ''
      `)
      .all() as Array<{ id: string; value: string }>;
    for (const sv of secretFieldVals) {
      if (!isEncryptedVaultSecret(sv.value)) {
        db.prepare('UPDATE custom_field_values SET value = ? WHERE id = ?').run(encryptVaultSecret(sv.value), sv.id);
      }
    }
  });

  runMigrationStep('agent_token_hashes_and_amt_uuid', () => {
    const tokenRows = db
      .prepare(
        "SELECT id, agent_auth_token, agent_token_hash, hardware_details_json, amt_uuid FROM devices WHERE (agent_auth_token IS NOT NULL AND agent_auth_token != '') OR (amt_uuid IS NULL AND hardware_details_json IS NOT NULL)"
      )
      .all() as Array<{
      id: string;
      agent_auth_token?: string;
      agent_token_hash?: string;
      hardware_details_json?: string;
      amt_uuid?: string;
    }>;
    for (const tr of tokenRows) {
      let nextHash = tr.agent_token_hash || '';
      if (tr.agent_auth_token) {
        const plainTok = isEncryptedVaultSecret(tr.agent_auth_token)
          ? decryptVaultSecret(tr.agent_auth_token)
          : tr.agent_auth_token;
        if (plainTok) {
          const domainHash = computeAgentTokenHash(plainTok);
          if (!nextHash || nextHash === computeLegacyAgentTokenHash(plainTok)) {
            nextHash = domainHash;
          }
        }
      }
      let nextAmtUuid = tr.amt_uuid || null;
      if (!nextAmtUuid && tr.hardware_details_json) {
        try {
          const hw = JSON.parse(tr.hardware_details_json);
          const candidate = String(hw?.amtUuid || hw?.amt?.uuid || hw?.amt_uuid || '').trim();
          if (candidate) nextAmtUuid = candidate.toLowerCase();
        } catch {}
      }
      if ((nextHash && nextHash !== tr.agent_token_hash) || (nextAmtUuid && nextAmtUuid !== tr.amt_uuid)) {
        db.prepare('UPDATE devices SET agent_token_hash = COALESCE(?, agent_token_hash), amt_uuid = COALESCE(?, amt_uuid) WHERE id = ?').run(
          nextHash || null,
          nextAmtUuid,
          tr.id
        );
      }
    }
  });

  runMigrationStep('installer_token_hashes', () => {
    const instRows = db
      .prepare("SELECT id, token_id FROM installer_audit_log WHERE token_id IS NOT NULL AND token_id != '' AND (token_hash IS NULL OR token_hash = '')")
      .all() as Array<{ id: string; token_id: string }>;
    for (const ir of instRows) {
      const tokHash = crypto.createHash('sha256').update(ir.token_id).digest('hex');
      const prefix = ir.token_id.slice(0, 10);
      db.prepare('UPDATE installer_audit_log SET token_hash = ?, token_prefix = COALESCE(token_prefix, ?) WHERE id = ?').run(
        tokHash,
        prefix,
        ir.id
      );
    }
  });

  runMigrationStep('backup_jobs_started_at', () => {
    db.prepare(`
      UPDATE device_backup_jobs
      SET started_at = COALESCE(NULLIF(completed_at, ''), CURRENT_TIMESTAMP),
          snapshot_id = COALESCE(snapshot_id, '')
      WHERE started_at IS NULL OR started_at = '' OR started_at LIKE '1970-01-01%' OR snapshot_id IS NULL
    `).run();
  });

  runMigrationStep('psa_tickets_tenant_id', () => {
    db.prepare(`
      UPDATE psa_tickets
      SET tenant_id = (SELECT d.tenant_id FROM devices d WHERE d.id = psa_tickets.device_id LIMIT 1)
      WHERE tenant_id IS NULL AND device_id IS NOT NULL
    `).run();
  });

  runMigrationStep('guest_portal_passwords', () => {
    const grants = db
      .prepare('SELECT id, temp_password, password_hash FROM guest_access_grants')
      .all() as Array<{ id: string; temp_password: string; password_hash?: string }>;
    for (const g of grants) {
      if (!g.password_hash && g.temp_password && g.temp_password !== '[HASHED]') {
        db.prepare('UPDATE guest_access_grants SET password_hash = ?, temp_password = ? WHERE id = ?').run(
          hashPasswordScrypt(g.temp_password),
          '[HASHED]',
          g.id
        );
      }
    }
  });
}

function seedProductionBaseline() {
  // 1. Default Global Policy Baseline
  const globalPolCount = (db.prepare("SELECT COUNT(*) as c FROM policies WHERE tier = 'global'").get() as { c: number }).c;
  if (globalPolCount === 0) {
    db.prepare(`
      INSERT INTO policies (
        id, name, tier, target_id, telemetry_interval_sec, require_remote_consent,
        consent_timeout_sec, consent_timeout_action, auto_lock_on_disconnect,
        patch_schedule, patch_reboot_enforcement, self_healing_enabled
      ) VALUES (
        'pol-global', 'Global MSP Baseline', 'global', NULL, 30, 1,
        30, 'cancel', 1,
        'Tuesdays @ 02:00 AM', 'Prompt 4h, then force reboot', 1
      )
    `).run();
  }

  // 1b. Dedicated Built-In QuickSupport On-Demand Branding & Tray Profile (inherits Global until customized)
  const qsPolCount = (
    db.prepare("SELECT COUNT(*) as c FROM policies WHERE id = 'pol-quicksupport' OR tier = 'quicksupport'").get() as {
      c: number;
    }
  ).c;
  if (qsPolCount === 0) {
    db.prepare(`
      INSERT INTO policies (
        id, name, tier, target_id, telemetry_interval_sec, require_remote_consent,
        consent_timeout_sec, consent_timeout_action, auto_lock_on_disconnect,
        patch_schedule, patch_reboot_enforcement, self_healing_enabled,
        tray_brand_name, tray_icon_url, tray_theme_mode, tray_enabled, tray_tooltip, overrides_json
      ) VALUES (
        'pol-quicksupport', 'QuickSupport On-Demand Profile', 'quicksupport', 'quicksupport', 30, 1,
        30, 'cancel', 0,
        'On-Demand Only', 'Standard', 0,
        '', '', '', 1, '', '[]'
      )
    `).run();
  }

  // 1c. Default Global Agent Update Policy
  const globalAupCount = (
    db.prepare("SELECT COUNT(*) as c FROM agent_update_policies WHERE id = 'aup-global' OR scope_tier = 'global'").get() as {
      c: number;
    }
  ).c;
  if (globalAupCount === 0) {
    db.prepare(`
      INSERT INTO agent_update_policies (
        id, scope_tier, target_id, mode, update_tray, auto_rollback, allow_newer_agents,
        pinned_version, window_days_json, window_start_utc, window_end_utc
      ) VALUES (
        'aup-global', 'global', NULL, 'scheduled_window', 1, 1, 1,
        NULL, '["sun","mon","tue","wed","thu","fri","sat"]', '02:00', '05:00'
      )
    `).run();
  }

  // 2. Built-in Production RMM Script Library (Cross-Platform PowerShell & Bash)
  const builtinScripts = [
    {
      id: 'scr-1',
      name: 'Restart Spooler & Clear Stuck Print Jobs',
      description: 'Stops Print Spooler service, purges PRINTERS spool folder, and restarts service.',
      language: 'powershell',
      code: `Stop-Service -Name "Spooler" -Force -ErrorAction SilentlyContinue
Remove-Item -Path "$env:SystemRoot\\System32\\spool\\PRINTERS\\*" -Force -Recurse -ErrorAction SilentlyContinue
Start-Service -Name "Spooler"
Write-Output "Print spooler cleared and restarted on $env:COMPUTERNAME."`,
      category: 'Remediation',
      required_role: 'technician'
    },
    {
      id: 'scr-2',
      name: 'Purge Windows Update SoftwareDistribution Cache',
      description: 'Stops wuauserv, clears stuck CBS / SoftwareDistribution download cache, and restarts update services.',
      language: 'powershell',
      code: `Stop-Service -Name wuauserv, cryptSvc, bits, msiserver -Force -ErrorAction SilentlyContinue
Remove-Item -Path "$env:SystemRoot\\SoftwareDistribution\\Download\\*" -Recurse -Force -ErrorAction SilentlyContinue
Start-Service -Name wuauserv, cryptSvc, bits, msiserver -ErrorAction SilentlyContinue
Write-Output "Windows Update cache successfully purged."`,
      category: 'Remediation',
      required_role: 'technician'
    },
    {
      id: 'scr-3',
      name: 'Extract BitLocker Volume Recovery Protectors',
      description: 'Reads BitLocker recovery keys for all fixed volumes for secure vault escrow.',
      language: 'powershell',
      code: `$keys = Get-BitLockerVolume | ForEach-Object {
    $vol = $_.MountPoint
    $kp = ($_.KeyProtector | Where-Object { $_.KeyProtectorType -eq 'RecoveryPassword' }).RecoveryPassword
    [PSCustomObject]@{ Volume = $vol; Status = [string]$_.VolumeStatus; Key = $kp }
}
$keys | ConvertTo-Json -Compress`,
      category: 'Diagnostic',
      required_role: 'msp_super_admin'
    },
    {
      id: 'scr-4',
      name: 'Emergency: isolate device from the network',
      description: 'Blocks all inbound and outbound traffic with Windows Firewall, except DNS and the connection back to this RMM server and Vitrine agent.',
      language: 'powershell',
      os_type: 'windows',
      code: `New-NetFirewallRule -DisplayName "VITRINE_QUARANTINE_ALLOW_AGENT" -Direction Outbound -Action Allow -Program "$env:ProgramFiles\\Vitrine RMM\\vitrine-companion.exe" -Profile Any -ErrorAction SilentlyContinue
New-NetFirewallRule -DisplayName "VITRINE_QUARANTINE_ALLOW_DNS" -Direction Outbound -Action Allow -Protocol UDP -RemotePort 53 -Profile Any -ErrorAction SilentlyContinue
New-NetFirewallRule -DisplayName "VITRINE_QUARANTINE_ALLOW_RMM" -Direction Outbound -Action Allow -Protocol TCP -RemotePort 443, 4430, 8080 -Profile Any -ErrorAction SilentlyContinue
Set-NetFirewallProfile -Profile Domain,Private,Public -DefaultInboundAction Block -DefaultOutboundAction Block
Write-Output "Endpoint isolated via DefaultOutboundAction=Block; RMM control channel preserved."`,
      category: 'Security',
      required_role: 'msp_super_admin'
    },
    {
      id: 'scr-5',
      name: 'Trigger Full Microsoft Defender Antivirus Scan',
      description: 'Updates signatures and runs Start-MpScan -ScanType FullScan.',
      language: 'powershell',
      code: `Update-MpSignature
Start-MpScan -ScanType FullScan
Write-Output "Full Microsoft Defender Antivirus scan completed."`,
      category: 'Security',
      required_role: 'technician'
    },
    {
      id: 'scr-6',
      name: 'Enable Wake-on-LAN (OS NIC Drivers, Fast Startup & OEM BIOS WMI)',
      description: 'Configures NIC Wake on Magic Packet, disables Fast Startup power-cut, and applies Dell/HP/Lenovo WMI BIOS flags.',
      language: 'powershell',
      code: `Get-NetAdapter -Physical | ForEach-Object {
    Set-NetAdapterAdvancedProperty -Name $_.Name -DisplayName "Wake on Magic Packet" -DisplayValue "Enabled" -ErrorAction SilentlyContinue
    Set-NetAdapterPowerManagement -Name $_.Name -WakeOnMagicPacket $true -ErrorAction SilentlyContinue
}
Set-ItemProperty -Path "HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Power" -Name "HiberbootEnabled" -Value 0 -Force
Write-Output "Wake-on-LAN OS NIC and power settings enabled."`,
      category: 'Provisioning',
      required_role: 'technician'
    },
    {
      id: 'scr-7',
      name: 'Intel vPro / AMT Hardware Detection & Local Provisioning',
      description: 'Detects Intel MEI hardware and queries AMT status via MeshCmd.',
      language: 'powershell',
      code: `$mei = Get-PnpDevice -ErrorAction SilentlyContinue | Where-Object { $_.FriendlyName -match 'Management Engine Interface' }
if (-not $mei) { Write-Output "RESULT: NOT_SUPPORTED - No Intel MEI detected."; exit 0 }
$meshCmd = "$env:ProgramFiles\\Mesh Agent\\meshcmd.exe"
if (Test-Path $meshCmd) { & $meshCmd amtinfo }
Write-Output "Intel vPro / AMT hardware audit finished."`,
      category: 'Diagnostic',
      required_role: 'msp_super_admin'
    },
    {
      id: 'scr-net-reset',
      name: 'Flush DNS & Reset Winsock Network Stack',
      description: 'Flushes DNS cache, resets Winsock catalog, and renews DHCP lease.',
      language: 'powershell',
      code: `Clear-DnsClientCache
netsh winsock reset
netsh int ip reset
Write-Output "DNS flushed and network stack reset complete."`,
      category: 'Remediation',
      required_role: 'technician'
    },
    {
      id: 'scr-disk-cleanup',
      name: 'Deep Temp & DISM Component Store Cleanup',
      description: 'Purges system/user temp directories and runs DISM StartComponentCleanup.',
      language: 'powershell',
      code: `Remove-Item -Path "$env:TEMP\\*" -Force -Recurse -ErrorAction SilentlyContinue
Remove-Item -Path "C:\\Windows\\Temp\\*" -Force -Recurse -ErrorAction SilentlyContinue
Dism.exe /Online /Cleanup-Image /StartComponentCleanup
Write-Output "Deep disk and component cleanup completed."`,
      category: 'Maintenance',
      required_role: 'technician'
    },
    {
      id: 'scr-create-localadmin',
      name: 'Create Break-Glass Local Administrator Account',
      description: 'Creates a local emergency administrator account using CSPRNG entropy compatible with PowerShell 5.1 & 7+.',
      language: 'powershell',
      code: `param([string]$AdminUser = "VitrineEmergencyAdmin")
$bytes = New-Object byte[] 18
[System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
$Password = [Convert]::ToBase64String($bytes) + "!9aA"
$sec = ConvertTo-SecureString $Password -AsPlainText -Force
New-LocalUser -Name $AdminUser -Password $sec -FullName "Emergency Admin" -ErrorAction Stop | Out-Null
Add-LocalGroupMember -Group "Administrators" -Member $AdminUser
Write-Output "Created break-glass admin user '$AdminUser'."`,
      category: 'Provisioning',
      required_role: 'msp_super_admin'
    },
    {
      id: 'scr-linux-maint',
      name: 'Linux Journal Vacuum & Package Cache Cleanup',
      description: 'Trims systemd journal logs to 7 days and cleans apt/dnf package caches.',
      language: 'bash',
      code: `#!/usr/bin/env bash
set -e
journalctl --vacuum-time=7d || true
if command -v apt-get >/dev/null 2>&1; then apt-get clean; fi
if command -v dnf >/dev/null 2>&1; then dnf clean all; fi
df -h /`,
      category: 'Maintenance',
      required_role: 'technician'
    },
    {
      id: 'scr-sysinfo-collect',
      name: 'Collect Cross-Platform Diagnostic Summary',
      description: 'Captures hostname, OS build, uptime, and primary IPv4 configuration.',
      language: 'powershell',
      os_type: 'windows',
      code: `$os = Get-CimInstance Win32_OperatingSystem
[PSCustomObject]@{
    ComputerName = $env:COMPUTERNAME
    OS = $os.Caption
    Build = $os.BuildNumber
    UptimeHours = [math]::Round(((Get-Date) - $os.LastBootUpTime).TotalHours, 1)
} | ConvertTo-Json`,
      category: 'Diagnostic',
      required_role: 'technician'
    },
    // --- Expanded Windows MSP & Power Actions ---
    {
      id: 'scr-win-reboot-graceful',
      name: 'Graceful Restart (60s Warning)',
      description: 'Schedules a Windows restart in 60 seconds with a user-facing notification message.',
      language: 'powershell',
      os_type: 'windows',
      code: `shutdown.exe /r /t 60 /c "Your IT administrator has scheduled a system restart in 60 seconds. Please save your work."
Write-Output "Scheduled graceful restart in 60 seconds on $env:COMPUTERNAME."`,
      category: 'Power',
      required_role: 'technician'
    },
    {
      id: 'scr-win-reboot-force',
      name: 'Force Immediate Restart',
      description: 'Immediately forces Windows to restart without waiting for open applications.',
      language: 'powershell',
      os_type: 'windows',
      code: `shutdown.exe /r /f /t 5 /c "Forced immediate restart initiated by IT."
Write-Output "Forced restart initiated on $env:COMPUTERNAME."`,
      category: 'Power',
      required_role: 'technician'
    },
    {
      id: 'scr-win-shutdown',
      name: 'Shutdown Endpoint (60s Warning)',
      description: 'Schedules a clean Windows shutdown in 60 seconds with a user notification.',
      language: 'powershell',
      os_type: 'windows',
      code: `shutdown.exe /s /t 60 /c "Your IT administrator has scheduled a system shutdown in 60 seconds. Please save your work."
Write-Output "Scheduled shutdown in 60 seconds on $env:COMPUTERNAME."`,
      category: 'Power',
      required_role: 'technician'
    },
    {
      id: 'scr-win-cancel-power',
      name: 'Cancel Pending Restart / Shutdown',
      description: 'Aborts any active shutdown.exe restart or shutdown countdown.',
      language: 'powershell',
      os_type: 'windows',
      code: `shutdown.exe /a
Write-Output "Cancelled pending restart/shutdown on $env:COMPUTERNAME."`,
      category: 'Power',
      required_role: 'technician'
    },
    {
      id: 'scr-win-bl-status',
      name: 'Check BitLocker Status (All Volumes)',
      description: 'Reports BitLocker volume status, protection state, encryption percentage, and protector types.',
      language: 'powershell',
      os_type: 'windows',
      code: `Get-BitLockerVolume | ForEach-Object {
  [PSCustomObject]@{
    MountPoint = $_.MountPoint
    VolumeStatus = [string]$_.VolumeStatus
    ProtectionStatus = [string]$_.ProtectionStatus
    EncryptionPct = $_.EncryptionPercentage
    Protectors = ($_.KeyProtector | ForEach-Object { [string]$_.KeyProtectorType }) -join ', '
  }
} | Format-Table -AutoSize | Out-String`,
      category: 'BitLocker',
      required_role: 'technician'
    },
    {
      id: 'scr-win-bl-enable',
      name: 'Enable BitLocker on OS Drive (TPM + Recovery Password)',
      description: 'Enables BitLocker with TPM and adds a recovery password protector on the system drive.',
      language: 'powershell',
      os_type: 'windows',
      code: `$drive = $env:SystemDrive
$bl = Get-BitLockerVolume -MountPoint $drive -ErrorAction Stop
if ($bl.ProtectionStatus -eq 'On') {
  Write-Output "BitLocker is already enabled on $drive."
  exit 0
}
Add-BitLockerKeyProtector -MountPoint $drive -RecoveryPasswordProtector -ErrorAction SilentlyContinue | Out-Null
Enable-BitLocker -MountPoint $drive -EncryptionMethod XtsAes256 -UsedSpaceOnly -TpmProtector -ErrorAction Stop
Write-Output "BitLocker encryption started on $drive (XTS-AES-256)."`,
      category: 'BitLocker',
      required_role: 'msp_super_admin'
    },
    {
      id: 'scr-win-bl-suspend',
      name: 'Suspend BitLocker (1 Reboot for BIOS/Firmware)',
      description: 'Temporarily suspends BitLocker protection on the OS drive for 1 reboot cycle.',
      language: 'powershell',
      os_type: 'windows',
      code: `Suspend-BitLocker -MountPoint $env:SystemDrive -RebootCount 1 -ErrorAction Stop
Write-Output "BitLocker suspended on $env:SystemDrive for 1 reboot."`,
      category: 'BitLocker',
      required_role: 'msp_super_admin'
    },
    {
      id: 'scr-win-sfc-dism',
      name: 'Run DISM RestoreHealth & SFC Scan',
      description: 'Repairs the Windows component store via DISM and verifies system files via SFC.',
      language: 'powershell',
      os_type: 'windows',
      code: `Write-Output "Running DISM /RestoreHealth..."
Dism.exe /Online /Cleanup-Image /RestoreHealth
Write-Output "Running SFC /scannow..."
sfc.exe /scannow`,
      category: 'Remediation',
      required_role: 'technician'
    },
    {
      id: 'scr-win-wu-scan',
      name: 'Force Windows Update Scan & Check',
      description: 'Triggers an immediate Windows Update detection cycle and lists pending updates.',
      language: 'powershell',
      os_type: 'windows',
      code: `UsoClient.exe StartScan
$sess = New-Object -ComObject Microsoft.Update.Session
$res = $sess.CreateUpdateSearcher().Search("IsInstalled=0 and Type='Software'")
Write-Output "Pending updates found: $($res.Updates.Count)"
$res.Updates | ForEach-Object { Write-Output " - $($_.Title)" }`,
      category: 'Maintenance',
      required_role: 'technician'
    },
    {
      id: 'scr-win-gpupdate',
      name: 'Force Group Policy Update (gpupdate /force)',
      description: 'Refreshes computer and user Group Policy settings immediately.',
      language: 'powershell',
      os_type: 'windows',
      code: `gpupdate.exe /force /wait:30`,
      category: 'Maintenance',
      required_role: 'technician'
    },
    {
      id: 'scr-win-defender-quick',
      name: 'Run Quick Microsoft Defender Scan',
      description: 'Updates Defender signatures and executes a quick malware scan.',
      language: 'powershell',
      os_type: 'windows',
      code: `Update-MpSignature -ErrorAction SilentlyContinue
Start-MpScan -ScanType QuickScan
Write-Output "Quick Defender scan completed on $env:COMPUTERNAME."`,
      category: 'Security',
      required_role: 'technician'
    },
    {
      id: 'scr-win-net-diag',
      name: 'Renew DHCP Lease & NIC Diagnostics',
      description: 'Displays IP configuration, active adapters, and tests gateway/DNS connectivity.',
      language: 'powershell',
      os_type: 'windows',
      code: `Clear-DnsClientCache
ipconfig /renew | Out-Null
Get-NetIPConfiguration | Format-Table InterfaceAlias, IPv4Address, IPv4DefaultGateway, DNSServer -AutoSize | Out-String
Test-NetConnection -ComputerName 1.1.1.1 -Port 443 | Select-Object ComputerName, RemoteAddress, TcpTestSucceeded, PingSucceeded | Format-List | Out-String`,
      category: 'Networking',
      required_role: 'technician'
    },
    {
      id: 'scr-win-top-procs',
      name: 'Top Resource Processes & Recent System Errors',
      description: 'Lists top CPU/memory processes and the 10 most recent Critical/Error System events.',
      language: 'powershell',
      os_type: 'windows',
      code: `Write-Output "=== TOP 10 PROCESSES BY CPU ==="
Get-Process | Sort-Object CPU -Descending | Select-Object -First 10 Name, Id, @{N='CPU(s)';E={[math]::Round($_.CPU,1)}}, @{N='RAM(MB)';E={[math]::Round($_.WorkingSet64/1MB,1)}} | Format-Table -AutoSize | Out-String
Write-Output "=== RECENT SYSTEM ERRORS ==="
Get-WinEvent -FilterHashtable @{LogName='System'; Level=1,2} -MaxEvents 10 -ErrorAction SilentlyContinue | Format-Table TimeCreated, ProviderName, Id, Message -Wrap | Out-String`,
      category: 'Diagnostic',
      required_role: 'technician'
    },
    // --- Expanded Linux Actions ---
    {
      id: 'scr-linux-reboot',
      name: 'Linux Graceful Reboot (1 min)',
      description: 'Schedules a graceful Linux reboot in 1 minute with wall message.',
      language: 'bash',
      os_type: 'linux',
      code: `#!/usr/bin/env bash
shutdown -r +1 "IT administrator scheduled a system reboot in 1 minute."
echo "Reboot scheduled in 1 minute on $(hostname)."`,
      category: 'Power',
      required_role: 'technician'
    },
    {
      id: 'scr-linux-shutdown',
      name: 'Linux Shutdown Endpoint (1 min)',
      description: 'Schedules a clean Linux shutdown in 1 minute with wall message.',
      language: 'bash',
      os_type: 'linux',
      code: `#!/usr/bin/env bash
shutdown -h +1 "IT administrator scheduled a system shutdown in 1 minute."
echo "Shutdown scheduled in 1 minute on $(hostname)."`,
      category: 'Power',
      required_role: 'technician'
    },
    {
      id: 'scr-linux-luks-status',
      name: 'Linux LUKS Disk Encryption Status',
      description: 'Checks block devices and crypttab/dm-crypt mapping for LUKS encrypted volumes.',
      language: 'bash',
      os_type: 'linux',
      code: `#!/usr/bin/env bash
lsblk -o NAME,SIZE,TYPE,FSTYPE,MOUNTPOINT
echo "---"
command -v dmsetup >/dev/null 2>&1 && dmsetup ls --target crypt || echo "No dm-crypt targets active"`,
      category: 'Security',
      required_role: 'technician'
    },
    {
      id: 'scr-linux-updates',
      name: 'Linux Apply Security Updates (apt/dnf)',
      description: 'Refreshes package metadata and installs available upgrades non-interactively.',
      language: 'bash',
      os_type: 'linux',
      code: `#!/usr/bin/env bash
set -e
if command -v apt-get >/dev/null 2>&1; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -y && apt-get upgrade -y
elif command -v dnf >/dev/null 2>&1; then
  dnf upgrade -y
else
  echo "No supported package manager (apt/dnf) found."
fi`,
      category: 'Maintenance',
      required_role: 'technician'
    },
    {
      id: 'scr-linux-net-diag',
      name: 'Linux Flush DNS & Network Diagnostics',
      description: 'Flushes systemd-resolved cache and outputs IP addresses, routes, and sockets.',
      language: 'bash',
      os_type: 'linux',
      code: `#!/usr/bin/env bash
command -v resolvectl >/dev/null 2>&1 && resolvectl flush-caches || true
ip -br addr
echo "---"
ip route
echo "---"
ping -c 3 1.1.1.1 || true`,
      category: 'Networking',
      required_role: 'technician'
    },
    {
      id: 'scr-linux-diag',
      name: 'Linux Disk Usage & Failed Systemd Units',
      description: 'Shows filesystem usage, inode pressure, uptime, and any failed systemd services.',
      language: 'bash',
      os_type: 'linux',
      code: `#!/usr/bin/env bash
uptime
echo "---"
df -h -x tmpfs -x devtmpfs
echo "---"
df -ih -x tmpfs -x devtmpfs
echo "---"
command -v systemctl >/dev/null 2>&1 && systemctl --failed --no-pager || true`,
      category: 'Diagnostic',
      required_role: 'technician'
    },
    // --- Expanded macOS Actions ---
    {
      id: 'scr-mac-reboot',
      name: 'macOS Graceful Reboot',
      description: 'Initiates a clean macOS restart via shutdown -r.',
      language: 'bash',
      os_type: 'macos',
      code: `#!/usr/bin/env bash
shutdown -r +1 "IT administrator scheduled a system restart in 1 minute."
echo "Reboot scheduled in 1 minute on $(scutil --get ComputerName 2>/dev/null || hostname)."`,
      category: 'Power',
      required_role: 'technician'
    },
    {
      id: 'scr-mac-shutdown',
      name: 'macOS Shutdown Endpoint',
      description: 'Initiates a clean macOS shutdown via shutdown -h.',
      language: 'bash',
      os_type: 'macos',
      code: `#!/usr/bin/env bash
shutdown -h +1 "IT administrator scheduled a system shutdown in 1 minute."
echo "Shutdown scheduled in 1 minute on $(scutil --get ComputerName 2>/dev/null || hostname)."`,
      category: 'Power',
      required_role: 'technician'
    },
    {
      id: 'scr-mac-filevault',
      name: 'macOS FileVault & Gatekeeper Status',
      description: 'Reports FileVault encryption status, Gatekeeper assessment, and SIP status.',
      language: 'bash',
      os_type: 'macos',
      code: `#!/usr/bin/env bash
echo "FileVault: $(fdesetup status 2>&1)"
echo "Gatekeeper: $(spctl --status 2>&1)"
echo "SIP: $(csrutil status 2>&1)"`,
      category: 'Security',
      required_role: 'technician'
    },
    {
      id: 'scr-mac-updates',
      name: 'macOS Check Available Software Updates',
      description: 'Lists pending Apple software updates without rebooting.',
      language: 'bash',
      os_type: 'macos',
      code: `#!/usr/bin/env bash
softwareupdate --list`,
      category: 'Maintenance',
      required_role: 'technician'
    },
    {
      id: 'scr-mac-net-diag',
      name: 'macOS Flush DNS & Network Diagnostics',
      description: 'Flushes macOS mDNSResponder cache and reports active interface/gateway info.',
      language: 'bash',
      os_type: 'macos',
      code: `#!/usr/bin/env bash
dscacheutil -flushcache 2>/dev/null || true
killall -HUP mDNSResponder 2>/dev/null || true
ifconfig | grep -E "^[a-z]|inet "
echo "---"
route -n get default 2>/dev/null | grep -E "gateway|interface" || true`,
      category: 'Networking',
      required_role: 'technician'
    },
    {
      id: 'scr-mac-clean-cache',
      name: 'macOS Disk Usage & Cache Audit',
      description: 'Reports APFS disk space and top cache directory sizes.',
      language: 'bash',
      os_type: 'macos',
      code: `#!/usr/bin/env bash
df -h /
echo "---"
du -sh /Library/Caches /var/log 2>/dev/null || true`,
      category: 'Diagnostic',
      required_role: 'technician'
    }
  ];

  const insertScript = db.prepare(`
    INSERT OR IGNORE INTO scripts (id, name, description, language, code, category, enabled, required_role, is_builtin, os_type)
    VALUES (?, ?, ?, ?, ?, ?, 1, ?, 1, ?)
  `);
  for (const s of builtinScripts) {
    const inferredOs = (s as { os_type?: string }).os_type || (s.id.startsWith('scr-linux') ? 'linux' : s.language === 'powershell' || s.language === 'batch' ? 'windows' : 'all');
    insertScript.run(s.id, s.name, s.description, s.language, s.code, s.category, s.required_role, inferredOs);
  }
  // Backfill os_type on older built-in script rows that defaulted to 'all'
  db.prepare("UPDATE scripts SET os_type = 'windows' WHERE is_builtin = 1 AND os_type = 'all' AND language IN ('powershell', 'batch')").run();
  db.prepare("UPDATE scripts SET os_type = 'linux' WHERE is_builtin = 1 AND os_type = 'all' AND id = 'scr-linux-maint'").run();
  db.prepare(
    "UPDATE scripts SET name = ?, description = ? WHERE id = 'scr-4' AND is_builtin = 1 AND name = 'Cyber Isolation: Emergency Network Quarantine'"
  ).run(
    'Emergency: isolate device from the network',
    'Blocks all inbound and outbound traffic with Windows Firewall, except DNS and the connection back to this RMM server and Vitrine agent.'
  );

  // 3. Default Self-Healing Watchdog Rules
  const monCount = (db.prepare('SELECT COUNT(*) as c FROM self_healing_monitors').get() as { c: number }).c;
  if (monCount === 0) {
    const insMon = db.prepare(`
      INSERT OR IGNORE INTO self_healing_monitors (id, name, condition_type, condition_value, remediation_script_id, cooldown_min, alert_on_failure, enabled)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    `);
    // Shipped as switched-off examples so a new install never runs remediation nobody asked for.
    insMon.run('mon-1', 'Example: restart Print Spooler when it stops', 'service_stopped', 'Spooler', 'scr-1', 15, 1, 0);
    insMon.run('mon-2', 'Example: clean up disk when free space is below 10%', 'disk_space_low', '10', 'scr-disk-cleanup', 60, 1, 0);
  }
  // Older installs: relabel the seeded watchdogs as examples only if nobody renamed them (enabled state is left alone).
  db.prepare("UPDATE self_healing_monitors SET name = 'Example: restart Print Spooler when it stops' WHERE id = 'mon-1' AND name = 'Print Spooler Hung Watchdog'").run();
  db.prepare("UPDATE self_healing_monitors SET name = 'Example: clean up disk when free space is below 10%' WHERE id = 'mon-2' AND name = 'Low Disk Space Auto-Cleanup (<10%)'").run();

  // 4. Standard Custom Field Schema Definitions (No fake values)
  const cfCount = (db.prepare('SELECT COUNT(*) as c FROM custom_field_definitions').get() as { c: number }).c;
  if (cfCount === 0) {
    const insCf = db.prepare(`
      INSERT OR IGNORE INTO custom_field_definitions (id, key, label, category, field_type, scope, options, description)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    `);
    insCf.run('cf-1', 'asset_tag', 'Asset Tag ID', 'System', 'text', 'device', null, 'Physical inventory barcode or tag');
    insCf.run('cf-2', 'department', 'Assigned Department', 'System', 'dropdown', 'device', JSON.stringify(['Executive', 'Finance', 'Engineering', 'Legal', 'Clinical', 'Operations']), 'Primary departmental cost center');
    insCf.run('cf-3', 'primary_user', 'Primary Point of Contact', 'System', 'text', 'device', null, 'Designated employee user account');
    insCf.run('cf-4', 'bdr_tier', 'BDR Backup Strategy', 'Security', 'dropdown', 'device', JSON.stringify(['Tier 1 - Hourly VSS + Cloud Immutable', 'Tier 2 - Daily Image', 'Tier 3 - File-Level Restic', 'Unmanaged / Excluded']), 'Backup & Disaster Recovery policy assignment');
    insCf.run('cf-5', 'gl_billing_code', 'GL Billing Cost Code', 'Billing', 'text', 'tenant', null, 'ERP sync accounting reference');
    insCf.run('cf-6', 'vip_escalation', 'VIP Support SLA Escalation', 'Custom', 'checkbox', 'device', null, 'Enables immediate P1 response paging for executive endpoints');
  }

  // 5. System Custom RBAC Role Templates (NinjaOne-style Granular Permission Matrix)
  const roleCount = (db.prepare('SELECT COUNT(*) as c FROM custom_roles').get() as { c: number }).c;
  if (roleCount === 0) {
    const insRole = db.prepare(`
      INSERT OR IGNORE INTO custom_roles (id, name, description, base_tier, permissions_json, allowed_tenant_ids_json, is_system)
      VALUES (?, ?, ?, ?, ?, '[]', 1)
    `);
    insRole.run(
      'role-msp-super-admin',
      'MSP Super Administrator',
      'Unrestricted global platform, security policy, vault, user, and backup administration.',
      'super_admin',
      JSON.stringify([
        'devices:read', 'devices:manage', 'remote:connect', 'remote:unattended', 'remote:elevate',
        'scripts:run', 'scripts:write', 'automations:manage', 'patches:approve', 'software:deploy',
        'laps:reveal', 'laps:rotate', 'policies:write', 'alerts:triage', 'docs:write',
        'psa:manage', 'users:manage', 'backups:manage', 'settings:write', 'audit:export'
      ])
    );
    insRole.run(
      'role-senior-tech',
      'Senior Systems Engineer (Tier 3)',
      'Full remote control, scripting, patch approval, software deployment, and LAPS access across assigned clients.',
      'technician',
      JSON.stringify([
        'devices:read', 'devices:manage', 'remote:connect', 'remote:unattended', 'remote:elevate',
        'scripts:run', 'scripts:write', 'automations:manage', 'patches:approve', 'software:deploy',
        'laps:reveal', 'laps:rotate', 'alerts:triage', 'docs:write', 'psa:manage'
      ])
    );
    insRole.run(
      'role-helpdesk-t1',
      'Helpdesk Technician (Tier 1)',
      'Consent-gated remote desktop, safe diagnostic scripts, alert triage, and documentation read/write.',
      'technician',
      JSON.stringify([
        'devices:read', 'remote:connect', 'scripts:run', 'alerts:triage', 'docs:write', 'psa:manage'
      ])
    );
    insRole.run(
      'role-security-auditor',
      'Compliance & Security Auditor',
      'Read-only access to fleet inventory, patch posture, policies, and compliance audit logs.',
      'auditor',
      JSON.stringify(['devices:read', 'audit:export'])
    );
    insRole.run(
      'role-client-it',
      'Client Co-Managed IT Admin',
      'Scoped single-tenant inventory, patch visibility, and co-managed workstation support.',
      'client_admin',
      JSON.stringify(['devices:read', 'remote:connect', 'alerts:triage'])
    );
  }

  // Ensure built-in Client Administrator system role template always exists with minimal read-only permissions
  try {
    const clientAdminExists = (
      db
        .prepare("SELECT COUNT(*) as c FROM custom_roles WHERE id = 'role-client-admin'")
        .get() as { c: number }
    ).c;
    if (clientAdminExists === 0) {
      db.prepare(`
        INSERT OR IGNORE INTO custom_roles (id, name, description, base_tier, permissions_json, allowed_tenant_ids_json, is_system)
        VALUES ('role-client-admin', 'Client Administrator', 'Scoped single-tenant device visibility for client contacts.', 'client_admin', '["devices:read"]', '[]', 1)
      `).run();
    } else {
      db.prepare(`
        UPDATE custom_roles
        SET permissions_json = '["devices:read"]'
        WHERE id = 'role-client-admin' AND is_system = 1
      `).run();
    }
  } catch {}

  // 6. Baseline Cross-Platform Software Package Catalog
  const pkgCount = (db.prepare('SELECT COUNT(*) as c FROM software_packages').get() as { c: number }).c;
  if (pkgCount === 0) {
    const insPkg = db.prepare(`
      INSERT OR IGNORE INTO software_packages (
        id, name, vendor, version, platform, package_type, package_identifier,
        install_args, uninstall_args, detection_rule, category, is_required_baseline
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    insPkg.run('pkg-7zip-win', '7-Zip Archiver', 'Igor Pavlov', 'latest', 'windows', 'winget', '7zip.7zip', '--silent --accept-package-agreements --accept-source-agreements', 'uninstall --id 7zip.7zip --silent', 'C:\\Program Files\\7-Zip\\7z.exe', 'Utilities', 1);
    insPkg.run('pkg-chrome-win', 'Google Chrome Enterprise', 'Google', 'latest', 'windows', 'winget', 'Google.Chrome.EXE', '--silent --accept-package-agreements --accept-source-agreements', 'uninstall --id Google.Chrome.EXE --silent', 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe', 'Browsers', 1);
    insPkg.run('pkg-pwsh-win', 'PowerShell 7 LTS', 'Microsoft', 'latest', 'windows', 'winget', 'Microsoft.PowerShell', '--silent --accept-package-agreements --accept-source-agreements', 'uninstall --id Microsoft.PowerShell --silent', 'C:\\Program Files\\PowerShell\\7\\pwsh.exe', 'Management', 0);
    insPkg.run('pkg-tailscale-linux', 'htop Process Viewer', 'htop-dev', 'latest', 'linux', 'apt', 'htop', '-y', 'remove -y htop', '/usr/bin/htop', 'Utilities', 0);
    insPkg.run('pkg-jq-linux', 'jq JSON Processor', 'stedolan', 'latest', 'linux', 'apt', 'jq', '-y', 'remove -y jq', '/usr/bin/jq', 'Utilities', 1);
    insPkg.run('pkg-restic-linux', 'Restic Encrypted Backup', 'Restic', 'latest', 'linux', 'apt', 'restic', '-y', 'remove -y restic', '/usr/bin/restic', 'Backup & BDR', 0);
    insPkg.run('pkg-iterm-mac', 'Rectangle Window Manager', 'Ryan Hanson', 'latest', 'macos', 'brew', 'rectangle', '--cask', 'uninstall --cask rectangle', '/Applications/Rectangle.app', 'Productivity', 0);
  }
}
