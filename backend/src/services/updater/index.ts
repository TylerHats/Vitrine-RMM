import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import util from 'util';
import { execFile } from 'child_process';
import { fileURLToPath } from 'url';
import {
  db,
  APP_VERSION,
  APP_SCHEMA_VERSION,
  APP_INSTALLED_COMMIT,
  runDatabaseMigrations,
  isRunningInDocker
} from '../../db/index.js';
import { backupService } from '../backup/index.js';
import { installerGenerator } from '../agent/installerGenerator.js';
import { sendAlertEmailUsingStoredSettings } from '../smtp/index.js';
import { safeOutboundFetch } from '../vault/index.js';

const execFileAsync = util.promisify(execFile);

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

export interface CommitInfo {
  sha: string;
  date: string;
  author: string;
  message: string;
  schemaVersion: number;
}

export interface ReleaseInfo {
  version: string;
  tag: string;
  commitSha: string;
  publishedAt: string;
  schemaVersion: number;
  title: string;
  releaseNotes: string;
}

const GITHUB_REPO = process.env.VITRINE_GITHUB_REPO || 'TylerHats/Vitrine-RMM';

export { isRunningInDocker };

function compareSemver(a: string, b: string): number {
  const cleanA = String(a || '0.0.0').replace(/^v/i, '').split('-')[0].split('.').map((n) => parseInt(n, 10) || 0);
  const cleanB = String(b || '0.0.0').replace(/^v/i, '').split('-')[0].split('.').map((n) => parseInt(n, 10) || 0);
  for (let i = 0; i < 3; i++) {
    const diff = (cleanA[i] || 0) - (cleanB[i] || 0);
    if (diff !== 0) return diff > 0 ? 1 : -1;
  }
  return 0;
}

// Baseline release metadata used before/without GitHub API connectivity
function buildBaselineCommits(): CommitInfo[] {
  return [
    {
      sha: '2ae86f1',
      date: '2026-11-05T23:17:22Z',
      author: 'Vitrine Release Channel',
      message: '3-OS parity, interactive remote terminal, isolated Ghost Sessions, and remote wake orchestration',
      schemaVersion: 14
    },
    {
      sha: APP_INSTALLED_COMMIT,
      date: new Date().toISOString(),
      author: 'Vitrine Release Channel',
      message: `Vitrine RMM v${APP_VERSION} — OEM warranty integrations, two-way remote consent, platform performance & security hardening`,
      schemaVersion: APP_SCHEMA_VERSION
    }
  ];
}

const BASELINE_STABLE_RELEASES: ReleaseInfo[] = [
  {
    version: '2.4.0',
    tag: 'v2.4.0',
    commitSha: '2ae86f1',
    publishedAt: '2026-11-05T23:30:00Z',
    schemaVersion: 14,
    title: 'Vitrine RMM v2.4.0 — Cross-Platform Parity, Ghost Sessions & Wake Orchestration',
    releaseNotes: `### Highlights in v2.4.0
- **Interactive Remote Screen Control**: Attended sessions, OS-isolated Ghost Sessions, and Intel AMT hardware KVM.
- **Dual-Context Remote Terminal**: Switch seamlessly between system service context and active desktop user context.
- **Network Appliance Fleet**: SNMP health monitoring and site relay forwarding.
- **Multi-Stage Wake Orchestration**: Reliable Wake-on-LAN and hardware wake workflows across local and remote subnets.`
  },
  {
    version: '2.6.1',
    tag: 'v2.6.1',
    commitSha: 'v2.6.1',
    publishedAt: '2026-11-18T12:00:00Z',
    schemaVersion: 18,
    title: 'Vitrine RMM v2.6.1 — Enterprise Security, Multi-Server Federation & Snapshots',
    releaseNotes: `### Highlights in v2.6.1
- **Session Protection, RBAC & Multi-Factor Auth**: Strong password hashing, authenticator app verification, recovery codes, and tenant-scoped permissions.
- **Encrypted Credential Vault**: Secures LAPS credentials, BitLocker recovery keys, integration tokens, and storage keys at rest.
- **Encrypted System Backups**: Consistent database snapshots, optional archive encryption, S3-compatible offsite sync, and schema safety checks.`
  },
  {
    version: '2.7.0',
    tag: 'v2.7.0',
    commitSha: '0af0e42',
    publishedAt: '2026-11-23T00:00:00Z',
    schemaVersion: 18,
    title: 'Vitrine RMM v2.7.0 — Native Windows Agents, Custom App Branding & Telemetry Parity',
    releaseNotes: `### Highlights in v2.7.0
- **Native Windows Executables**: Rebuilt desktop, service, tray, installer, and QuickSupport executables with code-signing support.
- **Branded Installers & Portal Icons**: Custom square logo framing embedded into installers and desktop tray menus.
- **Cross-Distro Linux Support**: Adaptive light/dark desktop trays across major Linux distributions.`
  },
  {
    version: '2.8.0',
    tag: 'v2.8.0',
    commitSha: 'v2.8.0',
    publishedAt: '2026-11-26T00:00:00Z',
    schemaVersion: 19,
    title: 'Vitrine RMM v2.8.0 — Dedicated Endpoint Inventory, Native Linux Packages & Two-Way ITFlow Sync',
    releaseNotes: `### Highlights in v2.8.0
- **Dedicated Endpoint Inventory & Advanced Filters**: Searchable multi-criteria device filters across hardware, software, IPs, and custom fields.
- **Signed Linux Desktop Packages & Universal Native Agents**: Click-to-run .deb/.rpm installers, headless server installers, and multi-architecture native binaries.
- **Persistent Agent Connectivity**: Instant bidirectional command execution with automatic connection fallback.
- **Bidirectional ITFlow Sync**: Guided setup wizard, flexible client/asset mapping, and two-way ticket note synchronization.`
  },
  {
    version: APP_VERSION,
    tag: `v${APP_VERSION}`,
    commitSha: APP_INSTALLED_COMMIT,
    publishedAt: new Date().toISOString(),
    schemaVersion: APP_SCHEMA_VERSION,
    title: `Vitrine RMM v${APP_VERSION} — OEM Warranty Connectors, Two-Way Remote Consent & Product Polish`,
    releaseNotes: `### Highlights in v${APP_VERSION} (Stable Release)
- **Standalone Operation & Native Remote Control**: Attended sessions, isolated Ghost Sessions, and automated session recording across Windows, Linux, and macOS endpoints.
- **Two-Way Remote Consent & OEM Warranty Integrations**: Real endpoint Allow/Deny approval dialogs with role/lock-screen bypass policies, plus Dell, Lenovo, and HP warranty connectors with manual override support.
- **Security, Scalability & Product Polish**: Enterprise-grade RBAC isolation, indexed high-scale fleet telemetry, response compression, and refined administrative workflows.`
  }
];

export class SystemUpdaterService {
  private cachedCommits: CommitInfo[] = buildBaselineCommits();
  private cachedReleases: ReleaseInfo[] = [...BASELINE_STABLE_RELEASES];
  private lastUpstreamFetchMs = 0;
  private upstreamSource: 'github_live' | 'local_git' = 'local_git';

  public async refreshUpstreamCatalog(force = false): Promise<void> {
    if (!force && Date.now() - this.lastUpstreamFetchMs < 15 * 60_000) {
      return;
    }
    this.lastUpstreamFetchMs = Date.now();

    try {
      const headers: Record<string, string> = {
        Accept: 'application/vnd.github+json',
        'User-Agent': `Vitrine-RMM/${APP_VERSION}`
      };

      const [relRes, comRes] = await Promise.allSettled([
        safeOutboundFetch(`https://api.github.com/repos/${GITHUB_REPO}/releases?per_page=10`, {
          headers,
          timeoutMs: 4500
        }),
        safeOutboundFetch(`https://api.github.com/repos/${GITHUB_REPO}/commits?sha=main&per_page=15`, {
          headers,
          timeoutMs: 4500
        })
      ]);

      if (comRes.status === 'fulfilled' && comRes.value.ok) {
        const comJson = JSON.parse(comRes.value.body.toString('utf8')) as any[];
        if (Array.isArray(comJson) && comJson.length > 0) {
          // GitHub returns newest -> oldest; store chronological oldest -> newest
          this.cachedCommits = comJson
            .slice()
            .reverse()
            .map((c: any) => ({
              sha: String(c.sha || '').slice(0, 7),
              date: String(c.commit?.committer?.date || c.commit?.author?.date || new Date().toISOString()),
              author: String(c.commit?.author?.name || c.author?.login || 'Maintainer'),
              message: String(c.commit?.message || '').split('\n')[0],
              schemaVersion: APP_SCHEMA_VERSION
            }));
          this.upstreamSource = 'github_live';
        }
      }

      if (relRes.status === 'fulfilled' && relRes.value.ok) {
        const relJson = JSON.parse(relRes.value.body.toString('utf8')) as any[];
        if (Array.isArray(relJson)) {
          const stableOnly = relJson.filter((r) => !r.draft && !r.prerelease);
          if (stableOnly.length > 0) {
            this.cachedReleases = stableOnly
              .slice()
              .reverse()
              .map((r: any) => {
                const tag = String(r.tag_name || 'v3.0.0').trim();
                const ver = tag.replace(/^v/i, '');
                const rawTargetCommitish = String(r.target_commitish || '').trim();
                const isHexCommitSha = /^[0-9a-f]{7,40}$/i.test(rawTargetCommitish);
                const matchedFromCommits = this.cachedCommits.find(
                  (c) =>
                    c.message.includes(tag) ||
                    c.message.includes(`v${ver}`) ||
                    (isHexCommitSha && c.sha.toLowerCase() === rawTargetCommitish.slice(0, 7).toLowerCase())
                );
                const resolvedCommitSha = isHexCommitSha
                  ? rawTargetCommitish.slice(0, 7)
                  : matchedFromCommits?.sha || tag;
                return {
                  version: ver,
                  tag,
                  commitSha: resolvedCommitSha,
                  publishedAt: String(r.published_at || new Date().toISOString()),
                  schemaVersion: APP_SCHEMA_VERSION,
                  title: String(r.name || `Vitrine RMM ${tag}`),
                  releaseNotes: String(r.body || '')
                };
              });
            this.upstreamSource = 'github_live';
          }
        }
      }
    } catch {
      // Offline or rate-limited: retain baseline catalog
    }
  }

  private findCommitIndex(sha: string): number {
    if (!sha) return -1;
    const short = sha.slice(0, 7).toLowerCase();
    return this.cachedCommits.findIndex((c) => c.sha.slice(0, 7).toLowerCase() === short);
  }

  public async getStatusAsync(forceRefresh = false) {
    await this.refreshUpstreamCatalog(forceRefresh);
    return this.getStatus();
  }

  public getStatus() {
    const settings = (db.prepare('SELECT * FROM settings WHERE id = 1').get() || {}) as any;
    const channel: 'stable' | 'alpha' = settings.update_channel === 'alpha' ? 'alpha' : 'stable';
    const installedVersion = String(settings.installed_version || APP_VERSION);
    const installedCommit = String(settings.installed_commit || APP_INSTALLED_COMMIT);
    const installedSchemaVersion = Number(settings.db_schema_version || APP_SCHEMA_VERSION);
    const deploymentMode: 'docker' | 'bare_metal' = isRunningInDocker() ? 'docker' : 'bare_metal';

    const latestStable =
      this.cachedReleases[this.cachedReleases.length - 1] || BASELINE_STABLE_RELEASES[BASELINE_STABLE_RELEASES.length - 1];
    const latestAlpha =
      this.cachedCommits[this.cachedCommits.length - 1] || {
        sha: APP_INSTALLED_COMMIT,
        date: new Date().toISOString(),
        author: 'Tyler Hatfield',
        message: `Vitrine RMM v${APP_VERSION}`,
        schemaVersion: APP_SCHEMA_VERSION
      };

    const currentIdx = this.findCommitIndex(installedCommit);
    const latestStableIdx = this.findCommitIndex(latestStable.commitSha);
    const latestAlphaIdx = this.cachedCommits.length - 1;

    const pendingAlphaCommits =
      currentIdx >= 0
        ? this.cachedCommits.slice(currentIdx + 1).reverse()
        : installedCommit.slice(0, 7) === latestAlpha.sha.slice(0, 7)
          ? []
          : this.cachedCommits.slice(-3).reverse();

    // Determine Alpha -> Stable eligibility safely even if commit SHAs came from a tag
    const isInstalledAlphaBuild = installedVersion.includes('-alpha');
    let canSwitchAlphaToStable = true;
    if (channel === 'alpha' || isInstalledAlphaBuild) {
      if (currentIdx >= 0 && latestStableIdx >= 0) {
        canSwitchAlphaToStable = currentIdx <= latestStableIdx;
      } else {
        canSwitchAlphaToStable = compareSemver(installedVersion, latestStable.version) <= 0 && !isInstalledAlphaBuild;
      }
    }

    const alphaToStableBlockReason = canSwitchAlphaToStable
      ? null
      : `Installed Alpha build (${installedVersion} @ ${installedCommit}) is ahead of the latest Stable release (${latestStable.tag}). Switching back to Stable is locked until a newer Stable release is published so the database schema never downgrades.`;

    let updateAvailable = false;
    if (channel === 'stable') {
      updateAvailable = compareSemver(installedVersion, latestStable.version) < 0;
    } else {
      if (currentIdx >= 0) {
        updateAvailable = currentIdx < latestAlphaIdx;
      } else {
        updateAvailable = installedCommit.slice(0, 7).toLowerCase() !== latestAlpha.sha.slice(0, 7).toLowerCase();
      }
    }

    const history = db.prepare('SELECT * FROM system_updates ORDER BY executed_at DESC LIMIT 20').all();
    const dbNewerThanSoftware = installedSchemaVersion > APP_SCHEMA_VERSION;

    return {
      channel,
      deploymentMode,
      upstreamSource: this.upstreamSource,
      dockerPullInstructions:
        deploymentMode === 'docker'
          ? 'docker compose pull && docker compose up -d'
          : null,
      installedVersion,
      installedCommit,
      installedSchemaVersion,
      targetSoftwareSchemaVersion: APP_SCHEMA_VERSION,
      dbNewerThanSoftware,
      updateAvailable,
      latestStable,
      latestAlpha,
      stableReleases: [...this.cachedReleases].reverse(),
      pendingAlphaCommits,
      allRecentCommits: [...this.cachedCommits].reverse(),
      canSwitchAlphaToStable,
      alphaToStableBlockReason,
      preferences: {
        autoBackup: Boolean(settings.update_auto_backup ?? 1),
        autoRollback: Boolean(settings.update_auto_rollback ?? 1),
        notifyWebUi: Boolean(settings.update_notify_webui ?? 1),
        notifyEmail: Boolean(settings.update_notify_email ?? 1),
        createPsaTicket: Boolean(settings.update_create_psa_ticket ?? 1)
      },
      history
    };
  }

  public setChannel(targetChannel: 'stable' | 'alpha') {
    const cleanTarget: 'stable' | 'alpha' = targetChannel === 'alpha' ? 'alpha' : 'stable';
    const status = this.getStatus();
    if (status.channel === 'alpha' && cleanTarget === 'stable' && !status.canSwitchAlphaToStable) {
      return {
        success: false,
        blockedByCommitGuard: true,
        error: status.alphaToStableBlockReason
      };
    }

    db.prepare('UPDATE settings SET update_channel = ? WHERE id = 1').run(cleanTarget);
    return {
      success: true,
      channel: cleanTarget,
      status: this.getStatus()
    };
  }

  public async notifyAdminsOfAvailableUpdate() {
    await this.refreshUpstreamCatalog(false);
    const status = this.getStatus();
    const settings = (db.prepare('SELECT * FROM settings WHERE id = 1').get() || {}) as any;

    const targetLabel =
      status.channel === 'stable'
        ? `${status.latestStable.tag} (${status.latestStable.commitSha})`
        : `Alpha Commit ${status.latestAlpha.sha}`;

    let notifCreated = false;
    let ticketCreated: string | null = null;
    let emailDispatched = false;

    const notifTitle = `System Update Available: ${targetLabel}`;
    const notifBody =
      status.channel === 'stable'
        ? `Stable release ${status.latestStable.title} is available.`
        : `${status.pendingAlphaCommits.length || 1} commit(s) available on the Alpha channel (${status.latestAlpha.message}).`;

    if (settings.update_notify_webui) {
      const existing = db
        .prepare("SELECT id FROM notifications WHERE type = 'system_update' AND title = ? AND is_read = 0 LIMIT 1")
        .get(notifTitle);
      if (!existing) {
        db.prepare(`
          INSERT INTO notifications (id, type, title, message, severity, is_read)
          VALUES (?, 'system_update', ?, ?, 'info', 0)
        `).run(`notif-upd-${crypto.randomUUID()}`, notifTitle, notifBody);
        notifCreated = true;
      }
    }

    if (settings.update_create_psa_ticket) {
      const ticketTitle = `[RMM Maintenance] Vitrine RMM Update Available: ${targetLabel}`;
      const existingTicket = db
        .prepare("SELECT ticket_number FROM psa_tickets WHERE title = ? AND status != 'Resolved' LIMIT 1")
        .get(ticketTitle) as { ticket_number?: string } | undefined;
      if (!existingTicket) {
        const ticketNum = `TKT-${crypto.randomInt(10000, 99999)}`;
        db.prepare(`
          INSERT INTO psa_tickets (id, ticket_number, title, client_name, status, priority)
          VALUES (?, ?, ?, 'Internal MSP Infrastructure', 'Open', 'Medium')
        `).run(`psa-upd-${crypto.randomUUID()}`, ticketNum, ticketTitle);
        ticketCreated = ticketNum;
      } else {
        ticketCreated = existingTicket.ticket_number || null;
      }
    }

    if (settings.update_notify_email) {
      const mailRes = await sendAlertEmailUsingStoredSettings({
        subject: `[Vitrine RMM] ${notifTitle}`,
        headline: notifTitle,
        bodyContent: `${notifBody}\n\nDeployment Mode: ${status.deploymentMode === 'docker' ? 'Docker Container (pull updated image)' : 'Bare-Metal Service'}`,
        severity: 'Info'
      });
      emailDispatched = mailRes.dispatched;
    }

    return {
      success: true,
      targetLabel,
      notifCreated,
      ticketCreated,
      emailDispatched
    };
  }

  private async installAndBuildPackages(repoRoot: string): Promise<void> {
    const npmBin = process.platform === 'win32' ? 'npm.cmd' : 'npm';
    for (const pkgDir of ['frontend', 'backend']) {
      const hasLockfile = fs.existsSync(path.join(repoRoot, pkgDir, 'package-lock.json'));
      const installArgs = hasLockfile
        ? ['ci', '--no-audit', '--no-fund', '--prefix', pkgDir]
        : ['install', '--ignore-scripts', '--no-audit', '--no-fund', '--prefix', pkgDir];
      await execFileAsync(npmBin, installArgs, {
        cwd: repoRoot,
        timeout: 180000
      });
      await execFileAsync(npmBin, ['run', 'build', '--prefix', pkgDir], {
        cwd: repoRoot,
        timeout: 180000
      });
    }
  }

  public async executeRollback(options?: {
    backupId?: string;
    targetCommit?: string;
    actorUsername?: string;
  }) {
    const actor = options?.actorUsername || 'admin';
    const deploymentMode: 'docker' | 'bare_metal' = isRunningInDocker() ? 'docker' : 'bare_metal';
    if (deploymentMode === 'docker') {
      throw new Error('Containerized deployments must roll back by pulling the desired image tag (`docker compose up -d`).');
    }

    const repoCandidates = [path.resolve(__dirname, '../../..'), path.resolve(__dirname, '../../../..')];
    const repoRoot = repoCandidates.find((r) => fs.existsSync(path.join(r, '.git'))) || null;
    if (!repoRoot) {
      throw new Error('Source repository was not found; installation rollback cannot run.');
    }

    const lastCompleted = db
      .prepare("SELECT * FROM system_updates WHERE status = 'completed' ORDER BY executed_at DESC LIMIT 1")
      .get() as any;
    const rollbackRef = (options?.targetCommit || lastCompleted?.from_commit || '').trim();
    const rollbackBackupId = options?.backupId || lastCompleted?.backup_id || null;

    if (rollbackRef) {
      if (!/^[a-zA-Z0-9][a-zA-Z0-9._/-]*$/.test(rollbackRef) || rollbackRef.includes('..')) {
        throw new Error(`Invalid rollback reference '${rollbackRef}'.`);
      }
      const { stdout: resolvedRaw } = await execFileAsync(
        'git',
        ['rev-parse', '--verify', '--', `${rollbackRef}^{commit}`],
        {
          cwd: repoRoot,
          encoding: 'utf8',
          timeout: 10000
        }
      );
      await execFileAsync('git', ['reset', '--hard', resolvedRaw.trim()], {
        cwd: repoRoot,
        timeout: 30000
      });
      await this.installAndBuildPackages(repoRoot);
    }

    let dbRestored = false;
    if (rollbackBackupId) {
      const res = backupService.restoreFromBackup(rollbackBackupId, 'auto_migrate', undefined, actor);
      dbRestored = Boolean(res.success);
    }

    db.prepare(`
      INSERT INTO audit_logs (id, username, device_id, action, details)
      VALUES (?, ?, NULL, 'System Rollback Executed', ?)
    `).run(
      `aud-rb-${crypto.randomUUID()}`,
      actor,
      `Rolled back installation to '${rollbackRef || 'unchanged'}' (Backup restored: ${dbRestored ? rollbackBackupId : 'none'}).`
    );

    return {
      success: true,
      rolledBackToCommit: rollbackRef || null,
      backupRestored: dbRestored,
      backupId: rollbackBackupId,
      status: this.getStatus()
    };
  }

  public async executeUpdate(options?: { actorUsername?: string }) {
    await this.refreshUpstreamCatalog(true);
    const status = this.getStatus();
    const settings = (db.prepare('SELECT * FROM settings WHERE id = 1').get() || {}) as any;
    const actor = options?.actorUsername || 'admin';

    const fromVersion = status.installedVersion;
    const fromCommit = status.installedCommit;
    const targetVersion =
      status.channel === 'stable'
        ? status.latestStable.version
        : `${status.latestStable.version}-alpha.${status.latestAlpha.sha}`;
    let recordedCommit =
      status.channel === 'stable' ? status.latestStable.commitSha : status.latestAlpha.sha;
    const targetNotes =
      status.channel === 'stable'
        ? status.latestStable.releaseNotes
        : status.pendingAlphaCommits.map((c) => `[${c.sha}] ${c.message}`).join('\n') || status.latestAlpha.message;

    // 1. Pre-Update Automatic Snapshot
    let preUpdateBackupId: string | null = null;
    if (settings.update_auto_backup) {
      const bak = await backupService.createBackupAsync({
        triggerType: 'pre-update',
        notes: `Automatic pre-update snapshot before upgrading ${fromVersion} (${fromCommit}) -> ${targetVersion} (${recordedCommit})`
      });
      preUpdateBackupId = bak.id;
    }

    // 2. Containerized Docker Guard: Never mutate immutable container filesystem in-place!
    if (status.deploymentMode === 'docker') {
      runDatabaseMigrations();
      return {
        success: false,
        dockerManaged: true,
        rolledBack: false,
        preUpdateBackupId,
        instructions:
          'This Vitrine RMM instance is running inside a container. A pre-upgrade backup snapshot has been saved to your persistent backups directory. To complete the upgrade, run `docker compose pull && docker compose up -d` on your host.',
        error:
          'Containerized deployment detected: pull the updated container image on the host (`docker compose pull && docker compose up -d`). Pre-upgrade backup created.',
        status: this.getStatus()
      };
    }

    // 3. Bare-Metal Execution with Real Git Fetch + Build + Automatic Rollback on Any Error
    const repoCandidates = [path.resolve(__dirname, '../../..'), path.resolve(__dirname, '../../../..')];
    const repoRoot = repoCandidates.find((r) => fs.existsSync(path.join(r, '.git'))) || null;
    let preHeadSha: string | null = null;
    let gitUpdated = false;

    try {
      const gitSelfPullDisabled = process.env.VITRINE_DISABLE_GIT_SELF_PULL === 'true';
      const explicitGitSelfPull = process.env.VITRINE_ENABLE_GIT_SELF_PULL === 'true';

      if (!repoRoot) {
        throw new Error(
          'Source repository was not found on disk. Self-update requires a standard installation with git metadata.'
        );
      }
      if (gitSelfPullDisabled) {
        throw new Error('Self-update is disabled by environment configuration.');
      }

      const { stdout: dirtyRaw } = await execFileAsync('git', ['status', '--porcelain'], {
        cwd: repoRoot,
        encoding: 'utf8',
        timeout: 15000
      });

      if (dirtyRaw.trim()) {
        throw new Error(
          'Local installation has uncommitted modifications. Commit or stash local changes before running self-update.'
        );
      }

      const { stdout: preHeadRaw } = await execFileAsync('git', ['rev-parse', 'HEAD'], {
        cwd: repoRoot,
        encoding: 'utf8',
        timeout: 10000
      });
      preHeadSha = preHeadRaw.trim();

      const rawTag = String(status.latestStable.tag || `v${status.latestStable.version}`).trim();
      const rawRef = status.channel === 'stable' ? `refs/tags/${rawTag}` : 'origin/main';
      if (!/^[a-zA-Z0-9][a-zA-Z0-9._/-]*$/.test(rawRef) || rawRef.includes('..')) {
        throw new Error(`Invalid target release reference '${rawRef}'.`);
      }

      await execFileAsync('git', ['fetch', '--tags', '--force', 'origin'], {
        cwd: repoRoot,
        timeout: 60000
      });

      if (status.channel === 'stable') {
        const { stdout: tagCommitRaw } = await execFileAsync('git', ['rev-parse', '--verify', '--', `${rawRef}^{commit}`], {
          cwd: repoRoot,
          encoding: 'utf8',
          timeout: 10000
        });
        await execFileAsync('git', ['checkout', tagCommitRaw.trim()], {
          cwd: repoRoot,
          timeout: 30000
        });
      } else {
        await execFileAsync('git', ['merge', '--ff-only', rawRef], {
          cwd: repoRoot,
          timeout: 30000
        });
      }

      const { stdout: postHeadRaw } = await execFileAsync('git', ['rev-parse', 'HEAD'], {
        cwd: repoRoot,
        encoding: 'utf8',
        timeout: 10000
      });
      const postHeadSha = postHeadRaw.trim();

      if (postHeadSha) {
        recordedCommit = postHeadSha.slice(0, 7);
      }

      if (postHeadSha !== preHeadSha || explicitGitSelfPull) {
        gitUpdated = postHeadSha !== preHeadSha;
        await this.installAndBuildPackages(repoRoot);
      }

      // Re-verify code signing pipeline and re-sign MS2 binaries only when signing is enabled
      const signingPipe = await installerGenerator.runSigningPipeline({
        os: 'windows',
        mode: 'permanent'
      });
      let ms2AgentsResigned = false;
      if (settings.code_signing_enabled && (settings.code_signing_sign_ms2_binary ?? 1) && settings.code_signing_url) {
        try {
          const binRes = await installerGenerator.getOrBuildSignedMeshBinary(
            'x64',
            Boolean(settings.meshcentral_allow_self_signed)
          );
          ms2AgentsResigned = Boolean(binRes?.signed);
        } catch {
          ms2AgentsResigned = Boolean(
            signingPipe.stages?.some((s) => s.stepNumber === 1 && s.status === 'signed')
          );
        }
      }

      // Apply forward database migrations and record updated target
      runDatabaseMigrations();
      db.prepare(`
        UPDATE settings SET
          installed_version = ?,
          installed_commit = ?,
          db_schema_version = ?
        WHERE id = 1
      `).run(targetVersion, recordedCommit, APP_SCHEMA_VERSION);

      const updateId = `upd-${Date.now()}-${crypto.randomBytes(2).toString('hex')}`;
      db.prepare(`
        INSERT INTO system_updates (
          id, channel, from_version, to_version, from_commit, to_commit, status, backup_id, release_notes
        ) VALUES (?, ?, ?, ?, ?, ?, 'completed', ?, ?)
      `).run(
        updateId,
        status.channel,
        fromVersion,
        targetVersion,
        fromCommit,
        recordedCommit,
        preUpdateBackupId,
        targetNotes
      );

      db.prepare(`
        INSERT INTO audit_logs (id, username, device_id, action, details)
        VALUES (?, ?, NULL, 'System Self-Update Completed', ?)
      `).run(
        `aud-upd-${crypto.randomUUID()}`,
        actor,
        `Updated on ${status.channel.toUpperCase()} channel: ${fromVersion} (${fromCommit}) -> ${targetVersion} (${recordedCommit}). Pre-update backup: ${preUpdateBackupId || 'none'}.`
      );

      // If running under systemd and git compiled new server artifacts, schedule clean service restart after HTTP reply flushes
      const restartScheduled = Boolean(gitUpdated && (process.env.INVOCATION_ID || explicitGitSelfPull));
      if (restartScheduled) {
        setTimeout(() => {
          process.exit(0);
        }, 1500).unref();
      }

      return {
        success: true,
        rolledBack: false,
        gitUpdated,
        restartScheduled,
        fromVersion,
        toVersion: targetVersion,
        fromCommit,
        toCommit: recordedCommit,
        preUpdateBackupId,
        ms2AgentsResigned,
        status: this.getStatus()
      };
    } catch (err: any) {
      const errorTrace = err?.stderr?.toString?.()?.slice(0, 400) || err?.message || 'Unexpected error during bare-metal update pipeline';
      let rolledBack = false;

      if (settings.update_auto_rollback) {
        // 1. Revert git working tree, restore previous node_modules, & recompile previous working build if git HEAD was captured
        if (repoRoot && preHeadSha) {
          try {
            await execFileAsync('git', ['reset', '--hard', preHeadSha], {
              cwd: repoRoot,
              timeout: 30000
            });
            await this.installAndBuildPackages(repoRoot);
            rolledBack = true;
          } catch {
            // Continue to DB snapshot restore
          }
        }

        // 2. Restore pre-update atomic SQLite + Vault snapshot
        if (preUpdateBackupId) {
          try {
            const rbRes = backupService.restoreFromBackup(preUpdateBackupId, 'auto_migrate', undefined, actor);
            rolledBack = Boolean(rbRes.success);
          } catch {
            rolledBack = false;
          }
        }
      }

      const updateId = `upd-fail-${Date.now()}`;
      db.prepare(`
        INSERT INTO system_updates (
          id, channel, from_version, to_version, from_commit, to_commit, status, backup_id, error_log, release_notes
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `).run(
        updateId,
        status.channel,
        fromVersion,
        targetVersion,
        fromCommit,
        recordedCommit,
        rolledBack ? 'rolled_back' : 'failed',
        preUpdateBackupId,
        errorTrace,
        targetNotes
      );

      db.prepare(`
        INSERT INTO notifications (id, type, title, message, severity, is_read)
        VALUES (?, 'update_rollback', ?, ?, 'critical', 0)
      `).run(
        `notif-rb-${crypto.randomUUID()}`,
        rolledBack ? 'Update Failed — Automatic Rollback Succeeded' : 'Update Failed',
        `${errorTrace}${rolledBack ? ` System database automatically restored to pre-update snapshot ${preUpdateBackupId}.` : ''}`
      );

      return {
        success: false,
        rolledBack,
        preUpdateBackupId,
        errorLog: errorTrace,
        status: this.getStatus()
      };
    }
  }
}

export const systemUpdaterService = new SystemUpdaterService();
