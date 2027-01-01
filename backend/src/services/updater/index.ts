import crypto from 'crypto';
import { nextLocalTicketNumber } from '../../utils/ticketNumbers.js';
import fs from 'fs';
import os from 'os';
import path from 'path';
import util from 'util';
import { execFile, execFileSync } from 'child_process';
import { fileURLToPath } from 'url';
import {
  db,
  APP_VERSION,
  APP_SCHEMA_VERSION,
  APP_INSTALLED_COMMIT,
  DATA_DIR_PATH,
  runDatabaseMigrations,
  isRunningInDocker
} from '../../db/index.js';
import { backupService } from '../backup/index.js';
import { installerGenerator } from '../agent/installerGenerator.js';
import { codeSigningService } from '../signing/index.js';
import { sendAlertEmailUsingStoredSettings } from '../smtp/index.js';
import { decryptVaultSecret, safeOutboundFetch } from '../vault/index.js';
import {
  clearOtaPlatformCache,
  compareSemver,
  pushAgentUpdatesForScope,
  resolveOtaPlatformMeta
} from './agentRollout.js';
import {
  formatLookAheadAlphaVersion,
  getActiveWindowsSigningStampKey,
  getAgentSlotUpdatePreflight
} from './agentSlots.js';
import { fetchGitHubJson, type GitHubCatalogError } from './githubClient.js';
import { invalidateOtaShaCache } from '../agent/checkinProcessor.js';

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
  dockerTag?: string;
  publishedAt: string;
  schemaVersion: number;
  title: string;
  releaseNotes: string;
}

export interface SystemUpdateProgress {
  active: boolean;
  operation: 'update' | 'rollback' | null;
  phase: string;
  label: string;
  percent: number;
  startedAt: string | null;
  updatedAt: string | null;
  targetVersion: string | null;
  actor: string | null;
  restarting: boolean;
  logs: string[];
  error: string | null;
}

const RAW_GITHUB_REPO = String(process.env.VITRINE_GITHUB_REPO || 'TylerHats/Vitrine-RMM').trim();
const GITHUB_REPO =
  /^[a-zA-Z0-9_.-]+\/[a-zA-Z0-9_.-]+$/.test(RAW_GITHUB_REPO) && !RAW_GITHUB_REPO.includes('..')
    ? RAW_GITHUB_REPO
    : 'TylerHats/Vitrine-RMM';

export { isRunningInDocker };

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
      message: `Vitrine RMM v${APP_VERSION} — Native Remote Control & Theme Parity, Fast VFT1 Transfers, Dual-Channel Updater & Platform Hardening`,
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
    dockerTag: `tylerhats/vitrine-rmm:${APP_VERSION}`,
    publishedAt: new Date().toISOString(),
    schemaVersion: APP_SCHEMA_VERSION,
    title: `Vitrine RMM v${APP_VERSION} — Per-OS Agent Binary Slots, Single-Binary QuickSupport, Signed OTA & Security Hardening`,
    releaseNotes: `### Highlights in v${APP_VERSION} (Stable Release)
- **Split Control Plane & Per-OS Agent Binary Slots**: Persistent \`$DATA_DIR/agent-slots/\` slots for Windows, Linux, and macOS (Docker UI agent updates, independent Stable / \`alpha-agents\` channels, manual \`.tar.gz\` upload, \`.prev\` rollback, resilient macOS CI status, and pre-update Compatibility Warning Modal for legacy endpoints).
- **Single-Binary QuickSupport & Ed25519 Signed OTA**: Single-binary QuickSupport launchers across Windows/Linux/macOS with optional tech-code gating and zero local LAPS creation, plus Ed25519 OTA artifact verification across all three OS families.
- **Security, SSO & CVE Hardening (Schema v23)**: Strict RBAC path normalization, 16-byte AES-GCM tag enforcement, one-time first-run setup code (\`vitrine-setup-code\`), replay-resistant webhooks, OSV.dev Linux CVE tracking, 21 ReDoS fixes, and OIDC SSO role/JIT/password-reset protections.`
  }
];

export class SystemUpdaterService {
  private cachedCommits: CommitInfo[] = buildBaselineCommits();
  private cachedReleases: ReleaseInfo[] = [...BASELINE_STABLE_RELEASES];
  private lastUpstreamFetchMs = 0;
  private lastUpstreamAttemptMs = 0;
  private upstreamRefreshInFlight: Promise<void> | null = null;
  private upstreamSource: 'github_live' | 'local_git' = 'local_git';
  private upstreamError: GitHubCatalogError | null = null;
  private operationInProgress = false;
  private memoizedStatus: { fingerprint: string; expiresAt: number; value: any } | null = null;
  private currentProgress: SystemUpdateProgress = {
    active: false,
    operation: null,
    phase: 'idle',
    label: '',
    percent: 0,
    startedAt: null,
    updatedAt: null,
    targetVersion: null,
    actor: null,
    restarting: false,
    logs: [],
    error: null
  };

  public isOperationInProgress(): boolean {
    return this.operationInProgress || this.currentProgress.restarting;
  }

  public getOperationProgress(includeAdminDetails = false): SystemUpdateProgress {
    const snap = { ...this.currentProgress };
    if (!includeAdminDetails) {
      return {
        ...snap,
        actor: null,
        logs: [],
        error: snap.error ? 'An error occurred during the maintenance operation.' : null
      };
    }
    return {
      ...snap,
      logs: [...snap.logs]
    };
  }

  private setProgress(patch: Partial<SystemUpdateProgress>, logLine?: string): void {
    const nowIso = new Date().toISOString();
    const nextLogs = logLine
      ? [...this.currentProgress.logs, `[${nowIso.slice(11, 19)}] ${logLine}`].slice(-40)
      : this.currentProgress.logs;
    this.currentProgress = {
      ...this.currentProgress,
      ...patch,
      updatedAt: nowIso,
      logs: nextLogs
    };
  }

  public invalidateStatusCache(): void {
    this.memoizedStatus = null;
  }

  public async refreshUpstreamCatalog(force = false): Promise<void> {
    const now = Date.now();
    if (!force) {
      if (now - this.lastUpstreamFetchMs < 15 * 60_000) return;
      if (now - this.lastUpstreamAttemptMs < 120_000) return;
    }
    if (this.upstreamRefreshInFlight) {
      await this.upstreamRefreshInFlight;
      if (!force) return;
    }
    this.lastUpstreamAttemptMs = now;
    this.upstreamRefreshInFlight = (async () => {
      try {
        const [relRes, comRes, tagRes] = await Promise.all([
          fetchGitHubJson<any[]>(`https://api.github.com/repos/${GITHUB_REPO}/releases?per_page=30`, {
            maxBytes: 1024 * 1024,
            timeoutMs: 10_000
          }),
          fetchGitHubJson<any[]>(`https://api.github.com/repos/${GITHUB_REPO}/commits?sha=main&per_page=30`, {
            maxBytes: 512 * 1024,
            timeoutMs: 10_000
          }),
          fetchGitHubJson<any[]>(`https://api.github.com/repos/${GITHUB_REPO}/tags?per_page=30`, {
            maxBytes: 512 * 1024,
            timeoutMs: 10_000
          })
        ]);

        let fetchedOk = false;
        let githubApiOk = false;
        const firstError: GitHubCatalogError | null =
          (!relRes.ok && relRes.error) || (!comRes.ok && comRes.error) || (!tagRes.ok && tagRes.error) || null;
        const tagCommitMap = new Map<string, string>();
        if (tagRes.ok && !tagRes.notModified && Array.isArray(tagRes.data)) {
          for (const t of tagRes.data) {
            const tName = String(t?.name || '').trim();
            const tSha = String(t?.commit?.sha || '').trim().slice(0, 7).toLowerCase();
            if (tName && /^[0-9a-f]{7}$/i.test(tSha)) {
              tagCommitMap.set(tName, tSha);
              tagCommitMap.set(tName.toLowerCase(), tSha);
            }
          }
        }

        if (comRes.ok) {
          githubApiOk = true;
          fetchedOk = true;
          this.upstreamSource = 'github_live';
          if (!comRes.notModified && Array.isArray(comRes.data) && comRes.data.length > 0) {
            // GitHub returns newest -> oldest; store chronological oldest -> newest
            this.cachedCommits = comRes.data
              .slice()
              .reverse()
              .map((c: any) => ({
                sha: String(c.sha || '').slice(0, 7),
                date: String(c.commit?.committer?.date || c.commit?.author?.date || new Date().toISOString()),
                author: String(c.commit?.author?.name || c.author?.login || 'Maintainer'),
                message: String(c.commit?.message || '').split('\n')[0],
                schemaVersion: APP_SCHEMA_VERSION
              }));
          }
        }

        // On bare-metal forced checks (or when GitHub REST API failed/CDN-lagged), verify origin/main directly via git ls-remote
        if (!isRunningInDocker() && (force || !fetchedOk)) {
          const repoRoot = this.findBareMetalRepoRoot();
          if (repoRoot) {
            try {
              const { stdout } = await execFileAsync('git', ['ls-remote', 'origin', 'refs/heads/main'], {
                cwd: repoRoot,
                encoding: 'utf8',
                timeout: 6000
              });
              const shaMatch = String(stdout || '').trim().match(/^([0-9a-f]{40})\s+/i);
              if (shaMatch) {
                const fullSha = shaMatch[1];
                const short = fullSha.slice(0, 7).toLowerCase();
                const lastCached = this.cachedCommits[this.cachedCommits.length - 1]?.sha.slice(0, 7).toLowerCase();
                if (short !== lastCached) {
                  let hydrated = false;
                  try {
                    const cRes = await fetchGitHubJson<any>(
                      `https://api.github.com/repos/${GITHUB_REPO}/commits/${fullSha}`,
                      { maxBytes: 128 * 1024, timeoutMs: 8000 }
                    );
                    if (cRes.ok && cRes.data) {
                      const c = cRes.data;
                      this.cachedCommits.push({
                        sha: short,
                        date: String(c?.commit?.committer?.date || c?.commit?.author?.date || new Date().toISOString()),
                        author: String(c?.commit?.author?.name || c?.author?.login || 'origin/main'),
                        message: String(c?.commit?.message || '').split('\n')[0] || 'Newer commit available on origin/main',
                        schemaVersion: APP_SCHEMA_VERSION
                      });
                      hydrated = true;
                    }
                  } catch {}
                  if (!hydrated) {
                    try {
                      await execFileAsync('git', ['fetch', '--quiet', 'origin', 'main'], {
                        cwd: repoRoot,
                        encoding: 'utf8',
                        timeout: 10000
                      });
                      const { stdout: logOut } = await execFileAsync(
                        'git',
                        ['log', '-n', '30', '--format=%H|%cI|%an|%s', 'origin/main'],
                        { cwd: repoRoot, encoding: 'utf8', timeout: 6000 }
                      );
                      const rows = String(logOut || '')
                        .trim()
                        .split('\n')
                        .filter(Boolean)
                        .map((line) => {
                          const [h = '', d = '', a = '', ...mParts] = line.split('|');
                          return {
                            sha: h.slice(0, 7),
                            date: d || new Date().toISOString(),
                            author: a || 'origin/main',
                            message: mParts.join('|') || 'Newer commit available on origin/main',
                            schemaVersion: APP_SCHEMA_VERSION
                          };
                        })
                        .reverse();
                      if (rows.length > 0) {
                        this.cachedCommits = rows;
                        hydrated = true;
                      }
                    } catch {}
                  }
                  if (!hydrated) {
                    this.cachedCommits.push({
                      sha: short,
                      date: new Date().toISOString(),
                      author: 'origin/main',
                      message: 'Newer commit available on origin/main (detected via git ls-remote)',
                      schemaVersion: APP_SCHEMA_VERSION
                    });
                  }
                }
                fetchedOk = true;
              }
            } catch {
              // Ignore offline / git errors
            }
          }
        }

        if (relRes.ok) {
          githubApiOk = true;
          fetchedOk = true;
          this.upstreamSource = 'github_live';
          if (!relRes.notModified && Array.isArray(relRes.data)) {
            const stableOnly = relRes.data.filter((r) => !r.draft && !r.prerelease);
            if (stableOnly.length > 0) {
              this.cachedReleases = stableOnly
                .map((r: any) => {
                  const tag = String(r.tag_name || 'v3.8.1').trim();
                  const ver = tag.replace(/^v/i, '');
                  const rawTargetCommitish = String(r.target_commitish || '').trim();
                  const isHexCommitSha = /^[0-9a-f]{7,40}$/i.test(rawTargetCommitish);
                  const matchedFromCommits = this.cachedCommits.find(
                    (c) =>
                      c.message.includes(tag) ||
                      c.message.includes(`v${ver}`) ||
                      (isHexCommitSha && c.sha.toLowerCase() === rawTargetCommitish.slice(0, 7).toLowerCase())
                  );
                  const resolvedCommitSha =
                    tagCommitMap.get(tag) ||
                    tagCommitMap.get(tag.toLowerCase()) ||
                    (isHexCommitSha ? rawTargetCommitish.slice(0, 7) : matchedFromCommits?.sha || tag);
                  return {
                    version: ver,
                    tag,
                    commitSha: resolvedCommitSha,
                    dockerTag: `tylerhats/vitrine-rmm:${ver}`,
                    publishedAt: String(r.published_at || new Date().toISOString()),
                    schemaVersion: APP_SCHEMA_VERSION,
                    title: String(r.name || `Vitrine RMM ${tag}`),
                    releaseNotes: String(r.body || '')
                  };
                })
                .sort((a, b) => {
                  const cmp = compareSemver(a.version, b.version);
                  if (cmp !== 0) return cmp;
                  return Date.parse(a.publishedAt) - Date.parse(b.publishedAt);
                });
            }
          }
        }

        if (relRes.ok && comRes.ok) {
          this.upstreamError = null;
        } else if (firstError) {
          this.upstreamError = firstError;
          this.memoizedStatus = null;
        } else if (githubApiOk) {
          this.upstreamError = null;
        }

        if (fetchedOk) {
          this.lastUpstreamFetchMs = Date.now();
          this.memoizedStatus = null;
        }
      } catch {
        // Offline or rate-limited: retain baseline catalog
      } finally {
        this.upstreamRefreshInFlight = null;
      }
    })();
    return this.upstreamRefreshInFlight;
  }

  private findCommitIndex(sha: string): number {
    if (!sha) return -1;
    const short = sha.slice(0, 7).toLowerCase();
    return this.cachedCommits.findIndex((c) => c.sha.slice(0, 7).toLowerCase() === short);
  }

  public async getStatusAsync(forceRefresh = false) {
    if (forceRefresh) this.invalidateStatusCache();
    await this.refreshUpstreamCatalog(forceRefresh);
    if (forceRefresh) this.invalidateStatusCache();
    return this.getStatus();
  }

  public getStatus() {
    const settings = (db.prepare('SELECT * FROM settings WHERE id = 1').get() || {}) as any;
    let fpExtra = '';
    try {
      const updStats = db
        .prepare("SELECT COUNT(*) as c, COALESCE(MAX(executed_at), '') as m FROM system_updates")
        .get() as { c?: number; m?: string } | undefined;
      const devStats = db
        .prepare(
          "SELECT COUNT(*) as c, COALESCE(MAX(last_seen), '') as m, COALESCE(MAX(companion_version), '') as v FROM devices WHERE COALESCE(lifecycle_state, 'active') = 'active'"
        )
        .get() as { c?: number; m?: string; v?: string } | undefined;
      fpExtra = `${updStats?.c || 0}:${updStats?.m || ''}:${devStats?.c || 0}:${devStats?.m || ''}:${devStats?.v || ''}`;
    } catch {}
    const statusFingerprint = [
      settings.update_channel || 'stable',
      settings.installed_version || APP_VERSION,
      settings.installed_commit || APP_INSTALLED_COMMIT,
      settings.db_schema_version || APP_SCHEMA_VERSION,
      settings.update_auto_backup ?? 1,
      settings.update_auto_rollback ?? 1,
      settings.update_auto_push_agents ?? 1,
      settings.update_notify_webui ?? 1,
      settings.update_notify_email ?? 1,
      settings.update_create_psa_ticket ?? 1,
      this.lastUpstreamFetchMs,
      this.upstreamSource,
      this.upstreamError?.kind || '',
      this.upstreamError?.resetAt || '',
      this.cachedCommits.length,
      this.cachedCommits[this.cachedCommits.length - 1]?.sha || '',
      this.cachedReleases.length,
      this.cachedReleases[this.cachedReleases.length - 1]?.tag || '',
      this.cachedReleases[this.cachedReleases.length - 1]?.commitSha || '',
      fpExtra
    ].join('|');
    if (
      this.memoizedStatus &&
      this.memoizedStatus.fingerprint === statusFingerprint &&
      Date.now() < this.memoizedStatus.expiresAt
    ) {
      return this.memoizedStatus.value as ReturnType<SystemUpdaterService['computeStatus']>;
    }
    const result = this.computeStatus(settings);
    this.memoizedStatus = { fingerprint: statusFingerprint, expiresAt: Date.now() + 15_000, value: result };
    return result;
  }

  private computeStatus(settings: any) {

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

    const latestStableCommitShort = String(latestStable.commitSha || '').slice(0, 7).toLowerCase();
    const latestAlphaShaShort = String(latestAlpha.sha || '').slice(0, 7).toLowerCase();
    const matchesLatestStableVersion = installedVersion === latestStable.version;
    const isTagForLatestStable =
      matchesLatestStableVersion &&
      (installedCommit.toLowerCase() === String(latestStable.tag || '').toLowerCase() ||
        installedCommit.toLowerCase() === `v${installedVersion}`.toLowerCase());
    const normalizedInstalledCommit =
      isTagForLatestStable && /^[0-9a-f]{7,}$/i.test(latestStableCommitShort)
        ? latestStableCommitShort
        : /^[0-9a-f]{7,}$/i.test(installedCommit)
          ? installedCommit.slice(0, 7).toLowerCase()
          : installedCommit.toLowerCase();

    const stableMatchesAlpha = Boolean(
      latestStableCommitShort &&
        latestAlphaShaShort &&
        latestStableCommitShort === latestAlphaShaShort &&
        !/^v\d+\./i.test(latestStableCommitShort)
    );

    const currentIdx = this.findCommitIndex(normalizedInstalledCommit);
    const latestStableIdx = this.findCommitIndex(latestStableCommitShort);
    const latestAlphaIdx = this.cachedCommits.length - 1;
    const repoRoot = !isRunningInDocker() ? this.findBareMetalRepoRoot() : null;

    const alphaAlreadyMatchesLatest = Boolean(
      latestAlphaShaShort && normalizedInstalledCommit && normalizedInstalledCommit === latestAlphaShaShort
    );
    const alphaAlreadyApplied =
      alphaAlreadyMatchesLatest ||
      Boolean(
        currentIdx === -1 &&
          repoRoot &&
          latestAlphaShaShort &&
          normalizedInstalledCommit &&
          this.isGitAncestor(repoRoot, latestAlphaShaShort, normalizedInstalledCommit) === true
      );

    let pendingAlphaCommits: CommitInfo[];
    if (alphaAlreadyApplied) {
      pendingAlphaCommits = [];
    } else if (currentIdx >= 0) {
      pendingAlphaCommits = this.cachedCommits.slice(currentIdx + 1).reverse();
    } else if (repoRoot && /^[0-9a-f]{4,40}$/i.test(normalizedInstalledCommit)) {
      let anyKnownInGit = false;
      const unapplied = this.cachedCommits.filter((c) => {
        const cShort = c.sha.slice(0, 7).toLowerCase();
        if (cShort === normalizedInstalledCommit) {
          anyKnownInGit = true;
          return false;
        }
        const anc = this.isGitAncestor(repoRoot, c.sha, normalizedInstalledCommit);
        if (anc !== null) anyKnownInGit = true;
        return anc !== true;
      });
      pendingAlphaCommits = anyKnownInGit ? unapplied.reverse() : this.cachedCommits.slice(-3).reverse();
    } else {
      pendingAlphaCommits = this.cachedCommits.slice(-3).reverse();
    }

    // Determine Alpha -> Stable eligibility safely even if commit SHAs came from a tag or fell off the recent commit list
    const isInstalledAlphaBuild = installedVersion.includes('-alpha');
    let canSwitchAlphaToStable = true;
    if (channel === 'alpha' || isInstalledAlphaBuild) {
      if (stableMatchesAlpha && alphaAlreadyApplied) {
        canSwitchAlphaToStable = true;
      } else if (compareSemver(installedVersion, latestStable.version) < 0) {
        canSwitchAlphaToStable = true;
      } else if (currentIdx >= 0 && latestStableIdx >= 0) {
        canSwitchAlphaToStable = currentIdx <= latestStableIdx;
      } else if (
        repoRoot &&
        /^[0-9a-f]{7,}$/i.test(latestStableCommitShort) &&
        /^[0-9a-f]{7,}$/i.test(normalizedInstalledCommit)
      ) {
        const installedAtOrBehindStable = this.isGitAncestor(
          repoRoot,
          normalizedInstalledCommit,
          latestStableCommitShort
        );
        const stableBehindInstalled = this.isGitAncestor(
          repoRoot,
          latestStableCommitShort,
          normalizedInstalledCommit
        );
        if (installedAtOrBehindStable === true) {
          canSwitchAlphaToStable = true;
        } else if (stableBehindInstalled === true) {
          canSwitchAlphaToStable = false;
        } else {
          canSwitchAlphaToStable = compareSemver(installedVersion, latestStable.version) <= 0 && !isInstalledAlphaBuild;
        }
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
      if (alphaAlreadyApplied) {
        updateAvailable = false;
      } else if (currentIdx >= 0) {
        updateAvailable = currentIdx < latestAlphaIdx;
      } else {
        updateAvailable = normalizedInstalledCommit !== latestAlphaShaShort;
      }
    }

    const history = db.prepare('SELECT * FROM system_updates ORDER BY executed_at DESC LIMIT 20').all();
    const lastCompletedUpdate = db
      .prepare(
        "SELECT id, from_version, to_version, from_commit, to_commit, backup_id, executed_at FROM system_updates WHERE status = 'completed' ORDER BY executed_at DESC LIMIT 1"
      )
      .get() as any;
    const canRollback = Boolean(
      deploymentMode === 'bare_metal' &&
        lastCompletedUpdate &&
        (lastCompletedUpdate.from_commit || lastCompletedUpdate.backup_id)
    );
    const dbNewerThanSoftware = installedSchemaVersion > APP_SCHEMA_VERSION;
    const dockerImageRef: string | null =
      channel === 'alpha'
        ? null
        : latestStable.dockerTag || `tylerhats/vitrine-rmm:${latestStable.version}`;

    return {
      channel,
      deploymentMode,
      upstreamSource: this.upstreamSource,
      upstreamError: this.upstreamError,
      dockerPullInstructions:
        deploymentMode === 'docker'
          ? channel === 'alpha'
            ? 'docker compose build && docker compose up -d'
            : 'docker compose pull && docker compose up -d'
          : null,
      dockerImageRef,
      stableMatchesAlpha,
      canRollback,
      lastCompletedUpdate: lastCompletedUpdate || null,
      serverCompatibility: {
        serverVersion: APP_VERSION,
        protocolVersion: 3,
        supportedProtocolVersions: [1, 2, 3],
        minSupportedAgentVersion: '2.4.0'
      },
      serverPreflight: getAgentSlotUpdatePreflight('server', {
        targetVersion: channel === 'stable' ? latestStable.version : APP_VERSION
      }),
      installedVersion,
      installedCommit,
      installedSchemaVersion,
      targetSoftwareSchemaVersion: APP_SCHEMA_VERSION,
      dbNewerThanSoftware,
      updateAvailable,
      latestStable: {
        ...latestStable,
        dockerTag: latestStable.dockerTag || `tylerhats/vitrine-rmm:${latestStable.version}`
      },
      latestAlpha,
      stableReleases: [...this.cachedReleases].reverse(),
      pendingAlphaCommits,
      allRecentCommits: [...this.cachedCommits].reverse(),
      canSwitchAlphaToStable,
      alphaToStableBlockReason,
      preferences: {
        autoBackup: Boolean(settings.update_auto_backup ?? 1),
        autoRollback: Boolean(settings.update_auto_rollback ?? 1),
        autoPushAgents: Boolean(settings.update_auto_push_agents ?? 1),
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
    this.invalidateStatusCache();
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
      const brandLabel = String((settings as any).brand_name || 'Vitrine RMM').trim() || 'Vitrine RMM';
      const ticketTitle = `[RMM Maintenance] ${brandLabel} Update Available: ${targetLabel}`;
      const existingTicket = db
        .prepare("SELECT ticket_number FROM psa_tickets WHERE title = ? AND status != 'Resolved' LIMIT 1")
        .get(ticketTitle) as { ticket_number?: string } | undefined;
      if (!existingTicket) {
        const ticketNum = nextLocalTicketNumber('TKT');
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
      const brandLabel = String((settings as any).brand_name || 'Vitrine RMM').trim() || 'Vitrine RMM';
      const mailRes = await sendAlertEmailUsingStoredSettings({
        subject: `[${brandLabel}] ${notifTitle}`,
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

  private getWatchdogFilePath(): string {
    return path.join(DATA_DIR_PATH, 'pending-update-watchdog.json');
  }

  private getWatchdogFileCandidates(): string[] {
    return [this.getWatchdogFilePath(), path.join(DATA_DIR_PATH, '.boot-watchdog.json')];
  }

  private findActiveWatchdogFile(): string | null {
    for (const p of this.getWatchdogFileCandidates()) {
      try {
        if (fs.existsSync(p) && !fs.lstatSync(p).isSymbolicLink()) return p;
      } catch {}
    }
    return null;
  }

  private removeWatchdogFiles(): void {
    for (const p of this.getWatchdogFileCandidates()) {
      try {
        if (fs.existsSync(p)) fs.unlinkSync(p);
      } catch {}
    }
  }

  private resolveAutoRollbackFlag(parsed: any): boolean {
    if (typeof parsed?.autoRollback === 'boolean') {
      return parsed.autoRollback;
    }
    try {
      const settings = (db.prepare('SELECT update_auto_rollback FROM settings WHERE id = 1').get() || {}) as {
        update_auto_rollback?: number;
      };
      return settings.update_auto_rollback !== 0;
    } catch {
      return true;
    }
  }

  public async checkPendingBootWatchdogBeforeDb(): Promise<{
    active: boolean;
    shouldRollback: boolean;
    rolledBack: boolean;
    restartScheduled?: boolean;
    data?: {
      updateId?: string;
      fromCommit?: string;
      toCommit?: string;
      fromVersion?: string;
      toVersion?: string;
      backupId?: string | null;
      backupFilePath?: string | null;
      backupSha256?: string | null;
      backupPassphraseEnc?: string | null;
      bootAttempts?: number;
    };
  }> {
    const wfPath = this.findActiveWatchdogFile();
    if (!wfPath) return { active: false, shouldRollback: false, rolledBack: false };
    let parsed: any;
    try {
      parsed = JSON.parse(fs.readFileSync(wfPath, 'utf8'));
    } catch {
      return { active: false, shouldRollback: false, rolledBack: false };
    }

    const attempts = Number(parsed?.bootAttempts || 0) + 1;
    parsed.bootAttempts = attempts;
    parsed.preDbCheckedPid = process.pid;
    try {
      const tmpPath = `${wfPath}.tmp.${crypto.randomUUID()}`;
      fs.writeFileSync(tmpPath, JSON.stringify(parsed, null, 2), { mode: 0o600 });
      fs.renameSync(tmpPath, wfPath);
    } catch {
      try {
        fs.writeFileSync(wfPath, JSON.stringify(parsed, null, 2), { mode: 0o600 });
      } catch {}
    }

    const autoRollback = this.resolveAutoRollbackFlag(parsed);
    const shouldRollback = autoRollback && attempts >= 2;
    if (!shouldRollback) {
      return { active: true, shouldRollback: false, rolledBack: false, data: parsed };
    }

    let rolledBack = false;
    let restartScheduled = false;
    try {
      const rbRes = await this.executeRollback({
        backupId: parsed?.backupId || undefined,
        backupFilePath: parsed?.backupFilePath || undefined,
        backupSha256: parsed?.backupSha256 || undefined,
        backupPassphraseEnc: parsed?.backupPassphraseEnc || undefined,
        targetCommit: parsed?.fromCommit,
        actorUsername: 'watchdog'
      });
      rolledBack = Boolean(rbRes?.success);
      restartScheduled = Boolean(rbRes?.restartScheduled);
    } catch (err: any) {
      console.error('[Vitrine RMM] Pre-DB boot watchdog rollback failed:', err?.message || err);
    }

    return {
      active: true,
      shouldRollback: true,
      rolledBack,
      restartScheduled,
      data: parsed
    };
  }

  public recordBootAttemptFromWatchdog(): {
    active: boolean;
    shouldRollback: boolean;
    data?: {
      updateId?: string;
      fromCommit?: string;
      toCommit?: string;
      fromVersion?: string;
      toVersion?: string;
      backupId?: string | null;
      backupFilePath?: string | null;
      backupSha256?: string | null;
      backupPassphraseEnc?: string | null;
      bootAttempts?: number;
    };
  } {
    const wfPath = this.findActiveWatchdogFile();
    if (!wfPath) return { active: false, shouldRollback: false };
    try {
      const parsed = JSON.parse(fs.readFileSync(wfPath, 'utf8'));
      let attempts = Number(parsed?.bootAttempts || 0);
      if (parsed?.preDbCheckedPid !== process.pid) {
        attempts += 1;
        parsed.bootAttempts = attempts;
        fs.writeFileSync(wfPath, JSON.stringify(parsed, null, 2), { mode: 0o600 });
      }
      const autoRollback = this.resolveAutoRollbackFlag(parsed);
      return {
        active: true,
        shouldRollback: autoRollback && attempts >= 2,
        data: parsed
      };
    } catch {
      return { active: false, shouldRollback: false };
    }
  }

  public markPostRestartHealthy(): void {
    const wfPath = this.findActiveWatchdogFile();
    if (wfPath) {
      try {
        const parsed = JSON.parse(fs.readFileSync(wfPath, 'utf8'));
        this.removeWatchdogFiles();
        db.prepare(`
          INSERT INTO audit_logs (id, username, device_id, action, details)
          VALUES (?, 'watchdog', NULL, 'Post-Update Health Check Verified', ?)
        `).run(
          `aud-wd-${crypto.randomUUID()}`,
          `Update ${parsed?.toVersion || APP_VERSION} (${parsed?.toCommit || APP_INSTALLED_COMMIT}) booted cleanly and passed health watchdog.`
        );
      } catch {}
      try {
        const settings = (db.prepare('SELECT update_auto_push_agents FROM settings WHERE id = 1').get() || {}) as {
          update_auto_push_agents?: number;
        };
        if (settings.update_auto_push_agents !== 0) {
          void pushAgentUpdatesForScope({ scopeTier: 'all', onlyAutoImmediate: true, actor: 'post-update-rollout' });
        }
      } catch {}
    }
  }

  public async rebuildAndResignAgentArtifacts(actorUsername = 'admin') {
    const repoCandidates = [path.resolve(__dirname, '../../..'), path.resolve(__dirname, '../../../..')];
    const repoRoot = repoCandidates.find((r) => fs.existsSync(path.join(r, 'backend', 'windows-agent', 'build.sh'))) || null;
    let builtWindows = false;
    let builtPosix = false;
    const warnings: string[] = [];

    if (repoRoot && process.env.VITRINE_SKIP_AGENT_COMPILE !== 'true') {
      const backendDir = path.join(repoRoot, 'backend');
      try {
        await execFileAsync('bash', ['windows-agent/build.sh'], { cwd: backendDir, timeout: 180_000 });
        builtWindows = true;
      } catch (e: any) {
        warnings.push(`Windows agent template compile skipped/failed: ${e?.message || 'compiler unavailable'}`);
      }
      try {
        await execFileAsync('bash', ['posix-agent/build.sh'], { cwd: backendDir, timeout: 180_000 });
        builtPosix = true;
      } catch (e: any) {
        warnings.push(`POSIX agent compile skipped/failed: ${e?.message || 'compiler unavailable'}`);
      }
    }

    codeSigningService.clearSignedTemplateCache();
    const resignRes = await codeSigningService.autoResignTemplatesOnVersionUpdate(true, getActiveWindowsSigningStampKey());
    clearOtaPlatformCache();
    invalidateOtaShaCache();

    const platforms = [
      'windows',
      'windows-tray',
      'linux-x86_64',
      'linux-arm64',
      'linux-headless-x86_64',
      'linux-headless-arm64',
      'linux-tray',
      'macos-universal',
      'macos-helper'
    ];
    const availablePlatforms: Record<string, { size: number; signed: boolean; sha256: string }> = {};
    for (const p of platforms) {
      const meta = resolveOtaPlatformMeta(p);
      if (meta) {
        availablePlatforms[p] = { size: meta.size, signed: meta.signed, sha256: meta.sha256 };
      }
    }

    db.prepare(`
      INSERT INTO audit_logs (id, username, device_id, action, details)
      VALUES (?, ?, NULL, 'Agent Artifacts Rebuilt & Re-Signed', ?)
    `).run(
      `aud-resign-${crypto.randomUUID()}`,
      actorUsername,
      `Re-signed ${resignRes.signedCount} Windows templates (${resignRes.failedCount} failed); ${Object.keys(availablePlatforms).length} OTA platforms ready.`
    );

    return {
      success: true,
      version: APP_VERSION,
      builtWindows,
      builtPosix,
      resignedTemplates: resignRes.signedCount,
      resignFailedCount: resignRes.failedCount,
      warnings,
      availablePlatforms
    };
  }

  private async installAndBuildPackages(
    repoRoot: string,
    onPackagePhase?: (pkg: 'frontend' | 'backend', step: 'install' | 'build') => void
  ): Promise<void> {
    const npmBin = process.platform === 'win32' ? 'npm.cmd' : 'npm';
    const cpuCount = Math.max(1, os.cpus().length || 2);
    const buildEnv = {
      ...process.env,
      NODE_ENV: 'development',
      VITRINE_BUILD_JOBS: String(cpuCount)
    };
    const pkgs = ['frontend', 'backend'] as const;

    onPackagePhase?.('frontend', 'install');
    await Promise.all(
      pkgs.map(async (pkgDir) => {
        const hasLockfile = fs.existsSync(path.join(repoRoot, pkgDir, 'package-lock.json'));
        const installArgs = hasLockfile
          ? ['ci', '--include=dev', '--no-audit', '--no-fund', '--prefix', pkgDir]
          : ['install', '--include=dev', '--ignore-scripts', '--no-audit', '--no-fund', '--prefix', pkgDir];
        await execFileAsync(npmBin, installArgs, {
          cwd: repoRoot,
          env: buildEnv,
          timeout: 180000
        });
      })
    );

    onPackagePhase?.('backend', 'build');
    await Promise.all(
      pkgs.map(async (pkgDir) => {
        await execFileAsync(npmBin, ['run', 'build', '--prefix', pkgDir], {
          cwd: repoRoot,
          env: buildEnv,
          timeout: 240000
        });
      })
    );
  }

  private isGitAncestor(repoRoot: string, ancestorRef: string, descendantRef: string): boolean | null {
    if (!/^[0-9a-f]{4,40}$/i.test(ancestorRef) || !/^[0-9a-f]{4,40}$/i.test(descendantRef)) {
      return null;
    }
    try {
      execFileSync(
        'git',
        [
          '-c',
          `safe.directory=${repoRoot}`,
          'merge-base',
          '--is-ancestor',
          `${ancestorRef}^{commit}`,
          `${descendantRef}^{commit}`
        ],
        { cwd: repoRoot, stdio: 'ignore', timeout: 1000 }
      );
      return true;
    } catch (err: any) {
      if (err && typeof err.status === 'number' && err.status === 1) {
        return false;
      }
      return null;
    }
  }

  private writeInstallMetaJson(commit: string, version: string): void {
    const metaPath = path.join(DATA_DIR_PATH, 'install-meta.json');
    const nowIso = new Date().toISOString();
    let installedAt = nowIso;
    try {
      if (fs.existsSync(metaPath) && !fs.lstatSync(metaPath).isSymbolicLink()) {
        const prev = JSON.parse(fs.readFileSync(metaPath, 'utf8'));
        if (prev?.installedAt) installedAt = String(prev.installedAt);
      }
    } catch {}
    const shortCommit = String(commit || '').trim().slice(0, 12);
    const payload = {
      version,
      installed_version: version,
      commit: shortCommit,
      installed_commit: shortCommit,
      installedAt,
      updated_at: nowIso
    };
    try {
      fs.mkdirSync(DATA_DIR_PATH, { recursive: true, mode: 0o700 });
      const tmpPath = `${metaPath}.tmp.${crypto.randomUUID()}`;
      fs.writeFileSync(tmpPath, JSON.stringify(payload, null, 2), { mode: 0o600 });
      fs.renameSync(tmpPath, metaPath);
    } catch {
      // Non-fatal on read-only test mount
    }
  }

  private findBareMetalRepoRoot(): string | null {
    const repoCandidates = [path.resolve(__dirname, '../../..'), path.resolve(__dirname, '../../../..')];
    return repoCandidates.find((r) => fs.existsSync(path.join(r, '.git'))) || null;
  }

  private checkRepoWritable(repoRoot: string): { writable: boolean; reason?: string } {
    try {
      fs.accessSync(repoRoot, fs.constants.W_OK);
      fs.accessSync(path.join(repoRoot, '.git'), fs.constants.W_OK);
      return { writable: true };
    } catch {
      return {
        writable: false,
        reason:
          'Installation directory is read-only (systemd ProtectSystem=strict or file permissions). Run `sudo ./install.sh` from the host shell to upgrade or roll back this bare-metal installation.'
      };
    }
  }

  public async executeRollback(options?: {
    backupId?: string;
    backupFilePath?: string;
    backupSha256?: string;
    backupPassphraseEnc?: string;
    targetCommit?: string;
    actorUsername?: string;
  }) {
    if (this.operationInProgress) {
      throw new Error('Another system update or rollback operation is already in progress.');
    }
    this.operationInProgress = true;
    const rbActor = options?.actorUsername || 'admin';
    this.currentProgress = {
      active: true,
      operation: 'rollback',
      phase: 'preflight',
      label: 'Preparing server rollback...',
      percent: 10,
      startedAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
      targetVersion: options?.targetCommit || null,
      actor: rbActor,
      restarting: false,
      logs: [`[${new Date().toISOString().slice(11, 19)}] Starting rollback initiated by ${rbActor}`],
      error: null
    };
    try {
      const actor = rbActor;
      const deploymentMode: 'docker' | 'bare_metal' = isRunningInDocker() ? 'docker' : 'bare_metal';
      if (deploymentMode === 'docker') {
        throw new Error('Containerized deployments must roll back by pulling the desired image tag (`docker compose up -d`).');
      }

      const repoRoot = this.findBareMetalRepoRoot();
      if (!repoRoot) {
        throw new Error('Source repository was not found; installation rollback cannot run. Run `./install.sh` on the host.');
      }

      let lastCompleted: any = null;
      let currentChannel = 'stable';
      let currentVersion = APP_VERSION;
      let currentCommit = APP_INSTALLED_COMMIT;
      try {
        lastCompleted = db
          .prepare("SELECT * FROM system_updates WHERE status = 'completed' ORDER BY executed_at DESC LIMIT 1")
          .get() as any;
        const sRow = (db.prepare('SELECT update_channel, installed_version, installed_commit FROM settings WHERE id = 1').get() || {}) as any;
        if (sRow?.update_channel) currentChannel = sRow.update_channel;
        if (sRow?.installed_version) currentVersion = sRow.installed_version;
        if (sRow?.installed_commit) currentCommit = sRow.installed_commit;
      } catch {}

      const rollbackRef = (options?.targetCommit || lastCompleted?.from_commit || '').trim();
      const rollbackBackupId = options?.backupId || lastCompleted?.backup_id || null;

      let codeRolledBack = false;
      let preRollbackSha = currentCommit;
      if (rollbackRef) {
        if (process.env.VITRINE_DISABLE_GIT_SELF_PULL === 'true') {
          throw new Error('Git self-pull/rollback is disabled (VITRINE_DISABLE_GIT_SELF_PULL=true). Run `./install.sh` on the host.');
        }
        const writeCheck = this.checkRepoWritable(repoRoot);
        if (!writeCheck.writable) {
          throw new Error(writeCheck.reason);
        }
        if (!/^[a-zA-Z0-9][a-zA-Z0-9._/-]*$/.test(rollbackRef) || rollbackRef.includes('..')) {
          throw new Error(`Invalid rollback reference '${rollbackRef}'.`);
        }
        const { stdout: curHeadRaw } = await execFileAsync('git', ['rev-parse', 'HEAD'], {
          cwd: repoRoot,
          encoding: 'utf8',
          timeout: 10000
        });
        preRollbackSha = curHeadRaw.trim();
        const { stdout: resolvedRaw } = await execFileAsync(
          'git',
          ['rev-parse', '--verify', '--end-of-options', `${rollbackRef}^{commit}`],
          {
            cwd: repoRoot,
            encoding: 'utf8',
            timeout: 10000
          }
        );
        const resolvedCommit = resolvedRaw.trim();
        const { stdout: dirtyRaw } = await execFileAsync('git', ['status', '--porcelain'], {
          cwd: repoRoot,
          encoding: 'utf8',
          timeout: 10000
        });
        if (resolvedCommit !== preRollbackSha || dirtyRaw.trim().length > 0) {
          this.setProgress(
            { phase: 'git_reset', label: `Resetting repository to ${resolvedCommit.slice(0, 7)}...`, percent: 28 },
            `Resetting working tree to commit ${resolvedCommit.slice(0, 7)}`
          );
          await execFileAsync('git', ['reset', '--hard', resolvedCommit], {
            cwd: repoRoot,
            timeout: 30000
          });
          await this.installAndBuildPackages(repoRoot, (pkg, step) => {
            const pct = pkg === 'frontend' ? (step === 'install' ? 42 : 55) : step === 'install' ? 66 : 78;
            const msg = `${step === 'install' ? 'Installing dependencies for' : 'Building'} ${pkg}...`;
            this.setProgress({ phase: `${step}_${pkg}`, label: msg, percent: pct }, msg);
          });
          codeRolledBack = true;
        }
      }

      codeSigningService.clearSignedTemplateCache();
      clearOtaPlatformCache();
      invalidateOtaShaCache();

      let dbRestored = false;
      if (options?.backupFilePath) {
        const directPass = options.backupPassphraseEnc ? decryptVaultSecret(options.backupPassphraseEnc) : undefined;
        const directRes = await backupService.restoreFromBackupFileDirectAsync(
          options.backupFilePath,
          options.backupSha256 || null,
          directPass || undefined,
          actor
        );
        dbRestored = Boolean(directRes.success);
      } else if (rollbackBackupId) {
        const res = await backupService.restoreFromBackupAsync(rollbackBackupId, 'auto_migrate', undefined, actor);
        dbRestored = Boolean(res.success);
      }

      const rolledBackVersion = lastCompleted?.from_version || APP_VERSION;
      const rolledBackCommit = (rollbackRef || currentCommit).slice(0, 7);
      if (codeRolledBack || dbRestored) {
        try {
          db.prepare('UPDATE settings SET installed_version = ?, installed_commit = ? WHERE id = 1').run(
            rolledBackVersion,
            rolledBackCommit
          );
        } catch {}
        this.writeInstallMetaJson(rolledBackCommit, rolledBackVersion);
        this.invalidateStatusCache();
      }

      try {
        db.prepare(`
          INSERT INTO system_updates (
            id, channel, from_version, to_version, from_commit, to_commit, status, backup_id, error_log, release_notes
          ) VALUES (?, ?, ?, ?, ?, ?, 'rolled_back', ?, ?, ?)
        `).run(
          `rb-${Date.now()}-${crypto.randomBytes(2).toString('hex')}`,
          lastCompleted?.channel || currentChannel,
          currentVersion,
          rolledBackVersion,
          preRollbackSha.slice(0, 7),
          rolledBackCommit,
          rollbackBackupId,
          actor === 'watchdog' ? 'Boot watchdog triggered automatic rollback' : 'Operator initiated rollback',
          `Rolled back to '${rollbackRef || 'unchanged'}' (DB backup restored: ${dbRestored ? rollbackBackupId : 'none'})`
        );
      } catch {}

      try {
        db.prepare(`
          INSERT INTO audit_logs (id, username, device_id, action, details)
          VALUES (?, ?, NULL, 'System Rollback Executed', ?)
        `).run(
          `aud-rb-${crypto.randomUUID()}`,
          actor,
          `Rolled back installation to '${rollbackRef || 'unchanged'}' (Backup restored: ${dbRestored ? rollbackBackupId : 'none'}).`
        );
      } catch {}

      const restartScheduled = Boolean(
        codeRolledBack && (process.env.INVOCATION_ID || process.env.VITRINE_ENABLE_GIT_SELF_PULL === 'true')
      );
      this.removeWatchdogFiles();
      if (restartScheduled) {
        this.setProgress(
          { active: true, restarting: true, phase: 'restarting', label: 'Restarting Vitrine Control Plane...', percent: 98 },
          'Rollback complete; restarting service to load rolled-back version'
        );
        setTimeout(() => {
          try {
            process.kill(process.pid, 'SIGTERM');
          } catch {
            process.exit(0);
          }
        }, 1500).unref();
      } else {
        this.setProgress(
          { active: false, restarting: false, phase: 'completed', label: 'Rollback completed', percent: 100 },
          'Rollback completed cleanly'
        );
      }

      let latestStatus: any = null;
      try {
        latestStatus = this.getStatus();
      } catch {}

      return {
        success: true,
        rolledBackToCommit: rollbackRef || null,
        backupRestored: dbRestored,
        backupId: rollbackBackupId,
        restartScheduled,
        status: latestStatus
      };
    } catch (rbErr: any) {
      this.setProgress(
        { active: false, restarting: false, phase: 'failed', label: 'Rollback failed', error: rbErr?.message || 'Rollback failed' },
        `Rollback failed: ${rbErr?.message || 'Unknown error'}`
      );
      throw rbErr;
    } finally {
      this.operationInProgress = false;
    }
  }

  public async executeUpdate(options?: { actorUsername?: string }) {
    if (this.operationInProgress) {
      throw new Error('Another system update or rollback operation is already in progress.');
    }
    this.operationInProgress = true;
    const updActor = options?.actorUsername || 'admin';
    this.currentProgress = {
      active: true,
      operation: 'update',
      phase: 'preflight',
      label: 'Checking upstream release catalog & repository state...',
      percent: 5,
      startedAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
      targetVersion: null,
      actor: updActor,
      restarting: false,
      logs: [`[${new Date().toISOString().slice(11, 19)}] Update requested by ${updActor}`],
      error: null
    };
    try {
      await this.refreshUpstreamCatalog(true);
      const status = this.getStatus();
      const settings = (db.prepare('SELECT * FROM settings WHERE id = 1').get() || {}) as any;
      const actor = options?.actorUsername || 'admin';

      const fromVersion = status.installedVersion;
      const fromCommit = status.installedCommit;
      const isAlphaFrom = status.channel === 'alpha' || String(fromVersion || '').includes('-alpha');
      const fromDisplay = isAlphaFrom
        ? formatLookAheadAlphaVersion(status.latestStable.version || fromVersion, fromCommit).replace(/^v/i, '')
        : fromVersion;
      const targetVersion =
        status.channel === 'stable'
          ? status.latestStable.version
          : formatLookAheadAlphaVersion(status.latestStable.version || fromVersion, status.latestAlpha.sha).replace(/^v/i, '');
      let recordedCommit =
        status.channel === 'stable' ? status.latestStable.commitSha : status.latestAlpha.sha;
      const targetNotes =
        status.channel === 'stable'
          ? status.latestStable.releaseNotes
          : status.pendingAlphaCommits.map((c) => `[${c.sha}] ${c.message}`).join('\n') || status.latestAlpha.message;

      // 1. Containerized Docker Guard: Never mutate immutable container filesystem in-place!
      if (status.deploymentMode === 'docker') {
        let preUpdateBackupId: string | null = null;
        if (settings.update_auto_backup) {
          this.setProgress(
            { phase: 'backup', label: 'Creating pre-update backup snapshot...', percent: 25, targetVersion },
            `Creating encrypted pre-update backup snapshot before ${fromDisplay} -> ${targetVersion} (Docker mode)`
          );
          const bak = await backupService.createBackupAsync({
            triggerType: 'pre-update',
            notes: `Automatic pre-update snapshot before upgrading ${fromDisplay} -> ${targetVersion}`
          });
          preUpdateBackupId = bak.id;
        }
        runDatabaseMigrations();
        this.setProgress(
          { active: false, phase: 'completed', label: 'Pre-upgrade backup ready (pull container image to finish)', percent: 100, targetVersion },
          'Docker deployment detected; backup saved cleanly'
        );
        const dockerCmd =
          status.channel === 'alpha' && !status.dockerImageRef
            ? 'docker compose build && docker compose up -d'
            : 'docker compose pull && docker compose up -d';
        return {
          success: false,
          dockerManaged: true,
          rolledBack: false,
          preUpdateBackupId,
          instructions:
            status.channel === 'alpha' && !status.dockerImageRef
              ? `This Vitrine RMM instance is running inside a container and no pre-built :alpha image is published. A pre-upgrade backup snapshot has been saved to your persistent backups directory. Build from source on the host (\`${dockerCmd}\`) or switch to Stable to pull a release image.`
              : `This Vitrine RMM instance is running inside a container. A pre-upgrade backup snapshot has been saved to your persistent backups directory. To complete the upgrade, run \`${dockerCmd}\` on your host.`,
          error:
            status.channel === 'alpha' && !status.dockerImageRef
              ? `Containerized deployment detected: no :alpha image tag is published; run \`${dockerCmd}\` from source or switch to Stable. Pre-upgrade backup created.`
              : `Containerized deployment detected: pull the updated container image on the host (\`${dockerCmd}\`). Pre-upgrade backup created.`,
          status: this.getStatus()
        };
      }

      // 2. Bare-Metal Pre-Flight Checks (before backup, git mutation, or npm rebuild)
      const gitSelfPullDisabled = process.env.VITRINE_DISABLE_GIT_SELF_PULL === 'true';
      const explicitGitSelfPull = process.env.VITRINE_ENABLE_GIT_SELF_PULL === 'true';
      const repoRoot = this.findBareMetalRepoRoot();

      if (gitSelfPullDisabled) {
        const msg =
          'Self-update via in-app git pull is disabled (VITRINE_DISABLE_GIT_SELF_PULL=true). Run `./install.sh` from the host shell to upgrade.';
        this.setProgress({ active: false, phase: 'failed', label: 'Self-update disabled', error: msg }, msg);
        return {
          success: false,
          rolledBack: false,
          restartScheduled: false,
          selfPullDisabled: true,
          instructions: 'Run `./install.sh` from the host shell to upgrade this bare-metal Vitrine RMM server.',
          error: msg,
          errorLog: msg,
          status
        };
      }

      if (!repoRoot) {
        const msg =
          'Source repository was not found on disk. Self-update requires a git installation or running `./install.sh` on the host.';
        this.setProgress({ active: false, phase: 'failed', label: 'Repository unavailable', error: msg }, msg);
        return {
          success: false,
          rolledBack: false,
          restartScheduled: false,
          instructions: 'Run `./install.sh` from the host shell to upgrade this bare-metal Vitrine RMM server.',
          error: msg,
          errorLog: msg,
          status
        };
      }

      const writeCheck = this.checkRepoWritable(repoRoot);
      if (!writeCheck.writable) {
        this.setProgress(
          { active: false, phase: 'failed', label: 'Installation directory is read-only', error: writeCheck.reason || 'Read-only filesystem' },
          writeCheck.reason || 'Read-only filesystem'
        );
        return {
          success: false,
          rolledBack: false,
          restartScheduled: false,
          readOnlyFilesystem: true,
          instructions: 'Run `sudo ./install.sh` from the host shell to upgrade this systemd-hardened bare-metal installation.',
          error: writeCheck.reason,
          errorLog: writeCheck.reason,
          status
        };
      }

      let preUpdateBackupId: string | null = null;
      let preHeadSha: string | null = null;
      let preSymRef: string | null = null;
      let gitWorkingTreeChanged = false;
      let buildStarted = false;
      let dbChanged = false;

      try {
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

        try {
          const { stdout: symRaw } = await execFileAsync('git', ['symbolic-ref', '-q', 'HEAD'], {
            cwd: repoRoot,
            encoding: 'utf8',
            timeout: 5000
          });
          preSymRef = symRaw.trim() || null;
        } catch {
          preSymRef = null;
        }

        const rawTag = String(status.latestStable.tag || `v${status.latestStable.version}`).trim();
        const rawRef = status.channel === 'stable' ? `refs/tags/${rawTag}` : 'origin/main';
        if (!/^[a-zA-Z0-9][a-zA-Z0-9._/-]*$/.test(rawRef) || rawRef.includes('..')) {
          throw new Error(`Invalid target release reference '${rawRef}'.`);
        }

        // Pre-Update Automatic Snapshot (only after pre-flight checks succeed)
        let preUpdateBackupFilePath: string | null = null;
        let preUpdateBackupSha256: string | null = null;
        let preUpdateBackupPassphraseEnc: string | null = settings.backup_encryption_passphrase || null;
        if (settings.update_auto_backup) {
          this.setProgress(
            { phase: 'backup', label: 'Creating pre-update encrypted backup...', percent: 15, targetVersion },
            `Creating pre-update backup before ${fromDisplay} -> ${targetVersion}`
          );
          const bak = await backupService.createBackupAsync({
            triggerType: 'pre-update',
            notes: `Automatic pre-update snapshot before upgrading ${fromDisplay} -> ${targetVersion}`
          });
          preUpdateBackupId = bak.id;
          preUpdateBackupFilePath = (bak as any).filePath || (bak as any).file_path || null;
          preUpdateBackupSha256 = (bak as any).sha256Hash || (bak as any).sha256_hash || null;
          // Re-read passphrase in case createBackupAsync auto-generated and saved one on first run
          try {
            const freshPassRow = db
              .prepare('SELECT backup_encryption_passphrase FROM settings WHERE id = 1')
              .get() as { backup_encryption_passphrase?: string | null } | undefined;
            if (freshPassRow?.backup_encryption_passphrase) {
              preUpdateBackupPassphraseEnc = freshPassRow.backup_encryption_passphrase;
            }
          } catch {}
        }

        this.setProgress(
          { phase: 'git_fetch', label: `Fetching ${targetVersion} from GitHub...`, percent: 28, targetVersion },
          `Fetching tags & commits from origin (${rawRef})`
        );
        await execFileAsync('git', ['fetch', '--tags', '--force', 'origin'], {
          cwd: repoRoot,
          timeout: 60000
        });

        let gitUpdated = false;
        if (status.channel === 'stable') {
          const { stdout: tagCommitRaw } = await execFileAsync('git', ['rev-parse', '--verify', '--end-of-options', `${rawRef}^{commit}`], {
            cwd: repoRoot,
            encoding: 'utf8',
            timeout: 10000
          });
          const targetSha = tagCommitRaw.trim();
          if (targetSha !== preHeadSha) {
            gitWorkingTreeChanged = true;
            await execFileAsync('git', ['checkout', targetSha], {
              cwd: repoRoot,
              timeout: 30000
            });
          }
        } else {
          if (preSymRef !== 'refs/heads/main') {
            // Detached HEAD or non-main branch (e.g. Stable tag -> Alpha): attach main cleanly to origin/main
            gitWorkingTreeChanged = true;
            await execFileAsync('git', ['checkout', '-B', 'main', rawRef], {
              cwd: repoRoot,
              timeout: 30000
            });
          } else {
            const { stdout: targetMainRaw } = await execFileAsync('git', ['rev-parse', '--verify', '--end-of-options', `${rawRef}^{commit}`], {
              cwd: repoRoot,
              encoding: 'utf8',
              timeout: 10000
            });
            if (targetMainRaw.trim() !== preHeadSha) {
              gitWorkingTreeChanged = true;
              await execFileAsync('git', ['merge', '--ff-only', rawRef], {
                cwd: repoRoot,
                timeout: 30000
              });
            }
          }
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

        gitUpdated = postHeadSha !== preHeadSha;
        if (gitUpdated || explicitGitSelfPull) {
          buildStarted = true;
          await this.installAndBuildPackages(repoRoot, (pkg, step) => {
            const pct = pkg === 'frontend' ? (step === 'install' ? 42 : 55) : step === 'install' ? 66 : 78;
            const msg = `${step === 'install' ? 'Installing dependencies for' : 'Building'} ${pkg}...`;
            this.setProgress({ phase: `${step}_${pkg}`, label: msg, percent: pct }, msg);
          });
        }

        this.setProgress(
          { phase: 'signing', label: 'Verifying code signing & updating Windows template signatures...', percent: 86 },
          'Checking Windows PE template signatures and refreshing OTA caches'
        );
        const templateResign = await codeSigningService.autoResignTemplatesOnVersionUpdate(
          false,
          getActiveWindowsSigningStampKey()
        );
        clearOtaPlatformCache();
        invalidateOtaShaCache();
        const ms2AgentsResigned = Boolean(templateResign.signedCount > 0 && templateResign.failedCount === 0);
        if (templateResign.ran) {
          this.setProgress(
            { phase: 'signing', label: `Signed ${templateResign.signedCount} changed Windows template(s)`, percent: 90 },
            `Signed ${templateResign.signedCount} Windows template(s) (failed: ${templateResign.failedCount})`
          );
        } else {
          this.setProgress(
            { phase: 'signing', label: 'Windows template signatures already current (skipped re-sign)', percent: 90 },
            'Windows PE templates already match current binary hashes and signing config'
          );
        }

        const restartScheduled = Boolean(gitUpdated && (process.env.INVOCATION_ID || explicitGitSelfPull));
        const restartRequired = Boolean(gitUpdated && !restartScheduled);

        dbChanged = true;
        this.setProgress(
          { phase: 'migrations', label: 'Recording update metadata & running migrations...', percent: 93 },
          `Recording installed version ${targetVersion} (${recordedCommit})`
        );
        // When restarting under systemd with newly built code, let the freshly booted process execute new schema migrations
        if (!restartScheduled && !restartRequired) {
          runDatabaseMigrations();
        }
        db.prepare(`
          UPDATE settings SET
            installed_version = ?,
            installed_commit = ?,
            db_schema_version = CASE WHEN ? = 1 THEN db_schema_version ELSE ? END
          WHERE id = 1
        `).run(targetVersion, recordedCommit, restartScheduled || restartRequired ? 1 : 0, APP_SCHEMA_VERSION);
        this.writeInstallMetaJson(recordedCommit, targetVersion);
        this.invalidateStatusCache();

        const updateId = `upd-${Date.now()}-${crypto.randomBytes(2).toString('hex')}`;
        db.prepare(`
          INSERT INTO system_updates (
            id, channel, from_version, to_version, from_commit, to_commit, status, backup_id, release_notes
          ) VALUES (?, ?, ?, ?, ?, ?, 'completed', ?, ?)
        `).run(
          updateId,
          status.channel,
          fromDisplay,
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
          `Updated on ${status.channel.toUpperCase()} channel: ${fromDisplay} -> ${targetVersion}. Pre-update backup: ${preUpdateBackupId || 'none'}.`
        );

        let agentRolloutSummary: { queuedCount: number; liveDispatchedCount: number } | null = null;
        if (restartScheduled) {
          this.setProgress(
            { active: true, restarting: true, phase: 'restarting', label: 'Restarting Vitrine Control Plane...', percent: 98 },
            'Boot watchdog armed; restarting service cleanly'
          );
          try {
            this.removeWatchdogFiles();
            fs.writeFileSync(
              this.getWatchdogFilePath(),
              JSON.stringify(
                {
                  updateId,
                  fromVersion,
                  fromCommit: preHeadSha || fromCommit,
                  toVersion: targetVersion,
                  toCommit: recordedCommit,
                  backupId: preUpdateBackupId,
                  backupFilePath: preUpdateBackupFilePath,
                  backupSha256: preUpdateBackupSha256,
                  backupPassphraseEnc: preUpdateBackupPassphraseEnc,
                  autoRollback: settings.update_auto_rollback !== 0,
                  createdAt: new Date().toISOString(),
                  bootAttempts: 0
                },
                null,
                2
              ),
              { mode: 0o600 }
            );
          } catch {}
          setTimeout(() => {
            try {
              process.kill(process.pid, 'SIGTERM');
            } catch {
              process.exit(0);
            }
          }, 1500).unref();
        } else if (!restartRequired && settings.update_auto_push_agents !== 0) {
          const rollout = await pushAgentUpdatesForScope({
            scopeTier: 'all',
            onlyAutoImmediate: true,
            actor
          });
          agentRolloutSummary = {
            queuedCount: rollout.queuedCount,
            liveDispatchedCount: rollout.liveDispatchedCount
          };
        }

        if (!restartScheduled) {
          this.setProgress(
            { active: false, restarting: false, phase: 'completed', label: 'Update completed successfully', percent: 100 },
            `Update finished cleanly (${fromVersion} -> ${targetVersion})`
          );
        }

        return {
          success: true,
          rolledBack: false,
          gitUpdated,
          restartScheduled,
          restartRequired,
          fromVersion,
          toVersion: targetVersion,
          fromCommit,
          toCommit: recordedCommit,
          preUpdateBackupId,
          ms2AgentsResigned,
          templatesResignedCount: templateResign.signedCount,
          agentRolloutSummary,
          status: this.getStatus()
        };
      } catch (err: any) {
        const errorTrace = err?.stderr?.toString?.()?.slice(0, 400) || err?.message || 'Unexpected error during bare-metal update pipeline';

        let actualTreeChanged = false;
        if (gitWorkingTreeChanged && preHeadSha) {
          try {
            const { stdout: curHeadRaw } = await execFileAsync('git', ['rev-parse', 'HEAD'], {
              cwd: repoRoot,
              encoding: 'utf8',
              timeout: 5000
            });
            const { stdout: dirtyNow } = await execFileAsync('git', ['status', '--porcelain'], {
              cwd: repoRoot,
              encoding: 'utf8',
              timeout: 5000
            });
            actualTreeChanged = curHeadRaw.trim() !== preHeadSha || dirtyNow.trim().length > 0 || buildStarted;
          } catch {
            actualTreeChanged = true;
          }
        }

        const needsGitRollback = Boolean(actualTreeChanged && preHeadSha);
        const needsDbRollback = Boolean(dbChanged && preUpdateBackupId);
        let gitRolledBack = !needsGitRollback;
        let dbRolledBack = !needsDbRollback;

        if (settings.update_auto_rollback && (needsGitRollback || needsDbRollback)) {
          this.setProgress(
            { phase: 'rolling_back', label: 'Update failed — restoring previous version & backup...', percent: 50, error: errorTrace },
            `Update failed (${errorTrace}); starting automatic rollback`
          );
          if (needsGitRollback && preHeadSha) {
            try {
              if (preSymRef === 'refs/heads/main') {
                await execFileAsync('git', ['checkout', '-B', 'main', preHeadSha], {
                  cwd: repoRoot,
                  timeout: 30000
                });
              } else {
                await execFileAsync('git', ['reset', '--hard', preHeadSha], {
                  cwd: repoRoot,
                  timeout: 30000
                });
              }
              await this.installAndBuildPackages(repoRoot);
              codeSigningService.clearSignedTemplateCache();
              clearOtaPlatformCache();
              invalidateOtaShaCache();
              gitRolledBack = true;
            } catch {
              gitRolledBack = false;
            }
          }

          if (needsDbRollback && preUpdateBackupId) {
            try {
              const rbRes = await backupService.restoreFromBackupAsync(preUpdateBackupId, 'auto_migrate', undefined, actor);
              dbRolledBack = Boolean(rbRes.success);
            } catch {
              dbRolledBack = false;
            }
          }
        } else {
          gitRolledBack = false;
          dbRolledBack = false;
        }

        const rolledBack = Boolean(settings.update_auto_rollback) && (needsGitRollback || needsDbRollback) && gitRolledBack && dbRolledBack;
        if (rolledBack) {
          this.writeInstallMetaJson(fromCommit, fromVersion);
          this.invalidateStatusCache();
        }
        const restartScheduled = Boolean(
          needsGitRollback &&
            gitRolledBack &&
            (process.env.INVOCATION_ID || process.env.VITRINE_ENABLE_GIT_SELF_PULL === 'true')
        );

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
          `${errorTrace}${rolledBack ? ` System automatically rolled back to pre-update state (${preUpdateBackupId || preHeadSha}).` : ''}`
        );

        if (restartScheduled) {
          this.setProgress(
            { active: true, restarting: true, phase: 'restarting', label: 'Restarting into rolled-back version...', percent: 98 },
            'Automatic rollback complete; restarting service'
          );
          setTimeout(() => {
            process.exit(0);
          }, 1500).unref();
        } else {
          this.setProgress(
            { active: false, restarting: false, phase: 'failed', label: rolledBack ? 'Update failed (rolled back)' : 'Update failed', error: errorTrace },
            rolledBack ? 'Automatic rollback completed' : `Update failed: ${errorTrace}`
          );
        }

        return {
          success: false,
          rolledBack,
          restartScheduled,
          preUpdateBackupId,
          error: errorTrace,
          errorLog: errorTrace,
          status: this.getStatus()
        };
      }
    } finally {
      this.operationInProgress = false;
    }
  }
}

export const systemUpdaterService = new SystemUpdaterService();

export async function checkPendingBootWatchdogBeforeDb() {
  return systemUpdaterService.checkPendingBootWatchdogBeforeDb();
}
