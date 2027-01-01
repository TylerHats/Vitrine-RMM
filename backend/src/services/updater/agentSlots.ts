import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import { execFile, execFileSync } from 'child_process';
import { promisify } from 'util';
import { fileURLToPath } from 'url';
import { APP_INSTALLED_COMMIT, APP_VERSION, DATA_DIR_PATH, db } from '../../db/index.js';
import { cutAtFirst } from '../../utils/safeTrim.js';
import { safeOutboundFetch } from '../vault/index.js';
import { fetchGitHubJson, type GitHubCatalogError } from './githubClient.js';

const execFileAsync = promisify(execFile);
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

export type AgentFamily = 'windows' | 'linux' | 'macos';
export type AgentSlotChannel = 'stable' | 'alpha';

export const MIN_SUPPORTED_AGENT_VERSION = '2.4.0';
export const SUPPORTED_PROTOCOL_VERSIONS = [1, 2, 3];

export interface AgentSlotProgress {
  active: boolean;
  family: AgentFamily;
  operation: 'github' | 'local' | 'upload' | null;
  phase: string;
  label: string;
  percent: number;
  downloadedBytes: number;
  totalBytes: number | null;
  startedAt: string | null;
  error: string | null;
}

const slotProgressState: Record<AgentFamily, AgentSlotProgress> = {
  windows: { active: false, family: 'windows', operation: null, phase: 'idle', label: '', percent: 0, downloadedBytes: 0, totalBytes: null, startedAt: null, error: null },
  linux: { active: false, family: 'linux', operation: null, phase: 'idle', label: '', percent: 0, downloadedBytes: 0, totalBytes: null, startedAt: null, error: null },
  macos: { active: false, family: 'macos', operation: null, phase: 'idle', label: '', percent: 0, downloadedBytes: 0, totalBytes: null, startedAt: null, error: null }
};

function setSlotProgress(family: AgentFamily, patch: Partial<AgentSlotProgress>): void {
  slotProgressState[family] = { ...slotProgressState[family], ...patch };
}

export function getAllAgentSlotProgress(): Record<AgentFamily, AgentSlotProgress> {
  return {
    windows: { ...slotProgressState.windows },
    linux: { ...slotProgressState.linux },
    macos: { ...slotProgressState.macos }
  };
}

const RAW_GITHUB_REPO = String(process.env.VITRINE_GITHUB_REPO || 'TylerHats/Vitrine-RMM').trim();
const GITHUB_REPO =
  /^[a-zA-Z0-9_.-]+\/[a-zA-Z0-9_.-]+$/.test(RAW_GITHUB_REPO) && !RAW_GITHUB_REPO.includes('..')
    ? RAW_GITHUB_REPO
    : 'TylerHats/Vitrine-RMM';

export interface AgentSlotSpec {
  family: AgentFamily;
  label: string;
  bundleAsset: string;
  tagPrefix: string;
  allowedFiles: Set<string>;
  requiredFiles: string[];
  fileMode: number;
  magicKind: 'pe' | 'elf' | 'macho';
}

export const AGENT_SLOT_SPECS: Record<AgentFamily, AgentSlotSpec> = {
  windows: {
    family: 'windows',
    label: 'Windows Agent',
    bundleAsset: 'vitrine-windows-agents.tar.gz',
    tagPrefix: 'agent-windows-v',
    allowedFiles: new Set([
      'vitrine-companion-template.exe',
      'vitrine-tray-template.exe',
      'vitrine-installer-template.exe',
      'vitrine-companion-setup-template.exe',
      'vitrine-quicksupport-template.exe'
    ]),
    requiredFiles: [
      'vitrine-companion-template.exe',
      'vitrine-tray-template.exe',
      'vitrine-installer-template.exe',
      'vitrine-companion-setup-template.exe',
      'vitrine-quicksupport-template.exe'
    ],
    fileMode: 0o644,
    magicKind: 'pe'
  },
  linux: {
    family: 'linux',
    label: 'Linux Agent',
    bundleAsset: 'vitrine-linux-agents.tar.gz',
    tagPrefix: 'agent-linux-v',
    allowedFiles: new Set([
      'vitrine-agent-linux-x86_64',
      'vitrine-agent-linux-arm64',
      'vitrine-agent-linux-headless-x86_64',
      'vitrine-agent-linux-headless-arm64'
    ]),
    requiredFiles: ['vitrine-agent-linux-x86_64'],
    fileMode: 0o755,
    magicKind: 'elf'
  },
  macos: {
    family: 'macos',
    label: 'macOS Agent',
    bundleAsset: 'vitrine-macos-universal.tar.gz',
    tagPrefix: 'agent-macos-v',
    allowedFiles: new Set(['vitrine-agent-macos-universal', 'VitrineHelper']),
    requiredFiles: ['vitrine-agent-macos-universal'],
    fileMode: 0o755,
    magicKind: 'macho'
  }
};

export interface AgentSlotMetadata {
  family: AgentFamily;
  version: string;
  commit: string;
  channel: AgentSlotChannel;
  source: 'github_release' | 'manual_upload' | 'local_build';
  releaseTag: string;
  bundleSha256: string;
  minSupportedAgentVersion: string;
  protocolVersion: number;
  installedAt: string;
  publishedAt?: string | null;
  files: string[];
}

export interface AgentReleaseCandidate {
  version: string;
  commit: string | null;
  releaseTag: string;
  publishedAt: string;
  downloadUrl: string;
  sha256Url: string | null;
  minSupportedAgentVersion: string;
  channel: AgentSlotChannel;
}

export interface AgentAtRiskDevice {
  id: string;
  hostname: string;
  tenantName: string;
  osType: string;
  status: string;
  companionVersion: string | null;
  protocolVersion: number;
  riskType: 'below_min_supported' | 'unknown_version' | 'legacy_protocol';
  riskLevel: 'critical' | 'warning';
  reason: string;
}

export interface AgentUpdatePreflightResult {
  scope: AgentFamily | 'server';
  minSupportedAgentVersion: string;
  targetVersion: string;
  totalDevices: number;
  unmigratedDevicesCount?: number;
  atRiskCount: number;
  criticalCount: number;
  warningCount: number;
  offlineCount: number;
  atRiskDevices: AgentAtRiskDevice[];
}

export type AgentSlotAlignmentStatus =
  | 'no_remote_bundle'
  | 'remote_older_than_installed'
  | 'remote_ahead_of_server'
  | 'update_ready'
  | 'newer_not_matching_server'
  | 'installed_behind_server'
  | 'up_to_date';

export interface AgentSlotAlignment {
  status: AgentSlotAlignmentStatus;
  headline: string;
  detail: string;
  matchesServer: boolean;
  remoteVsInstalled: 'newer' | 'same' | 'older' | 'unknown';
  remoteVsServer?: 'ahead' | 'same' | 'behind' | 'unknown';
  canOfferPrimaryUpdate: boolean;
}

export interface AgentSlotStatusView {
  family: AgentFamily;
  label: string;
  channel: AgentSlotChannel;
  installedVersion: string | null;
  installedCommit: string | null;
  source: 'slot_github' | 'slot_upload' | 'slot_local' | 'bundled' | 'legacy_cache' | 'missing';
  releaseTag: string | null;
  installedAt: string | null;
  filesCount: number;
  hasOverride: boolean;
  hasRollback: boolean;
  bundledAvailable: boolean;
  canLocalCompile: boolean;
  latestAvailable: AgentReleaseCandidate | null;
  latestReleaseTag: string | null;
  pendingCiBuild: boolean;
  pendingReleaseTag: string | null;
  updateAvailable: boolean;
  alignment: AgentSlotAlignment;
  preflight: AgentUpdatePreflightResult;
}

function normShortSha(raw: string | null | undefined): string {
  const s = String(raw || '').trim().toLowerCase();
  return /^[0-9a-f]{7,40}$/.test(s) ? s.slice(0, 7) : '';
}

export function resolveLiveServerCommit(): string {
  const repoCandidates = [path.resolve(__dirname, '../../..'), path.resolve(__dirname, '../../../..')];
  for (const r of repoCandidates) {
    if (fs.existsSync(path.join(r, '.git'))) {
      try {
        const out = execFileSync('git', ['-C', r, 'rev-parse', '--short=12', 'HEAD'], {
          encoding: 'utf8',
          timeout: 2000,
          stdio: ['ignore', 'pipe', 'ignore']
        });
        const sha = String(out || '').trim().toLowerCase();
        if (/^[0-9a-f]{7,40}$/.test(sha)) return sha;
      } catch {}
    }
  }
  return APP_INSTALLED_COMMIT;
}

export function formatLookAheadAlphaVersion(baseVersion: string | null | undefined, commit?: string | null): string {
  const clean = cleanSlotSemver(baseVersion) || String(baseVersion || '0.0.0').replace(/^v/i, '').trim() || '0.0.0';
  const m = clean.match(/^(\d+)\.(\d+)\.(\d+)/);
  const nextVer = m ? `${m[1]}.${m[2]}.${Number(m[3]) + 1}` : clean;
  const sha7 = normShortSha(commit);
  return `v${nextVer}-alpha${sha7 && sha7 !== 'alpha' ? `.${sha7}` : ''}`;
}

export interface MainCommitEntry {
  sha7: string;
  dateMs: number;
}

export type CommitRelation = 'newer' | 'older' | 'same' | 'unknown';

const AGENT_FAMILY_SOURCE_PATHS: Record<AgentFamily, string[]> = {
  windows: [
    'backend/windows-agent/',
    'backend/src/services/agent/iconProcessor.ts',
    'branding/',
    '.github/workflows/agent-bundles.yml'
  ],
  linux: [
    'backend/posix-agent/',
    'branding/',
    '.github/workflows/agent-bundles.yml'
  ],
  macos: [
    'backend/posix-agent/',
    'backend/macos-helper/',
    '.github/workflows/macos-agent.yml'
  ]
};

const gitCommitCompareCache = new Map<
  string,
  { rel: CommitRelation; changedFiles: string[] | null; expiresAt: number }
>();

function fileListTouchesAgentFamily(family: AgentFamily, files: string[]): boolean {
  const prefixes = AGENT_FAMILY_SOURCE_PATHS[family];
  return files.some((f) => {
    const norm = String(f || '').replace(/\\/g, '/').trim();
    return prefixes.some((p) => (p.endsWith('/') ? norm.startsWith(p) : norm === p));
  });
}

export function hasAgentFamilyChangesBetween(
  family: AgentFamily,
  baseSha: string | null | undefined,
  headSha: string | null | undefined,
  opts?: {
    repoRoot?: string | null;
    changedFilesByPair?: Record<string, string[]>;
  }
): boolean | null {
  const base = normShortSha(baseSha);
  const head = normShortSha(headSha);
  if (!base || !head) return null;
  if (base === head) return false;

  const directFiles = opts?.changedFilesByPair?.[`${base}..${head}`];
  if (Array.isArray(directFiles)) {
    return fileListTouchesAgentFamily(family, directFiles);
  }
  const invFiles = opts?.changedFilesByPair?.[`${head}..${base}`];
  if (Array.isArray(invFiles)) {
    return fileListTouchesAgentFamily(family, invFiles);
  }

  if (opts?.repoRoot) {
    try {
      const out = execFileSync(
        'git',
        ['-C', opts.repoRoot, 'diff', '--name-only', `${base}..${head}`, '--', ...AGENT_FAMILY_SOURCE_PATHS[family]],
        { encoding: 'utf8', timeout: 1500, stdio: ['ignore', 'pipe', 'ignore'] }
      );
      return out.trim().length > 0;
    } catch {
      return null;
    }
  }
  return null;
}

function checkGitIsAncestor(repoRoot: string, ancestorSha: string, descendantSha: string): boolean | null {
  try {
    execFileSync('git', ['-C', repoRoot, 'merge-base', '--is-ancestor', ancestorSha, descendantSha], {
      timeout: 1500,
      stdio: 'ignore'
    });
    return true;
  } catch (err: any) {
    if (err && typeof err.status === 'number' && err.status === 1) {
      return false;
    }
    return null;
  }
}

export function compareCommitsAuthoritative(
  remoteSha: string | null | undefined,
  baseSha: string | null | undefined,
  opts?: {
    mainCommits?: MainCommitEntry[];
    repoRoot?: string | null;
    commitRelations?: Record<string, CommitRelation>;
  }
): CommitRelation {
  const rem = normShortSha(remoteSha);
  const base = normShortSha(baseSha);
  if (!rem || !base) return 'unknown';
  if (rem === base) return 'same';

  // Layer 1: GitHub main commits timeline (oldest -> newest)
  const list = opts?.mainCommits;
  if (Array.isArray(list) && list.length > 0) {
    const remIdx = list.findIndex((c) => c.sha7 === rem);
    const baseIdx = list.findIndex((c) => c.sha7 === base);
    if (remIdx >= 0 && baseIdx >= 0) {
      return remIdx > baseIdx ? 'newer' : remIdx < baseIdx ? 'older' : 'same';
    }
  }

  // Layer 2: Pre-resolved GitHub compare cache (key: `${base}..${rem}`)
  if (opts?.commitRelations) {
    const direct = opts.commitRelations[`${base}..${rem}`];
    if (direct && direct !== 'unknown') return direct;
    const inverse = opts.commitRelations[`${rem}..${base}`];
    if (inverse === 'newer') return 'older';
    if (inverse === 'older') return 'newer';
    if (inverse === 'same') return 'same';
  }

  // Layer 3: Local git ancestry on bare-metal installs
  if (opts?.repoRoot) {
    const baseIsAnc = checkGitIsAncestor(opts.repoRoot, base, rem);
    if (baseIsAnc === true) return 'newer';
    const remIsAnc = checkGitIsAncestor(opts.repoRoot, rem, base);
    if (remIsAnc === true) return 'older';
  }

  return 'unknown';
}

async function resolveGitHubCommitCompare(
  baseSha: string,
  headSha: string
): Promise<{ rel: CommitRelation; changedFiles: string[] | null }> {
  const base = normShortSha(baseSha);
  const head = normShortSha(headSha);
  if (!base || !head) return { rel: 'unknown', changedFiles: null };
  if (base === head) return { rel: 'same', changedFiles: [] };

  const key = `${base}..${head}`;
  const cached = gitCommitCompareCache.get(key);
  if (cached && Date.now() < cached.expiresAt) {
    return { rel: cached.rel, changedFiles: cached.changedFiles };
  }

  const invKey = `${head}..${base}`;
  const invCached = gitCommitCompareCache.get(invKey);
  if (invCached && Date.now() < invCached.expiresAt) {
    const flipped: CommitRelation =
      invCached.rel === 'newer' ? 'older' : invCached.rel === 'older' ? 'newer' : invCached.rel;
    return { rel: flipped, changedFiles: invCached.changedFiles };
  }

  const cmpRes = await fetchGitHubJson(
    `https://api.github.com/repos/${GITHUB_REPO}/compare/${base}...${head}`,
    { maxBytes: 256 * 1024, timeoutMs: 8000 }
  );
  const cmp = cmpRes.ok ? cmpRes.data : null;
  let rel: CommitRelation = 'unknown';
  const status = String(cmp?.status || '').toLowerCase();
  if (status === 'ahead') rel = 'newer';
  else if (status === 'behind') rel = 'older';
  else if (status === 'identical') rel = 'same';

  const changedFiles = Array.isArray(cmp?.files)
    ? cmp.files.map((f: any) => String(f?.filename || '')).filter(Boolean)
    : null;

  if (cmpRes.ok) {
    gitCommitCompareCache.set(key, { rel, changedFiles, expiresAt: Date.now() + 30 * 60_000 });
  }
  return { rel, changedFiles };
}

export function computeAgentSlotAlignment(params: {
  family?: AgentFamily;
  channel: AgentSlotChannel;
  serverVersion: string;
  serverCommit: string;
  installedVersion: string | null;
  installedCommit: string | null;
  installedAt: string | null;
  installedPublishedAt?: string | null;
  latestAvailable: AgentReleaseCandidate | null;
  mainCommits?: MainCommitEntry[];
  repoRoot?: string | null;
  commitRelations?: Record<string, CommitRelation>;
  changedFilesByPair?: Record<string, string[]>;
}): AgentSlotAlignment {
  const {
    family,
    channel,
    serverVersion,
    serverCommit,
    installedVersion,
    installedCommit,
    installedAt,
    installedPublishedAt,
    latestAvailable,
    mainCommits,
    repoRoot,
    commitRelations,
    changedFilesByPair
  } = params;
  const cleanServerVer = cleanSlotSemver(serverVersion) || serverVersion;
  const srvSha7 = normShortSha(serverCommit);
  const instVer = cleanSlotSemver(installedVersion);
  const instSha7 = normShortSha(installedCommit);
  const cmpOpts = { mainCommits, repoRoot, commitRelations };

  if (!latestAvailable) {
    const installedMatchesServer =
      Boolean(instVer) &&
      compareSlotSemver(instVer, cleanServerVer) >= 0 &&
      (channel !== 'alpha' || !srvSha7 || !instSha7 || instSha7 === srvSha7);
    return {
      status: installedMatchesServer ? 'up_to_date' : 'no_remote_bundle',
      headline: installedMatchesServer ? 'Slot Matches Running Server' : 'No Published GitHub Bundle',
      detail: installedMatchesServer
        ? `No GitHub bundle is listed yet for ${channel}, but the installed slot already matches server v${cleanServerVer}.`
        : `No downloadable agent bundle was found on GitHub for the ${channel} channel yet.`,
      matchesServer: installedMatchesServer,
      remoteVsInstalled: 'unknown',
      remoteVsServer: 'unknown',
      canOfferPrimaryUpdate: false
    };
  }

  const remVer = cleanSlotSemver(latestAvailable.version) || latestAvailable.version;
  const remSha7 = normShortSha(latestAvailable.commit);

  let matchesServer =
    channel === 'alpha'
      ? compareSlotSemver(remVer, cleanServerVer) === 0 && (Boolean(srvSha7 && remSha7) ? remSha7 === srvSha7 : true)
      : compareSlotSemver(remVer, cleanServerVer) >= 0;

  let remoteVsServer: 'ahead' | 'same' | 'behind' | 'unknown' = 'unknown';
  const srvSemverCmp = compareSlotSemver(remVer, cleanServerVer);
  if (srvSemverCmp > 0) {
    remoteVsServer = 'ahead';
  } else if (srvSemverCmp < 0) {
    remoteVsServer = 'behind';
  } else if (channel === 'alpha') {
    if (remSha7 && srvSha7) {
      if (remSha7 === srvSha7) {
        remoteVsServer = 'same';
      } else {
        const rel = compareCommitsAuthoritative(remSha7, srvSha7, cmpOpts);
        remoteVsServer = rel === 'newer' ? 'ahead' : rel === 'older' ? 'behind' : rel === 'same' ? 'same' : 'unknown';
      }
    } else {
      remoteVsServer = 'same';
    }
  } else {
    remoteVsServer = 'same';
  }

  let noAgentChangesSinceRemote = false;
  if (
    !matchesServer &&
    channel === 'alpha' &&
    family &&
    srvSemverCmp === 0 &&
    remSha7 &&
    srvSha7 &&
    remSha7 !== srvSha7 &&
    remoteVsServer === 'behind'
  ) {
    const changed = hasAgentFamilyChangesBetween(family, remSha7, srvSha7, { repoRoot, changedFilesByPair });
    if (changed === false) {
      matchesServer = true;
      noAgentChangesSinceRemote = true;
    }
  }

  const fmt = (ver: string, sha: string | null) =>
    channel === 'alpha'
      ? formatLookAheadAlphaVersion(ver, sha)
      : `v${ver}${sha ? ` (${sha})` : ''}`;

  if (!instVer) {
    if (matchesServer) {
      return {
        status: 'update_ready',
        headline: 'Agent Bundle Ready to Install',
        detail: `GitHub ${fmt(remVer, remSha7)} matches running server ${fmt(cleanServerVer, srvSha7)} and is ready to install.`,
        matchesServer: true,
        remoteVsInstalled: 'newer',
        remoteVsServer,
        canOfferPrimaryUpdate: true
      };
    }
    if (channel === 'alpha' && remoteVsServer === 'ahead') {
      return {
        status: 'remote_ahead_of_server',
        headline: 'Newer Build Available (Update Server First)',
        detail: `GitHub offers ${fmt(remVer, remSha7)}, which is ahead of running server ${fmt(cleanServerVer, srvSha7)}. Update the Vitrine server first so agents stay aligned with the control plane.`,
        matchesServer: false,
        remoteVsInstalled: 'newer',
        remoteVsServer: 'ahead',
        canOfferPrimaryUpdate: false
      };
    }
    return {
      status: 'newer_not_matching_server',
      headline: 'Available Build Behind Server',
      detail: `GitHub offers ${fmt(remVer, remSha7)}, which does not yet match running server ${fmt(cleanServerVer, srvSha7)}. GitHub Actions may still be running or failed.`,
      matchesServer: false,
      remoteVsInstalled: 'newer',
      remoteVsServer,
      canOfferPrimaryUpdate: false
    };
  }

  let instMatchesServer =
    channel === 'alpha'
      ? compareSlotSemver(instVer, cleanServerVer) === 0 && (Boolean(srvSha7 && instSha7) ? instSha7 === srvSha7 : true)
      : compareSlotSemver(instVer, cleanServerVer) >= 0;
  let noAgentChangesSinceInstalled = false;
  if (
    !instMatchesServer &&
    channel === 'alpha' &&
    family &&
    compareSlotSemver(instVer, cleanServerVer) === 0 &&
    instSha7 &&
    srvSha7 &&
    instSha7 !== srvSha7
  ) {
    const instVsSrv = compareCommitsAuthoritative(instSha7, srvSha7, cmpOpts);
    if (instVsSrv === 'older') {
      const changed = hasAgentFamilyChangesBetween(family, instSha7, srvSha7, { repoRoot, changedFilesByPair });
      if (changed === false) {
        instMatchesServer = true;
        noAgentChangesSinceInstalled = true;
      }
    }
  }

  let remoteVsInstalled: 'newer' | 'same' | 'older' | 'unknown' = 'same';
  const semverCmp = compareSlotSemver(remVer, instVer);
  if (semverCmp > 0) {
    remoteVsInstalled = 'newer';
  } else if (semverCmp < 0) {
    remoteVsInstalled = 'older';
  } else if (channel === 'alpha') {
    if (remSha7 && instSha7 && remSha7 === instSha7) {
      remoteVsInstalled = 'same';
    } else if (remSha7 && instSha7 && remSha7 !== instSha7) {
      // Authoritative commit ordering: mainCommits -> GitHub compare -> local git ancestry
      remoteVsInstalled = compareCommitsAuthoritative(remSha7, instSha7, cmpOpts);

      // Fallback to bundle build/publish timestamps if commit history unavailable
      if (remoteVsInstalled === 'unknown') {
        const remTs = Date.parse(latestAvailable.publishedAt || '');
        const instTs = Date.parse(installedPublishedAt || installedAt || '');
        if (Number.isFinite(remTs) && Number.isFinite(instTs)) {
          remoteVsInstalled = remTs > instTs + 60_000 ? 'newer' : remTs < instTs - 60_000 ? 'older' : 'unknown';
        }
      }

      // Safe tie-break: ONLY promote remote if it explicitly matches the running server (never blindly mark older!)
      if (remoteVsInstalled === 'unknown' && srvSha7 && remSha7 === srvSha7 && instSha7 !== srvSha7) {
        remoteVsInstalled = 'newer';
      }
    } else if (latestAvailable.commit && latestAvailable.commit !== 'alpha' && installedCommit && latestAvailable.commit !== installedCommit) {
      remoteVsInstalled = 'unknown';
    }
  }

  // Transitivity refinement on alpha when slot commit matches running server
  if (channel === 'alpha' && remoteVsServer === 'unknown' && srvSha7 && instSha7 === srvSha7) {
    if (remoteVsInstalled === 'newer') remoteVsServer = 'ahead';
    else if (remoteVsInstalled === 'older') remoteVsServer = 'behind';
  }

  if (remoteVsInstalled === 'older') {
    return {
      status: 'remote_older_than_installed',
      headline: 'GitHub Build Is Older Than Installed Slot',
      detail: `GitHub offers ${fmt(remVer, remSha7)}, which is older than installed ${fmt(instVer, instSha7)}. Avoid downgrading unless intentional.`,
      matchesServer,
      remoteVsInstalled: 'older',
      remoteVsServer,
      canOfferPrimaryUpdate: false
    };
  }

  if (remoteVsInstalled === 'newer') {
    if (matchesServer) {
      return {
        status: 'update_ready',
        headline: 'Update Ready (Matches Running Server)',
        detail: noAgentChangesSinceRemote
          ? `GitHub ${fmt(remVer, remSha7)} is newer than installed ${fmt(instVer, instSha7)} and is current for running server ${fmt(cleanServerVer, srvSha7)} (no ${family} agent source changes since ${remSha7}).`
          : `GitHub ${fmt(remVer, remSha7)} is newer than installed ${fmt(instVer, instSha7)} and matches server ${fmt(cleanServerVer, srvSha7)}.`,
        matchesServer: true,
        remoteVsInstalled: 'newer',
        remoteVsServer,
        canOfferPrimaryUpdate: true
      };
    }
    if (channel === 'alpha' && remoteVsServer === 'ahead') {
      return {
        status: 'remote_ahead_of_server',
        headline: 'Newer Build Available (Update Server First)',
        detail: `GitHub offers ${fmt(remVer, remSha7)}, which is newer than both installed ${fmt(instVer, instSha7)} and running server ${fmt(cleanServerVer, srvSha7)}. Update the Vitrine server first so agents stay aligned with the control plane.`,
        matchesServer: false,
        remoteVsInstalled: 'newer',
        remoteVsServer: 'ahead',
        canOfferPrimaryUpdate: false
      };
    }
    return {
      status: 'newer_not_matching_server',
      headline: 'Newer Than Installed, Behind Running Server',
      detail: `GitHub ${fmt(remVer, remSha7)} is newer than installed ${fmt(instVer, instSha7)}, but does not match server ${fmt(cleanServerVer, srvSha7)} yet. GitHub Actions may still be running or failed.`,
      matchesServer: false,
      remoteVsInstalled: 'newer',
      remoteVsServer,
      canOfferPrimaryUpdate: false
    };
  }

  if (remoteVsInstalled === 'unknown' && channel === 'alpha' && remSha7 && instSha7 && remSha7 !== instSha7) {
    return {
      status: 'newer_not_matching_server',
      headline: 'Different Alpha Build on GitHub',
      detail: `GitHub offers ${fmt(remVer, remSha7)}, which differs from installed ${fmt(instVer, instSha7)}. Commit order could not be verified offline.`,
      matchesServer: false,
      remoteVsInstalled: 'unknown',
      remoteVsServer,
      canOfferPrimaryUpdate: false
    };
  }

  // remoteVsInstalled === 'same' (or unknown commit order at same semver)
  if (instMatchesServer) {
    return {
      status: 'up_to_date',
      headline: 'Up to Date With Server & GitHub',
      detail: noAgentChangesSinceInstalled
        ? `Installed ${fmt(instVer, instSha7)} matches GitHub and is current for running server ${fmt(cleanServerVer, srvSha7)} (no ${family} agent source changes since ${instSha7}).`
        : `Installed ${fmt(instVer, instSha7)} matches both GitHub and running server ${fmt(cleanServerVer, srvSha7)}.`,
      matchesServer: true,
      remoteVsInstalled,
      remoteVsServer,
      canOfferPrimaryUpdate: false
    };
  }

  return {
    status: 'installed_behind_server',
    headline: 'Matches GitHub, Behind Running Server',
    detail: `Installed ${fmt(instVer, instSha7)} matches the latest GitHub bundle, but lags behind running server ${fmt(cleanServerVer, srvSha7)}. Wait for GitHub Actions to finish or upload a build.`,
    matchesServer: false,
    remoteVsInstalled,
    remoteVsServer,
    canOfferPrimaryUpdate: false
  };
}

interface CatalogCacheEntry {
  stable: Record<AgentFamily, { latestTag: string | null; latestAvailable: AgentReleaseCandidate | null }>;
  alpha: Record<AgentFamily, AgentReleaseCandidate | null>;
  mainCommits: MainCommitEntry[];
  fetchedAtMs: number;
  source: 'github_live' | 'disk_cache' | 'none';
  catalogError: GitHubCatalogError | null;
}

let slotCatalogCache: CatalogCacheEntry | null = null;
let slotCatalogAttemptMs = 0;
let slotCatalogInFlight: Promise<CatalogCacheEntry> | null = null;
let memoizedSlotsStatus: { fingerprint: string; expiresAt: number; value: any } | null = null;

export function invalidateAgentSlotsStatusCache(): void {
  memoizedSlotsStatus = null;
}

export function resetAgentSlotsCatalogCacheForTesting(): void {
  slotCatalogCache = null;
  slotCatalogAttemptMs = 0;
  slotCatalogInFlight = null;
  memoizedSlotsStatus = null;
}

function getPersistedCatalogCachePath(): string {
  return path.join(getAgentSlotsRootDir(), 'catalog-cache.json');
}

function loadPersistedCatalogCache(): CatalogCacheEntry | null {
  try {
    const cachePath = getPersistedCatalogCachePath();
    if (!fs.existsSync(cachePath)) return null;
    if (fs.lstatSync(cachePath).isSymbolicLink()) return null;
    const raw = JSON.parse(fs.readFileSync(cachePath, 'utf8'));
    if (!raw || typeof raw !== 'object') return null;
    if (
      !raw.stable?.windows ||
      !raw.stable?.linux ||
      !raw.stable?.macos ||
      !raw.alpha ||
      !Array.isArray(raw.mainCommits) ||
      typeof raw.fetchedAtMs !== 'number' ||
      raw.fetchedAtMs <= 0
    ) {
      return null;
    }
    return {
      stable: raw.stable,
      alpha: raw.alpha,
      mainCommits: raw.mainCommits,
      fetchedAtMs: raw.fetchedAtMs,
      source: 'disk_cache',
      catalogError: null
    };
  } catch {
    return null;
  }
}

function savePersistedCatalogCache(entry: CatalogCacheEntry): void {
  try {
    const dir = getAgentSlotsRootDir();
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    const cachePath = getPersistedCatalogCachePath();
    if (fs.existsSync(cachePath) && fs.lstatSync(cachePath).isSymbolicLink()) {
      return;
    }
    const tmpPath = path.join(dir, `.catalog-cache.tmp.${crypto.randomUUID().slice(0, 8)}`);
    const payload = JSON.stringify({
      stable: entry.stable,
      alpha: entry.alpha,
      mainCommits: entry.mainCommits,
      fetchedAtMs: entry.fetchedAtMs
    });
    fs.writeFileSync(tmpPath, payload, { mode: 0o600 });
    fs.renameSync(tmpPath, cachePath);
  } catch {
    // Best-effort persistence only
  }
}
const MAX_AGENT_BUNDLE_BYTES = 45 * 1024 * 1024;
const VALID_FAMILIES = new Set<AgentFamily>(['windows', 'linux', 'macos']);

export function isAgentFamily(raw: string): raw is AgentFamily {
  return VALID_FAMILIES.has(raw as AgentFamily);
}

export function cleanSlotSemver(raw?: string | null): string {
  const s = cutAtFirst(
    String(raw || '')
      .trim()
      .replace(/^v/i, ''),
    '-'
  );
  return /^\d+\.\d+\.\d+$/.test(s) ? s : '';
}

export function compareSlotSemver(a: string, b: string): number {
  const cleanA = String(a || '0.0.0')
    .replace(/^v/i, '')
    .split('-')[0]
    .split('.')
    .map((n) => parseInt(n, 10) || 0);
  const cleanB = String(b || '0.0.0')
    .replace(/^v/i, '')
    .split('-')[0]
    .split('.')
    .map((n) => parseInt(n, 10) || 0);
  const len = Math.max(cleanA.length, cleanB.length, 3);
  for (let i = 0; i < len; i++) {
    const diff = (cleanA[i] || 0) - (cleanB[i] || 0);
    if (diff !== 0) return diff > 0 ? 1 : -1;
  }
  return 0;
}

export function osTypeToAgentFamily(osType?: string | null): AgentFamily {
  const lower = String(osType || '').trim().toLowerCase();
  if (lower === 'macos' || lower === 'darwin') return 'macos';
  if (lower === 'linux') return 'linux';
  return 'windows';
}

export function getAgentSlotsRootDir(): string {
  return path.join(DATA_DIR_PATH, 'agent-slots');
}

export function getAgentSlotDir(family: AgentFamily): string {
  return path.join(getAgentSlotsRootDir(), family);
}

function getAgentSlotPrevDir(family: AgentFamily): string {
  return path.join(getAgentSlotsRootDir(), `${family}.prev`);
}

function getAgentSlotStagingDir(family: AgentFamily): string {
  return path.join(getAgentSlotsRootDir(), `.${family}.staging.${crypto.randomUUID().slice(0, 8)}`);
}

export function readAgentSlotMetadata(family: AgentFamily): AgentSlotMetadata | null {
  try {
    const metaPath = path.join(getAgentSlotDir(family), 'metadata.json');
    if (!fs.existsSync(metaPath) || fs.lstatSync(metaPath).isSymbolicLink()) return null;
    const raw = JSON.parse(fs.readFileSync(metaPath, 'utf8'));
    if (!raw || typeof raw !== 'object' || raw.family !== family) return null;
    return raw as AgentSlotMetadata;
  } catch {
    return null;
  }
}

export function getActiveAgentSlotBinaryPath(family: AgentFamily, filename: string): string | null {
  const safeName = path.basename(String(filename || ''));
  const spec = AGENT_SLOT_SPECS[family];
  if (!safeName || !spec.allowedFiles.has(safeName)) return null;
  const meta = readAgentSlotMetadata(family);
  if (!meta) return null;
  const candidate = path.join(getAgentSlotDir(family), safeName);
  try {
    const st = fs.lstatSync(candidate);
    if (!st.isSymbolicLink() && st.isFile() && st.size > 4096) {
      return candidate;
    }
  } catch {}
  return null;
}

function resolveBundledFamilyDir(family: AgentFamily): string | null {
  const dirs =
    family === 'windows'
      ? [
          path.resolve(__dirname, '../../windows-agents'),
          path.resolve(__dirname, '../../../dist/windows-agents'),
          path.resolve(process.cwd(), 'dist/windows-agents'),
          path.resolve(process.cwd(), 'backend/dist/windows-agents')
        ]
      : [
          path.resolve(__dirname, '../../posix-agents'),
          path.resolve(__dirname, '../../../dist/posix-agents'),
          path.resolve(process.cwd(), 'dist/posix-agents'),
          path.resolve(process.cwd(), 'backend/dist/posix-agents'),
          ...(family === 'macos' ? [path.resolve(__dirname, '../../../posix-agent/prebuilt')] : [])
        ];

  const reqFile = AGENT_SLOT_SPECS[family].requiredFiles[0];
  for (const d of dirs) {
    try {
      const f = path.join(d, reqFile);
      if (fs.existsSync(f) && fs.statSync(f).isFile() && fs.statSync(f).size > 4096) {
        return d;
      }
    } catch {}
  }
  return null;
}

function readLegacyMacosCacheInfo(): { version: string | null; dir: string } | null {
  try {
    const cacheDir = path.join(DATA_DIR_PATH, 'macos-cache');
    const ag = path.join(cacheDir, 'vitrine-agent-macos-universal');
    if (fs.existsSync(ag) && fs.statSync(ag).isFile() && fs.statSync(ag).size > 4096) {
      const verFile = path.join(cacheDir, 'version.txt');
      const v = fs.existsSync(verFile) ? cleanSlotSemver(fs.readFileSync(verFile, 'utf8')) : '';
      return { version: v || APP_VERSION, dir: cacheDir };
    }
  } catch {}
  return null;
}

export function getActiveAgentSlotVersion(family: AgentFamily): string | null {
  const slotMeta = readAgentSlotMetadata(family);
  if (slotMeta && getActiveAgentSlotBinaryPath(family, AGENT_SLOT_SPECS[family].requiredFiles[0])) {
    return cleanSlotSemver(slotMeta.version) || slotMeta.version;
  }
  if (resolveBundledFamilyDir(family)) {
    return cleanSlotSemver(APP_VERSION) || APP_VERSION;
  }
  if (family === 'macos') {
    const legacy = readLegacyMacosCacheInfo();
    if (legacy) return legacy.version;
  }
  return null;
}

export function getActiveWindowsSigningStampKey(): string {
  const meta = readAgentSlotMetadata('windows');
  if (meta && getActiveAgentSlotBinaryPath('windows', 'vitrine-companion-template.exe')) {
    const tag = (meta.bundleSha256 || meta.commit || 'slot').slice(0, 12);
    return `${meta.version}#${tag}`;
  }
  return APP_VERSION;
}

export function getAgentSlotChannels(): Record<AgentFamily, AgentSlotChannel> {
  const defaults: Record<AgentFamily, AgentSlotChannel> = {
    windows: 'stable',
    linux: 'stable',
    macos: 'stable'
  };
  try {
    const row = db.prepare('SELECT agent_slots_config_json FROM settings WHERE id = 1').get() as
      | { agent_slots_config_json?: string | null }
      | undefined;
    if (row?.agent_slots_config_json) {
      const parsed = JSON.parse(row.agent_slots_config_json);
      for (const fam of ['windows', 'linux', 'macos'] as AgentFamily[]) {
        if (parsed?.[fam]?.channel === 'alpha') {
          defaults[fam] = 'alpha';
        }
      }
    }
  } catch {}
  return defaults;
}

export function setAgentSlotChannel(family: AgentFamily, channel: AgentSlotChannel): Record<AgentFamily, AgentSlotChannel> {
  const current = getAgentSlotChannels();
  current[family] = channel === 'alpha' ? 'alpha' : 'stable';
  const payload: Record<string, { channel: AgentSlotChannel }> = {};
  for (const fam of ['windows', 'linux', 'macos'] as AgentFamily[]) {
    payload[fam] = { channel: current[fam] };
  }
  db.prepare('UPDATE settings SET agent_slots_config_json = ?, updated_at = CURRENT_TIMESTAMP WHERE id = 1').run(
    JSON.stringify(payload)
  );
  invalidateAgentSlotsStatusCache();
  return current;
}

export function parseBundleSha256Manifest(rawText: string, expectedTarName: string): string {
  const lines = rawText
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);
  const escapedTarget = expectedTarName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const lineWithNameRe = new RegExp(`^([0-9a-fA-F]{64})\\s+\\*?\\.?/?(?:.*/)?${escapedTarget}$`);
  for (const line of lines) {
    const m = line.match(lineWithNameRe);
    if (m) return m[1].toLowerCase();
  }
  if (lines.length === 1 && /^[0-9a-fA-F]{64}$/.test(lines[0])) {
    return lines[0].toLowerCase();
  }
  return '';
}

export function validateTarBundleEntries(listingStdout: string, allowedFiles: Set<string>): boolean {
  const entries = listingStdout
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);
  if (entries.length === 0) return false;
  for (const entry of entries) {
    if (entry.startsWith('/') || entry.includes('\\') || entry.includes('\0') || entry.endsWith('/')) {
      return false;
    }
    const clean = entry.startsWith('./') ? entry.slice(2) : entry;
    const segments = clean.split('/');
    if (segments.some((s) => !s || s === '.' || s === '..')) {
      return false;
    }
    if (segments.length !== 1 || !allowedFiles.has(clean)) {
      return false;
    }
  }
  return true;
}

export function validateTarBundleVerboseEntries(verboseStdout: string, allowedFiles: Set<string>): boolean {
  const lines = verboseStdout
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);
  if (lines.length === 0) return false;
  for (const line of lines) {
    if (!line.startsWith('-') || line.includes(' -> ') || line.includes(' link to ')) {
      return false;
    }
    const parts = line.split(/\s+/);
    const rawName = parts[parts.length - 1] || '';
    const clean = rawName.startsWith('./') ? rawName.slice(2) : rawName;
    if (!clean || clean.includes('/') || clean.includes('\\') || clean.includes('\0') || !allowedFiles.has(clean)) {
      return false;
    }
  }
  return true;
}

function matchesExpectedMagic(buf: Buffer, magicKind: 'pe' | 'elf' | 'macho', fileSize?: number): boolean {
  const effectiveSize = fileSize !== undefined ? fileSize : buf.length;
  if (effectiveSize < 4096 || buf.length < 4) return false;
  if (magicKind === 'pe') {
    return buf[0] === 0x4d && buf[1] === 0x5a; // 'MZ'
  }
  if (magicKind === 'elf') {
    return buf[0] === 0x7f && buf[1] === 0x45 && buf[2] === 0x4c && buf[3] === 0x46; // '\x7fELF'
  }
  const be = buf.readUInt32BE(0);
  const le = buf.readUInt32LE(0);
  return (
    be === 0xcafebabe ||
    le === 0xcafebabe ||
    be === 0xfeedfacf ||
    le === 0xfeedfacf ||
    be === 0xfeedface ||
    le === 0xfeedface
  );
}

function parseReleaseTagForFamily(
  tagName: string,
  family: AgentFamily
): { version: string; isScoped: boolean } | null {
  const cleanTag = String(tagName || '').trim();
  const prefix = AGENT_SLOT_SPECS[family].tagPrefix;
  if (cleanTag.toLowerCase().startsWith(prefix.toLowerCase())) {
    const v = cleanSlotSemver(cleanTag.slice(prefix.length));
    return v ? { version: v, isScoped: true } : null;
  }
  if (/^v?\d+\.\d+\.\d+/i.test(cleanTag) && !cleanTag.includes('-alpha')) {
    const v = cleanSlotSemver(cleanTag);
    return v ? { version: v, isScoped: false } : null;
  }
  return null;
}

function findManifestAssetUrl(assets: any[]): string | null {
  const found = assets.find((a) => String(a?.name || '').trim() === 'agent-manifest.json');
  const url = String(found?.browser_download_url || '').trim();
  return url.startsWith('https://') ? url : null;
}

export function parseAgentReleasesCatalog(
  releasesJson: any[],
  alphaManifestJson?: any
): {
  stable: Record<AgentFamily, { latestTag: string | null; latestAvailable: AgentReleaseCandidate | null }>;
  alpha: Record<AgentFamily, AgentReleaseCandidate | null>;
} {
  const stable: Record<AgentFamily, { latestTag: string | null; latestAvailable: AgentReleaseCandidate | null }> = {
    windows: { latestTag: null, latestAvailable: null },
    linux: { latestTag: null, latestAvailable: null },
    macos: { latestTag: null, latestAvailable: null }
  };
  const alpha: Record<AgentFamily, AgentReleaseCandidate | null> = {
    windows: null,
    linux: null,
    macos: null
  };

  if (!Array.isArray(releasesJson)) {
    return { stable, alpha };
  }

  for (const fam of ['windows', 'linux', 'macos'] as AgentFamily[]) {
    const spec = AGENT_SLOT_SPECS[fam];
    let bestTagOverall: { version: string; tag: string; publishedAt: string } | null = null;
    let bestAssetRelease: AgentReleaseCandidate | null = null;

    for (const rel of releasesJson) {
      if (!rel || rel.draft || rel.prerelease) continue;
      const tag = String(rel.tag_name || '').trim();
      const parsed = parseReleaseTagForFamily(tag, fam);
      if (!parsed) continue;
      const publishedAt = String(rel.published_at || rel.created_at || new Date().toISOString());

      const isNewerOverall =
        !bestTagOverall ||
        compareSlotSemver(parsed.version, bestTagOverall.version) > 0 ||
        (compareSlotSemver(parsed.version, bestTagOverall.version) === 0 &&
          Date.parse(publishedAt) > Date.parse(bestTagOverall.publishedAt));
      if (isNewerOverall) {
        bestTagOverall = { version: parsed.version, tag, publishedAt };
      }

      const assets = Array.isArray(rel.assets) ? rel.assets : [];
      const tarAsset = assets.find((a: any) => String(a?.name || '').trim() === spec.bundleAsset);
      const shaAsset =
        assets.find((a: any) => String(a?.name || '').trim() === `${spec.bundleAsset}.sha256`) ||
        (fam === 'macos' ? assets.find((a: any) => String(a?.name || '').trim() === 'vitrine-macos-universal.sha256') : null);
      const dlUrl = String(tarAsset?.browser_download_url || '').trim();
      const shaUrl = String(shaAsset?.browser_download_url || '').trim();
      if (!dlUrl.startsWith('https://')) continue;

      const isNewerAvail =
        !bestAssetRelease ||
        compareSlotSemver(parsed.version, bestAssetRelease.version) > 0 ||
        (compareSlotSemver(parsed.version, bestAssetRelease.version) === 0 &&
          Date.parse(publishedAt) > Date.parse(bestAssetRelease.publishedAt));
      if (isNewerAvail) {
        bestAssetRelease = {
          version: parsed.version,
          commit: String(rel.target_commitish || '').match(/^[0-9a-f]{7,40}$/i)
            ? String(rel.target_commitish).slice(0, 7).toLowerCase()
            : null,
          releaseTag: tag,
          publishedAt,
          downloadUrl: dlUrl,
          sha256Url: shaUrl.startsWith('https://') ? shaUrl : `${dlUrl}.sha256`,
          minSupportedAgentVersion: MIN_SUPPORTED_AGENT_VERSION,
          channel: 'stable'
        };
      }
    }

    stable[fam] = {
      latestTag: bestTagOverall?.tag || null,
      latestAvailable: bestAssetRelease
    };
  }

  const alphaRel = releasesJson.find((r) => r && !r.draft && String(r.tag_name || '').trim() === 'alpha-agents');
  if (alphaRel) {
    const assets = Array.isArray(alphaRel.assets) ? alphaRel.assets : [];
    const manifestFamilies = alphaManifestJson?.families || alphaManifestJson?.agents || {};
    for (const fam of ['windows', 'linux', 'macos'] as AgentFamily[]) {
      const spec = AGENT_SLOT_SPECS[fam];
      const tarAsset = assets.find((a: any) => String(a?.name || '').trim() === spec.bundleAsset);
      const dlUrl = String(tarAsset?.browser_download_url || '').trim();
      if (!dlUrl.startsWith('https://')) continue;
      const shaAsset =
        assets.find((a: any) => String(a?.name || '').trim() === `${spec.bundleAsset}.sha256`) ||
        (fam === 'macos' ? assets.find((a: any) => String(a?.name || '').trim() === 'vitrine-macos-universal.sha256') : null);
      const shaUrl = String(shaAsset?.browser_download_url || '').trim();
      const mf = manifestFamilies?.[fam] || {};
      const ver = cleanSlotSemver(mf.version) || cleanSlotSemver(APP_VERSION) || APP_VERSION;
      alpha[fam] = {
        version: ver,
        commit: typeof mf.commit === 'string' && mf.commit.trim() ? mf.commit.trim().slice(0, 12) : 'alpha',
        releaseTag: 'alpha-agents',
        publishedAt: String(mf.builtAt || tarAsset?.updated_at || alphaRel.published_at || new Date().toISOString()),
        downloadUrl: dlUrl,
        sha256Url: shaUrl.startsWith('https://') ? shaUrl : `${dlUrl}.sha256`,
        minSupportedAgentVersion: cleanSlotSemver(mf.minSupportedAgentVersion) || MIN_SUPPORTED_AGENT_VERSION,
        channel: 'alpha'
      };
    }
  }

  return { stable, alpha };
}

export async function refreshAgentSlotsCatalog(force = false): Promise<CatalogCacheEntry> {
  if (slotCatalogCache === null) {
    slotCatalogCache = loadPersistedCatalogCache();
  }

  const emptyFallback = (err: GitHubCatalogError | null = null): CatalogCacheEntry => {
    if (slotCatalogCache) {
      return {
        ...slotCatalogCache,
        catalogError: err !== null ? err : slotCatalogCache.catalogError
      };
    }
    return {
      stable: {
        windows: { latestTag: null, latestAvailable: null },
        linux: { latestTag: null, latestAvailable: null },
        macos: { latestTag: null, latestAvailable: null }
      },
      alpha: { windows: null, linux: null, macos: null },
      mainCommits: [],
      fetchedAtMs: 0,
      source: 'none',
      catalogError: err
    };
  };

  const now = Date.now();
  if (!force) {
    if (
      slotCatalogCache &&
      slotCatalogCache.source === 'github_live' &&
      !slotCatalogCache.catalogError &&
      now - slotCatalogCache.fetchedAtMs < 15 * 60_000
    ) {
      return slotCatalogCache;
    }
    if (slotCatalogCache?.catalogError?.kind === 'rate_limit' && slotCatalogCache.catalogError.resetAt) {
      const resetMs = Date.parse(slotCatalogCache.catalogError.resetAt);
      const capMs = slotCatalogAttemptMs + 15 * 60_000;
      if (Number.isFinite(resetMs) && now < Math.min(resetMs, capMs)) {
        return emptyFallback();
      }
    }
    if (slotCatalogAttemptMs > 0 && now - slotCatalogAttemptMs < 120_000) {
      return emptyFallback();
    }
  }
  if (slotCatalogInFlight) {
    return slotCatalogInFlight;
  }

  slotCatalogAttemptMs = now;
  slotCatalogInFlight = (async (): Promise<CatalogCacheEntry> => {
    try {
      const [relRes, commitsRes] = await Promise.all([
        fetchGitHubJson<any[]>(`https://api.github.com/repos/${GITHUB_REPO}/releases?per_page=40`, {
          maxBytes: 1024 * 1024,
          timeoutMs: 10_000
        }),
        fetchGitHubJson<any[]>(`https://api.github.com/repos/${GITHUB_REPO}/commits?sha=main&per_page=100`, {
          maxBytes: 512 * 1024,
          timeoutMs: 10_000
        })
      ]);

      if (!relRes.ok || !Array.isArray(relRes.data)) {
        const err: GitHubCatalogError = relRes.error || {
          kind: 'http_error',
          message: 'Invalid GitHub releases response',
          resetAt: null,
          status: relRes.status,
          authenticated: relRes.rateLimit.authenticated
        };
        if (slotCatalogCache) {
          slotCatalogCache = { ...slotCatalogCache, catalogError: err };
        }
        invalidateAgentSlotsStatusCache();
        return emptyFallback(err);
      }

      if (relRes.notModified && commitsRes.ok && commitsRes.notModified && slotCatalogCache) {
        slotCatalogCache = {
          ...slotCatalogCache,
          fetchedAtMs: Date.now(),
          source: 'github_live',
          catalogError: null
        };
        savePersistedCatalogCache(slotCatalogCache);
        invalidateAgentSlotsStatusCache();
        return slotCatalogCache;
      }

      const relJson = relRes.data;
      const commitsJson = commitsRes.ok ? commitsRes.data : null;
      const mainCommits: MainCommitEntry[] = Array.isArray(commitsJson)
        ? [...commitsJson]
            .reverse()
            .map((c: any) => ({
              sha7: normShortSha(c?.sha),
              dateMs: Date.parse(c?.commit?.committer?.date || c?.commit?.author?.date || '') || 0
            }))
            .filter((c) => Boolean(c.sha7))
        : slotCatalogCache?.mainCommits || [];

      let alphaManifest: any = null;
      const alphaRel = relJson.find((r) => r && !r.draft && String(r.tag_name || '').trim() === 'alpha-agents');
      if (alphaRel && Array.isArray(alphaRel.assets)) {
        const mfUrl = findManifestAssetUrl(alphaRel.assets);
        if (mfUrl) {
          const mfRes = await fetchGitHubJson(mfUrl, { maxBytes: 64 * 1024, timeoutMs: 8000 });
          if (mfRes.ok) alphaManifest = mfRes.data;
        }
      }

      const parsed = parseAgentReleasesCatalog(relJson, alphaManifest);
      // Populate minSupportedAgentVersion from latest stable agent-manifest.json if attached
      for (const fam of ['windows', 'linux', 'macos'] as AgentFamily[]) {
        const avail = parsed.stable[fam].latestAvailable;
        if (!avail) continue;
        const relObj = relJson.find((r) => String(r?.tag_name || '').trim() === avail.releaseTag);
        const mfUrl = relObj && Array.isArray(relObj.assets) ? findManifestAssetUrl(relObj.assets) : null;
        if (mfUrl) {
          const mfRes = await fetchGitHubJson(mfUrl, { maxBytes: 64 * 1024, timeoutMs: 8000 });
          const mf = mfRes.ok ? mfRes.data : null;
          const minVer = cleanSlotSemver(mf?.families?.[fam]?.minSupportedAgentVersion || mf?.minSupportedAgentVersion);
          if (minVer) avail.minSupportedAgentVersion = minVer;
          if (typeof mf?.families?.[fam]?.commit === 'string' && mf.families[fam].commit.trim()) {
            avail.commit = mf.families[fam].commit.trim().slice(0, 12);
          }
        }
      }

      slotCatalogCache = {
        ...parsed,
        mainCommits,
        fetchedAtMs: Date.now(),
        source: 'github_live',
        catalogError: null
      };
      savePersistedCatalogCache(slotCatalogCache);
      invalidateAgentSlotsStatusCache();
      return slotCatalogCache;
    } finally {
      slotCatalogInFlight = null;
    }
  })();

  return slotCatalogInFlight;
}

export function getAgentSlotUpdatePreflight(
  scope: AgentFamily | 'server',
  opts?: { targetVersion?: string | null; minSupportedOverride?: string | null }
): AgentUpdatePreflightResult {
  const effectiveMinRaw = cleanSlotSemver(opts?.minSupportedOverride);
  const effectiveMin =
    effectiveMinRaw && compareSlotSemver(effectiveMinRaw, MIN_SUPPORTED_AGENT_VERSION) > 0
      ? effectiveMinRaw
      : MIN_SUPPORTED_AGENT_VERSION;
  const fallbackTarget =
    scope === 'server' ? APP_VERSION : getActiveAgentSlotVersion(scope) || APP_VERSION;
  const targetVersion = cleanSlotSemver(opts?.targetVersion) || fallbackTarget;

  const osFilterSql =
    scope === 'windows'
      ? "AND LOWER(COALESCE(d.os_type, '')) = 'windows'"
      : scope === 'linux'
        ? "AND LOWER(COALESCE(d.os_type, '')) = 'linux'"
        : scope === 'macos'
          ? "AND LOWER(COALESCE(d.os_type, '')) IN ('macos', 'darwin')"
          : '';

  const rows = db
    .prepare(
      `SELECT d.id, d.hostname, t.name AS tenant_name, d.os_type, d.status,
              d.companion_version, d.agent_protocol_version
       FROM devices d
       LEFT JOIN tenants t ON t.id = d.tenant_id
       WHERE COALESCE(d.lifecycle_state, 'active') = 'active'
         AND COALESCE(d.companion_installed, 0) = 1 ${osFilterSql}
       ORDER BY d.hostname ASC`
    )
    .all() as Array<{
    id: string;
    hostname: string;
    tenant_name?: string | null;
    os_type?: string | null;
    status?: string | null;
    companion_version?: string | null;
    agent_protocol_version?: number | null;
  }>;

  const unmigratedRow = db
    .prepare(
      `SELECT COUNT(*) AS c
       FROM devices d
       WHERE COALESCE(d.lifecycle_state, 'active') = 'active'
         AND COALESCE(d.companion_installed, 0) = 0 ${osFilterSql}`
    )
    .get() as { c?: number } | undefined;
  const unmigratedDevicesCount = Number(unmigratedRow?.c || 0);

  const atRiskDevices: AgentAtRiskDevice[] = [];
  let offlineCount = 0;

  for (const row of rows) {
    const cleanVer = cleanSlotSemver(row.companion_version);
    const proto = Number(row.agent_protocol_version || 1);
    if (String(row.status || '').toLowerCase() !== 'online') {
      offlineCount++;
    }

    if (!cleanVer) {
      atRiskDevices.push({
        id: row.id,
        hostname: row.hostname,
        tenantName: row.tenant_name || 'Unassigned',
        osType: row.os_type || 'unknown',
        status: row.status || 'offline',
        companionVersion: row.companion_version || null,
        protocolVersion: proto,
        riskType: 'unknown_version',
        riskLevel: 'warning',
        reason: 'Agent version is missing or unparseable; automatic OTA compatibility cannot be verified.'
      });
      continue;
    }

    if (compareSlotSemver(cleanVer, effectiveMin) < 0) {
      atRiskDevices.push({
        id: row.id,
        hostname: row.hostname,
        tenantName: row.tenant_name || 'Unassigned',
        osType: row.os_type || 'unknown',
        status: row.status || 'offline',
        companionVersion: cleanVer,
        protocolVersion: proto,
        riskType: 'below_min_supported',
        riskLevel: 'critical',
        reason: `Agent v${cleanVer} is below minimum supported v${effectiveMin}; it will no longer be supported, may fail self-update, and risks losing connection.`
      });
      continue;
    }

    if (proto < 2 && compareSlotSemver(cleanVer, targetVersion) < 0) {
      atRiskDevices.push({
        id: row.id,
        hostname: row.hostname,
        tenantName: row.tenant_name || 'Unassigned',
        osType: row.os_type || 'unknown',
        status: row.status || 'offline',
        companionVersion: cleanVer,
        protocolVersion: proto,
        riskType: 'legacy_protocol',
        riskLevel: 'warning',
        reason: `Agent v${cleanVer} uses legacy wire protocol v${proto} and may require manual reinstall if WSS OTA handshakes fail.`
      });
    }
  }

  const criticalCount = atRiskDevices.filter((d) => d.riskLevel === 'critical').length;
  return {
    scope,
    minSupportedAgentVersion: effectiveMin,
    targetVersion,
    totalDevices: rows.length,
    unmigratedDevicesCount,
    atRiskCount: atRiskDevices.length,
    criticalCount,
    warningCount: atRiskDevices.length - criticalCount,
    offlineCount,
    atRiskDevices
  };
}

async function extractValidatedAgentBundle(
  tarBuf: Buffer,
  family: AgentFamily,
  stagingDir: string
): Promise<string[]> {
  const spec = AGENT_SLOT_SPECS[family];
  fs.mkdirSync(stagingDir, { recursive: true, mode: 0o700 });
  const tmpTar = path.join(stagingDir, `.bundle-${crypto.randomUUID()}.tar.gz`);
  try {
    fs.writeFileSync(tmpTar, tarBuf, { mode: 0o600 });
    const { stdout: listingStdout } = await execFileAsync('tar', ['-tzf', tmpTar], { timeout: 30_000 });
    const { stdout: verboseStdout } = await execFileAsync('tar', ['-tvzf', tmpTar], { timeout: 30_000 });
    if (
      !validateTarBundleEntries(listingStdout, spec.allowedFiles) ||
      !validateTarBundleVerboseEntries(verboseStdout, spec.allowedFiles)
    ) {
      throw new Error(`Invalid or unsafe archive contents for ${spec.label} bundle.`);
    }
    // Enforce cumulative uncompressed extraction byte cap (anti-gzip-bomb)
    const MAX_AGENT_BUNDLE_UNCOMPRESSED = 256 * 1024 * 1024;
    let totalListedBytes = 0;
    for (const line of verboseStdout.split(/\r?\n/)) {
      const m = /^\S+\s+\S+\s+(\d+)\s+/.exec(line.trim());
      if (m) totalListedBytes += Number(m[1]) || 0;
    }
    if (totalListedBytes > MAX_AGENT_BUNDLE_UNCOMPRESSED) {
      throw new Error(`Archive exceeds maximum uncompressed size limit for ${spec.label} bundle.`);
    }

    await execFileAsync(
      'tar',
      ['-xzf', tmpTar, '--no-same-owner', '--no-same-permissions', '-C', stagingDir],
      { timeout: 60_000 }
    );
  } finally {
    try {
      if (fs.existsSync(tmpTar)) fs.unlinkSync(tmpTar);
    } catch {}
  }

  const extractedFiles: string[] = [];
  for (const name of spec.allowedFiles) {
    const filePath = path.join(stagingDir, name);
    if (!fs.existsSync(filePath)) continue;
    const lst = fs.lstatSync(filePath);
    if (lst.isSymbolicLink() || !lst.isFile()) {
      throw new Error(`Unexpected non-regular file '${name}' in ${spec.label} bundle.`);
    }
    const headBuf = Buffer.alloc(4);
    const fd = fs.openSync(filePath, 'r');
    let bytesRead = 0;
    try {
      bytesRead = fs.readSync(fd, headBuf, 0, 4, 0);
    } finally {
      fs.closeSync(fd);
    }
    if (bytesRead < 4 || lst.size < 4096 || !matchesExpectedMagic(headBuf, spec.magicKind, lst.size)) {
      throw new Error(`Binary '${name}' failed ${spec.magicKind.toUpperCase()} header or size validation.`);
    }
    fs.chmodSync(filePath, spec.fileMode);
    extractedFiles.push(name);
  }

  for (const req of spec.requiredFiles) {
    if (!extractedFiles.includes(req)) {
      throw new Error(`Archive missing required binary '${req}' for ${spec.label}.`);
    }
  }

  return extractedFiles;
}

async function afterSlotMutated(family: AgentFamily): Promise<void> {
  invalidateAgentSlotsStatusCache();
  try {
    const { clearOtaPlatformCache } = await import('./agentRollout.js');
    clearOtaPlatformCache();
  } catch {}
  try {
    const { invalidateOtaShaCache } = await import('../agent/checkinProcessor.js');
    invalidateOtaShaCache();
  } catch {}
  if (family === 'windows') {
    try {
      const { codeSigningService } = await import('../signing/index.js');
      codeSigningService.clearSignedTemplateCache();
      await codeSigningService.autoResignTemplatesOnVersionUpdate(true, getActiveWindowsSigningStampKey());
    } catch {}
  }
}

const slotMutationLocks = new Map<AgentFamily, Promise<void>>();

async function withAgentSlotLock<T>(family: AgentFamily, fn: () => Promise<T>): Promise<T> {
  const prev = slotMutationLocks.get(family) || Promise.resolve();
  let release!: () => void;
  const gate = new Promise<void>((resolve) => {
    release = resolve;
  });
  const chained = prev.then(() => gate);
  slotMutationLocks.set(family, chained);
  await prev;
  try {
    return await fn();
  } finally {
    release();
    if (slotMutationLocks.get(family) === chained) {
      slotMutationLocks.delete(family);
    }
  }
}

function swapStagingIntoActiveSlot(family: AgentFamily, stagingDir: string, meta: AgentSlotMetadata): void {
  fs.mkdirSync(getAgentSlotsRootDir(), { recursive: true, mode: 0o700 });
  fs.writeFileSync(path.join(stagingDir, 'metadata.json'), JSON.stringify(meta, null, 2), { mode: 0o600 });
  const activeDir = getAgentSlotDir(family);
  const prevDir = getAgentSlotPrevDir(family);

  if (fs.existsSync(prevDir)) {
    fs.rmSync(prevDir, { recursive: true, force: true });
  }
  if (fs.existsSync(activeDir)) {
    fs.renameSync(activeDir, prevDir);
  }
  try {
    fs.renameSync(stagingDir, activeDir);
    fs.chmodSync(activeDir, 0o755);
  } catch (err) {
    if (!fs.existsSync(activeDir) && fs.existsSync(prevDir)) {
      try {
        fs.renameSync(prevDir, activeDir);
      } catch {}
    }
    throw err;
  }
}

export async function installAgentSlotFromUpload(
  family: AgentFamily,
  opts: {
    base64Data: string;
    filename?: string;
    version?: string;
    commit?: string;
    minSupportedAgentVersion?: string;
    actor?: string;
  }
): Promise<{ success: boolean; slot: AgentSlotMetadata }> {
  const cleanB64 = String(opts.base64Data || '').replace(/^data:[^;]+;base64,/, '').trim();
  if (!cleanB64) {
    throw new Error('Archive data is required.');
  }
  const tarBuf = Buffer.from(cleanB64, 'base64');
  if (tarBuf.length < 4096 || tarBuf.length > MAX_AGENT_BUNDLE_BYTES) {
    throw new Error(`Uploaded bundle size (${tarBuf.length} bytes) is out of range.`);
  }
  const bundleSha256 = crypto.createHash('sha256').update(tarBuf).digest('hex');
  return withAgentSlotLock(family, async () => {
    const stagingDir = getAgentSlotStagingDir(family);
    setSlotProgress(family, {
      active: true,
      operation: 'upload',
      phase: 'extracting',
      label: 'Validating & extracting uploaded bundle...',
      percent: 35,
      downloadedBytes: tarBuf.length,
      totalBytes: tarBuf.length,
      startedAt: new Date().toISOString(),
      error: null
    });
    try {
      const files = await extractValidatedAgentBundle(tarBuf, family, stagingDir);
      setSlotProgress(family, { phase: 'activating', label: 'Activating & signing agent slot...', percent: 85 });
      const meta: AgentSlotMetadata = {
        family,
        version: cleanSlotSemver(opts.version) || cleanSlotSemver(APP_VERSION) || APP_VERSION,
        commit: String(opts.commit || 'manual').trim().slice(0, 12) || 'manual',
        channel: getAgentSlotChannels()[family],
        source: 'manual_upload',
        releaseTag: opts.filename ? path.basename(String(opts.filename)).slice(0, 80) : 'manual-upload',
        bundleSha256,
        minSupportedAgentVersion:
          cleanSlotSemver(opts.minSupportedAgentVersion) || MIN_SUPPORTED_AGENT_VERSION,
        protocolVersion: 3,
        installedAt: new Date().toISOString(),
        publishedAt: new Date().toISOString(),
        files
      };
      swapStagingIntoActiveSlot(family, stagingDir, meta);
      await afterSlotMutated(family);

      db.prepare(`
        INSERT INTO audit_logs (id, username, device_id, action, details)
        VALUES (?, ?, NULL, 'Agent Slot Updated (Upload)', ?)
      `).run(
        `aud-slot-${crypto.randomUUID()}`,
        opts.actor || 'admin',
        `Updated ${family} agent slot to v${meta.version} from manual bundle upload (sha256=${bundleSha256.slice(0, 12)}).`
      );
      setSlotProgress(family, { active: false, phase: 'completed', label: 'Upload activated', percent: 100 });
      return { success: true, slot: meta };
    } catch (err: any) {
      setSlotProgress(family, { active: false, phase: 'failed', label: 'Upload failed', error: err?.message || 'Upload failed' });
      throw err;
    } finally {
      try {
        if (fs.existsSync(stagingDir)) fs.rmSync(stagingDir, { recursive: true, force: true });
      } catch {}
    }
  });
}

export async function installAgentSlotFromGithub(
  family: AgentFamily,
  opts: { channel?: AgentSlotChannel; actor?: string } = {}
): Promise<{ success: boolean; slot: AgentSlotMetadata }> {
  setSlotProgress(family, {
    active: true,
    operation: 'github',
    phase: 'catalog',
    label: 'Fetching GitHub release catalog...',
    percent: 5,
    downloadedBytes: 0,
    totalBytes: null,
    startedAt: new Date().toISOString(),
    error: null
  });
  try {
  const catalog = await refreshAgentSlotsCatalog(true);
  const channels = getAgentSlotChannels();
  const targetChannel: AgentSlotChannel = opts.channel === 'alpha' || (!opts.channel && channels[family] === 'alpha') ? 'alpha' : 'stable';
  const candidate =
    targetChannel === 'alpha' ? catalog.alpha[family] : catalog.stable[family].latestAvailable;

  if (!candidate) {
    const pendingTag = targetChannel === 'stable' ? catalog.stable[family].latestTag : 'alpha-agents';
    throw new Error(
      pendingTag
        ? `No ${targetChannel} bundle asset is published yet for ${AGENT_SLOT_SPECS[family].label} (${pendingTag} CI build may still be running).`
        : `No ${targetChannel} release bundle found for ${AGENT_SLOT_SPECS[family].label} on ${GITHUB_REPO}.`
    );
  }

  setSlotProgress(family, {
    phase: 'downloading',
    label: `Downloading ${AGENT_SLOT_SPECS[family].bundleAsset}...`,
    percent: 10
  });
  const tarRes = await safeOutboundFetch(candidate.downloadUrl, {
    method: 'GET',
    timeoutMs: 45_000,
    maxBytes: MAX_AGENT_BUNDLE_BYTES,
    maxRedirects: 5,
    headers: { 'User-Agent': `Vitrine-RMM/${APP_VERSION}` },
    onProgress: (downloaded, total) => {
      const pct = total && total > 0 ? Math.min(70, 10 + Math.round((downloaded / total) * 60)) : Math.min(68, 10 + Math.round(downloaded / (512 * 1024)));
      setSlotProgress(family, {
        phase: 'downloading',
        label: `Downloading ${AGENT_SLOT_SPECS[family].bundleAsset}...`,
        percent: pct,
        downloadedBytes: downloaded,
        totalBytes: total
      });
    }
  });
  if (!tarRes.ok || !tarRes.bodyBuffer || tarRes.bodyBuffer.length < 4096) {
    throw new Error(`Failed downloading ${AGENT_SLOT_SPECS[family].bundleAsset} (HTTP ${tarRes.status}).`);
  }

  setSlotProgress(family, { phase: 'verifying', label: 'Verifying SHA-256 checksum...', percent: 75 });
  if (!candidate.sha256Url) {
    throw new Error(`Missing SHA-256 manifest URL for ${candidate.releaseTag}.`);
  }
  const shaRes = await safeOutboundFetch(candidate.sha256Url, {
    method: 'GET',
    timeoutMs: 10_000,
    maxBytes: 16_384,
    maxRedirects: 5,
    headers: { 'User-Agent': `Vitrine-RMM/${APP_VERSION}` }
  });
  if (!shaRes.ok || !shaRes.bodyBuffer) {
    throw new Error(`Failed fetching SHA-256 checksum manifest for ${candidate.releaseTag}.`);
  }

  const expectedSha = parseBundleSha256Manifest(
    shaRes.bodyBuffer.toString('utf8'),
    AGENT_SLOT_SPECS[family].bundleAsset
  );
  if (!/^[0-9a-f]{64}$/.test(expectedSha)) {
    throw new Error(`Invalid or unmatched SHA-256 manifest entry for ${AGENT_SLOT_SPECS[family].bundleAsset}.`);
  }
  const actualSha = crypto.createHash('sha256').update(tarRes.bodyBuffer).digest('hex').toLowerCase();
  if (!crypto.timingSafeEqual(Buffer.from(actualSha, 'ascii'), Buffer.from(expectedSha, 'ascii'))) {
    throw new Error(`Downloaded ${AGENT_SLOT_SPECS[family].bundleAsset} failed SHA-256 verification.`);
  }

  return await withAgentSlotLock(family, async () => {
    const stagingDir = getAgentSlotStagingDir(family);
    try {
      setSlotProgress(family, { phase: 'extracting', label: 'Extracting & validating binaries...', percent: 84 });
      const files = await extractValidatedAgentBundle(tarRes.bodyBuffer, family, stagingDir);
      setSlotProgress(family, { phase: 'activating', label: 'Activating & signing agent slot...', percent: 92 });
      const meta: AgentSlotMetadata = {
        family,
        version: candidate.version,
        commit: candidate.commit || candidate.releaseTag,
        channel: targetChannel,
        source: 'github_release',
        releaseTag: candidate.releaseTag,
        bundleSha256: actualSha,
        minSupportedAgentVersion: candidate.minSupportedAgentVersion || MIN_SUPPORTED_AGENT_VERSION,
        protocolVersion: 3,
        installedAt: new Date().toISOString(),
        publishedAt: candidate.publishedAt || new Date().toISOString(),
        files
      };
      swapStagingIntoActiveSlot(family, stagingDir, meta);
      await afterSlotMutated(family);

      db.prepare(`
        INSERT INTO audit_logs (id, username, device_id, action, details)
        VALUES (?, ?, NULL, 'Agent Slot Updated (GitHub)', ?)
      `).run(
        `aud-slot-${crypto.randomUUID()}`,
        opts.actor || 'admin',
        `Updated ${family} agent slot to v${meta.version} (${meta.releaseTag}, channel=${targetChannel}).`
      );
      setSlotProgress(family, { active: false, phase: 'completed', label: 'Slot updated', percent: 100 });
      return { success: true, slot: meta };
    } finally {
      try {
        if (fs.existsSync(stagingDir)) fs.rmSync(stagingDir, { recursive: true, force: true });
      } catch {}
    }
  });
  } catch (err: any) {
    setSlotProgress(family, { active: false, phase: 'failed', label: 'Update failed', error: err?.message || 'Update failed' });
    throw err;
  }
}

export async function compileAgentSlotLocally(
  family: AgentFamily,
  actor = 'admin'
): Promise<{ success: boolean; slot: AgentSlotMetadata }> {
  if (family === 'macos') {
    throw new Error('macOS universal agents cannot be compiled locally on a Linux host; use Update from GitHub or Upload Bundle.');
  }
  const repoCandidates = [path.resolve(__dirname, '../../..'), path.resolve(__dirname, '../../../..')];
  const repoRoot = repoCandidates.find((r) => fs.existsSync(path.join(r, 'backend', 'windows-agent', 'build.sh'))) || null;
  if (!repoRoot) {
    throw new Error('Local source checkout unavailable in this deployment (Docker container mode); use Update from GitHub or Upload Bundle.');
  }
  const backendDir = path.join(repoRoot, 'backend');
  const scriptRel = family === 'windows' ? 'windows-agent/build.sh' : 'posix-agent/build.sh';
  setSlotProgress(family, {
    active: true,
    operation: 'local',
    phase: 'compiling',
    label: `Compiling native ${AGENT_SLOT_SPECS[family].label}...`,
    percent: 20,
    downloadedBytes: 0,
    totalBytes: null,
    startedAt: new Date().toISOString(),
    error: null
  });
  try {
    await execFileAsync('bash', [scriptRel], { cwd: backendDir, timeout: 180_000 });
  } catch (err: any) {
    setSlotProgress(family, { active: false, phase: 'failed', label: 'Compile failed', error: err?.message || 'Compile failed' });
    throw err;
  }
  setSlotProgress(family, { phase: 'activating', label: 'Validating & activating compiled binaries...', percent: 85 });

  const builtDir = path.join(backendDir, 'dist', family === 'windows' ? 'windows-agents' : 'posix-agents');
  const spec = AGENT_SLOT_SPECS[family];
  const stagingDir = getAgentSlotStagingDir(family);
  try {
    fs.mkdirSync(stagingDir, { recursive: true, mode: 0o700 });
    const files: string[] = [];
    const hash = crypto.createHash('sha256');
    for (const name of spec.allowedFiles) {
      const src = path.join(builtDir, name);
      if (!fs.existsSync(src) || !fs.statSync(src).isFile()) continue;
      const dst = path.join(stagingDir, name);
      fs.copyFileSync(src, dst);
      fs.chmodSync(dst, spec.fileMode);
      hash.update(fs.readFileSync(dst));
      files.push(name);
    }
    for (const req of spec.requiredFiles) {
      if (!files.includes(req)) {
        throw new Error(`Local build did not produce required binary '${req}'.`);
      }
    }
    const meta: AgentSlotMetadata = {
      family,
      version: cleanSlotSemver(APP_VERSION) || APP_VERSION,
      commit: APP_INSTALLED_COMMIT,
      channel: getAgentSlotChannels()[family],
      source: 'local_build',
      releaseTag: `local-${APP_INSTALLED_COMMIT}`,
      bundleSha256: hash.digest('hex'),
      minSupportedAgentVersion: MIN_SUPPORTED_AGENT_VERSION,
      protocolVersion: 3,
      installedAt: new Date().toISOString(),
      publishedAt: new Date().toISOString(),
      files
    };
    swapStagingIntoActiveSlot(family, stagingDir, meta);
    await afterSlotMutated(family);

    db.prepare(`
      INSERT INTO audit_logs (id, username, device_id, action, details)
      VALUES (?, ?, NULL, 'Agent Slot Compiled Locally', ?)
    `).run(
      `aud-slot-${crypto.randomUUID()}`,
      actor,
      `Locally compiled ${family} agent slot v${meta.version} (${meta.commit}).`
    );
    setSlotProgress(family, { active: false, phase: 'completed', label: 'Local build activated', percent: 100 });
    return { success: true, slot: meta };
  } catch (err: any) {
    setSlotProgress(family, { active: false, phase: 'failed', label: 'Activation failed', error: err?.message || 'Activation failed' });
    throw err;
  } finally {
    try {
      if (fs.existsSync(stagingDir)) fs.rmSync(stagingDir, { recursive: true, force: true });
    } catch {}
  }
}

export async function rollbackAgentSlot(
  family: AgentFamily,
  opts: { mode?: 'previous' | 'bundled'; actor?: string } = {}
): Promise<{ success: boolean; mode: 'previous' | 'bundled'; activeVersion: string | null }> {
  return withAgentSlotLock(family, async () => {
    const activeDir = getAgentSlotDir(family);
    const prevDir = getAgentSlotPrevDir(family);
    const usePrevious = opts.mode !== 'bundled' && fs.existsSync(path.join(prevDir, 'metadata.json'));

    if (usePrevious) {
      const tmpOld = path.join(getAgentSlotsRootDir(), `.${family}.old.${crypto.randomUUID().slice(0, 8)}`);
      if (fs.existsSync(activeDir)) fs.renameSync(activeDir, tmpOld);
      try {
        fs.renameSync(prevDir, activeDir);
        if (fs.existsSync(tmpOld)) fs.rmSync(tmpOld, { recursive: true, force: true });
      } catch (err) {
        if (!fs.existsSync(activeDir) && fs.existsSync(tmpOld)) fs.renameSync(tmpOld, activeDir);
        throw err;
      }
    } else {
      if (fs.existsSync(activeDir)) fs.rmSync(activeDir, { recursive: true, force: true });
      if (fs.existsSync(prevDir)) fs.rmSync(prevDir, { recursive: true, force: true });
    }

    await afterSlotMutated(family);
    const activeVersion = getActiveAgentSlotVersion(family);
    db.prepare(`
      INSERT INTO audit_logs (id, username, device_id, action, details)
      VALUES (?, ?, NULL, 'Agent Slot Rolled Back', ?)
    `).run(
      `aud-slot-${crypto.randomUUID()}`,
      opts.actor || 'admin',
      `Rolled back ${family} agent slot (mode=${usePrevious ? 'previous' : 'bundled'}, active=${activeVersion || 'none'}).`
    );
    return { success: true, mode: usePrevious ? 'previous' : 'bundled', activeVersion };
  });
}

export async function getAgentSlotsStatus(forceRefresh = false): Promise<{
  deploymentMode: 'docker' | 'bare_metal';
  dockerAgentUpdatesSupported: boolean;
  serverVersion: string;
  serverChannel: 'stable' | 'alpha';
  serverCommit: string;
  minSupportedAgentVersion: string;
  protocolVersion: number;
  supportedProtocolVersions: number[];
  upstreamSource: 'github_live' | 'disk_cache' | 'none';
  catalogFetchedAt: string | null;
  catalogError: GitHubCatalogError | null;
  slots: Record<AgentFamily, AgentSlotStatusView>;
}> {
  const catalog = await refreshAgentSlotsCatalog(forceRefresh);
  const channels = getAgentSlotChannels();
  const serverCommit = resolveLiveServerCommit();
  let devFp = '';
  try {
    const ds = db
      .prepare(
        "SELECT COUNT(*) as c, COALESCE(SUM(CASE WHEN COALESCE(companion_installed, 0) = 1 THEN 1 ELSE 0 END), 0) as ci, COALESCE(MAX(last_seen), '') as m, COALESCE(MAX(companion_version), '') as v FROM devices WHERE COALESCE(lifecycle_state, 'active') = 'active'"
      )
      .get() as { c?: number; ci?: number; m?: string; v?: string } | undefined;
    devFp = `${ds?.c || 0}:${ds?.ci || 0}:${ds?.m || ''}:${ds?.v || ''}`;
  } catch {}
  const slotMetaFp = (['windows', 'linux', 'macos'] as AgentFamily[])
    .map((f) => {
      const m = readAgentSlotMetadata(f);
      const hasPrev = fs.existsSync(path.join(getAgentSlotPrevDir(f), 'metadata.json'));
      return `${f}:${m?.version || ''}:${m?.installedAt || ''}:${hasPrev ? 1 : 0}`;
    })
    .join(',');
  const fp = [
    JSON.stringify(channels),
    catalog.fetchedAtMs,
    catalog.source,
    catalog.catalogError?.kind || '',
    catalog.catalogError?.resetAt || '',
    slotMetaFp,
    devFp
  ].join('|');
  if (
    !forceRefresh &&
    memoizedSlotsStatus &&
    memoizedSlotsStatus.fingerprint === fp &&
    Date.now() < memoizedSlotsStatus.expiresAt
  ) {
    return memoizedSlotsStatus.value;
  }

  const isDocker = process.env.VITRINE_DOCKER === 'true' || fs.existsSync('/.dockerenv');
  const repoRoot = [path.resolve(__dirname, '../../..'), path.resolve(__dirname, '../../../..')].find((r) =>
    fs.existsSync(path.join(r, 'backend', 'windows-agent', 'build.sh'))
  ) || null;
  const hasRepoRoot = Boolean(repoRoot);

  const slots = {} as Record<AgentFamily, AgentSlotStatusView>;
  for (const fam of ['windows', 'linux', 'macos'] as AgentFamily[]) {
    const spec = AGENT_SLOT_SPECS[fam];
    const channel = channels[fam];
    const overrideMeta = readAgentSlotMetadata(fam);
    const hasOverride = Boolean(
      overrideMeta && getActiveAgentSlotBinaryPath(fam, spec.requiredFiles[0])
    );
    const bundledDir = resolveBundledFamilyDir(fam);
    const bundledAvailable = Boolean(bundledDir);
    const legacyMac = fam === 'macos' ? readLegacyMacosCacheInfo() : null;
    const hasRollback = fs.existsSync(path.join(getAgentSlotPrevDir(fam), 'metadata.json'));

    let installedVersion: string | null = null;
    let installedCommit: string | null = null;
    let source: AgentSlotStatusView['source'] = 'missing';
    let releaseTag: string | null = null;
    let installedAt: string | null = null;
    let filesCount = 0;

    if (hasOverride && overrideMeta) {
      installedVersion = cleanSlotSemver(overrideMeta.version) || overrideMeta.version;
      installedCommit = overrideMeta.commit;
      source =
        overrideMeta.source === 'manual_upload'
          ? 'slot_upload'
          : overrideMeta.source === 'local_build'
            ? 'slot_local'
            : 'slot_github';
      releaseTag = overrideMeta.releaseTag;
      installedAt = overrideMeta.installedAt;
      filesCount = Array.isArray(overrideMeta.files) ? overrideMeta.files.length : 0;
    } else if (bundledDir) {
      installedVersion = cleanSlotSemver(APP_VERSION) || APP_VERSION;
      installedCommit = APP_INSTALLED_COMMIT;
      source = 'bundled';
      for (const name of spec.allowedFiles) {
        if (fs.existsSync(path.join(bundledDir, name))) filesCount++;
      }
    } else if (legacyMac) {
      installedVersion = legacyMac.version;
      installedCommit = null;
      source = 'legacy_cache';
      for (const name of spec.allowedFiles) {
        if (fs.existsSync(path.join(legacyMac.dir, name))) filesCount++;
      }
    }

    const latestAvailable =
      channel === 'alpha' ? catalog.alpha[fam] : catalog.stable[fam].latestAvailable;
    const latestReleaseTag =
      channel === 'alpha' ? (catalog.alpha[fam] ? 'alpha-agents' : null) : catalog.stable[fam].latestTag;

    let pendingCiBuild = false;
    let pendingReleaseTag: string | null = null;
    if (channel === 'stable' && latestReleaseTag) {
      const tagParsed = parseReleaseTagForFamily(latestReleaseTag, fam);
      if (tagParsed) {
        if (!latestAvailable || compareSlotSemver(tagParsed.version, latestAvailable.version) > 0) {
          pendingCiBuild = true;
          pendingReleaseTag = latestReleaseTag;
        }
      }
    }

    const commitRelations: Record<string, CommitRelation> = {};
    const changedFilesByPair: Record<string, string[]> = {};
    if (channel === 'alpha' && latestAvailable) {
      const remSha7 = normShortSha(latestAvailable.commit);
      const instSha7 = normShortSha(installedCommit);
      const srvSha7 = normShortSha(serverCommit);
      const pairsToCheck: Array<[string, string]> = [];
      if (remSha7 && instSha7 && remSha7 !== instSha7) pairsToCheck.push([instSha7, remSha7]);
      if (remSha7 && srvSha7 && remSha7 !== srvSha7) pairsToCheck.push([remSha7, srvSha7]);
      if (instSha7 && srvSha7 && instSha7 !== srvSha7 && instSha7 !== remSha7) {
        pairsToCheck.push([instSha7, srvSha7]);
      }
      for (const [baseSha, headSha] of pairsToCheck) {
        const localRel = compareCommitsAuthoritative(headSha, baseSha, {
          mainCommits: catalog.mainCommits,
          repoRoot: hasRepoRoot ? repoRoot : null
        });
        if (localRel === 'unknown' || (!hasRepoRoot && headSha === srvSha7)) {
          const cmp = await resolveGitHubCommitCompare(baseSha, headSha);
          commitRelations[`${baseSha}..${headSha}`] = localRel === 'unknown' ? cmp.rel : localRel;
          if (Array.isArray(cmp.changedFiles)) {
            changedFilesByPair[`${baseSha}..${headSha}`] = cmp.changedFiles;
          }
        } else {
          commitRelations[`${baseSha}..${headSha}`] = localRel;
        }
      }
    }

    const alignment = computeAgentSlotAlignment({
      family: fam,
      channel,
      serverVersion: APP_VERSION,
      serverCommit,
      installedVersion,
      installedCommit,
      installedAt,
      installedPublishedAt: overrideMeta?.publishedAt || null,
      latestAvailable,
      mainCommits: catalog.mainCommits,
      repoRoot: hasRepoRoot ? repoRoot : null,
      commitRelations,
      changedFilesByPair
    });

    const updateAvailable = Boolean(latestAvailable) && (!installedVersion || alignment.remoteVsInstalled === 'newer');

    const preflight = getAgentSlotUpdatePreflight(fam, {
      targetVersion: latestAvailable?.version || installedVersion || APP_VERSION,
      minSupportedOverride: latestAvailable?.minSupportedAgentVersion
    });

    slots[fam] = {
      family: fam,
      label: spec.label,
      channel,
      installedVersion,
      installedCommit,
      source,
      releaseTag,
      installedAt,
      filesCount,
      hasOverride,
      hasRollback,
      bundledAvailable,
      canLocalCompile: !isDocker && hasRepoRoot && fam !== 'macos',
      latestAvailable,
      latestReleaseTag,
      pendingCiBuild,
      pendingReleaseTag,
      updateAvailable,
      alignment,
      preflight
    };
  }

  const settingsCh = (db.prepare('SELECT update_channel FROM settings WHERE id = 1').get() as { update_channel?: string } | undefined)?.update_channel;
  const serverChannel: 'stable' | 'alpha' = settingsCh === 'alpha' ? 'alpha' : 'stable';
  const result = {
    deploymentMode: (isDocker ? 'docker' : 'bare_metal') as 'docker' | 'bare_metal',
    dockerAgentUpdatesSupported: true,
    serverVersion: APP_VERSION,
    serverChannel,
    serverCommit,
    minSupportedAgentVersion: MIN_SUPPORTED_AGENT_VERSION,
    protocolVersion: 3,
    supportedProtocolVersions: SUPPORTED_PROTOCOL_VERSIONS,
    upstreamSource: catalog.source,
    catalogFetchedAt: catalog.fetchedAtMs > 0 ? new Date(catalog.fetchedAtMs).toISOString() : null,
    catalogError: catalog.catalogError || null,
    slots
  };
  memoizedSlotsStatus = { fingerprint: fp, expiresAt: Date.now() + 15_000, value: result };
  return result;
}
