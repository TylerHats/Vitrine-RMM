import crypto from 'crypto';
import { db } from '../../db/index.js';
import { decryptVaultSecret, encryptVaultSecret } from '../vault/index.js';
import { executeOnDevice } from '../meshcentral/index.js';
import { quoteBashLiteral, quotePowerShellLiteral } from '../agent/installerGenerator.js';

export interface BackupStorageTargetRecord {
  id: string;
  tenant_id: string | null;
  name: string;
  target_type: 'local' | 'smb' | 'nfs' | 's3';
  endpoint_or_path: string;
  bucket_or_share: string;
  username: string;
  has_secret: boolean;
  has_restic_password: boolean;
  retention_daily: number;
  retention_weekly: number;
  status: string;
  created_at: string;
}

export function listBackupStorageTargets(allowedTenants: string[] | null, tenantId?: string | null): BackupStorageTargetRecord[] {
  const rows = db.prepare('SELECT * FROM backup_storage_targets ORDER BY created_at DESC').all() as any[];
  return rows
    .filter((r) => {
      if (allowedTenants !== null && r.tenant_id && !allowedTenants.includes(r.tenant_id)) return false;
      if (tenantId && tenantId !== 'all' && r.tenant_id && r.tenant_id !== tenantId) return false;
      return true;
    })
    .map((r) => ({
      id: r.id,
      tenant_id: r.tenant_id || null,
      name: r.name,
      target_type: r.target_type,
      endpoint_or_path: r.endpoint_or_path,
      bucket_or_share: r.bucket_or_share || '',
      username: r.username || '',
      has_secret: Boolean(r.secret_encrypted),
      has_restic_password: Boolean(r.restic_password_encrypted),
      retention_daily: Number(r.retention_daily || 7),
      retention_weekly: Number(r.retention_weekly || 4),
      status: r.status || 'Ready',
      created_at: r.created_at
    }));
}

export function createBackupStorageTarget(params: {
  tenantId?: string | null;
  name: string;
  targetType: 'local' | 'smb' | 'nfs' | 's3';
  endpointOrPath: string;
  bucketOrShare?: string;
  username?: string;
  secret?: string;
  resticPassword: string;
  retentionDaily?: number;
  retentionWeekly?: number;
}) {
  if (!params.name?.trim() || !params.endpointOrPath?.trim() || !params.resticPassword?.trim()) {
    throw new Error('Target name, repository endpoint/path, and Restic repository password are required.');
  }
  const id = `btgt-${crypto.randomUUID().slice(0, 8)}`;
  const encSecret = params.secret?.trim() ? encryptVaultSecret(params.secret.trim()) : null;
  const encResticPw = encryptVaultSecret(params.resticPassword.trim());

  db.prepare(`
    INSERT INTO backup_storage_targets (
      id, tenant_id, name, target_type, endpoint_or_path, bucket_or_share, username,
      secret_encrypted, restic_password_encrypted, retention_daily, retention_weekly
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    id,
    params.tenantId || null,
    params.name.trim(),
    params.targetType,
    params.endpointOrPath.trim(),
    String(params.bucketOrShare || '').trim(),
    String(params.username || '').trim(),
    encSecret,
    encResticPw,
    Math.max(1, Number(params.retentionDaily || 7)),
    Math.max(1, Number(params.retentionWeekly || 4))
  );
  return listBackupStorageTargets(null).find((t) => t.id === id);
}

function buildResticRepoString(target: any): string {
  const ep = String(target.endpoint_or_path || '').trim();
  const bucket = String(target.bucket_or_share || '').trim();
  if (target.target_type === 's3') {
    const cleanEp = ep.replace(/^https?:\/\//i, '');
    return `s3:https://${cleanEp}${bucket ? `/${bucket.replace(/^\/+/, '')}` : ''}`;
  }
  return ep;
}

function buildResticEnvPreamblePosix(target: any): string {
  const repo = buildResticRepoString(target);
  const resticPw = decryptVaultSecret(target.restic_password_encrypted) || '';
  const secret = decryptVaultSecret(target.secret_encrypted) || '';
  const user = String(target.username || '');
  let env = `export RESTIC_REPOSITORY=${quoteBashLiteral(repo)}\nexport RESTIC_PASSWORD=${quoteBashLiteral(resticPw)}\n`;
  if (target.target_type === 's3' && user && secret) {
    env += `export AWS_ACCESS_KEY_ID=${quoteBashLiteral(user)}\nexport AWS_SECRET_ACCESS_KEY=${quoteBashLiteral(secret)}\n`;
  }
  return env;
}

function buildResticEnvPreambleWindows(target: any): string {
  const repo = buildResticRepoString(target);
  const resticPw = decryptVaultSecret(target.restic_password_encrypted) || '';
  const secret = decryptVaultSecret(target.secret_encrypted) || '';
  const user = String(target.username || '');
  let env = `$env:RESTIC_REPOSITORY = ${quotePowerShellLiteral(repo)}\n$env:RESTIC_PASSWORD = ${quotePowerShellLiteral(resticPw)}\n`;
  if (target.target_type === 's3' && user && secret) {
    env += `$env:AWS_ACCESS_KEY_ID = ${quotePowerShellLiteral(user)}\n$env:AWS_SECRET_ACCESS_KEY = ${quotePowerShellLiteral(secret)}\n`;
  }
  return env;
}

export async function runEndpointResticBackup(params: {
  device: any;
  targetId?: string;
  includePaths?: string[];
  excludePaths?: string[];
  actorUsername?: string;
}) {
  const dev = params.device;
  const targets = db.prepare('SELECT * FROM backup_storage_targets').all() as any[];
  const target =
    (params.targetId ? targets.find((t) => t.id === params.targetId) : targets.find((t) => !t.tenant_id || t.tenant_id === dev.tenant_id)) ||
    null;
  if (!target) {
    throw new Error('No Restic backup storage target configured. Add a Local/SMB/NFS/S3 target first.');
  }

  const isWin = String(dev.os_type || '').toLowerCase() === 'windows';
  const defaultPaths = isWin ? ['C:\\Users', 'C:\\ProgramData'] : ['/etc', '/home'];
  const includeList = (Array.isArray(params.includePaths) && params.includePaths.length > 0 ? params.includePaths : defaultPaths).map((p) => String(p).trim()).filter(Boolean);
  const excludeList = (Array.isArray(params.excludePaths) ? params.excludePaths : ['*.tmp', 'node_modules', '.cache']).map((p) => String(p).trim()).filter(Boolean);

  const jobId = `bjob-${crypto.randomUUID().slice(0, 8)}`;
  db.prepare(`
    INSERT INTO device_backup_jobs (id, device_id, policy_id, engine, status, details, executed_at, hostname)
    VALUES (?, ?, ?, 'restic', 'Running', ?, CURRENT_TIMESTAMP, ?)
  `).run(jobId, dev.id, target.id, `Restic snapshot -> ${target.name} (${includeList.join(', ')})`, dev.hostname);

  const cmd = isWin
    ? `
${buildResticEnvPreambleWindows(target)}
$binDir = "$env:ProgramData\\VitrineRMM\\bin"
$resticExe = (Get-Command restic -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty Source)
if (-not $resticExe -and (Test-Path "$binDir\\restic.exe")) { $resticExe = "$binDir\\restic.exe" }
if (-not $resticExe) {
  New-Item -ItemType Directory -Force -Path $binDir | Out-Null
  winget install --id restic.restic --silent --accept-package-agreements --accept-source-agreements 2>$null | Out-Null
  $resticExe = (Get-Command restic -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty Source)
}
if (-not $resticExe) { throw "Restic binary missing and auto-install failed" }
& $resticExe snapshots --json 2>$null | Out-Null
if ($LASTEXITCODE -ne 0) { & $resticExe init | Out-Null }
$paths = @(${includeList.map((p) => quotePowerShellLiteral(p)).join(', ')})
$exArgs = @(${excludeList.map((e) => `'--exclude', ${quotePowerShellLiteral(e)}`).join(', ')})
$out = & $resticExe backup $paths @exArgs --json 2>&1 | Out-String
$exit = $LASTEXITCODE
if ($exit -eq 0) {
  & $resticExe forget --keep-daily ${Number(target.retention_daily || 7)} --keep-weekly ${Number(target.retention_weekly || 4)} --prune 2>$null | Out-Null
}
Write-Output $out
exit $exit
`
    : `
set -e
${buildResticEnvPreamblePosix(target)}
if ! command -v restic >/dev/null 2>&1; then
  if command -v apt-get >/dev/null 2>&1; then DEBIAN_FRONTEND=noninteractive apt-get update -qq && apt-get install -y -qq restic
  elif command -v dnf >/dev/null 2>&1; then dnf install -y -q restic
  elif command -v brew >/dev/null 2>&1; then brew install restic
  fi
fi
restic snapshots --json >/dev/null 2>&1 || restic init
restic backup ${includeList.map((p) => quoteBashLiteral(p)).join(' ')} ${excludeList.map((e) => `--exclude=${quoteBashLiteral(e)}`).join(' ')} --json
restic forget --keep-daily ${Number(target.retention_daily || 7)} --keep-weekly ${Number(target.retention_weekly || 4)} --prune >/dev/null 2>&1 || true
`;

  const execRes = await executeOnDevice(dev.id, cmd, { runAs: 'system', timeoutMs: 60000 });
  const ok = Boolean(execRes.live && execRes.exitCode === 0);
  db.prepare(`
    UPDATE device_backup_jobs
    SET status = ?, output = ?, completed_at = CURRENT_TIMESTAMP
    WHERE id = ?
  `).run(execRes.live ? (ok ? 'Completed' : 'Failed') : 'Queued', String(execRes.output || '').slice(0, 8000), jobId);

  return {
    success: ok || Boolean(execRes.queued),
    jobId,
    targetName: target.name,
    status: execRes.live ? (ok ? 'Completed' : 'Failed') : 'Queued',
    output: execRes.output
  };
}

export async function listEndpointResticSnapshots(device: any, targetId?: string) {
  const targets = db.prepare('SELECT * FROM backup_storage_targets').all() as any[];
  const target =
    (targetId ? targets.find((t) => t.id === targetId) : targets.find((t) => !t.tenant_id || t.tenant_id === device.tenant_id)) || null;
  if (!target) return { snapshots: [], error: 'No backup target configured' };

  const isWin = String(device.os_type || '').toLowerCase() === 'windows';
  const cmd = isWin
    ? `${buildResticEnvPreambleWindows(target)}\nrestic snapshots --json`
    : `${buildResticEnvPreamblePosix(target)}\nrestic snapshots --json`;
  const res = await executeOnDevice(device.id, cmd, { runAs: 'system', timeoutMs: 20000 });
  let snapshots: any[] = [];
  if (res.live && res.output) {
    try {
      const m = res.output.match(/\[[\s\S]*\]/);
      snapshots = m ? JSON.parse(m[0]) : JSON.parse(res.output);
    } catch {}
  }
  return {
    targetName: target.name,
    snapshots: Array.isArray(snapshots) ? snapshots : [],
    rawOutput: res.output
  };
}

export async function restoreEndpointResticSnapshot(params: {
  device: any;
  targetId?: string;
  snapshotId: string;
  restorePath: string;
}) {
  const targets = db.prepare('SELECT * FROM backup_storage_targets').all() as any[];
  const target =
    (params.targetId ? targets.find((t) => t.id === params.targetId) : targets.find((t) => !t.tenant_id || t.tenant_id === params.device.tenant_id)) ||
    null;
  if (!target) throw new Error('Backup storage target not found.');
  const snap = String(params.snapshotId || 'latest').replace(/[^a-zA-Z0-9_-]/g, '') || 'latest';
  const rPath = String(params.restorePath || '').trim();
  if (!rPath) throw new Error('Target restore directory path is required.');

  const isWin = String(params.device.os_type || '').toLowerCase() === 'windows';
  const cmd = isWin
    ? `${buildResticEnvPreambleWindows(target)}\nNew-Item -ItemType Directory -Force -Path ${quotePowerShellLiteral(rPath)} | Out-Null\nrestic restore ${snap} --target ${quotePowerShellLiteral(rPath)}`
    : `${buildResticEnvPreamblePosix(target)}\nmkdir -p ${quoteBashLiteral(rPath)}\nrestic restore ${snap} --target ${quoteBashLiteral(rPath)}`;
  const res = await executeOnDevice(params.device.id, cmd, { runAs: 'system', timeoutMs: 60000 });
  return {
    success: Boolean(res.live && res.exitCode === 0),
    output: res.output
  };
}
