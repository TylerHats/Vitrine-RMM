import crypto from 'crypto';
import { db } from '../../db/index.js';
import { decryptVaultSecret, encryptVaultSecret } from '../vault/index.js';
import { executeOnDevice } from '../meshcentral/index.js';
import { quoteBashLiteral, quotePowerShellLiteral } from '../agent/installerGenerator.js';

export type ResticTargetType = 'local' | 'smb' | 'nfs' | 's3' | 'rest';

export interface BackupStorageTargetRecord {
  id: string;
  tenant_id: string | null;
  name: string;
  target_type: ResticTargetType;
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
  targetType: ResticTargetType;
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
  if (target.target_type === 'rest') {
    const hasHttp = /^http:\/\//i.test(ep);
    const scheme = hasHttp ? 'http://' : 'https://';
    const hostPath = ep.replace(/^rest:/i, '').replace(/^https?:\/\//i, '').replace(/\/+$/, '');
    const user = String(target.username || '').trim();
    const secret = target.secret_encrypted ? decryptVaultSecret(target.secret_encrypted) || '' : '';
    const auth = user ? `${encodeURIComponent(user)}:${encodeURIComponent(secret)}@` : '';
    const sub = bucket ? `/${bucket.replace(/^\/+/, '')}` : '';
    return `rest:${scheme}${auth}${hostPath}${sub}`;
  }
  return ep;
}

function normalizeSmbShareForWindows(ep: string, sub: string): string {
  const slashNorm = ep.replace(/\//g, '\\').replace(/\\+$/, '');
  const subNorm = sub.replace(/\//g, '\\').replace(/^\\+/, '');
  return subNorm ? `${slashNorm}\\${subNorm}` : slashNorm;
}

function wrapWithTargetMountWindows(target: any, innerCmd: string): string {
  const repo = buildResticRepoString(target);
  const resticPw = decryptVaultSecret(target.restic_password_encrypted) || '';
  const secret = target.secret_encrypted ? decryptVaultSecret(target.secret_encrypted) || '' : '';
  const user = String(target.username || '').trim();

  let env = `$env:RESTIC_REPOSITORY = ${quotePowerShellLiteral(repo)}\n$env:RESTIC_PASSWORD = ${quotePowerShellLiteral(resticPw)}\n`;
  if (target.target_type === 's3' && user && secret) {
    env += `$env:AWS_ACCESS_KEY_ID = ${quotePowerShellLiteral(user)}\n$env:AWS_SECRET_ACCESS_KEY = ${quotePowerShellLiteral(secret)}\n`;
  }

  if (target.target_type === 'smb' && repo.startsWith('\\\\')) {
    const sub = String(target.bucket_or_share || '').trim();
    const fullRepo = normalizeSmbShareForWindows(repo, sub);
    const shareParts = fullRepo.replace(/^\\\\/, '').split('\\').filter(Boolean);
    const rootShare = shareParts.length >= 2 ? `\\\\${shareParts[0]}\\${shareParts[1]}` : fullRepo;
    env = `$env:RESTIC_REPOSITORY = ${quotePowerShellLiteral(fullRepo)}\n$env:RESTIC_PASSWORD = ${quotePowerShellLiteral(resticPw)}\n`;
    if (user && secret) {
      return `
${env}
$smbRoot = ${quotePowerShellLiteral(rootShare)}
net use $smbRoot ${quotePowerShellLiteral(secret)} /user:${quotePowerShellLiteral(user)} /persistent:no 2>&1 | Out-Null
try {
${innerCmd}
} finally {
  net use $smbRoot /delete /y 2>$null | Out-Null
}
`;
    }
  }

  return `${env}\n${innerCmd}`;
}

function wrapWithTargetMountPosix(target: any, innerCmd: string): string {
  const repo = buildResticRepoString(target);
  const resticPw = decryptVaultSecret(target.restic_password_encrypted) || '';
  const secret = target.secret_encrypted ? decryptVaultSecret(target.secret_encrypted) || '' : '';
  const user = String(target.username || '').trim();
  const sub = String(target.bucket_or_share || '').trim().replace(/^\/+/, '');

  let env = `export RESTIC_REPOSITORY=${quoteBashLiteral(repo)}\nexport RESTIC_PASSWORD=${quoteBashLiteral(resticPw)}\n`;
  if (target.target_type === 's3' && user && secret) {
    env += `export AWS_ACCESS_KEY_ID=${quoteBashLiteral(user)}\nexport AWS_SECRET_ACCESS_KEY=${quoteBashLiteral(secret)}\n`;
  }

  if (target.target_type === 'smb' && (repo.startsWith('//') || repo.startsWith('\\\\'))) {
    const unc = repo.replace(/\\/g, '/').replace(/\/+$/, '');
    return `
export RESTIC_PASSWORD=${quoteBashLiteral(resticPw)}
VMNT="/tmp/vitrine-restic-mnt-$$"
VCRED="/tmp/vitrine-restic-cred-$$"
cleanup_vmnt() {
  umount "$VMNT" 2>/dev/null || true
  rmdir "$VMNT" 2>/dev/null || true
  rm -f "$VCRED" 2>/dev/null || true
}
trap cleanup_vmnt EXIT
mkdir -p "$VMNT"
${user && secret
    ? `umask 077; printf "username=%s\npassword=%s\n" ${quoteBashLiteral(user)} ${quoteBashLiteral(secret)} > "$VCRED"; chmod 600 "$VCRED"`
    : ''}
if [ "$(uname -s)" = "Darwin" ]; then
  ${user && secret
      ? `mount_smbfs "//$(python3 -c 'import urllib.parse,sys;print(urllib.parse.quote(sys.argv[1])+":"+urllib.parse.quote(sys.argv[2]))' ${quoteBashLiteral(user)} ${quoteBashLiteral(secret)})@${unc.replace(/^\/\//, '')}" "$VMNT"`
      : `mount_smbfs "//guest@${unc.replace(/^\/\//, '')}" "$VMNT"`}
else
  mount -t cifs ${quoteBashLiteral(unc)} "$VMNT" -o ${user && secret ? 'credentials="$VCRED",iocharset=utf8' : 'guest,iocharset=utf8'}
fi
export RESTIC_REPOSITORY="$VMNT${sub ? `/${sub}` : ''}"
${innerCmd}
`;
  }

  if (target.target_type === 'nfs' && repo.includes(':')) {
    return `
export RESTIC_PASSWORD=${quoteBashLiteral(resticPw)}
VMNT="/tmp/vitrine-restic-nfs-$$"
cleanup_vnfs() {
  umount "$VMNT" 2>/dev/null || true
  rmdir "$VMNT" 2>/dev/null || true
}
trap cleanup_vnfs EXIT
mkdir -p "$VMNT"
mount -t nfs ${quoteBashLiteral(repo)} "$VMNT"
export RESTIC_REPOSITORY="$VMNT${sub ? `/${sub}` : ''}"
${innerCmd}
`;
  }

  return `${env}\n${innerCmd}`;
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
    throw new Error('No Restic backup storage target configured. Add a Local/SMB/NFS/S3/REST target first.');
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

  const innerWin = `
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
`;

  const innerPosix = `
set -e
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

  const cmd = isWin ? wrapWithTargetMountWindows(target, innerWin) : wrapWithTargetMountPosix(target, innerPosix);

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
    ? wrapWithTargetMountWindows(target, 'restic snapshots --json')
    : wrapWithTargetMountPosix(target, 'restic snapshots --json');
  const res = await executeOnDevice(device.id, cmd, { runAs: 'system', timeoutMs: 25000 });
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

export async function browseEndpointResticSnapshotFiles(params: {
  device: any;
  snapshotId: string;
  targetId?: string;
  pathPrefix?: string;
}) {
  const targets = db.prepare('SELECT * FROM backup_storage_targets').all() as any[];
  const target =
    (params.targetId ? targets.find((t) => t.id === params.targetId) : targets.find((t) => !t.tenant_id || t.tenant_id === params.device.tenant_id)) ||
    null;
  if (!target) {
    return { success: false, files: [], error: 'No backup target configured' };
  }

  const snap = String(params.snapshotId || 'latest').replace(/[^a-zA-Z0-9_-]/g, '') || 'latest';
  const prefix = String(params.pathPrefix || '').trim();
  const isWin = String(params.device.os_type || '').toLowerCase() === 'windows';
  const inner = isWin
    ? `restic ls ${snap} ${prefix ? quotePowerShellLiteral(prefix) : ''} --json | Select-Object -First 500`
    : `restic ls ${snap} ${prefix ? quoteBashLiteral(prefix) : ''} --json | head -n 500`;
  const cmd = isWin ? wrapWithTargetMountWindows(target, inner) : wrapWithTargetMountPosix(target, inner);

  const res = await executeOnDevice(params.device.id, cmd, { runAs: 'system', timeoutMs: 25000 });
  const files: Array<{ path: string; name: string; type: string; size?: number; mtime?: string }> = [];
  if (res.live && res.output) {
    for (const line of res.output.split(/\r?\n/)) {
      const trimmed = line.trim();
      if (!trimmed.startsWith('{')) continue;
      try {
        const obj = JSON.parse(trimmed);
        if (obj.message_type === 'node' || obj.struct_type === 'node' || obj.path) {
          if (obj.path) {
            files.push({
              path: String(obj.path),
              name: String(obj.name || obj.path.split(/[\\/]/).pop() || obj.path),
              type: String(obj.type || 'file'),
              size: typeof obj.size === 'number' ? obj.size : undefined,
              mtime: obj.mtime ? String(obj.mtime) : undefined
            });
          }
        }
      } catch {}
    }
  }
  return {
    success: Boolean(res.live),
    files: files.slice(0, 500),
    error: res.live ? undefined : 'Endpoint offline or unable to list snapshot contents'
  };
}

export async function restoreEndpointResticSnapshot(params: {
  device: any;
  targetId?: string;
  snapshotId: string;
  restorePath: string;
  includePaths?: string[];
}) {
  const targets = db.prepare('SELECT * FROM backup_storage_targets').all() as any[];
  const target =
    (params.targetId ? targets.find((t) => t.id === params.targetId) : targets.find((t) => !t.tenant_id || t.tenant_id === params.device.tenant_id)) ||
    null;
  if (!target) throw new Error('Backup storage target not found.');
  const snap = String(params.snapshotId || 'latest').replace(/[^a-zA-Z0-9_-]/g, '') || 'latest';
  const rPath = String(params.restorePath || '').trim();
  if (!rPath) throw new Error('Target restore directory path is required.');

  const includes = Array.isArray(params.includePaths)
    ? params.includePaths.map((p) => String(p).trim()).filter(Boolean).slice(0, 50)
    : [];

  const isWin = String(params.device.os_type || '').toLowerCase() === 'windows';
  const includeWinFlags = includes.map((p) => `--include ${quotePowerShellLiteral(p)}`).join(' ');
  const includePosixFlags = includes.map((p) => `--include ${quoteBashLiteral(p)}`).join(' ');

  const innerWin = `New-Item -ItemType Directory -Force -Path ${quotePowerShellLiteral(rPath)} | Out-Null\nrestic restore ${snap} --target ${quotePowerShellLiteral(rPath)} ${includeWinFlags}`;
  const innerPosix = `mkdir -p ${quoteBashLiteral(rPath)}\nrestic restore ${snap} --target ${quoteBashLiteral(rPath)} ${includePosixFlags}`;

  const cmd = isWin ? wrapWithTargetMountWindows(target, innerWin) : wrapWithTargetMountPosix(target, innerPosix);
  const res = await executeOnDevice(params.device.id, cmd, { runAs: 'system', timeoutMs: 60000 });
  return {
    success: Boolean(res.live && res.exitCode === 0),
    output: res.output
  };
}
