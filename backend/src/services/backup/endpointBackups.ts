import crypto from 'crypto';
import path from 'path';
import { db } from '../../db/index.js';
import { decryptVaultSecret, encryptVaultSecret } from '../vault/index.js';
import { executeOnDevice } from '../agent/deviceExecutor.js';
import { quoteBashLiteral, quotePowerShellLiteral } from '../agent/installerGenerator.js';
import { trimEndChars } from '../../utils/safeTrim.js';

export type ResticTargetType = 'local' | 'smb' | 'nfs' | 's3' | 'rest';

const VALID_TARGET_TYPES = new Set<ResticTargetType>(['local', 'smb', 'nfs', 's3', 'rest']);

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

function assertSafeTargetInput(val: string, fieldLabel: string): string {
  const clean = String(val || '').trim();
  if (/[\r\n\0]/.test(clean)) {
    throw new Error(`${fieldLabel} contains invalid control characters.`);
  }
  if (clean.startsWith('-')) {
    throw new Error(`${fieldLabel} cannot begin with a hyphen.`);
  }
  return clean;
}

function assertNoControlChars(val: string | undefined, fieldLabel: string): string {
  const clean = String(val ?? '').trim();
  if (/[\r\n\0]/.test(clean)) {
    throw new Error(`${fieldLabel} contains invalid control characters.`);
  }
  return clean;
}

function validateTargetEndpointForType(targetType: ResticTargetType, endpoint: string, bucketOrShare: string): void {
  if (targetType === 's3') {
    const raw = endpoint.replace(/^s3:/i, '');
    if (/^https?:\/\//i.test(raw)) {
      let parsed: URL;
      try {
        parsed = new URL(raw);
      } catch {
        throw new Error('S3 target endpoint URL is invalid.');
      }
      if ((parsed.protocol !== 'http:' && parsed.protocol !== 'https:') || !parsed.hostname) {
        throw new Error('S3 endpoint URL must use http:// or https:// with a valid hostname.');
      }
    } else if (!/^[a-zA-Z0-9._-]+(?::\d{1,5})?(?:\/[^\s]*)?$/.test(raw)) {
      throw new Error('S3 endpoint must be a valid hostname or http(s):// URL.');
    }
    return;
  }

  if (targetType === 'rest') {
    const raw = endpoint.replace(/^rest:/i, '');
    if (/[\s"'$`\\;|&<>\x00-\x1f\x7f]/.test(raw)) {
      throw new Error('Restic REST endpoint contains unsafe characters.');
    }
    const withScheme = /^https?:\/\//i.test(raw) ? raw : `https://${raw}`;
    let parsed: URL;
    try {
      parsed = new URL(withScheme);
    } catch {
      throw new Error('Restic REST server URL is invalid.');
    }
    if ((parsed.protocol !== 'http:' && parsed.protocol !== 'https:') || !parsed.hostname) {
      throw new Error('Restic REST endpoint must use http:// or https:// with a valid hostname.');
    }
    if (parsed.search || parsed.hash) {
      throw new Error('Restic REST endpoint must not include query strings or fragments.');
    }
    return;
  }

  if (endpoint.split(/[\\/]/).includes('..') || bucketOrShare.split(/[\\/]/).includes('..')) {
    throw new Error('Repository path cannot contain path traversal segments.');
  }

  if (targetType === 'smb') {
    const slashNorm = endpoint.replace(/\//g, '\\');
    const parts = slashNorm.replace(/^\\\\/, '').split('\\').filter(Boolean);
    if (!slashNorm.startsWith('\\\\') || parts.length < 2) {
      throw new Error('SMB endpoint must be a valid UNC share path (\\\\server\\share).');
    }
    return;
  }

  if (targetType === 'nfs') {
    if (!/^[^:\s]+:\/.+/.test(endpoint)) {
      throw new Error('NFS endpoint must use host:/export/path format.');
    }
  }
}

function sanitizeResticOutput(rawOutput: string, secretsToMask: Array<string | null | undefined> = []): string {
  let out = String(rawOutput || '');
  // Redact user:pass@ credentials embedded in rest:http(s):// or http(s):// URLs
  out = out.replace(/rest:(https?:\/\/)([^:/@\s]+):([^@/\s]+)@/gi, 'rest:$1$2:***@');
  out = out.replace(/(https?:\/\/)([^:/@\s]+):([^@/\s]+)@/gi, '$1$2:***@');
  out = out.replace(/(RESTIC_PASSWORD|AWS_SECRET_ACCESS_KEY|VITRINE_PARAM_RESTIC_PASSWORD|VITRINE_PARAM_BACKUP_SECRET)\s*=\s*(['"]?)[^\s'"]+\2/gi, '$1=***');

  for (const secret of secretsToMask) {
    if (typeof secret !== 'string' || secret.length < 4) continue;
    for (const variant of [secret, encodeURIComponent(secret)]) {
      if (variant.length < 4) continue;
      const escaped = variant.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      out = out.replace(new RegExp(escaped, 'g'), '***');
    }
  }
  return out;
}

function resolveAuthorizedBackupTarget(deviceTenantId: string | null | undefined, targetId?: string): any | null {
  if (targetId) {
    const t = db.prepare('SELECT * FROM backup_storage_targets WHERE id = ?').get(targetId) as any;
    if (!t) return null;
    if (t.tenant_id && t.tenant_id !== deviceTenantId) {
      return null;
    }
    return t;
  }
  const rows = db
    .prepare(
      'SELECT * FROM backup_storage_targets WHERE tenant_id IS NULL OR tenant_id = ? ORDER BY CASE WHEN tenant_id = ? THEN 0 ELSE 1 END, created_at DESC LIMIT 1'
    )
    .all(deviceTenantId || '', deviceTenantId || '') as any[];
  return rows[0] || null;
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
  if (!VALID_TARGET_TYPES.has(params.targetType)) {
    throw new Error(`Invalid backup target type '${String(params.targetType)}'. Must be one of: local, smb, nfs, s3, rest.`);
  }
  if (!params.name?.trim() || !params.endpointOrPath?.trim() || !params.resticPassword?.trim()) {
    throw new Error('Target name, repository endpoint/path, and repository password are required.');
  }
  const cleanName = assertSafeTargetInput(params.name, 'Target name');
  const cleanEndpoint = assertSafeTargetInput(params.endpointOrPath, 'Repository endpoint/path');
  const cleanBucket = params.bucketOrShare ? assertSafeTargetInput(params.bucketOrShare, 'Bucket or share subpath') : '';
  if (cleanBucket.split(/[\\/]/).includes('..')) {
    throw new Error('Bucket or share subpath cannot contain path traversal.');
  }
  validateTargetEndpointForType(params.targetType, cleanEndpoint, cleanBucket);

  const cleanUsername = assertNoControlChars(params.username, 'Username');
  const cleanSecret = assertNoControlChars(params.secret, 'Target secret');
  const cleanResticPw = assertNoControlChars(params.resticPassword, 'Restic password');

  const id = `btgt-${crypto.randomUUID().slice(0, 8)}`;
  const secretEnc = cleanSecret ? encryptVaultSecret(cleanSecret) : '';
  const pwEnc = encryptVaultSecret(cleanResticPw);

  db.prepare(`
    INSERT INTO backup_storage_targets (
      id, tenant_id, name, target_type, endpoint_or_path, bucket_or_share,
      username, secret_encrypted, restic_password_encrypted,
      retention_daily, retention_weekly, status
    )
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'Ready')
  `).run(
    id,
    params.tenantId || null,
    cleanName,
    params.targetType,
    cleanEndpoint,
    cleanBucket,
    cleanUsername,
    secretEnc,
    pwEnc,
    Math.max(1, Number(params.retentionDaily || 7)),
    Math.max(1, Number(params.retentionWeekly || 4))
  );

  const r = db.prepare('SELECT * FROM backup_storage_targets WHERE id = ?').get(id) as any;
  return {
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
  } satisfies BackupStorageTargetRecord;
}

function getDeviceIsolationSlugs(device: any, target: any): { tenantSlug: string; deviceSlug: string; hostName: string; tenantTag: string } {
  const tenantSlug = String(device?.tenant_id || target?.tenant_id || 'default').replace(/[^a-zA-Z0-9_-]/g, '') || 'default';
  const deviceSlug = String(device?.id || 'device').replace(/[^a-zA-Z0-9_-]/g, '') || 'device';
  const hostName = String(device?.hostname || device?.id || 'endpoint').replace(/[\r\n\0]/g, '').trim() || 'endpoint';
  return {
    tenantSlug,
    deviceSlug,
    hostName,
    tenantTag: `tenant:${tenantSlug}`
  };
}

function appendIsolatedSubpath(base: string, tenantSlug: string, deviceSlug: string, sep: '/' | '\\'): string {
  const cleanBase = sep === '\\' ? base.replace(/\\+$/, '') : base.replace(/\/+$/, '');
  const expectedTail = `${sep}${tenantSlug}${sep}${deviceSlug}`;
  if (cleanBase.toLowerCase().endsWith(expectedTail.toLowerCase())) {
    return cleanBase;
  }
  return `${cleanBase}${expectedTail}`;
}

function buildResticRepoString(target: any, device?: any, opts?: { omitRestSecret?: boolean }): string {
  const ep = String(target.endpoint_or_path || '').trim();
  const bucket = String(target.bucket_or_share || '').trim();
  const { tenantSlug, deviceSlug } = getDeviceIsolationSlugs(device, target);

  if (target.target_type === 's3') {
    const withoutS3 = ep.replace(/^s3:/i, '').replace(/\/+$/, '');
    const scheme = /^http:\/\//i.test(withoutS3) ? 'http://' : 'https://';
    const cleanHostPath = withoutS3.replace(/^https?:\/\//i, '').replace(/\/+$/, '');
    const base = `s3:${scheme}${cleanHostPath}${bucket ? `/${bucket.replace(/^\/+/, '')}` : ''}`;
    return appendIsolatedSubpath(base, tenantSlug, deviceSlug, '/');
  }

  if (target.target_type === 'rest') {
    const raw = ep.replace(/^rest:/i, '').replace(/\/+$/, '');
    const hasHttp = /^http:\/\//i.test(raw);
    const scheme = hasHttp ? 'http://' : 'https://';
    const hostPath = raw.replace(/^https?:\/\//i, '').replace(/\/+$/, '');
    const user = String(target.username || '').trim();
    const secret = !opts?.omitRestSecret && target.secret_encrypted ? decryptVaultSecret(target.secret_encrypted) || '' : '';
    const auth = !opts?.omitRestSecret && user ? `${encodeURIComponent(user)}:${encodeURIComponent(secret)}@` : '';
    const sub = bucket ? `/${bucket.replace(/^\/+/, '')}` : '';
    return appendIsolatedSubpath(`rest:${scheme}${auth}${hostPath}${sub}`, tenantSlug, deviceSlug, '/');
  }

  if (target.target_type === 'local') {
    const isWin = String(device?.os_type || '').toLowerCase() === 'windows';
    if (isWin) {
      return appendIsolatedSubpath(ep.replace(/\//g, '\\'), tenantSlug, deviceSlug, '\\');
    }
    return appendIsolatedSubpath(ep, tenantSlug, deviceSlug, '/');
  }

  return ep;
}

function normalizeSmbShareForWindows(ep: string, sub: string): string {
  const slashNorm = ep.replace(/\//g, '\\').replace(/\\+$/, '');
  const subNorm = sub.replace(/\//g, '\\').replace(/^\\+/, '');
  return subNorm ? `${slashNorm}\\${subNorm}` : slashNorm;
}

const WIN_RESOLVE_RESTIC_PS = `
$binDir = "$env:ProgramData\\VitrineRMM\\bin"
$resticExe = (Get-Command restic -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty Source)
if (-not $resticExe -and (Test-Path "$binDir\\restic.exe")) { $resticExe = "$binDir\\restic.exe" }
if (-not $resticExe) {
  Write-Error "Restic CLI is not installed on this endpoint."
  exit 1
}
`;

const POSIX_RESOLVE_RESTIC_SH = `
RESTIC_BIN="$(command -v restic 2>/dev/null || true)"
if [ -z "$RESTIC_BIN" ] && [ -x /opt/homebrew/bin/restic ]; then RESTIC_BIN=/opt/homebrew/bin/restic; fi
if [ -z "$RESTIC_BIN" ] && [ -x /usr/local/bin/restic ]; then RESTIC_BIN=/usr/local/bin/restic; fi
if [ -z "$RESTIC_BIN" ]; then
  echo "Restic CLI is not installed on this endpoint." >&2
  exit 1
fi
`;

function buildWindowsRepoInitSnippet(): string {
  return `
$catOut = & $resticExe cat config 2>&1 | Out-String
if ($LASTEXITCODE -ne 0) {
  if (($catOut -match 'Is there a repository|does not exist|no such file|cannot find|404') -and ($catOut -notmatch 'wrong password|incorrect password')) {
    $initOut = & $resticExe init 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0) {
      Write-Output $initOut
      throw "Restic init failed with exit code $LASTEXITCODE"
    }
  } else {
    Write-Output $catOut
    throw "Restic repository check failed with exit code $LASTEXITCODE"
  }
}
`;
}

function buildPosixRepoInitSnippet(): string {
  return `
CAT_OUT="$("$RESTIC_BIN" cat config 2>&1)" && CAT_RC=0 || CAT_RC=$?
if [ "$CAT_RC" -ne 0 ]; then
  if printf '%s' "$CAT_OUT" | grep -Eiq 'Is there a repository|does not exist|no such file|404' && ! printf '%s' "$CAT_OUT" | grep -Eiq 'wrong password|incorrect password'; then
    "$RESTIC_BIN" init
  else
    printf '%s\\n' "$CAT_OUT" >&2
    exit "$CAT_RC"
  fi
fi
`;
}

function wrapWithTargetMountWindows(
  target: any,
  device: any,
  innerCmd: string,
  opts?: { useEnvVars?: boolean }
): string {
  const useEnv = Boolean(opts?.useEnvVars);
  const repo = buildResticRepoString(target, device, { omitRestSecret: useEnv });
  const resticPw = useEnv ? '' : decryptVaultSecret(target.restic_password_encrypted) || '';
  const secret = useEnv ? '' : target.secret_encrypted ? decryptVaultSecret(target.secret_encrypted) || '' : '';
  const user = String(target.username || '').trim();
  const { tenantSlug, deviceSlug } = getDeviceIsolationSlugs(device, target);

  let env = '';
  if (target.target_type === 'rest' && useEnv && user) {
    // Inject REST credentials from hydrated environment variable without hardcoding secret in script text
    const rawHostPath = String(target.endpoint_or_path || '')
      .trim()
      .replace(/^rest:/i, '')
      .replace(/\/+$/, '');
    const scheme = /^http:\/\//i.test(rawHostPath) ? 'http://' : 'https://';
    const parsedRest = new URL(/^https?:\/\//i.test(rawHostPath) ? rawHostPath : `${scheme}${rawHostPath}`);
    const hostNoScheme = `${parsedRest.host}${parsedRest.pathname.replace(/\/+$/, '')}`;
    const bucket = String(target.bucket_or_share || '').trim();
    const sub = bucket ? `/${bucket.replace(/^\/+/, '')}` : '';
    const repoPath = appendIsolatedSubpath(`${hostNoScheme}${sub}`, tenantSlug, deviceSlug, '/');
    env += `$restUserEsc = [Uri]::EscapeDataString(${quotePowerShellLiteral(user)})\n`;
    env += `$restPassEsc = if ($env:VITRINE_PARAM_BACKUP_SECRET) { [Uri]::EscapeDataString($env:VITRINE_PARAM_BACKUP_SECRET) } else { '' }\n`;
    env += `$restSuffix = ${quotePowerShellLiteral(repoPath)}\n`;
    env += `$env:RESTIC_REPOSITORY = 'rest:' + ${quotePowerShellLiteral(scheme)} + $restUserEsc + ':' + $restPassEsc + '@' + $restSuffix\n`;
  } else {
    env += `$env:RESTIC_REPOSITORY = ${quotePowerShellLiteral(repo)}\n`;
  }

  if (useEnv) {
    env += `if ($env:VITRINE_PARAM_RESTIC_PASSWORD) { $env:RESTIC_PASSWORD = $env:VITRINE_PARAM_RESTIC_PASSWORD }\n`;
  } else {
    env += `$env:RESTIC_PASSWORD = ${quotePowerShellLiteral(resticPw)}\n`;
  }

  if (target.target_type === 's3' && user) {
    if (useEnv) {
      env += `$env:AWS_ACCESS_KEY_ID = ${quotePowerShellLiteral(user)}\nif ($env:VITRINE_PARAM_BACKUP_SECRET) { $env:AWS_SECRET_ACCESS_KEY = $env:VITRINE_PARAM_BACKUP_SECRET }\n`;
    } else if (secret) {
      env += `$env:AWS_ACCESS_KEY_ID = ${quotePowerShellLiteral(user)}\n$env:AWS_SECRET_ACCESS_KEY = ${quotePowerShellLiteral(secret)}\n`;
    }
  }

  const normalizedRepo = repo.replace(/\//g, '\\');
  if (target.target_type === 'smb' && normalizedRepo.startsWith('\\\\')) {
    const sub = String(target.bucket_or_share || '').trim();
    const baseRepo = normalizeSmbShareForWindows(normalizedRepo, sub);
    const fullRepo = appendIsolatedSubpath(baseRepo, tenantSlug, deviceSlug, '\\');
    const shareParts = baseRepo.replace(/^\\\\/, '').split('\\').filter(Boolean);
    const rootShare = shareParts.length >= 2 ? `\\\\${shareParts[0]}\\${shareParts[1]}` : baseRepo;
    env = env.replace(/\$env:RESTIC_REPOSITORY = [^\n]+\n/, `$env:RESTIC_REPOSITORY = ${quotePowerShellLiteral(fullRepo)}\n`);

    const hasCreds = Boolean(user && (secret || (useEnv && target.secret_encrypted)));
    if (hasCreds) {
      const smbPassExpr = useEnv ? '$env:VITRINE_PARAM_BACKUP_SECRET' : quotePowerShellLiteral(secret);
      return `
${env}
$script:vitrineResticExit = 0
$smbRoot = ${quotePowerShellLiteral(rootShare)}
$smbUser = ${quotePowerShellLiteral(user)}
$smbPass = ${smbPassExpr}
$smbHost = ($smbRoot -replace '^\\\\\\\\([^\\\\]+)\\\\.*$', '\\\\$1')
$smbMutex = New-Object System.Threading.Mutex($false, 'Global\\VitrineBackupSmbMount')
$hasSmbLock = $false
$didSmbMapping = $false
$didNetUse = $false
try {
  try {
    $hasSmbLock = $smbMutex.WaitOne(120000)
  } catch [System.Threading.AbandonedMutexException] {
    $hasSmbLock = $true
  }
  if (-not $hasSmbLock) { throw "Timed out acquiring Windows SMB mount lock." }
  $useSmbCmdlet = [bool](Get-Command New-SmbMapping -ErrorAction SilentlyContinue)
  if ($useSmbCmdlet) {
    try { Remove-SmbMapping -RemotePath $smbRoot -Force -ErrorAction SilentlyContinue | Out-Null } catch {}
    try {
      New-SmbMapping -RemotePath $smbRoot -UserName $smbUser -Password $smbPass -Persistent $false -ErrorAction Stop | Out-Null
      $didSmbMapping = $true
    } catch {
      # Retry after clearing any existing credentialed mapping on the same host (Error 1219)
      try {
        Get-SmbMapping -ErrorAction SilentlyContinue | Where-Object { $_.RemotePath -like "$smbHost*" } | ForEach-Object {
          Remove-SmbMapping -RemotePath $_.RemotePath -Force -ErrorAction SilentlyContinue | Out-Null
        }
        New-SmbMapping -RemotePath $smbRoot -UserName $smbUser -Password $smbPass -Persistent $false -ErrorAction Stop | Out-Null
        $didSmbMapping = $true
      } catch {
        $useSmbCmdlet = $false
      }
    }
  }
  if (-not $didSmbMapping) {
    & net.exe use $smbRoot /delete /y 2>$null | Out-Null
    $netOut = & net.exe use $smbRoot $smbPass "/user:$smbUser" /persistent:no 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0) {
      # Error 1219 / existing credentialed mapping collision on same server: clear server sessions and retry once
      $existingLines = (& net.exe use 2>$null) -split "\\r?\\n"
      foreach ($line in $existingLines) {
        if ($line -match '(\\\\\\\\[^\\s]+)') {
          $mappedUnc = $matches[1]
          if ($mappedUnc -like "$smbHost*") {
            & net.exe use $mappedUnc /delete /y 2>$null | Out-Null
          }
        }
      }
      $netOut = & net.exe use $smbRoot $smbPass "/user:$smbUser" /persistent:no 2>&1 | Out-String
      if ($LASTEXITCODE -ne 0) {
        Write-Output "Windows SMB net use failed: $netOut"
        throw "Windows SMB net use failed"
      }
    }
    $didNetUse = $true
  }
  New-Item -ItemType Directory -Force -Path $env:RESTIC_REPOSITORY | Out-Null
${innerCmd}
} finally {
  if ($didSmbMapping) {
    try { Remove-SmbMapping -RemotePath $smbRoot -Force -ErrorAction SilentlyContinue | Out-Null } catch {}
  }
  if ($didNetUse) {
    & net.exe use $smbRoot /delete /y 2>$null | Out-Null
  }
  if ($hasSmbLock) { $smbMutex.ReleaseMutex() | Out-Null }
  $smbMutex.Dispose()
}
exit $script:vitrineResticExit
`;
    }

    return `
${env}
$script:vitrineResticExit = 0
New-Item -ItemType Directory -Force -Path $env:RESTIC_REPOSITORY | Out-Null
${innerCmd}
exit $script:vitrineResticExit
`;
  }

  if (target.target_type === 'local') {
    return `${env}\n$script:vitrineResticExit = 0\nNew-Item -ItemType Directory -Force -Path $env:RESTIC_REPOSITORY | Out-Null\n${innerCmd}\nexit $script:vitrineResticExit`;
  }

  return `${env}\n$script:vitrineResticExit = 0\n${innerCmd}\nexit $script:vitrineResticExit`;
}

function wrapWithTargetMountPosix(
  target: any,
  device: any,
  innerCmd: string,
  opts?: { useEnvVars?: boolean }
): string {
  const useEnv = Boolean(opts?.useEnvVars);
  const repo = buildResticRepoString(target, device, { omitRestSecret: useEnv });
  const resticPw = useEnv ? '' : decryptVaultSecret(target.restic_password_encrypted) || '';
  const secret = useEnv ? '' : target.secret_encrypted ? decryptVaultSecret(target.secret_encrypted) || '' : '';
  const user = String(target.username || '').trim();
  const sub = String(target.bucket_or_share || '').trim().replace(/^\/+/, '');
  const { tenantSlug, deviceSlug } = getDeviceIsolationSlugs(device, target);
  if (repo.startsWith('-') || sub.startsWith('-') || sub.split(/[\\/]/).includes('..') || /[\r\n\0]/.test(repo + sub)) {
    throw new Error('Backup storage target contains unsafe path characters.');
  }

  let env = '';
  if (target.target_type === 'rest' && useEnv && user) {
    const rawHostPath = String(target.endpoint_or_path || '')
      .trim()
      .replace(/^rest:/i, '')
      .replace(/\/+$/, '');
    const scheme = /^http:\/\//i.test(rawHostPath) ? 'http://' : 'https://';
    const parsedRest = new URL(/^https?:\/\//i.test(rawHostPath) ? rawHostPath : `${scheme}${rawHostPath}`);
    const hostNoScheme = `${parsedRest.host}${parsedRest.pathname.replace(/\/+$/, '')}`;
    const subPath = sub ? `/${sub}` : '';
    const repoPath = appendIsolatedSubpath(`${hostNoScheme}${subPath}`, tenantSlug, deviceSlug, '/');
    env += `V_REST_PASS="${'${'}VITRINE_PARAM_BACKUP_SECRET:-}"\n`;
    env += `V_REST_AUTH="$(python3 -c 'import sys,urllib.parse; print(urllib.parse.quote(sys.argv[1], safe="") + ":" + urllib.parse.quote(sys.argv[2], safe=""))' ${quoteBashLiteral(user)} "$V_REST_PASS" 2>/dev/null || printf '%s:%s' ${quoteBashLiteral(user)} "$V_REST_PASS")"\n`;
    env += `V_REST_SUFFIX=${quoteBashLiteral(repoPath)}\n`;
    env += `export RESTIC_REPOSITORY="rest:${scheme}${'$'}{V_REST_AUTH}@${'$'}{V_REST_SUFFIX}"\n`;
  } else {
    env += `export RESTIC_REPOSITORY=${quoteBashLiteral(repo)}\n`;
  }

  if (useEnv) {
    env += `if [ -n "${'${'}VITRINE_PARAM_RESTIC_PASSWORD:-}" ]; then export RESTIC_PASSWORD="$VITRINE_PARAM_RESTIC_PASSWORD"; fi\n`;
  } else {
    env += `export RESTIC_PASSWORD=${quoteBashLiteral(resticPw)}\n`;
  }

  if (target.target_type === 's3' && user) {
    if (useEnv) {
      env += `export AWS_ACCESS_KEY_ID=${quoteBashLiteral(user)}\nif [ -n "${'${'}VITRINE_PARAM_BACKUP_SECRET:-}" ]; then export AWS_SECRET_ACCESS_KEY="$VITRINE_PARAM_BACKUP_SECRET"; fi\n`;
    } else if (secret) {
      env += `export AWS_ACCESS_KEY_ID=${quoteBashLiteral(user)}\nexport AWS_SECRET_ACCESS_KEY=${quoteBashLiteral(secret)}\n`;
    }
  }

  if (target.target_type === 'smb' && (repo.startsWith('//') || repo.startsWith('\\\\'))) {
    const unc = repo.replace(/\\/g, '/').replace(/\/+$/, '');
    const hostShare = unc.replace(/^\/\//, '');
    const hasCreds = Boolean(user && (secret || (useEnv && target.secret_encrypted)));
    const pwAssignment = useEnv
      ? `if [ -n "${'${'}VITRINE_PARAM_RESTIC_PASSWORD:-}" ]; then export RESTIC_PASSWORD="$VITRINE_PARAM_RESTIC_PASSWORD"; fi`
      : `export RESTIC_PASSWORD=${quoteBashLiteral(resticPw)}`;
    const smbPassSh = useEnv ? `"${'${'}VITRINE_PARAM_BACKUP_SECRET:-}"` : quoteBashLiteral(secret);
    return `
${pwAssignment}
umask 077
VMNT="$(mktemp -d /tmp/vitrine-restic-mnt-XXXXXX)"
VCRED="$(mktemp /tmp/vitrine-restic-cred-XXXXXX)"
cleanup_vmnt() {
  umount "$VMNT" 2>/dev/null || true
  rmdir "$VMNT" 2>/dev/null || true
  rm -f -- "$VCRED" 2>/dev/null || true
}
trap cleanup_vmnt EXIT
${hasCreds ? `printf "username=%s\\npassword=%s\\n" ${quoteBashLiteral(user)} ${smbPassSh} > "$VCRED"; chmod 600 "$VCRED"` : ''}
if [ "$(uname -s)" = "Darwin" ]; then
  export VSMB_USER=${quoteBashLiteral(user)}
  export VSMB_PASS=${smbPassSh}
  export VSMB_SHARE=${quoteBashLiteral(hostShare)}
  export VMNT
  python3 - <<'PY'
import os, pty, subprocess, urllib.parse
u = os.environ.get("VSMB_USER", "")
p = os.environ.get("VSMB_PASS", "")
h = os.environ.get("VSMB_SHARE", "")
mnt = os.environ["VMNT"]
if u and p:
  target = f"//{urllib.parse.quote(u)}@{h}"
  master, slave = pty.openpty()
  proc = subprocess.Popen(["mount_smbfs", target, mnt], stdin=slave, stdout=slave, stderr=slave, close_fds=True)
  os.close(slave)
  buf = b""
  sent = False
  while True:
    try:
      chunk = os.read(master, 1024)
      if not chunk:
        break
      buf += chunk
      if not sent and b"password" in buf.lower():
        os.write(master, (p + "\\n").encode("utf-8"))
        sent = True
    except OSError:
      break
  os.close(master)
  rc = proc.wait()
  if rc != 0:
    raise SystemExit(rc)
else:
  subprocess.check_call(["mount_smbfs", f"//guest@{h}", mnt])
PY
  unset VSMB_USER VSMB_PASS VSMB_SHARE
else
  mount -t cifs ${quoteBashLiteral(unc)} "$VMNT" -o ${hasCreds ? 'credentials="$VCRED",iocharset=utf8' : 'guest,iocharset=utf8'}
fi
VSUB=${quoteBashLiteral(sub)}
export RESTIC_REPOSITORY="${'$'}VMNT${sub ? '/$VSUB' : ''}/${tenantSlug}/${deviceSlug}"
mkdir -p "$RESTIC_REPOSITORY" 2>/dev/null || true
${innerCmd}
`;
  }

  if (target.target_type === 'nfs' && repo.includes(':')) {
    const pwAssignment = useEnv
      ? `if [ -n "${'${'}VITRINE_PARAM_RESTIC_PASSWORD:-}" ]; then export RESTIC_PASSWORD="$VITRINE_PARAM_RESTIC_PASSWORD"; fi`
      : `export RESTIC_PASSWORD=${quoteBashLiteral(resticPw)}`;
    return `
${pwAssignment}
umask 077
VMNT="$(mktemp -d /tmp/vitrine-restic-nfs-XXXXXX)"
cleanup_vnfs() {
  umount "$VMNT" 2>/dev/null || true
  rmdir "$VMNT" 2>/dev/null || true
}
trap cleanup_vnfs EXIT
mount -t nfs ${quoteBashLiteral(repo)} "$VMNT"
VSUB=${quoteBashLiteral(sub)}
export RESTIC_REPOSITORY="${'$'}VMNT${sub ? '/$VSUB' : ''}/${tenantSlug}/${deviceSlug}"
mkdir -p "$RESTIC_REPOSITORY" 2>/dev/null || true
${innerCmd}
`;
  }

  if (target.target_type === 'local') {
    return `${env}\nmkdir -p "$RESTIC_REPOSITORY" 2>/dev/null || true\n${innerCmd}`;
  }

  return `${env}\n${innerCmd}`;
}

function buildResticBackupInnerCommands(params: {
  isWin: boolean;
  hostName: string;
  tenantTag: string;
  includeList: string[];
  excludeList: string[];
  retentionDaily: number;
  retentionWeekly: number;
}): string {
  const { isWin, hostName, tenantTag, includeList, excludeList, retentionDaily, retentionWeekly } = params;
  if (isWin) {
    const qWinHost = quotePowerShellLiteral(hostName);
    const qWinTag = quotePowerShellLiteral(tenantTag);
    return `
${WIN_RESOLVE_RESTIC_PS}
${buildWindowsRepoInitSnippet()}
$paths = @(${includeList.map((p) => quotePowerShellLiteral(p)).join(', ')})
$exArgs = @(${excludeList.map((e) => `'--exclude', ${quotePowerShellLiteral(e)}`).join(', ')})
$out = & $resticExe backup --host ${qWinHost} --tag ${qWinTag} @exArgs --json -- $paths 2>&1 | Out-String
$exit = $LASTEXITCODE
if ($exit -eq 0) {
  & $resticExe forget --host ${qWinHost} --tag ${qWinTag} --keep-daily ${retentionDaily} --keep-weekly ${retentionWeekly} --prune 2>$null | Out-Null
}
Write-Output $out
$script:vitrineResticExit = $exit
`;
  }

  const qPosixHost = quoteBashLiteral(hostName);
  const qPosixTag = quoteBashLiteral(tenantTag);
  return `
set -e
${POSIX_RESOLVE_RESTIC_SH}
${buildPosixRepoInitSnippet()}
"$RESTIC_BIN" backup --host ${qPosixHost} --tag ${qPosixTag} ${excludeList.map((e) => `--exclude=${quoteBashLiteral(e)}`).join(' ')} --json -- ${includeList.map((p) => quoteBashLiteral(p)).join(' ')}
"$RESTIC_BIN" forget --host ${qPosixHost} --tag ${qPosixTag} --keep-daily ${retentionDaily} --keep-weekly ${retentionWeekly} --prune >/dev/null 2>&1 || true
`;
}

function inferAdhocTargetFromRepoString(device: any, targetRepoRaw: string, retentionDays?: number): any {
  const ep = String(targetRepoRaw || '').trim();
  let targetType: ResticTargetType = 'local';
  if (/^s3:/i.test(ep)) {
    targetType = 's3';
  } else if (/^rest:/i.test(ep)) {
    targetType = 'rest';
  } else if (/^(\\\\|\/\/)/.test(ep)) {
    targetType = 'smb';
  } else if (/^[a-zA-Z0-9._-]+:\//.test(ep)) {
    targetType = 'nfs';
  }
  const keepDaily = Math.max(1, Number(retentionDays || 7));
  return {
    id: 'policy-adhoc',
    tenant_id: device?.tenant_id || null,
    name: 'Backup Policy Target',
    target_type: targetType,
    endpoint_or_path: ep,
    bucket_or_share: '',
    username: '',
    secret_encrypted: '',
    restic_password_encrypted: '',
    retention_daily: keepDaily,
    retention_weekly: Math.max(1, Math.ceil(keepDaily / 7))
  };
}

export function buildScheduledResticBackupCommand(params: {
  device: any;
  targetRepoRaw?: string | null;
  includePaths: string[];
  excludePaths: string[];
  retentionDays?: number;
  hasPolicyPassword?: boolean;
}): {
  code: string;
  shell: 'powershell' | 'bash';
  encryptedEnv?: Record<string, string>;
} {
  const isWin = String(params.device?.os_type || '').toLowerCase() === 'windows';
  const rawRepo = String(params.targetRepoRaw || '').trim();

  let target: any | null = null;
  if (rawRepo && rawRepo.startsWith('btgt-')) {
    target = resolveAuthorizedBackupTarget(params.device?.tenant_id, rawRepo);
  }
  if (!target && rawRepo) {
    target = inferAdhocTargetFromRepoString(params.device, rawRepo, params.retentionDays);
  }
  if (!target) {
    target = resolveAuthorizedBackupTarget(params.device?.tenant_id);
  }

  if (!target || !String(target.endpoint_or_path || '').trim()) {
    return {
      code: isWin
        ? 'Write-Error "Restic target repository is empty or unconfigured."; exit 1'
        : 'echo "Restic target repository is empty or unconfigured." >&2; exit 1',
      shell: isWin ? 'powershell' : 'bash'
    };
  }

  const encryptedEnv: Record<string, string> = {};
  if (!params.hasPolicyPassword && target.restic_password_encrypted) {
    encryptedEnv.VITRINE_PARAM_RESTIC_PASSWORD = target.restic_password_encrypted;
  }
  if (target.secret_encrypted) {
    encryptedEnv.VITRINE_PARAM_BACKUP_SECRET = target.secret_encrypted;
  }

  const { hostName, tenantTag } = getDeviceIsolationSlugs(params.device, target);
  const retentionDaily = Math.max(1, Number(params.retentionDays || target.retention_daily || 7));
  const retentionWeekly = Math.max(1, Number(target.retention_weekly || Math.ceil(retentionDaily / 7)));
  const inner = buildResticBackupInnerCommands({
    isWin,
    hostName,
    tenantTag,
    includeList: params.includePaths,
    excludeList: params.excludePaths,
    retentionDaily,
    retentionWeekly
  });

  const code = isWin
    ? wrapWithTargetMountWindows(target, params.device, inner, { useEnvVars: true })
    : wrapWithTargetMountPosix(target, params.device, inner, { useEnvVars: true });

  return {
    code,
    shell: isWin ? 'powershell' : 'bash',
    ...(Object.keys(encryptedEnv).length > 0 ? { encryptedEnv } : {})
  };
}

function buildPlainBackupEnv(target: any): Record<string, string> {
  const env: Record<string, string> = {};
  if (target?.restic_password_encrypted) {
    const pw = decryptVaultSecret(target.restic_password_encrypted);
    if (pw) env.VITRINE_PARAM_RESTIC_PASSWORD = pw;
  }
  if (target?.secret_encrypted) {
    const sec = decryptVaultSecret(target.secret_encrypted);
    if (sec) env.VITRINE_PARAM_BACKUP_SECRET = sec;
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
  const target = resolveAuthorizedBackupTarget(dev.tenant_id, params.targetId);
  if (!target) {
    throw new Error('No authorized backup storage target configured for this tenant. Add a storage target first.');
  }

  const isWin = String(dev.os_type || '').toLowerCase() === 'windows';
  const defaultPaths = isWin ? ['C:\\Users', 'C:\\ProgramData'] : ['/etc', '/home'];
  const includeList = (Array.isArray(params.includePaths) && params.includePaths.length > 0 ? params.includePaths : defaultPaths)
    .map((p) => String(p).trim())
    .filter((p) => p && !p.startsWith('-') && !/[\r\n\0]/.test(p));
  const excludeList = (Array.isArray(params.excludePaths) ? params.excludePaths : ['*.tmp', 'node_modules', '.cache'])
    .map((p) => String(p).trim())
    .filter((p) => p && !p.startsWith('-') && !/[\r\n\0]/.test(p));

  if (includeList.length === 0) {
    throw new Error('At least one valid backup path is required.');
  }

  const resticPw = target.restic_password_encrypted ? decryptVaultSecret(target.restic_password_encrypted) || '' : '';
  const targetSecret = target.secret_encrypted ? decryptVaultSecret(target.secret_encrypted) || '' : '';
  const secretsToMask = [resticPw, targetSecret];

  const jobId = `bjob-${crypto.randomUUID().slice(0, 8)}`;
  db.prepare(`
    INSERT INTO device_backup_jobs (id, device_id, policy_id, engine, status, details, started_at, executed_at, hostname)
    VALUES (?, ?, ?, 'restic', 'Running', ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, ?)
  `).run(jobId, dev.id, target.id, `Backup snapshot -> ${target.name} (${includeList.join(', ')})`, dev.hostname);

  let finalized = false;
  try {
    const { hostName, tenantTag } = getDeviceIsolationSlugs(dev, target);
    const inner = buildResticBackupInnerCommands({
      isWin,
      hostName,
      tenantTag,
      includeList,
      excludeList,
      retentionDaily: Math.max(1, Number(target.retention_daily || 7)),
      retentionWeekly: Math.max(1, Number(target.retention_weekly || 4))
    });

    const cmd = isWin
      ? wrapWithTargetMountWindows(target, dev, inner, { useEnvVars: true })
      : wrapWithTargetMountPosix(target, dev, inner, { useEnvVars: true });
    const execRes = await executeOnDevice(dev.id, cmd, {
      runAs: 'system',
      timeoutMs: 300_000,
      noQueue: true,
      env: buildPlainBackupEnv(target)
    });
    const ok = Boolean(execRes.live && execRes.exitCode === 0);
    const finalStatus = execRes.live ? (ok ? 'Completed' : 'Failed') : 'Offline';
    const safeOutput = sanitizeResticOutput(String(execRes.output || ''), secretsToMask).slice(0, 8000);

    db.prepare(`
      UPDATE device_backup_jobs
      SET status = ?, output = ?, completed_at = CURRENT_TIMESTAMP
      WHERE id = ?
    `).run(finalStatus, safeOutput, jobId);
    finalized = true;

    return {
      success: ok,
      jobId,
      targetName: target.name,
      status: finalStatus,
      output: safeOutput
    };
  } catch (err: any) {
    const errMsg = sanitizeResticOutput(String(err?.message || err || 'Endpoint backup failed'), secretsToMask).slice(0, 8000);
    db.prepare(`
      UPDATE device_backup_jobs
      SET status = 'Failed', output = ?, completed_at = CURRENT_TIMESTAMP
      WHERE id = ? AND status = 'Running'
    `).run(errMsg, jobId);
    finalized = true;
    throw err;
  } finally {
    if (!finalized) {
      db.prepare(`
        UPDATE device_backup_jobs
        SET status = 'Failed', output = COALESCE(output, 'Endpoint backup aborted unexpectedly before completion.'), completed_at = CURRENT_TIMESTAMP
        WHERE id = ? AND status = 'Running'
      `).run(jobId);
    }
  }
}

export async function listEndpointResticSnapshots(device: any, targetId?: string) {
  const target = resolveAuthorizedBackupTarget(device.tenant_id, targetId);
  if (!target) return { snapshots: [], error: 'No authorized backup target configured' };

  const resticPw = target.restic_password_encrypted ? decryptVaultSecret(target.restic_password_encrypted) || '' : '';
  const targetSecret = target.secret_encrypted ? decryptVaultSecret(target.secret_encrypted) || '' : '';
  const isWin = String(device.os_type || '').toLowerCase() === 'windows';
  const { hostName, tenantTag } = getDeviceIsolationSlugs(device, target);
  const innerWin = `${WIN_RESOLVE_RESTIC_PS}\n& $resticExe snapshots --host ${quotePowerShellLiteral(hostName)} --tag ${quotePowerShellLiteral(tenantTag)} --json\n$script:vitrineResticExit = $LASTEXITCODE`;
  const innerPosix = `${POSIX_RESOLVE_RESTIC_SH}\n"$RESTIC_BIN" snapshots --host ${quoteBashLiteral(hostName)} --tag ${quoteBashLiteral(tenantTag)} --json`;
  const cmd = isWin
    ? wrapWithTargetMountWindows(target, device, innerWin, { useEnvVars: true })
    : wrapWithTargetMountPosix(target, device, innerPosix, { useEnvVars: true });
  const res = await executeOnDevice(device.id, cmd, {
    runAs: 'system',
    timeoutMs: 60_000,
    noQueue: true,
    env: buildPlainBackupEnv(target)
  });
  const safeOutput = sanitizeResticOutput(String(res.output || ''), [resticPw, targetSecret]);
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
    rawOutput: safeOutput
  };
}

export async function browseEndpointResticSnapshotFiles(params: {
  device: any;
  snapshotId: string;
  targetId?: string;
  pathPrefix?: string;
}) {
  const prefix = String(params.pathPrefix ?? '').trim();
  if (/[\r\n\0]/.test(prefix) || prefix.startsWith('-')) {
    throw new Error('Snapshot pathPrefix contains invalid control characters or leading hyphen.');
  }

  const target = resolveAuthorizedBackupTarget(params.device.tenant_id, params.targetId);
  if (!target) {
    return { success: false, files: [], error: 'No authorized backup target configured' };
  }

  const snap = String(params.snapshotId || 'latest').replace(/[^a-zA-Z0-9_-]/g, '') || 'latest';
  const isWin = String(params.device.os_type || '').toLowerCase() === 'windows';
  const { hostName, tenantTag } = getDeviceIsolationSlugs(params.device, target);
  const innerWin = `${WIN_RESOLVE_RESTIC_PS}\n& $resticExe ls --host ${quotePowerShellLiteral(hostName)} --tag ${quotePowerShellLiteral(tenantTag)} ${quotePowerShellLiteral(snap)} ${prefix ? quotePowerShellLiteral(prefix) : ''} --json | Select-Object -First 500\n$script:vitrineResticExit = $LASTEXITCODE`;
  const innerPosix = `${POSIX_RESOLVE_RESTIC_SH}\n"$RESTIC_BIN" ls --host ${quoteBashLiteral(hostName)} --tag ${quoteBashLiteral(tenantTag)} ${quoteBashLiteral(snap)} ${prefix ? quoteBashLiteral(prefix) : ''} --json | head -n 500`;
  const cmd = isWin
    ? wrapWithTargetMountWindows(target, params.device, innerWin, { useEnvVars: true })
    : wrapWithTargetMountPosix(target, params.device, innerPosix, { useEnvVars: true });

  const res = await executeOnDevice(params.device.id, cmd, {
    runAs: 'system',
    timeoutMs: 60_000,
    noQueue: true,
    env: buildPlainBackupEnv(target)
  });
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

function assertSafeRestoreTargetPath(rPath: string, isWin: boolean): void {
  if (!rPath || rPath.startsWith('-') || /[\r\n\0]/.test(rPath)) {
    throw new Error('A valid target restore directory path is required.');
  }

  if (isWin) {
    if (rPath.startsWith('\\\\') || rPath.startsWith('//') || /^\\\\[?.]/.test(rPath)) {
      throw new Error('Refusing Windows UNC or device namespace restore path.');
    }
    const slashNorm = rPath.replace(/\//g, '\\').replace(/\\{2,}/g, '\\');
    if (!/^[a-zA-Z]:\\/.test(slashNorm)) {
      throw new Error('Windows restorePath must be an absolute drive-letter path (e.g. C:\\Restores).');
    }
    if (slashNorm.split('\\').includes('..')) {
      throw new Error('Windows restorePath cannot contain traversal segments.');
    }
    const winNorm = trimEndChars(path.win32.normalize(slashNorm), '\\');
    if (!/^[a-zA-Z]:\\[^\\]/.test(winNorm)) {
      throw new Error('Refusing to restore directly onto a Windows drive root.');
    }
    if (
      /^[a-zA-Z]:\\(?:windows|program files(?: \(x86\))?|programdata\\microsoft|programdata\\vitrinermm|users\\administrator|system volume information|recovery|boot|\$recycle\.bin)(?:\\|$)/i.test(
        winNorm
      )
    ) {
      throw new Error(`Refusing to restore onto protected Windows directory '${rPath}'.`);
    }
    return;
  }

  if (!rPath.startsWith('/') || rPath.split(/\/+/).includes('..')) {
    throw new Error('POSIX restorePath must be an absolute path without traversal.');
  }
  const collapsed = rPath.replace(/\/+/g, '/');
  const clean = trimEndChars(path.posix.normalize(collapsed), '/') || '/';
  const lowerClean = clean.toLowerCase();
  const blockedExact = new Set([
    '/',
    '/bin',
    '/sbin',
    '/lib',
    '/lib64',
    '/etc',
    '/usr',
    '/boot',
    '/dev',
    '/proc',
    '/sys',
    '/run',
    '/var',
    '/root',
    '/var/root',
    '/private/var/root',
    '/system',
    '/library',
    '/applications',
    '/library/launchdaemons',
    '/library/launchagents'
  ]);
  const blockedPrefixes = [
    '/bin/',
    '/sbin/',
    '/lib/',
    '/lib64/',
    '/etc/',
    '/usr/',
    '/boot/',
    '/dev/',
    '/proc/',
    '/sys/',
    '/run/',
    '/root/',
    '/var/root/',
    '/private/var/root/',
    '/system/',
    '/private/etc/',
    '/library/launchdaemons/',
    '/library/launchagents/'
  ];
  if (blockedExact.has(lowerClean) || blockedPrefixes.some((pfx) => lowerClean.startsWith(pfx))) {
    throw new Error(`Refusing to restore onto protected OS directory '${rPath}'.`);
  }
}

export async function restoreEndpointResticSnapshot(params: {
  device: any;
  targetId?: string;
  snapshotId: string;
  restorePath: string;
  includePaths?: string[];
  actorUsername?: string;
}) {
  const target = resolveAuthorizedBackupTarget(params.device.tenant_id, params.targetId);
  if (!target) throw new Error('Authorized backup storage target not found.');
  const snap = String(params.snapshotId || 'latest').replace(/[^a-zA-Z0-9_-]/g, '') || 'latest';
  const rPath = String(params.restorePath || '').trim();
  const isWin = String(params.device.os_type || '').toLowerCase() === 'windows';
  assertSafeRestoreTargetPath(rPath, isWin);

  const includes = Array.isArray(params.includePaths)
    ? params.includePaths
        .map((p) => String(p).trim())
        .filter((p) => p && !p.startsWith('-') && !/[\r\n\0]/.test(p))
        .slice(0, 50)
    : [];

  const resticPw = target.restic_password_encrypted ? decryptVaultSecret(target.restic_password_encrypted) || '' : '';
  const targetSecret = target.secret_encrypted ? decryptVaultSecret(target.secret_encrypted) || '' : '';
  const { hostName, tenantTag } = getDeviceIsolationSlugs(params.device, target);
  const includeWinFlags = includes.map((p) => `--include ${quotePowerShellLiteral(p)}`).join(' ');
  const includePosixFlags = includes.map((p) => `--include ${quoteBashLiteral(p)}`).join(' ');

  const innerWin = `${WIN_RESOLVE_RESTIC_PS}\nNew-Item -ItemType Directory -Force -Path ${quotePowerShellLiteral(rPath)} | Out-Null\n& $resticExe restore --host ${quotePowerShellLiteral(hostName)} --tag ${quotePowerShellLiteral(tenantTag)} ${quotePowerShellLiteral(snap)} --target ${quotePowerShellLiteral(rPath)} ${includeWinFlags}\n$script:vitrineResticExit = $LASTEXITCODE`;
  const innerPosix = `${POSIX_RESOLVE_RESTIC_SH}\nmkdir -p ${quoteBashLiteral(rPath)}\n"$RESTIC_BIN" restore --host ${quoteBashLiteral(hostName)} --tag ${quoteBashLiteral(tenantTag)} ${quoteBashLiteral(snap)} --target ${quoteBashLiteral(rPath)} ${includePosixFlags}`;

  const cmd = isWin
    ? wrapWithTargetMountWindows(target, params.device, innerWin, { useEnvVars: true })
    : wrapWithTargetMountPosix(target, params.device, innerPosix, { useEnvVars: true });
  const res = await executeOnDevice(params.device.id, cmd, {
    runAs: 'system',
    timeoutMs: 300_000,
    noQueue: true,
    env: buildPlainBackupEnv(target)
  });
  const ok = Boolean(res.live && res.exitCode === 0);
  const safeOutput = sanitizeResticOutput(String(res.output || ''), [resticPw, targetSecret]);

  db.prepare(`
    INSERT INTO audit_logs (id, username, device_id, action, details)
    VALUES (?, ?, ?, 'Endpoint Restic Snapshot Restore', ?)
  `).run(
    `aud-${crypto.randomUUID()}`,
    params.actorUsername || 'admin',
    params.device.id,
    `Restored Restic snapshot '${snap}' on ${params.device.hostname || params.device.id} to '${rPath}' (target=${target.name}, ok=${ok})`
  );

  return {
    success: ok,
    output: safeOutput
  };
}
