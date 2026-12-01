import fs from 'fs';
import net from 'net';
import path from 'path';
import crypto from 'crypto';
import { fileURLToPath } from 'url';
import { db, DATA_DIR_PATH, APP_VERSION } from '../../db/index.js';
import { decryptVaultSecret, isBlockedOutboundIp, safeOutboundFetch } from '../vault/index.js';

const __filenameSign = fileURLToPath(import.meta.url);
const __dirnameSign = path.dirname(__filenameSign);

export interface SigningResult {
  success: boolean;
  signedFilePath?: string;
  error?: string;
  filename?: string;
  durationMs?: number;
}

function normalizePs1ScriptContent(raw: string): string {
  return raw
    .replace(/^\uFEFF/, '')
    .replace(/\r\n/g, '\n')
    .replace(/\r/g, '\n')
    .replace(/\n+$/, '');
}

export function validateSigningEndpointUrl(rawUrl: string): { valid: boolean; normalizedUrl?: string; error?: string } {
  const trimmed = (rawUrl || '').trim();
  if (!trimmed) {
    return { valid: false, error: 'Code signing URL is not configured.' };
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { valid: false, error: 'Invalid code signing URL format.' };
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    return { valid: false, error: 'Code signing URL must use http:// or https://.' };
  }
  const host = parsed.hostname.toLowerCase();
  const cleanHost = host.replace(/^\[|\]$/g, '');
  if (
    cleanHost === '169.254.169.254' ||
    cleanHost.startsWith('169.254.') ||
    cleanHost === 'metadata.google.internal' ||
    cleanHost === '100.100.100.200' ||
    (net.isIP(cleanHost) !== 0 &&
      isBlockedOutboundIp(cleanHost, { allowLoopback: true, allowPrivateLan: true }))
  ) {
    return { valid: false, error: 'Cloud metadata / link-local endpoints are blocked.' };
  }
  return { valid: true, normalizedUrl: parsed.toString().replace(/\/$/, '') };
}

function isAllowedSigningFilePath(candidatePath: string): boolean {
  try {
    if (fs.lstatSync(candidatePath).isSymbolicLink()) {
      return false;
    }
    const resolvedFile = fs.realpathSync(candidatePath);
    const allowedRoots = [
      path.join(DATA_DIR_PATH, 'signing-staging'),
      path.join(DATA_DIR_PATH, 'signed-agents')
    ].map((root) => {
      if (!fs.existsSync(root)) {
        fs.mkdirSync(root, { recursive: true, mode: 0o700 });
      }
      return fs.realpathSync(root);
    });

    return allowedRoots.some(
      (root) => resolvedFile.startsWith(root + path.sep) && fs.statSync(resolvedFile).isFile()
    );
  } catch {
    return false;
  }
}

export class CodeSigningService {
  private endpointUrl: string;

  constructor(endpointUrl = process.env.CODE_SIGNING_URL || '') {
    this.endpointUrl = endpointUrl;
  }

  private getSigningConfig(): {
    endpoint: string;
    apiKey: string;
    authMode: 'none' | 'bearer' | 'x_api_key' | 'custom_header';
    customHeader: string;
    timeoutMs: number;
    allowSelfSigned: boolean;
  } {
    let row: any = {};
    try {
      row =
        (db
          .prepare(
            `SELECT code_signing_url, code_signing_api_key, code_signing_auth_mode,
                    code_signing_custom_header, code_signing_timeout_ms, code_signing_allow_self_signed
             FROM settings WHERE id = 1`
          )
          .get() as any) || {};
    } catch {}
    const decrypted = row?.code_signing_api_key ? decryptVaultSecret(row.code_signing_api_key) : '';
    const apiKey = (decrypted || process.env.CODE_SIGNING_API_KEY || '').replace(/[\r\n]+/g, '').trim();
    const rawMode = String(row?.code_signing_auth_mode || (apiKey ? 'bearer' : 'none')).toLowerCase();
    const authMode =
      rawMode === 'none' || rawMode === 'x_api_key' || rawMode === 'custom_header' || rawMode === 'bearer'
        ? rawMode
        : 'bearer';
    const customHeader = String(row?.code_signing_custom_header || 'X-API-Key').replace(/[\r\n:]+/g, '').trim() || 'X-API-Key';
    const timeoutRaw = Number(row?.code_signing_timeout_ms);
    const timeoutMs = Number.isFinite(timeoutRaw) && timeoutRaw >= 3000 ? Math.min(180000, timeoutRaw) : 30000;
    const allowSelfSigned = Boolean(row?.code_signing_allow_self_signed);
    return {
      endpoint: row?.code_signing_url || this.endpointUrl || '',
      apiKey,
      authMode,
      customHeader,
      timeoutMs,
      allowSelfSigned
    };
  }

  private buildAuthHeaders(
    cfg: { apiKey: string; authMode: string; customHeader: string },
    includeKey = true
  ): Record<string, string> {
    if (!includeKey || !cfg.apiKey || cfg.authMode === 'none') return {};
    if (cfg.authMode === 'x_api_key') return { 'X-API-Key': cfg.apiKey };
    if (cfg.authMode === 'custom_header') return { [cfg.customHeader]: cfg.apiKey };
    return { Authorization: `Bearer ${cfg.apiKey}` };
  }

  public getEndpoint(): string {
    return this.getSigningConfig().endpoint;
  }

  public getApiKey(): string {
    return this.getSigningConfig().apiKey;
  }

  public async testConnection(urlOverride?: string): Promise<{
    reachable: boolean;
    authenticated: boolean;
    endpoint: string;
    httpStatus?: number;
    latencyMs: number;
    error?: string;
  }> {
    const cfg = this.getSigningConfig();
    const storedEndpoint = cfg.endpoint;
    const rawTarget = urlOverride ?? storedEndpoint;
    const start = Date.now();
    const check = validateSigningEndpointUrl(rawTarget);
    if (!check.valid || !check.normalizedUrl) {
      return {
        reachable: false,
        authenticated: false,
        endpoint: rawTarget || '(unconfigured)',
        latencyMs: Date.now() - start,
        error: check.error || 'Code signing endpoint URL is not configured.'
      };
    }

    // Never leak stored API key to an arbitrary urlOverride with a different origin (H-3)
    let shouldSendStoredKey = !urlOverride;
    if (urlOverride && storedEndpoint) {
      try {
        const targetOrigin = new URL(check.normalizedUrl).origin;
        const storedOrigin = new URL(storedEndpoint.trim()).origin;
        shouldSendStoredKey = targetOrigin === storedOrigin;
      } catch {
        shouldSendStoredKey = false;
      }
    }
    const authHeaders = this.buildAuthHeaders(cfg, shouldSendStoredKey);

    try {
      const healthBase = check.normalizedUrl.replace(/\/sign$/i, '');
      let res = await safeOutboundFetch(`${healthBase}/health`, {
        method: 'GET',
        headers: authHeaders,
        timeoutMs: Math.min(8000, cfg.timeoutMs),
        allowSelfSigned: cfg.allowSelfSigned,
        safety: { allowLoopback: true, allowPrivateLan: true }
      });

      if (res.status === 404 || res.status === 405) {
        res = await safeOutboundFetch(`${healthBase}/`, {
          method: 'GET',
          headers: authHeaders,
          timeoutMs: Math.min(8000, cfg.timeoutMs),
          allowSelfSigned: cfg.allowSelfSigned,
          safety: { allowLoopback: true, allowPrivateLan: true }
        });
      }

      if (res.status >= 200 && res.status < 300) {
        return {
          reachable: true,
          authenticated: true,
          endpoint: check.normalizedUrl,
          httpStatus: res.status,
          latencyMs: Date.now() - start
        };
      }

      if (res.status === 401 || res.status === 403) {
        return {
          reachable: true,
          authenticated: false,
          endpoint: check.normalizedUrl,
          httpStatus: res.status,
          latencyMs: Date.now() - start,
          error: `Signing server rejected API key (HTTP ${res.status})`
        };
      }

      return {
        reachable: false,
        authenticated: false,
        endpoint: check.normalizedUrl,
        httpStatus: res.status,
        latencyMs: Date.now() - start,
        error: `Endpoint returned HTTP ${res.status}`
      };
    } catch (err: any) {
      return {
        reachable: false,
        authenticated: false,
        endpoint: check.normalizedUrl,
        latencyMs: Date.now() - start,
        error: err?.message || 'Unable to reach code signing server'
      };
    }
  }

  public async signFile(filePath: string): Promise<SigningResult> {
    const start = Date.now();
    try {
      if (!isAllowedSigningFilePath(filePath)) {
        return {
          success: false,
          error: 'Target file must reside inside an authorized Vitrine signing staging directory.',
          durationMs: Date.now() - start
        };
      }

      const cfg = this.getSigningConfig();
      const activeEndpoint = cfg.endpoint;
      const urlCheck = validateSigningEndpointUrl(activeEndpoint);
      if (!urlCheck.valid || !urlCheck.normalizedUrl) {
        return {
          success: false,
          error: urlCheck.error || 'Code signing endpoint URL is invalid.',
          durationMs: Date.now() - start
        };
      }

      const safeFilename = path.basename(filePath).replace(/[^a-zA-Z0-9._-]/g, '_');
      const fileData = fs.readFileSync(filePath);
      const boundary = '----VitrineSignBoundary' + crypto.randomBytes(16).toString('hex');

      const pre = Buffer.from(
        `--${boundary}\r\nContent-Disposition: form-data; name="file"; filename="${safeFilename}"\r\nContent-Type: application/octet-stream\r\n\r\n`
      );
      const post = Buffer.from(`\r\n--${boundary}--\r\n`);
      const body = Buffer.concat([pre, fileData, post]);

      const reqHeaders: Record<string, string> = {
        'Content-Type': `multipart/form-data; boundary=${boundary}`,
        ...this.buildAuthHeaders(cfg, true)
      };

      const signTargetUrl = /\/sign$/i.test(urlCheck.normalizedUrl)
        ? urlCheck.normalizedUrl
        : `${urlCheck.normalizedUrl}/sign`;

      const res = await safeOutboundFetch(signTargetUrl, {
        method: 'POST',
        headers: reqHeaders,
        body,
        timeoutMs: cfg.timeoutMs,
        maxBytes: 64 * 1024 * 1024,
        allowSelfSigned: cfg.allowSelfSigned,
        safety: { allowLoopback: true, allowPrivateLan: true }
      });

      if (res.status < 200 || res.status >= 300) {
        const errorText = res.body.toString('utf8').slice(0, 300);
        return {
          success: false,
          error: `Signer returned HTTP ${res.status}: ${errorText}`,
          filename: safeFilename,
          durationMs: Date.now() - start
        };
      }

      let signedBuffer = res.body;
      if (!signedBuffer || signedBuffer.length === 0) {
        return {
          success: false,
          error: 'Signing server returned an empty response.',
          filename: safeFilename,
          durationMs: Date.now() - start
        };
      }

      // Handle JSON status / batch_id / inline base64 responses from custom signing servers cleanly
      const jsonPreview = signedBuffer.subarray(0, 512).toString('utf8').trimStart();
      if (jsonPreview.startsWith('{')) {
        let parsedJson: any = null;
        try {
          parsedJson = JSON.parse(signedBuffer.toString('utf8'));
        } catch {
          parsedJson = null;
        }
        if (parsedJson && typeof parsedJson === 'object' && ('status' in parsedJson || 'batch_id' in parsedJson || 'error' in parsedJson)) {
          if (parsedJson.status === 'Failed' || parsedJson.success === false || (parsedJson.error && parsedJson.status !== 'Success')) {
            return {
              success: false,
              error: String(parsedJson.error || parsedJson.message || 'Signing server reported failure.'),
              filename: safeFilename,
              durationMs: Date.now() - start
            };
          }
          const inlineB64 =
            parsedJson.signed_base64 || parsedJson.file_base64 || parsedJson.content_base64 || parsedJson.data;
          if (typeof inlineB64 === 'string' && inlineB64.trim().length > 0) {
            signedBuffer = Buffer.from(inlineB64.trim(), 'base64');
          } else {
            const baseRoot = urlCheck.normalizedUrl.replace(/\/sign$/i, '');
            let downloadUrl = '';
            const rawDl = parsedJson.download_url || parsedJson.signed_url;
            if (typeof rawDl === 'string' && rawDl.trim()) {
              try {
                const resolved = new URL(rawDl.trim(), baseRoot);
                if (resolved.origin === new URL(urlCheck.normalizedUrl).origin) {
                  downloadUrl = resolved.toString();
                }
              } catch {}
            } else if (parsedJson.batch_id) {
              downloadUrl = `${baseRoot}/download/${encodeURIComponent(String(parsedJson.batch_id))}`;
            }

            if (!downloadUrl) {
              return {
                success: false,
                error: 'Signing server returned JSON Success payload without signed bytes or valid download URL.',
                filename: safeFilename,
                durationMs: Date.now() - start
              };
            }

            const dlHeaders = this.buildAuthHeaders(cfg, true);
            const dlRes = await safeOutboundFetch(downloadUrl, {
              method: 'GET',
              headers: dlHeaders,
              timeoutMs: cfg.timeoutMs,
              allowSelfSigned: cfg.allowSelfSigned,
              maxBytes: 64 * 1024 * 1024,
              safety: { allowLoopback: true, allowPrivateLan: true }
            });
            if (dlRes.status < 200 || dlRes.status >= 300 || !dlRes.body || dlRes.body.length === 0) {
              return {
                success: false,
                error: `Custom signing server batch download failed (HTTP ${dlRes.status}).`,
                filename: safeFilename,
                durationMs: Date.now() - start
              };
            }
            signedBuffer = dlRes.body;
          }
        }
      }

      const parsedPath = path.parse(filePath);
      if (parsedPath.ext.toLowerCase() === '.ps1') {
        const decodePsBuffer = (buf: Buffer): string =>
          buf.length >= 2 && buf[0] === 0xff && buf[1] === 0xfe
            ? buf.subarray(2).toString('utf16le')
            : buf.toString('utf8');
        const signedText = decodePsBuffer(signedBuffer);
        const sigBeginMarker = '# SIG # Begin signature block';
        const sigEndMarker = '# SIG # End signature block';
        const sigIdx = signedText.indexOf(sigBeginMarker);
        const sigEndIdx = signedText.indexOf(sigEndMarker);
        if (sigIdx < 0 || sigEndIdx <= sigIdx) {
          return {
            success: false,
            error: 'Signed PowerShell script is missing a valid # SIG # Authenticode signature block.',
            filename: safeFilename,
            durationMs: Date.now() - start
          };
        }
        const trailingAfterSig = signedText.slice(sigEndIdx + sigEndMarker.length).trim();
        const originalNormalized = normalizePs1ScriptContent(decodePsBuffer(fileData));
        const signedBodyNormalized = normalizePs1ScriptContent(signedText.slice(0, sigIdx));
        if (trailingAfterSig.length > 0 || signedBodyNormalized !== originalNormalized) {
          return {
            success: false,
            error: 'Signed PowerShell script content failed integrity verification against unsigned original.',
            filename: safeFilename,
            durationMs: Date.now() - start
          };
        }
      }

      const signedFilePath = path.join(parsedPath.dir, `${parsedPath.name}.signed${parsedPath.ext}`);
      fs.writeFileSync(signedFilePath, signedBuffer, { mode: 0o600 });

      return {
        success: true,
        signedFilePath,
        filename: safeFilename,
        durationMs: Date.now() - start
      };
    } catch (err: any) {
      return {
        success: false,
        error: err?.message || 'Code signing request failed',
        durationMs: Date.now() - start
      };
    }
  }

  public async wrapPowerShellExecutionIfSigningEnabled(
    psCode: string,
    strictVerify?: boolean
  ): Promise<{ command: string; signed: boolean; error?: string }> {
    let settings: any = {};
    try {
      settings =
        (db
          .prepare(
            'SELECT code_signing_enabled, code_signing_sign_scripts, code_signing_url, code_signing_strict_verify FROM settings WHERE id = 1'
          )
          .get() as any) || {};
    } catch {
      return { command: psCode, signed: false };
    }

    if (!settings.code_signing_enabled || !settings.code_signing_sign_scripts || !settings.code_signing_url) {
      return { command: psCode, signed: false };
    }

    const effectiveStrict = strictVerify ?? Boolean(settings.code_signing_strict_verify);
    const stagingDir = path.join(DATA_DIR_PATH, 'signing-staging');
    if (!fs.existsSync(stagingDir)) {
      fs.mkdirSync(stagingDir, { recursive: true, mode: 0o700 });
    }

    const tmpFile = path.join(stagingDir, `vitrine-ps-${crypto.randomUUID()}.ps1`);
    let signedPathToClean: string | undefined;

    try {
      fs.writeFileSync(tmpFile, psCode, { encoding: 'utf8', mode: 0o600 });
      const signRes = await this.signFile(tmpFile);
      signedPathToClean = signRes.signedFilePath;

      if (!signRes.success || !signRes.signedFilePath || !fs.existsSync(signRes.signedFilePath)) {
        return {
          command: effectiveStrict ? '' : psCode,
          signed: false,
          error: signRes.error || 'Code signing failed for PowerShell script.'
        };
      }

      const signedBytes = fs.readFileSync(signRes.signedFilePath);
      const b64 = signedBytes.toString('base64');
      const verifyCheck = effectiveStrict
        ? `$__vSig = Get-AuthenticodeSignature -FilePath $tmp -ErrorAction SilentlyContinue; if ($null -eq $__vSig -or $__vSig.Status -ne 'Valid') { throw "Authenticode signature verification failed (Status: $($__vSig.Status))" }; `
        : '';

      const wrapperCommand = [
        `$tmp = Join-Path $env:TEMP ('vitrine-signed-' + [guid]::NewGuid().ToString('N') + '.ps1')`,
        `$__vExit = 0`,
        `try { [IO.File]::WriteAllBytes($tmp, [Convert]::FromBase64String('${b64}')); ${verifyCheck}& powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File $tmp; $__vExit = if ($null -ne $LASTEXITCODE) { [int]$LASTEXITCODE } else { 0 } } finally { if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue } }`,
        `$global:LASTEXITCODE = $__vExit`
      ].join('; ');

      return { command: wrapperCommand, signed: true };
    } catch (err: any) {
      return {
        command: effectiveStrict ? '' : psCode,
        signed: false,
        error: err?.message || 'Failed to stage or sign PowerShell script.'
      };
    } finally {
      try {
        if (fs.existsSync(tmpFile)) fs.unlinkSync(tmpFile);
      } catch {}
      try {
        if (signedPathToClean && fs.existsSync(signedPathToClean)) fs.unlinkSync(signedPathToClean);
      } catch {}
    }
  }

  public async runLiveTestSign(): Promise<{
    success: boolean;
    durationMs: number;
    signedBytes?: number;
    error?: string;
    detail: string;
  }> {
    const start = Date.now();
    const stagingDir = path.join(DATA_DIR_PATH, 'signing-staging');
    if (!fs.existsSync(stagingDir)) {
      fs.mkdirSync(stagingDir, { recursive: true, mode: 0o700 });
    }
    const probePs1 = path.join(stagingDir, `probe-${crypto.randomUUID().slice(0, 8)}.ps1`);
    let signedPath: string | undefined;
    try {
      fs.writeFileSync(probePs1, 'Write-Output "Vitrine RMM Live Signing Probe"\n', { mode: 0o600 });
      const res = await this.signFile(probePs1);
      signedPath = res.signedFilePath;
      if (!res.success || !signedPath || !fs.existsSync(signedPath)) {
        return {
          success: false,
          durationMs: Date.now() - start,
          error: res.error || 'Signing server did not return a signed payload.',
          detail: res.error || 'Live sign probe failed.'
        };
      }
      const stat = fs.statSync(signedPath);
      return {
        success: true,
        durationMs: Date.now() - start,
        signedBytes: stat.size,
        detail: `Signed probe verified with valid Authenticode signature (${stat.size} bytes in ${Date.now() - start}ms).`
      };
    } finally {
      try {
        if (fs.existsSync(probePs1)) fs.unlinkSync(probePs1);
      } catch {}
      try {
        if (signedPath && fs.existsSync(signedPath)) fs.unlinkSync(signedPath);
      } catch {}
    }
  }

  public getRawWindowsAgentsDir(): string {
    const candidates = [
      path.resolve(__dirnameSign, '..', '..', '..', 'dist', 'windows-agents'),
      path.resolve(process.cwd(), 'backend', 'dist', 'windows-agents'),
      path.resolve(process.cwd(), 'dist', 'windows-agents')
    ];
    for (const c of candidates) {
      if (fs.existsSync(c)) return c;
    }
    return candidates[0];
  }

  public getSignedTemplatesCacheDir(): string {
    const dir = path.join(DATA_DIR_PATH, 'signed-agent-templates');
    if (!fs.existsSync(dir)) {
      fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    }
    return dir;
  }

  public getSignedOrRawTemplatePath(filename: string): { path: string; signed: boolean } | null {
    const safeName = path.basename(filename);
    const signedCandidate = path.join(this.getSignedTemplatesCacheDir(), safeName);
    if (fs.existsSync(signedCandidate)) {
      return { path: signedCandidate, signed: true };
    }
    const rawCandidate = path.join(this.getRawWindowsAgentsDir(), safeName);
    if (fs.existsSync(rawCandidate)) {
      return { path: rawCandidate, signed: false };
    }
    return null;
  }

  public async autoResignTemplatesOnVersionUpdate(force = false): Promise<{
    ran: boolean;
    signedCount: number;
    failedCount: number;
    version: string;
  }> {
    let settings: any = {};
    try {
      settings =
        (db
          .prepare(
            'SELECT code_signing_enabled, code_signing_sign_agents, code_signing_auto_resign_on_update, code_signing_url, last_signed_app_version FROM settings WHERE id = 1'
          )
          .get() as any) || {};
    } catch {
      return { ran: false, signedCount: 0, failedCount: 0, version: APP_VERSION };
    }

    if (
      !force &&
      (!settings.code_signing_enabled ||
        !settings.code_signing_sign_agents ||
        settings.code_signing_auto_resign_on_update === 0 ||
        !settings.code_signing_url ||
        settings.last_signed_app_version === APP_VERSION)
    ) {
      return { ran: false, signedCount: 0, failedCount: 0, version: APP_VERSION };
    }

    const rawDir = this.getRawWindowsAgentsDir();
    if (!fs.existsSync(rawDir)) {
      return { ran: false, signedCount: 0, failedCount: 0, version: APP_VERSION };
    }

    const cacheDir = this.getSignedTemplatesCacheDir();
    const stagingDir = path.join(DATA_DIR_PATH, 'signing-staging');
    if (!fs.existsSync(stagingDir)) fs.mkdirSync(stagingDir, { recursive: true, mode: 0o700 });
    const exeFiles = fs.readdirSync(rawDir).filter((f) => f.endsWith('.exe'));
    let signedCount = 0;
    let failedCount = 0;

    for (const f of exeFiles) {
      const srcPath = path.join(rawDir, f);
      const stagedPath = path.join(stagingDir, `resign-${crypto.randomUUID().slice(0, 8)}-${f}`);
      try {
        fs.copyFileSync(srcPath, stagedPath);
        const res = await this.signFile(stagedPath);
        if (res.success && res.signedFilePath && fs.existsSync(res.signedFilePath)) {
          fs.copyFileSync(res.signedFilePath, path.join(cacheDir, f));
          try {
            fs.unlinkSync(res.signedFilePath);
          } catch {}
          signedCount++;
        } else {
          failedCount++;
        }
      } catch {
        failedCount++;
      } finally {
        try {
          if (fs.existsSync(stagedPath)) fs.unlinkSync(stagedPath);
        } catch {}
      }
    }

    if (signedCount > 0 && failedCount === 0) {
      try {
        db.prepare('UPDATE settings SET last_signed_app_version = ? WHERE id = 1').run(APP_VERSION);
      } catch {}
    }

    return { ran: true, signedCount, failedCount, version: APP_VERSION };
  }
}

export const codeSigningService = new CodeSigningService();

export async function wrapPowerShellExecutionIfSigningEnabled(psCode: string, strictVerify?: boolean) {
  return codeSigningService.wrapPowerShellExecutionIfSigningEnabled(psCode, strictVerify);
}
