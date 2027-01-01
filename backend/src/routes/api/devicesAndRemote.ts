import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { normalizeMemoryModules } from '../../utils/hardwareNormalize.js';
import { classifyFileTransferError } from '../../utils/fileTransferErrors.js';
import fs from 'fs';
import net from 'net';
import path from 'path';
import crypto from 'crypto';
import { db, RECORDINGS_DIR_PATH, DATA_DIR_PATH, getDbMetadataGeneration } from '../../db/index.js';
import { deviceExecutor } from '../../services/agent/deviceExecutor.js';
import { computeSubnetCidrFallback } from '../../services/agent/checkinProcessor.js';
import { runLiveRefreshForDevice } from '../../services/tools/telemetryDeepScan.js';
import { getLapsCredential, rotateLapsPasswordVerifiedAsync } from '../../services/laps/index.js';
import { evaluateOrConsumeApproval, type EvaluateApprovalResult } from '../../services/approvals/index.js';
import { canUserViewChatArchives, resolveEffectiveDevicePolicy, sanitizeEffectivePolicyForResponse } from '../../services/policy/index.js';
import { quotePowerShellLiteral } from '../../services/agent/installerGenerator.js';
import { agentSocketHub } from '../../services/agent/socketHub.js';
import { mediaHub } from '../../services/media/mediaHub.js';
import {
  getCachedServerHwAccelReport,
  getCodecPackStatus,
  getMediaHwSettings,
  probeServerHardwareAcceleration,
  resolveCodecPackFilePath
} from '../../services/media/hwAccel.js';
import { authenticateAgentRequest } from '../../services/agent/agentAuth.js';
import { getDeviceItflowStatus, syncDeviceAssetToItflow } from '../../services/itflow/index.js';
import { requireModuleEnabled, isModuleEnabled } from '../../services/modules/index.js';
import { handleAgentCheckInOrWake } from '../../services/offboarding/index.js';
import { sendWakeOnLanMagicPacket } from '../../services/network/index.js';
import { dispatchLiveHypervisorVmAction } from '../../services/virtualization/index.js';
import {
  evaluateSmartGroupDevices,
  evaluateDeviceAgainstRule,
  parseSmartGroupRuleSet,
  type SmartGroupRule,
  type SmartGroupEvalCache
} from '../../services/automation/index.js';
import { queryDeviceTelemetryHistory } from '../../services/telemetry/index.js';
import {
  extractSignalsFromHardwareDetails,
  getSmbiosChassisLabel,
  inferDeviceRole
} from '../../utils/deviceRole.js';
import { decryptVaultSecret } from '../../services/vault/index.js';
import {
  checkRateLimit,
  isSuperAdminRole,
  isTechnicianOrAbove,
  canUserAccessTenant,
  getAllowedTenantIds,
  hasUserPermission,
  getActorUsername,
  issueAmtWsToken,
  consumeAmtWsToken
} from '../../services/auth/index.js';

export { consumeAmtWsToken };
import {
  getDeviceWarrantyRecord,
  lookupDeviceWarranty,
  updateManualDeviceWarranty
} from '../../services/warranty/index.js';
import {
  CONSENT_RECONNECT_GRACE_MS,
  buildConsentActorKey,
  dismissRemoteConsentPromptOnAgent,
  grantConsentReconnectGrace,
  hasActiveConsentReconnectGrace,
  resolveDeviceRemoteConsentPolicy,
  verifyApprovedConsentForMediaStart
} from '../../services/consent/index.js';
import { dispatchAmtPowerAction } from '../../services/amt/wsmanClient.js';
import {
  enqueueDeviceVulnerabilityCheck,
  getDeviceVulnerabilityStatus,
  isOsvEnabled,
  osvDisabledMessage
} from '../../services/vulnerability/osv.js';
import {
  computeNextRebootRunIso,
  formatRebootScheduleSummary,
  normalizeAndValidateRebootSchedule,
  parseStoredRebootSchedule
} from '../../services/scheduler/rebootSchedule.js';
import {
  safeJsonParse,
  buildSafeContentDisposition,
  sanitizeDeviceRowForResponse,
  ensureDeviceTenantAccess,
  requireStepUpMfaIfEnforced,
  setBackgroundToolHeaders,
  applyStrictNoCacheHeaders
} from './middleware.js';

const CHAT_ATTACHMENTS_DIR_PATH = path.join(DATA_DIR_PATH, 'chat-attachments');
const MAX_CHAT_ATTACHMENT_BYTES = 25 * 1024 * 1024;
const SAFE_INLINE_RASTER_MIMES = new Set(['image/png', 'image/jpeg', 'image/gif', 'image/webp']);
const ACTIVE_UNSAFE_ATTACHMENT_MIMES = new Set([
  'text/html',
  'application/xhtml+xml',
  'image/svg+xml',
  'text/xml',
  'application/xml',
  'application/javascript',
  'text/javascript',
  'application/x-javascript'
]);

function validateSafeChatId(raw: string): string | null {
  const s = String(raw || '').trim();
  if (!s || s === '.' || s === '..' || !/^[a-zA-Z0-9._-]{1,96}$/.test(s)) return null;
  return s;
}

function sanitizeChatAttachmentFilename(raw: string): string {
  const base = path.basename(String(raw || 'attachment.bin')).replace(/[\r\n"\\<>|?*:\0/]/g, '_').trim();
  return (base && base !== '.' && base !== '..' ? base : 'attachment.bin').slice(0, 180);
}

function sanitizeChatMessageRow(row: any, deviceId: string): any {
  if (!row) return row;
  const copy = { ...row };
  delete copy.attachment_data_path;
  if (copy.attachment_name) {
    copy.attachment_url = `/api/devices/${encodeURIComponent(deviceId)}/chat/attachments/${encodeURIComponent(copy.id)}`;
  } else {
    copy.attachment_url = null;
  }
  return copy;
}

function normalizeChatAttachmentKind(rawKind?: string | null, mime?: string | null): 'image' | 'file' | 'screenshot' {
  const k = String(rawKind || '').trim().toLowerCase();
  if (k === 'screenshot') return 'screenshot';
  if (k === 'image') return 'image';
  const m = String(mime || '').trim().toLowerCase();
  if (SAFE_INLINE_RASTER_MIMES.has(m)) return 'image';
  return 'file';
}

function saveChatAttachmentToDisk(
  deviceId: string,
  attId: string,
  rawFilename: string,
  data: Buffer
): { diskPath: string; cleanName: string } {
  const safeDevId = validateSafeChatId(deviceId);
  const safeAttId = validateSafeChatId(attId);
  if (!safeDevId || !safeAttId) {
    throw new Error('Invalid chat attachment identifier.');
  }
  if (!Buffer.isBuffer(data) || data.length === 0 || data.length > MAX_CHAT_ATTACHMENT_BYTES) {
    throw new Error('Attachment must be between 1 byte and 25 MiB.');
  }

  fs.mkdirSync(CHAT_ATTACHMENTS_DIR_PATH, { recursive: true, mode: 0o700 });
  const realRoot = fs.realpathSync(CHAT_ATTACHMENTS_DIR_PATH);
  const devDir = path.resolve(realRoot, safeDevId);
  if (!devDir.startsWith(realRoot + path.sep)) {
    throw new Error('Invalid chat attachment directory.');
  }
  fs.mkdirSync(devDir, { recursive: true, mode: 0o700 });
  const realDevDir = fs.realpathSync(devDir);
  if (!realDevDir.startsWith(realRoot + path.sep)) {
    throw new Error('Invalid chat attachment directory.');
  }

  const cleanName = sanitizeChatAttachmentFilename(rawFilename);
  const rawExt = path.extname(cleanName).toLowerCase().replace(/[^a-z0-9.]/g, '');
  const safeExt = rawExt && rawExt.length <= 12 && /^\.[a-z0-9]+$/.test(rawExt) ? rawExt : '.bin';
  const diskFilename = `${safeAttId}-${crypto.randomUUID().slice(0, 8)}${safeExt}`;
  const targetPath = path.resolve(realDevDir, diskFilename);
  if (!targetPath.startsWith(realDevDir + path.sep)) {
    throw new Error('Invalid chat attachment path.');
  }

  const tmpPath = `${targetPath}.tmp-${crypto.randomUUID().slice(0, 8)}`;
  fs.writeFileSync(tmpPath, data, { mode: 0o600 });
  fs.renameSync(tmpPath, targetPath);
  const resolvedReal = fs.realpathSync(targetPath);
  if (!resolvedReal.startsWith(realRoot + path.sep) || fs.lstatSync(resolvedReal).isSymbolicLink()) {
    try {
      fs.unlinkSync(targetPath);
    } catch {}
    throw new Error('Chat attachment containment check failed.');
  }
  return { diskPath: resolvedReal, cleanName };
}

function parseMultipartFormDataBuffer(
  rawBuf: Buffer,
  contentTypeHeader: string
): {
  fields: Record<string, string>;
  file?: { fieldName: string; filename: string; mimeType: string; data: Buffer };
} | null {
  const m = String(contentTypeHeader || '').match(/boundary=(?:"([^"]+)"|([^\s;]+))/i);
  const boundary = (m?.[1] || m?.[2] || '').trim();
  if (!boundary || rawBuf.length === 0) return null;

  const boundaryMarker = Buffer.from(`--${boundary}`);
  const headerSep = Buffer.from('\r\n\r\n');
  const fields: Record<string, string> = {};
  let file: { fieldName: string; filename: string; mimeType: string; data: Buffer } | undefined;

  let pos = rawBuf.indexOf(boundaryMarker);
  if (pos < 0) return null;

  let partsParsed = 0;
  while (pos >= 0 && partsParsed < 32) {
    pos += boundaryMarker.length;
    if (pos + 2 <= rawBuf.length && rawBuf[pos] === 0x2d && rawBuf[pos + 1] === 0x2d) {
      break; // "--" closing boundary
    }
    if (pos + 2 <= rawBuf.length && rawBuf[pos] === 0x0d && rawBuf[pos + 1] === 0x0a) {
      pos += 2;
    } else if (pos < rawBuf.length && rawBuf[pos] === 0x0a) {
      pos += 1;
    }

    const nextBoundary = rawBuf.indexOf(boundaryMarker, pos);
    if (nextBoundary < 0) break;

    const hdrEnd = rawBuf.indexOf(headerSep, pos);
    if (hdrEnd < 0 || hdrEnd >= nextBoundary) {
      pos = nextBoundary;
      continue;
    }

    const hdrStr = rawBuf.subarray(pos, hdrEnd).toString('utf8');
    let bodyEnd = nextBoundary;
    if (bodyEnd >= 2 && rawBuf[bodyEnd - 2] === 0x0d && rawBuf[bodyEnd - 1] === 0x0a) {
      bodyEnd -= 2;
    } else if (bodyEnd >= 1 && rawBuf[bodyEnd - 1] === 0x0a) {
      bodyEnd -= 1;
    }
    const partBody = rawBuf.subarray(hdrEnd + 4, bodyEnd);

    const dispMatch = hdrStr.match(/Content-Disposition:\s*form-data;\s*([^\r\n]+)/i);
    if (dispMatch) {
      const disp = dispMatch[1];
      const nameMatch = disp.match(/\bname="([^"]+)"/i);
      const fileMatch = disp.match(/\bfilename="([^"]*)"/i);
      const ctMatch = hdrStr.match(/Content-Type:\s*([^\r\n;]+)/i);
      const fieldName = nameMatch?.[1] || '';
      if (fileMatch) {
        file = {
          fieldName,
          filename: sanitizeChatAttachmentFilename(fileMatch[1] || 'attachment.bin'),
          mimeType: (ctMatch?.[1] || 'application/octet-stream').trim().toLowerCase(),
          data: partBody
        };
      } else if (fieldName) {
        fields[fieldName] = partBody.toString('utf8');
      }
    }
    partsParsed++;
    pos = nextBoundary;
  }

  return { fields, file };
}

export async function handleAgentChatPost(request: FastifyRequest, reply: FastifyReply) {
  const rawCt = String(request.headers['content-type'] || '');
  const ctLower = rawCt.toLowerCase();
  let deviceIdHint = '';
  let rawSender = '';
  let rawMessage = '';
  let attName = '';
  let attMime = 'application/octet-stream';
  let attKindRaw = '';
  let attBuffer: Buffer | null = null;

  if (ctLower.includes('multipart/form-data') && Buffer.isBuffer(request.body)) {
    const parsed = parseMultipartFormDataBuffer(request.body, rawCt);
    if (!parsed) {
      return reply.status(400).send({ error: 'Malformed multipart/form-data chat payload.' });
    }
    deviceIdHint = String(parsed.fields.deviceId || '').trim();
    rawSender = String(parsed.fields.sender || '').trim();
    rawMessage = String(parsed.fields.message || '').trim();
    attKindRaw = String(parsed.fields.attachmentKind || parsed.fields.kind || '').trim();
    if (parsed.file) {
      attName = parsed.file.filename;
      attMime = parsed.file.mimeType || 'application/octet-stream';
      attBuffer = parsed.file.data;
    }
  } else {
    const body = (request.body || {}) as {
      deviceId?: string;
      sender?: string;
      message?: string;
      attachment?: {
        name?: string;
        filename?: string;
        mime?: string;
        mimeType?: string;
        kind?: string;
        size?: number;
        dataB64?: string;
        base64Data?: string;
      };
    };
    deviceIdHint = String(body.deviceId || '').trim();
    rawSender = String(body.sender || '').trim();
    rawMessage = String(body.message || '').trim();
    if (body.attachment && typeof body.attachment === 'object') {
      attName = sanitizeChatAttachmentFilename(body.attachment.name || body.attachment.filename || 'attachment.bin');
      attMime = String(body.attachment.mime || body.attachment.mimeType || 'application/octet-stream')
        .trim()
        .slice(0, 128);
      attKindRaw = String(body.attachment.kind || '').trim();
      const b64Raw = String(body.attachment.dataB64 || body.attachment.base64Data || '').trim();
      if (b64Raw) {
        const cleanB64 = b64Raw.includes(',') ? b64Raw.split(',').pop()! : b64Raw;
        attBuffer = Buffer.from(cleanB64, 'base64');
      }
    }
  }

  const auth = authenticateAgentRequest(request, {
    deviceIdHint: deviceIdHint || undefined,
    allowTombstone: false
  });
  if (!auth.valid || !auth.device) {
    return reply.status(401).send({ error: 'Invalid x-vitrine-agent-token' });
  }

  const rate = checkRateLimit(`agent-chat:${auth.device.id}:${request.ip}`, 60, 60_000);
  if (!rate.allowed) {
    return reply.status(429).send({ error: 'Too many chat messages', retryAfterSec: rate.retryAfterSec });
  }

  const cleanMsg = rawMessage.slice(0, 4000);
  if (!cleanMsg && (!attBuffer || attBuffer.length === 0)) {
    return reply.status(400).send({ error: 'Message or attachment is required.' });
  }
  if (attBuffer && (attBuffer.length === 0 || attBuffer.length > MAX_CHAT_ATTACHMENT_BYTES)) {
    return reply.status(400).send({ error: 'Attachment must be between 1 byte and 25 MiB.' });
  }

  const chatId = `chat-${crypto.randomUUID().slice(0, 8)}`;
  const sender =
    rawSender.slice(0, 120) ||
    String(auth.device.logged_in_user || '').trim() ||
    String(auth.device.hostname || 'Desktop User');

  let savedDiskPath: string | null = null;
  let savedName: string | null = null;
  let savedMime: string | null = null;
  let savedSize: number | null = null;
  let savedKind: 'image' | 'file' | 'screenshot' | null = null;

  if (attBuffer && attBuffer.length > 0) {
    const saved = saveChatAttachmentToDisk(auth.device.id, chatId, attName || 'attachment.bin', attBuffer);
    savedDiskPath = saved.diskPath;
    savedName = saved.cleanName;
    savedMime = String(attMime || 'application/octet-stream').split(';')[0].trim().toLowerCase().slice(0, 128) || 'application/octet-stream';
    savedSize = attBuffer.length;
    savedKind = normalizeChatAttachmentKind(attKindRaw, savedMime);
  }

  db.prepare(`
    INSERT INTO chat_messages (
      id, device_id, sender, sender_role, message, read_status,
      attachment_name, attachment_mime, attachment_size, attachment_data_path, attachment_kind
    )
    VALUES (?, ?, ?, 'end_user', ?, 0, ?, ?, ?, ?, ?)
  `).run(
    chatId,
    auth.device.id,
    sender,
    cleanMsg,
    savedName,
    savedMime,
    savedSize,
    savedDiskPath,
    savedKind
  );

  const inserted = db.prepare('SELECT * FROM chat_messages WHERE id = ?').get(chatId) as any;
  const sanitized = sanitizeChatMessageRow(inserted, auth.device.id);

  agentSocketHub.broadcastChatTypingPreview(auth.device.id, { sender, text: '', active: false });
  agentSocketHub.broadcastChatMessage(auth.device.id, sanitized);

  db.prepare(`
    INSERT INTO notifications (id, tenant_id, type, title, message, severity, is_read)
    VALUES (?, ?, 'endpoint_chat', ?, ?, 'info', 0)
  `).run(
    `notif-chat-${crypto.randomUUID().slice(0, 8)}`,
    auth.device.tenant_id || null,
    `End-User Chat from ${auth.device.hostname || auth.device.id}`,
    (cleanMsg || `Sent attachment: ${savedName || 'file'}`).slice(0, 200)
  );

  const attachmentMeta = savedName
    ? {
        id: chatId,
        name: savedName,
        mime: savedMime || 'application/octet-stream',
        size: savedSize || 0,
        kind: savedKind || 'file',
        url: sanitized.attachment_url
      }
    : undefined;

  return {
    success: true,
    id: chatId,
    message: sanitized,
    ...(attachmentMeta ? { attachment: attachmentMeta } : {})
  };
}

export function registerDevicesAndRemoteRoutes(server: FastifyInstance): void {
  if (!server.hasContentTypeParser('multipart/form-data')) {
    server.addContentTypeParser('multipart/form-data', { parseAs: 'buffer' }, (_req, payload, done) => {
      done(null, payload);
    });
  }

  // ============================================================================
  // Devices Inventory, Advanced Querying/Sorting, MFA-Gated BitLocker & LAPS
  // ============================================================================
  let cachedSlimDeviceColsSql: string | null = null;
  let cachedSlimDeviceColsGen = -1;
  const getSlimDeviceColsSql = (): string => {
    const gen = getDbMetadataGeneration();
    if (cachedSlimDeviceColsSql && cachedSlimDeviceColsGen === gen) return cachedSlimDeviceColsSql;
    const cols = (db.prepare('PRAGMA table_info(devices)').all() as Array<{ name: string }>)
      .map((c) => c.name)
      .filter(
        (name) =>
          name !== 'hardware_details_json' &&
          name !== 'agent_auth_token' &&
          name !== 'agent_token_hash' &&
          name !== 'public_ip'
      );
    cachedSlimDeviceColsSql = cols.length > 0 ? cols.map((name) => `d.${name}`).join(', ') : 'd.id';
    cachedSlimDeviceColsGen = gen;
    return cachedSlimDeviceColsSql;
  };

  const listScopedDevicesWithMetrics = (
    user: any,
    opts?: {
      tenantFilter?: string | null;
      lifecycleFilter?: string | null;
      siteFilter?: string | null;
      roleFilter?: string | null;
      statusFilter?: string | null;
      includeUnattemptedMigrations?: boolean;
      limit?: number;
      offset?: number;
    }
  ): any[] => {
    const allowedTenants = getAllowedTenantIds(user);
    if (allowedTenants !== null && allowedTenants.length === 0) {
      return [];
    }
    if (opts?.tenantFilter && !canUserAccessTenant(user, opts.tenantFilter)) {
      return [];
    }

    const deviceCols = getSlimDeviceColsSql();
    const baseSelect = `
      SELECT ${deviceCols},
             t.name as tenant_name,
             t.lifecycle_state as tenant_lifecycle_state,
             s.name as site_name,
             l.account_name as laps_account,
             mmq.status as mesh_migration_status,
             COALESCE(NULLIF(d.public_ip, ''), lnh.public_ip, '') as public_ip,
             COALESCE(pc.pending_patch_count, 0) as pending_patch_count,
             COALESCE(sc.software_count, 0) as software_count
      FROM devices d
      LEFT JOIN tenants t ON d.tenant_id = t.id
      LEFT JOIN sites s ON d.site_id = s.id
      LEFT JOIN laps_vault l ON d.id = l.device_id
      LEFT JOIN mesh_migration_queue mmq ON mmq.device_id = d.id
      LEFT JOIN (
        SELECT nh.device_id, nh.public_ip
        FROM network_history nh
        INNER JOIN (
          SELECT device_id, MAX(connected_at) as max_conn
          FROM network_history
          WHERE public_ip IS NOT NULL AND public_ip != ''
          GROUP BY device_id
        ) latest ON latest.device_id = nh.device_id AND latest.max_conn = nh.connected_at
        WHERE nh.public_ip IS NOT NULL AND nh.public_ip != ''
        GROUP BY nh.device_id
      ) lnh ON lnh.device_id = d.id
      LEFT JOIN (
        SELECT device_id, COUNT(*) as pending_patch_count
        FROM patches
        WHERE status = 'Pending'
        GROUP BY device_id
      ) pc ON pc.device_id = d.id
      LEFT JOIN (
        SELECT device_id, COUNT(*) as software_count
        FROM software_inventory
        GROUP BY device_id
      ) sc ON sc.device_id = d.id
    `;

    const nowIso = new Date().toISOString();
    const whereClauses: string[] = [];
    const sqlParams: any[] = [];
    if (allowedTenants !== null) {
      whereClauses.push(`d.tenant_id IN (${allowedTenants.map(() => '?').join(',')})`);
      sqlParams.push(...allowedTenants);
    }
    if (opts?.tenantFilter) {
      whereClauses.push('d.tenant_id = ?');
      sqlParams.push(opts.tenantFilter);
    }
    if (opts?.lifecycleFilter) {
      whereClauses.push("COALESCE(d.lifecycle_state, 'active') = ?");
      sqlParams.push(opts.lifecycleFilter);
    }
    if (opts?.siteFilter) {
      whereClauses.push('d.site_id = ?');
      sqlParams.push(opts.siteFilter);
    }
    if (opts?.roleFilter) {
      whereClauses.push("LOWER(COALESCE(d.device_role, '')) = ?");
      sqlParams.push(opts.roleFilter);
    }
    if (opts?.statusFilter) {
      if (opts.statusFilter === 'online') {
        whereClauses.push("d.status = 'online' AND COALESCE(d.quarantined, 0) = 0");
      } else if (opts.statusFilter === 'offline') {
        whereClauses.push("d.status = 'offline'");
      } else if (opts.statusFilter === 'isolated') {
        whereClauses.push('COALESCE(d.quarantined, 0) = 1');
      } else if (opts.statusFilter === 'reboot_pending') {
        whereClauses.push('COALESCE(d.pending_reboot, 0) = 1');
      } else if (opts.statusFilter === 'maintenance') {
        whereClauses.push('d.maintenance_until IS NOT NULL AND d.maintenance_until > ?');
        sqlParams.push(nowIso);
      }
    }
    if (!opts?.includeUnattemptedMigrations) {
      whereClauses.push(
        `(COALESCE(d.companion_installed, 0) = 1 OR COALESCE(d.companion_deploy_pending, 0) = 1 OR mmq.status IN ('pending_online', 'deploying'))`
      );
    }
    const whereSql = whereClauses.length > 0 ? ` WHERE ${whereClauses.join(' AND ')}` : '';
    const limitSql =
      opts?.limit !== undefined
        ? ' LIMIT ? OFFSET ?'
        : '';
    if (opts?.limit !== undefined) {
      sqlParams.push(opts.limit, Math.max(0, opts.offset || 0));
    }

    const rows = db
      .prepare(`${baseSelect}${whereSql} ORDER BY d.hostname ASC${limitSql}`)
      .all(...sqlParams) as any[];

    return rows.map((d) => {
      const sanitized = sanitizeDeviceRowForResponse(d);
      sanitized.maintenance_active = Boolean(d.maintenance_until && String(d.maintenance_until) > nowIso);
      return sanitized;
    });
  };

  function buildSmartGroupEvalCache(rules: SmartGroupRule[], tenantFilter?: string | null): SmartGroupEvalCache | undefined {
    if (rules.length === 0) return undefined;
    const cache: SmartGroupEvalCache = {
      softwareByDevice: new Map(),
      cfDefByKey: new Map(),
      cfValuesByDeviceField: new Map(),
      globalMaintenanceActive: false,
      maintTenantIds: new Set(),
      maintDeviceIds: new Set()
    };

    const needsSoftware = rules.some((r) => r.field === 'installed_software');
    const needsCustomFields = rules.some((r) => String(r.field || '').startsWith('custom_field:'));
    const needsMaintenance = rules.some((r) => r.field === 'maintenance_active');

    if (needsSoftware) {
      const swRows = (tenantFilter
        ? db
            .prepare(
              'SELECT sw.device_id, sw.name, sw.version, sw.publisher FROM software_inventory sw JOIN devices d ON d.id = sw.device_id WHERE d.tenant_id = ?'
            )
            .all(tenantFilter)
        : db.prepare('SELECT device_id, name, version, publisher FROM software_inventory').all()) as Array<{
        device_id: string;
        name: string;
        version?: string;
        publisher?: string;
      }>;
      for (const sw of swRows) {
        let arr = cache.softwareByDevice.get(sw.device_id);
        if (!arr) {
          arr = [];
          cache.softwareByDevice.set(sw.device_id, arr);
        }
        arr.push(sw);
      }
    }

    if (needsCustomFields) {
      const defs = db
        .prepare("SELECT id, key, field_type FROM custom_field_definitions WHERE COALESCE(field_type, 'text') != 'secret'")
        .all() as Array<{ id: string; key: string; field_type: string }>;
      for (const def of defs) {
        if (def.key) cache.cfDefByKey.set(def.key.toLowerCase(), { id: def.id, field_type: def.field_type });
      }
      const vals = (tenantFilter
        ? db
            .prepare(
              'SELECT v.field_id, v.entity_id, v.value FROM custom_field_values v JOIN devices d ON d.id = v.entity_id WHERE d.tenant_id = ?'
            )
            .all(tenantFilter)
        : db.prepare('SELECT field_id, entity_id, value FROM custom_field_values').all()) as Array<{
        field_id: string;
        entity_id: string;
        value?: string | null;
      }>;
      for (const v of vals) {
        cache.cfValuesByDeviceField.set(`${v.entity_id}:${v.field_id}`, String(v.value ?? ''));
      }
    }

    if (needsMaintenance) {
      const nowIso = new Date().toISOString();
      try {
        const wins = (tenantFilter
          ? db
              .prepare(
                'SELECT device_id, tenant_id FROM maintenance_windows WHERE is_active = 1 AND (tenant_id IS NULL OR tenant_id = ?) AND datetime(start_time) <= datetime(?) AND datetime(end_time) >= datetime(?)'
              )
              .all(tenantFilter, nowIso, nowIso)
          : db
              .prepare(
                'SELECT device_id, tenant_id FROM maintenance_windows WHERE is_active = 1 AND datetime(start_time) <= datetime(?) AND datetime(end_time) >= datetime(?)'
              )
              .all(nowIso, nowIso)) as Array<{ device_id?: string | null; tenant_id?: string | null }>;
        for (const w of wins) {
          if (w.device_id) cache.maintDeviceIds.add(w.device_id);
          else if (w.tenant_id) cache.maintTenantIds.add(w.tenant_id);
          else cache.globalMaintenanceActive = true;
        }
      } catch {}
    }

    return cache;
  }

  function ipToSortableTuple(ip: string | null | undefined): string {
    const clean = String(ip || '').trim();
    const parts = clean.split('.');
    if (parts.length === 4 && parts.every((p) => /^\d+$/.test(p))) {
      return parts.map((p) => p.padStart(3, '0')).join('.');
    }
    return clean.toLowerCase();
  }

  function getDeviceStatusRank(d: any): number {
    if (d.lifecycle_state === 'archived') return 5;
    if (d.lifecycle_state === 'pending_offboard') return 4;
    if (d.quarantined) return 3;
    if (d.pending_reboot) return 2;
    if (d.status === 'online') return 0;
    return 1;
  }

  function compareDevicesForSort(a: any, b: any, sortBy: string, sortDir: 'asc' | 'desc'): number {
    const mul = sortDir === 'desc' ? -1 : 1;
    let cmp = 0;

    switch (sortBy) {
      case 'status':
        cmp = getDeviceStatusRank(a) - getDeviceStatusRank(b);
        if (cmp === 0) cmp = String(a.status || '').localeCompare(String(b.status || ''));
        break;
      case 'hostname':
        cmp = String(a.hostname || '').localeCompare(String(b.hostname || ''), undefined, { numeric: true, sensitivity: 'base' });
        break;
      case 'device_role':
        cmp = String(a.device_role || '').localeCompare(String(b.device_role || ''), undefined, { sensitivity: 'base' });
        break;
      case 'tenant_name':
        cmp = String(a.tenant_name || 'Unassigned').localeCompare(String(b.tenant_name || 'Unassigned'), undefined, { sensitivity: 'base' });
        if (cmp === 0) {
          cmp = String(a.site_name || 'Default Site').localeCompare(String(b.site_name || 'Default Site'), undefined, { sensitivity: 'base' });
        }
        break;
      case 'site_name':
        cmp = String(a.site_name || 'Default Site').localeCompare(String(b.site_name || 'Default Site'), undefined, { sensitivity: 'base' });
        break;
      case 'logged_in_user':
        cmp = String(a.logged_in_user || '').localeCompare(String(b.logged_in_user || ''), undefined, { sensitivity: 'base' });
        break;
      case 'ip_address':
        cmp = ipToSortableTuple(a.ip_address).localeCompare(ipToSortableTuple(b.ip_address));
        break;
      case 'public_ip':
        cmp = ipToSortableTuple(a.public_ip).localeCompare(ipToSortableTuple(b.public_ip));
        break;
      case 'os_version':
        cmp = String(a.os_version || '').localeCompare(String(b.os_version || ''), undefined, { numeric: true, sensitivity: 'base' });
        break;
      case 'cpu_usage':
        cmp = Number(a.cpu_usage ?? 0) - Number(b.cpu_usage ?? 0);
        break;
      case 'ram_used_gb':
        cmp = Number(a.ram_used_gb ?? 0) - Number(b.ram_used_gb ?? 0);
        break;
      case 'disk_free_gb':
        cmp = Number(a.disk_free_gb ?? 0) - Number(b.disk_free_gb ?? 0);
        break;
      case 'edr_status':
        cmp = String(a.edr_status || '').localeCompare(String(b.edr_status || ''), undefined, { sensitivity: 'base' });
        break;
      case 'bitlocker_status':
        cmp = String(a.bitlocker_status || '').localeCompare(String(b.bitlocker_status || ''), undefined, { sensitivity: 'base' });
        break;
      case 'pending_patch_count':
        cmp = Number(a.pending_patch_count ?? 0) - Number(b.pending_patch_count ?? 0);
        break;
      case 'uptime_seconds':
        cmp = Number(a.uptime_seconds ?? 0) - Number(b.uptime_seconds ?? 0);
        break;
      case 'last_seen':
      default: {
        const ta = a.last_seen ? new Date(String(a.last_seen).replace(' ', 'T')).getTime() || 0 : 0;
        const tb = b.last_seen ? new Date(String(b.last_seen).replace(' ', 'T')).getTime() || 0 : 0;
        cmp = ta - tb;
        break;
      }
    }

    if (cmp !== 0) return cmp * mul;
    return String(a.hostname || '').localeCompare(String(b.hostname || ''), undefined, { numeric: true, sensitivity: 'base' });
  }

  server.get('/api/devices', async (request, reply) => {
    const query = (request.query || {}) as {
      limit?: string;
      offset?: string;
      includeUnattemptedMigrations?: string;
    };
    const includeUnattemptedMigrations =
      query.includeUnattemptedMigrations === 'true' || query.includeUnattemptedMigrations === '1';
    const rows =
      query.limit !== undefined || query.offset !== undefined
        ? listScopedDevicesWithMetrics(request.auth?.user, {
            includeUnattemptedMigrations,
            limit: Math.min(5000, Math.max(1, parseInt(String(query.limit || '500'), 10) || 500)),
            offset: Math.max(0, parseInt(String(query.offset || '0'), 10) || 0)
          })
        : listScopedDevicesWithMetrics(request.auth?.user, { includeUnattemptedMigrations });
    applyStrictNoCacheHeaders(reply);
    return rows;
  });

  server.get('/api/devices/filter-options', async (request) => {
    const user = request.auth?.user;
    const allowedTenants = getAllowedTenantIds(user);
    const devices = listScopedDevicesWithMetrics(user);

    const roles = Array.from(new Set(devices.map((d) => String(d.device_role || '').trim()).filter(Boolean))).sort();
    const osVersions = Array.from(new Set(devices.map((d) => String(d.os_version || '').trim()).filter(Boolean))).sort();
    const users = Array.from(new Set(devices.map((d) => String(d.logged_in_user || '').trim()).filter(Boolean))).sort();

    let softwareNames: string[] = [];
    if (allowedTenants === null) {
      softwareNames = (
        db
          .prepare("SELECT DISTINCT name FROM software_inventory WHERE name IS NOT NULL AND name != '' ORDER BY name ASC LIMIT 400")
          .all() as Array<{ name: string }>
      ).map((r) => r.name);
    } else if (allowedTenants.length > 0) {
      const ph = allowedTenants.map(() => '?').join(',');
      softwareNames = (
        db
          .prepare(
            `SELECT DISTINCT sw.name
             FROM software_inventory sw
             JOIN devices d ON sw.device_id = d.id
             WHERE d.tenant_id IN (${ph}) AND sw.name IS NOT NULL AND sw.name != ''
             ORDER BY sw.name ASC
             LIMIT 400`
          )
          .all(...allowedTenants) as Array<{ name: string }>
      ).map((r) => r.name);
    }

    let customFields: Array<{ key: string; label: string; field_type: string; options?: string | null }> = [];
    if (allowedTenants === null) {
      customFields = db
        .prepare("SELECT key, label, field_type, options FROM custom_field_definitions WHERE scope = 'device' AND field_type != 'secret' ORDER BY label ASC")
        .all() as Array<{ key: string; label: string; field_type: string; options?: string | null }>;
    } else if (allowedTenants.length > 0) {
      const ph = allowedTenants.map(() => '?').join(',');
      customFields = db
        .prepare(
          `SELECT key, label, field_type, options
           FROM custom_field_definitions
           WHERE scope = 'device' AND field_type != 'secret' AND (tenant_id IS NULL OR tenant_id IN (${ph}))
           ORDER BY label ASC`
        )
        .all(...allowedTenants) as Array<{ key: string; label: string; field_type: string; options?: string | null }>;
    }

    return {
      roles,
      osVersions,
      users,
      softwareNames,
      customFields
    };
  });

  server.post('/api/devices/query', async (request, reply) => {
    const user = request.auth?.user;
    const body = (request.body || {}) as {
      tenantId?: string;
      siteId?: string;
      deviceRole?: string;
      status?: string;
      lifecycleState?: string;
      search?: string;
      smartGroupId?: string;
      combinator?: 'AND' | 'OR';
      filters?: SmartGroupRule[];
      includeUnattemptedMigrations?: boolean;
      sortBy?: string;
      sortDir?: 'asc' | 'desc';
      limit?: number;
      offset?: number;
    };

    const tenantFilter = body.tenantId && body.tenantId !== 'all' ? body.tenantId : null;
    const lifecycleFilter = body.lifecycleState && body.lifecycleState !== 'all' ? body.lifecycleState : null;
    const siteFilter = body.siteId && body.siteId !== 'all' ? body.siteId : null;
    const roleFilter = body.deviceRole && body.deviceRole !== 'all' ? body.deviceRole.toLowerCase() : null;
    const statusFilter = body.status && body.status !== 'all' ? body.status.toLowerCase() : null;
    const allDevices = listScopedDevicesWithMetrics(user, {
      tenantFilter,
      lifecycleFilter,
      siteFilter,
      roleFilter,
      statusFilter,
      includeUnattemptedMigrations: Boolean(body.includeUnattemptedMigrations)
    });
    const searchQ = String(body.search || '').trim().toLowerCase();

    let customGroupRow: any = null;
    if (body.smartGroupId && !['all', 'servers', 'pending_reboot', 'isolated', 'unencrypted', 'multi_os'].includes(body.smartGroupId)) {
      customGroupRow = db.prepare('SELECT * FROM smart_groups WHERE id = ?').get(body.smartGroupId) as any;
      if (customGroupRow?.tenant_id && !canUserAccessTenant(user, customGroupRow.tenant_id)) {
        return reply.status(403).send({ error: 'Forbidden: Smart Group belongs to another client tenant.' });
      }
    }

    const customRuleSet = customGroupRow ? parseSmartGroupRuleSet(customGroupRow.criteria_json) : null;
    const advancedRules = Array.isArray(body.filters) ? body.filters.filter((r) => r && r.field) : [];
    const comb = String(body.combinator || 'AND').toUpperCase() === 'OR' ? 'OR' : 'AND';
    const evalCache = buildSmartGroupEvalCache(
      [...(customRuleSet?.rules || []), ...advancedRules],
      tenantFilter
    );

    const filtered = allDevices.filter((d) => {
      const state = d.lifecycle_state || 'active';
      if (lifecycleFilter && state !== lifecycleFilter) return false;
      if (tenantFilter && d.tenant_id !== tenantFilter) return false;
      if (siteFilter && d.site_id !== siteFilter) return false;

      if (roleFilter) {
        if (String(d.device_role || '').toLowerCase() !== roleFilter) return false;
      }

      if (statusFilter) {
        if (statusFilter === 'online' && !(d.status === 'online' && !d.quarantined)) return false;
        else if (statusFilter === 'offline' && d.status !== 'offline') return false;
        else if (statusFilter === 'isolated' && !d.quarantined) return false;
        else if (statusFilter === 'reboot_pending' && !d.pending_reboot) return false;
        else if (statusFilter === 'maintenance' && !d.maintenance_active) return false;
      }

      if (searchQ) {
        const haystack = [
          d.hostname,
          d.ip_address,
          d.public_ip,
          d.mac_address,
          d.serial_number,
          d.manufacturer,
          d.model,
          d.cpu_model,
          d.os_version,
          d.os_build,
          d.device_role,
          d.logged_in_user,
          d.bios_version,
          d.tenant_name,
          d.site_name
        ]
          .filter(Boolean)
          .join(' ')
          .toLowerCase();
        if (!haystack.includes(searchQ)) return false;
      }

      if (body.smartGroupId && body.smartGroupId !== 'all') {
        if (body.smartGroupId === 'pending_reboot' && d.pending_reboot !== 1) return false;
        else if (body.smartGroupId === 'isolated' && d.quarantined !== 1) return false;
        else if (body.smartGroupId === 'unencrypted' && d.bitlocker_status?.includes('Encrypted')) return false;
        else if (body.smartGroupId === 'multi_os' && d.os_type !== 'linux' && d.os_type !== 'macos') return false;
        else if (body.smartGroupId === 'servers') {
          const r = String(d.device_role || '').toLowerCase();
          if (!r.includes('server') && !r.includes('controller') && !r.includes('hypervisor')) return false;
        } else if (customRuleSet && customRuleSet.rules.length > 0) {
          const ok =
            customRuleSet.combinator === 'OR'
              ? customRuleSet.rules.some((rl) => evaluateDeviceAgainstRule(d, rl, evalCache))
              : customRuleSet.rules.every((rl) => evaluateDeviceAgainstRule(d, rl, evalCache));
          if (!ok) return false;
        }
      }

      if (advancedRules.length > 0) {
        const matchesAdv =
          comb === 'OR'
            ? advancedRules.some((rl) => evaluateDeviceAgainstRule(d, rl, evalCache))
            : advancedRules.every((rl) => evaluateDeviceAgainstRule(d, rl, evalCache));
        if (!matchesAdv) return false;
      }

      return true;
    });

    const sortBy = String(body.sortBy || 'hostname').trim();
    const sortDir: 'asc' | 'desc' = body.sortDir === 'desc' ? 'desc' : 'asc';
    filtered.sort((a, b) => compareDevicesForSort(a, b, sortBy, sortDir));

    const hasPaging = body.limit !== undefined || body.offset !== undefined;
    const limit = hasPaging ? Math.min(5000, Math.max(1, Number(body.limit || 500) || 500)) : filtered.length;
    const offset = hasPaging ? Math.max(0, Number(body.offset || 0) || 0) : 0;

    return {
      devices: hasPaging ? filtered.slice(offset, offset + limit) : filtered,
      totalCount: filtered.length
    };
  });

  server.get('/api/devices/:id', async (request, reply) => {
    const { id } = request.params as { id: string };
    const access = ensureDeviceTenantAccess(request, reply, id);
    if (!access.allowed) return reply;

    const device = db
      .prepare(`
        SELECT d.*, t.name as tenant_name, s.name as site_name
        FROM devices d
        LEFT JOIN tenants t ON d.tenant_id = t.id
        LEFT JOIN sites s ON d.site_id = s.id
        WHERE d.id = ?
      `)
      .get(id) as any;

    const safeDevice = sanitizeDeviceRowForResponse(device);
    safeDevice.enrolled_at = safeDevice.enrolled_at || safeDevice.created_at || new Date().toISOString();
    safeDevice.policy = sanitizeEffectivePolicyForResponse(resolveEffectiveDevicePolicy(id));
    safeDevice.laps = isTechnicianOrAbove(request.auth?.user.role)
      ? getLapsCredential(id, false, { actorUsername: getActorUsername(request) })
      : null;
    safeDevice.warranty = db.prepare('SELECT * FROM oem_warranties WHERE device_id = ?').get(id) || null;

    const nowIso = new Date().toISOString();
    const mw = db
      .prepare(`
        SELECT * FROM maintenance_windows
        WHERE (device_id = ? OR tenant_id = ?) AND is_active = 1 AND start_time <= ? AND end_time >= ?
        ORDER BY end_time DESC LIMIT 1
      `)
      .get(id, device.tenant_id, nowIso, nowIso) as any;

    const isMuted = Boolean(mw || (device.maintenance_until && device.maintenance_until > nowIso));
    safeDevice.maintenance_active = isMuted;
    safeDevice.active_maintenance =
      mw ||
      (device.maintenance_until && device.maintenance_until > nowIso
        ? { title: 'Emergency Mute Active', end_time: device.maintenance_until }
        : null);
    safeDevice.itflow = getDeviceItflowStatus(id);

    const activeWolTask = db
      .prepare(
        `SELECT id FROM agent_tasks
         WHERE device_id = ? AND task_type = 'enable_wol' AND status IN ('queued', 'dispatched')
         ORDER BY created_at DESC LIMIT 1`
      )
      .get(id) as { id: string } | undefined;
    const latestWolTask = db
      .prepare(
        `SELECT id, status, stdout, stderr, exit_code,
                COALESCE(completed_at, dispatched_at, created_at) AS updated_at
         FROM agent_tasks
         WHERE device_id = ? AND task_type = 'enable_wol'
         ORDER BY created_at DESC LIMIT 1`
      )
      .get(id) as
      | { id: string; status: string; stdout: string; stderr: string; exit_code: number | null; updated_at: string | null }
      | undefined;
    safeDevice.pending_wol_task_id = activeWolTask?.id || null;
    safeDevice.latest_wol_task = latestWolTask || null;
    const parsedRebootSched = parseStoredRebootSchedule(device.reboot_schedule_json);
    safeDevice.reboot_schedule = parsedRebootSched;
    safeDevice.reboot_schedule_next_run_at = device.reboot_schedule_next_run_at || null;
    safeDevice.reboot_schedule_last_run_at = device.reboot_schedule_last_run_at || null;
    safeDevice.reboot_schedule_summary = formatRebootScheduleSummary(parsedRebootSched);

    return safeDevice;
  });

  server.get('/api/devices/:id/reboot-schedule', async (request, reply) => {
    const { id } = request.params as { id: string };
    const access = ensureDeviceTenantAccess(request, reply, id);
    if (!access.allowed || !access.device) return reply;
    const row = db
      .prepare('SELECT reboot_schedule_json, reboot_schedule_next_run_at, reboot_schedule_last_run_at FROM devices WHERE id = ?')
      .get(id) as
      | {
          reboot_schedule_json?: string | null;
          reboot_schedule_next_run_at?: string | null;
          reboot_schedule_last_run_at?: string | null;
        }
      | undefined;
    const schedule = parseStoredRebootSchedule(row?.reboot_schedule_json);
    return {
      schedule,
      next_run_at: row?.reboot_schedule_next_run_at || null,
      last_run_at: row?.reboot_schedule_last_run_at || null,
      summary: formatRebootScheduleSummary(schedule)
    };
  });

  server.put('/api/devices/:id/reboot-schedule', async (request, reply) => {
    const { id } = request.params as { id: string };
    const access = ensureDeviceTenantAccess(request, reply, id);
    if (!access.allowed || !access.device) return reply;
    if (!isTechnicianOrAbove(request.auth?.user?.role) && !hasUserPermission(request.auth?.user, 'scripts:run')) {
      return reply.status(403).send({ error: 'Forbidden: insufficient permissions to update reboot schedules' });
    }

    const { schedule, error } = normalizeAndValidateRebootSchedule(request.body);
    if (error) {
      return reply.status(400).send({ error });
    }

    const nextRunAt = schedule && schedule.enabled ? computeNextRebootRunIso(schedule, new Date()) : null;
    const serialized = schedule ? JSON.stringify(schedule) : null;
    db.prepare(
      'UPDATE devices SET reboot_schedule_json = ?, reboot_schedule_next_run_at = ? WHERE id = ?'
    ).run(serialized, nextRunAt, id);

    const dev = access.device as { id: string; hostname: string };
    const actor = getActorUsername(request);
    const summary = formatRebootScheduleSummary(schedule);
    db.prepare(
      `INSERT INTO audit_logs (id, username, device_id, action, details)
       VALUES (?, ?, ?, 'Device Reboot Schedule Updated', ?)`
    ).run(
      `aud-rbsch-${crypto.randomUUID().slice(0, 8)}`,
      actor,
      dev.id,
      schedule && schedule.enabled
        ? `Enabled reboot schedule on ${dev.hostname}: ${summary}${nextRunAt ? ` (next: ${nextRunAt})` : ''}`
        : `Disabled reboot schedule on ${dev.hostname}`
    );

    const updatedRow = db
      .prepare(`
        SELECT d.*, t.name as tenant_name, s.name as site_name
        FROM devices d
        LEFT JOIN tenants t ON d.tenant_id = t.id
        LEFT JOIN sites s ON d.site_id = s.id
        WHERE d.id = ?
      `)
      .get(id) as any;
    const safeUpdated = sanitizeDeviceRowForResponse(updatedRow);
    safeUpdated.reboot_schedule = schedule;
    safeUpdated.reboot_schedule_next_run_at = nextRunAt;
    safeUpdated.reboot_schedule_last_run_at = updatedRow?.reboot_schedule_last_run_at || null;
    safeUpdated.reboot_schedule_summary = summary;

    return {
      success: true,
      schedule,
      next_run_at: nextRunAt,
      last_run_at: updatedRow?.reboot_schedule_last_run_at || null,
      summary,
      device: safeUpdated
    };
  });

  server.post('/api/devices/:id/itflow-sync', async (request, reply) => {
    const { id } = request.params as { id: string };
    const access = ensureDeviceTenantAccess(request, reply, id);
    if (!access.allowed || !access.device) return reply;
    if (!isTechnicianOrAbove(request.auth?.user.role)) {
      return reply.status(403).send({ error: 'Technician privileges required to trigger ITFlow asset sync.' });
    }
    const result = await syncDeviceAssetToItflow(id, { force: true });
    const statusObj = getDeviceItflowStatus(id);
    if (!result.ok || result.action === 'failed') {
      return reply.status(400).send({ success: false, ...result, itflow: statusObj });
    }
    return { success: true, ...result, itflow: statusObj };
  });

  // Historical Telemetry Series & Live Telemetry Sampling + Detailed Hardware Inventory
  server.get('/api/devices/:id/telemetry-history', async (request, reply) => {
    const { id } = request.params as { id: string };
    const access = ensureDeviceTenantAccess(request, reply, id);
    if (!access.allowed || !access.device) return reply;
    const query = (request.query || {}) as { range?: string; start?: string; end?: string };
    return queryDeviceTelemetryHistory(id, query.range || '24h', {
      start: query.start,
      end: query.end
    });
  });

  server.post('/api/devices/:id/power', async (request, reply) => {
    const { id } = request.params as { id: string };
    const access = ensureDeviceTenantAccess(request, reply, id);
    if (!access.allowed || !access.device) return reply;
    if (!isTechnicianOrAbove(request.auth?.user?.role) && !hasUserPermission(request.auth?.user, 'scripts:run')) {
      return reply.status(403).send({ error: 'Forbidden: insufficient permissions to run power actions' });
    }
    const body = (request.body || {}) as {
      action?: 'reboot' | 'shutdown';
      scheduleAt?: string | null;
      reason?: string;
    };
    const action = body.action === 'shutdown' ? 'shutdown' : body.action === 'reboot' ? 'reboot' : null;
    if (!action) {
      return reply.status(400).send({ error: 'action must be "reboot" or "shutdown"' });
    }

    const dev = access.device as { id: string; hostname: string; os_type?: string; tenant_id?: string | null };
    const osType = String(dev.os_type || 'windows').toLowerCase();
    const isWin = osType === 'windows';
    const label = action === 'reboot' ? 'Reboot Endpoint' : 'Shut Down Endpoint';
    const powerCmd = isWin
      ? action === 'reboot'
        ? 'shutdown.exe /r /t 5 /f'
        : 'shutdown.exe /s /t 5 /f'
      : action === 'reboot'
        ? 'shutdown -r now'
        : 'shutdown -h now';
    const actor = getActorUsername(request);

    if (body.scheduleAt && String(body.scheduleAt).trim()) {
      const schedMs = Date.parse(String(body.scheduleAt).trim());
      if (!Number.isFinite(schedMs) || schedMs <= Date.now() + 10_000) {
        return reply.status(400).send({ error: 'Scheduled time must be in the future.' });
      }
      const runAtIso = new Date(schedMs).toISOString();
      const autoId = `auto-pwr-${crypto.randomUUID().slice(0, 8)}`;
      const scriptId = `scr-sys-pwr-${action}-${isWin ? 'win' : 'posix'}`;
      try {
        db.prepare(
          `INSERT OR IGNORE INTO scripts (id, name, description, language, code, category)
           VALUES (?, ?, ?, ?, ?, 'Power')`
        ).run(
          scriptId,
          label,
          `System quick ${action} action`,
          isWin ? 'powershell' : 'bash',
          powerCmd
        );
      } catch {}
      db.prepare(
        `INSERT INTO scheduled_automations (
           id, name, script_id, target_type, target_id, trigger_type, schedule_type, next_run_at, enabled, created_by, tenant_id
         ) VALUES (?, ?, ?, 'device', ?, 'once', 'once', ?, 1, ?, ?)`
      ).run(
        autoId,
        `${label}: ${dev.hostname}`,
        scriptId,
        dev.id,
        runAtIso,
        actor,
        dev.tenant_id || null
      );
      db.prepare(
        `INSERT INTO audit_logs (id, username, device_id, action, details)
         VALUES (?, ?, ?, ?, ?)`
      ).run(
        `aud-pwr-${crypto.randomUUID().slice(0, 8)}`,
        actor,
        dev.id,
        `Scheduled ${label}`,
        `Scheduled ${action} on ${dev.hostname} for ${runAtIso}${body.reason ? ` (${String(body.reason).slice(0, 160)})` : ''}.`
      );
      return { success: true, scheduled: true, automationId: autoId, action, runAt: runAtIso };
    }

    const taskId = `task-pwr-${crypto.randomUUID().slice(0, 10)}`;
    const payloadJson = JSON.stringify({
      name: label,
      shell: isWin ? 'powershell' : 'bash',
      language: isWin ? 'powershell' : 'bash',
      code: powerCmd,
      runAs: 'system',
      action
    });
    db.prepare(
      `INSERT INTO agent_tasks (id, device_id, tenant_id, task_type, payload_json, status, created_by)
       VALUES (?, ?, ?, 'script', ?, 'queued', ?)`
    ).run(taskId, dev.id, dev.tenant_id || null, payloadJson, actor);

    const dispatched = agentSocketHub.dispatchTaskIfConnected(dev.id, {
      id: taskId,
      task_type: 'script',
      payload_json: payloadJson
    });

    db.prepare(
      `INSERT INTO audit_logs (id, username, device_id, action, details)
       VALUES (?, ?, ?, ?, ?)`
    ).run(
      `aud-pwr-${crypto.randomUUID().slice(0, 8)}`,
      actor,
      dev.id,
      `Immediate ${label}`,
      `${dispatched ? 'Dispatched' : 'Queued'} immediate ${action} on ${dev.hostname}${body.reason ? ` (${String(body.reason).slice(0, 160)})` : ''}.`
    );

    return {
      success: true,
      scheduled: false,
      dispatched,
      taskId,
      action
    };
  });

  // Lightweight agent IP echo endpoint so dual-stack agents can probe their IPv4 egress without external APIs
  server.get('/api/agent/my-ip', async (request, reply) => {
    const rawIp = String(request.ip || '').trim();
    const norm = rawIp.startsWith('::ffff:') ? rawIp.slice(7) : rawIp;
    const family = net.isIP(norm);
    return reply.send({ ip: family ? norm : '', family });
  });

  server.post('/api/devices/:id/telemetry-sample', async (request, reply) => {
    const { id } = request.params as { id: string };
    const access = ensureDeviceTenantAccess(request, reply, id);
    if (!access.allowed || !access.device) return reply;
    const body = (request.body || {}) as { includeDetailedHardware?: boolean; forceHistoryInsert?: boolean };

    const res = await deviceExecutor.sampleLiveTelemetry(id, {
      includeDetailedHardware: Boolean(body.includeDetailedHardware),
      forceHistoryInsert: body.forceHistoryInsert !== false
    });

    const updated = db.prepare('SELECT * FROM devices WHERE id = ?').get(id);
    return {
      success: true,
      sampled: res.sampled,
      reason: res.reason || null,
      sample: res.sample || null,
      device: sanitizeDeviceRowForResponse(updated)
    };
  });

  server.post('/api/devices/:id/telemetry/live-refresh', async (request, reply) => {
    const { id } = request.params as { id: string };
    if (!isTechnicianOrAbove(request.auth?.user?.role)) {
      return reply.status(403).send({ error: 'Technician role required to refresh live telemetry.' });
    }
    const access = ensureDeviceTenantAccess(request, reply, id);
    if (!access.allowed || !access.device) return reply;

    const res = await runLiveRefreshForDevice(id);
    if (res.device) {
      res.device = sanitizeDeviceRowForResponse(res.device);
    }
    if (!res.success) {
      const statusCode =
        access.device.status !== 'online' && access.device.status !== 'isolated' ? 409 : 502;
      return reply.status(statusCode).send(res);
    }
    return res;
  });

  server.patch('/api/devices/:id/role', async (request, reply) => {
    const { id } = request.params as { id: string };
    const access = ensureDeviceTenantAccess(request, reply, id);
    if (!access.allowed || !access.device) return reply;
    if (!isTechnicianOrAbove(request.auth?.user.role)) {
      return reply.status(403).send({ error: 'Technician role required to modify device role.' });
    }

    const body = (request.body || {}) as { device_role?: string; auto_detect?: boolean };
    const dev = access.device as any;
    const rawRole = String(body.device_role || '').trim().slice(0, 64);
    const useAuto = Boolean(body.auto_detect) || ['auto', 'auto-detect', ''].includes(rawRole.toLowerCase());

    if (useAuto) {
      const signals = extractSignalsFromHardwareDetails(dev.hardware_details_json, {
        os_type: dev.os_type,
        os_version: dev.os_version,
        manufacturer: dev.manufacturer,
        model: dev.model,
        bios_version: dev.bios_version
      });
      const nextRole = inferDeviceRole(signals) || 'Workstation';
      db.prepare('UPDATE devices SET device_role = ?, device_role_manual = 0 WHERE id = ?').run(nextRole, id);
      agentSocketHub.pushTrayConfigIfConnected(id);
      return {
        success: true,
        device_role: nextRole,
        device_role_manual: 0,
        device: sanitizeDeviceRowForResponse(db.prepare('SELECT * FROM devices WHERE id = ?').get(id))
      };
    }

    db.prepare('UPDATE devices SET device_role = ?, device_role_manual = 1 WHERE id = ?').run(rawRole, id);
    agentSocketHub.pushTrayConfigIfConnected(id);
    return {
      success: true,
      device_role: rawRole,
      device_role_manual: 1,
      device: sanitizeDeviceRowForResponse(db.prepare('SELECT * FROM devices WHERE id = ?').get(id))
    };
  });

  server.patch('/api/devices/:id/site', async (request, reply) => {
    const { id } = request.params as { id: string };
    const access = ensureDeviceTenantAccess(request, reply, id);
    if (!access.allowed || !access.device) return reply;
    if (!isTechnicianOrAbove(request.auth?.user.role)) {
      return reply.status(403).send({ error: 'Technician role required to modify device site.' });
    }

    const body = (request.body || {}) as { site_id?: string | null; siteId?: string | null };
    const rawSite = body.site_id !== undefined ? body.site_id : body.siteId;
    const nextSiteId = rawSite === null || rawSite === '' ? null : String(rawSite).trim();
    const dev = access.device as any;

    let siteName: string | null = null;
    if (nextSiteId) {
      const siteRow = db.prepare('SELECT id, tenant_id, name FROM sites WHERE id = ?').get(nextSiteId) as
        | { id: string; tenant_id: string; name: string }
        | undefined;
      if (!siteRow) {
        return reply.status(404).send({ error: 'Site not found.' });
      }
      if (dev.tenant_id && siteRow.tenant_id !== dev.tenant_id) {
        return reply.status(400).send({ error: 'Site belongs to a different client tenant.' });
      }
      siteName = siteRow.name;
    }

    db.prepare('UPDATE devices SET site_id = ? WHERE id = ?').run(nextSiteId, id);
    db.prepare(`
      INSERT INTO audit_logs (id, username, device_id, action, details)
      VALUES (?, ?, ?, 'Device Site Updated', ?)
    `).run(
      `aud-site-${crypto.randomUUID()}`,
      getActorUsername(request),
      id,
      nextSiteId ? `Assigned device ${dev.hostname} to site ${siteName || nextSiteId}` : `Cleared site assignment on ${dev.hostname}`
    );
    agentSocketHub.pushTrayConfigIfConnected(id);

    return {
      success: true,
      site_id: nextSiteId,
      site_name: siteName,
      device: sanitizeDeviceRowForResponse(
        db
          .prepare(`
            SELECT d.*, t.name as tenant_name, s.name as site_name
            FROM devices d
            LEFT JOIN tenants t ON d.tenant_id = t.id
            LEFT JOIN sites s ON d.site_id = s.id
            WHERE d.id = ?
          `)
          .get(id)
      )
    };
  });

  server.get('/api/devices/:id/hardware', async (request, reply) => {
    const { id } = request.params as { id: string };
    const access = ensureDeviceTenantAccess(request, reply, id);
    if (!access.allowed || !access.device) return reply;
    const dev = access.device;

    let parsedDetails: Record<string, any> = {};
    if (dev.hardware_details_json) {
      try {
        const obj = JSON.parse(dev.hardware_details_json);
        if (obj && typeof obj === 'object') parsedDetails = obj;
      } catch {
        parsedDetails = {};
      }
    }

    return {
      deviceId: dev.id,
      hostname: dev.hostname,
      status: dev.status,
      system: {
        manufacturer: parsedDetails.system?.manufacturer || dev.manufacturer || '',
        model: parsedDetails.system?.model || dev.model || '',
        serialNumber: parsedDetails.system?.serialNumber || dev.serial_number || '',
        uuid: parsedDetails.system?.uuid || '',
        motherboardVendor: parsedDetails.system?.motherboardVendor || '',
        motherboardName: parsedDetails.system?.motherboardName || '',
        motherboardSerial: parsedDetails.system?.motherboardSerial || '',
        biosVendor: parsedDetails.system?.biosVendor || '',
        biosVersion: parsedDetails.system?.biosVersion || dev.bios_version || '',
        biosDate: parsedDetails.system?.biosDate || '',
        tpmVersion: parsedDetails.system?.tpmVersion || dev.tpm_version || '',
        chassisType: parsedDetails.system?.chassisType ? Number(parsedDetails.system.chassisType) : undefined,
        chassisLabel:
          parsedDetails.system?.chassisLabel ||
          (parsedDetails.system?.chassisType ? getSmbiosChassisLabel(Number(parsedDetails.system.chassisType)) : ''),
        hasBattery: parsedDetails.system?.hasBattery ?? null,
        isVirtualMachine: parsedDetails.system?.isVirtualMachine ?? null,
        isHypervisorHost: parsedDetails.system?.isHypervisorHost ?? null,
        hypervisorVendor: parsedDetails.system?.hypervisorVendor || '',
        osProductType: parsedDetails.system?.osProductType || ''
      },
      cpu: {
        model: parsedDetails.cpu?.model || dev.cpu_model || '',
        physicalCores: parsedDetails.cpu?.physicalCores || null,
        logicalCores: parsedDetails.cpu?.logicalCores || dev.cpu_cores || 0,
        maxClockMhz: parsedDetails.cpu?.maxClockMhz || null,
        usagePct: Number(dev.cpu_usage || 0)
      },
      memory: {
        totalGb: Number(dev.ram_total_gb || parsedDetails.memory?.totalGb || 0),
        usedGb: Number(dev.ram_used_gb || 0),
        usedPct:
          Number(dev.ram_total_gb || 0) > 0
            ? Number(((Number(dev.ram_used_gb || 0) / Number(dev.ram_total_gb)) * 100).toFixed(1))
            : 0,
        modules: normalizeMemoryModules(parsedDetails.memory?.modules)
      },
      storage: {
        totalGb: Number(dev.disk_total_gb || 0),
        freeGb: Number(dev.disk_free_gb || 0),
        smartStatus: dev.smart_status || 'Unknown',
        encryptionStatus: dev.bitlocker_status || 'Unknown',
        physicalDisks: Array.isArray(parsedDetails.storage?.physicalDisks)
          ? parsedDetails.storage.physicalDisks
          : [],
        volumes: Array.isArray(parsedDetails.storage?.volumes) ? parsedDetails.storage.volumes : []
      },
      gpus: Array.isArray(parsedDetails.gpus) ? parsedDetails.gpus : [],
      mediaCapabilities: (() => {
        const liveMedia = agentSocketHub.getAgentMediaInfo(dev.id);
        const storedMedia =
          parsedDetails.mediaCapabilities && typeof parsedDetails.mediaCapabilities === 'object'
            ? parsedDetails.mediaCapabilities
            : null;
        return {
          online: Boolean(liveMedia?.online),
          cpuCores: Number(liveMedia?.cpuCores || storedMedia?.cpuCores || dev.cpu_cores || 0),
          videoEncoders: liveMedia?.videoEncoders?.length
            ? liveMedia.videoEncoders
            : Array.isArray(storedMedia?.videoEncoders)
              ? storedMedia.videoEncoders
              : [],
          videoDecoders: liveMedia?.videoDecoders?.length
            ? liveMedia.videoDecoders
            : Array.isArray(storedMedia?.videoDecoders)
              ? storedMedia.videoDecoders
              : [],
          probedAt: liveMedia?.online ? new Date().toISOString() : storedMedia?.probedAt || null
        };
      })(),
      network: {
        primaryIp: dev.ip_address || '',
        primaryMac: dev.mac_address || '',
        publicIp: String(dev.public_ip || ''),
        publicIpv6: String(dev.public_ipv6 || ''),
        netRxMbps: Number(dev.net_rx_mbps || 0),
        netTxMbps: Number(dev.net_tx_mbps || 0),
        adapters: Array.isArray(parsedDetails.networkAdapters)
          ? parsedDetails.networkAdapters
          : Array.isArray(parsedDetails.network?.adapters)
            ? parsedDetails.network.adapters
            : []
      },
      os: {
        osType: dev.os_type || 'windows',
        osVersion: dev.os_version || '',
        osBuild: parsedDetails.os?.build || dev.os_build || '',
        uptimeSeconds: Number(dev.uptime_seconds || 0),
        loggedInUser: String(dev.logged_in_user || ''),
        pendingReboot: Boolean(dev.pending_reboot),
        lastSeen: dev.last_seen || ''
      },
      lastHardwareScanAt: parsedDetails.lastHardwareScanAt || null
    };
  });

  async function enforceLapsDualControlApproval(
    request: FastifyRequest,
    reply: FastifyReply,
    dev: { id: string; hostname?: string | null; tenant_id?: string | null },
    kind: 'laps' | 'bitlocker'
  ): Promise<boolean> {
    const query = (request.query || {}) as {
      approvalRequestId?: string;
      soloSuperAdminBreakGlass?: string;
    };
    const targetSummary =
      kind === 'bitlocker'
        ? `Reveal disk encryption recovery key on ${dev.hostname || dev.id}`
        : `Reveal LAPS password on ${dev.hostname || dev.id}`;
    const res: EvaluateApprovalResult = evaluateOrConsumeApproval({
      actionKey: 'laps_reveal_export',
      actorUser: request.auth?.user,
      targetSummary,
      payloadForHash: { deviceId: dev.id, kind },
      tenantId: dev.tenant_id ?? null,
      approvalRequestId: query.approvalRequestId,
      soloSuperAdminBreakGlass: query.soloSuperAdminBreakGlass === 'true',
      mfaVerified: Boolean(request.auth?.mfaVerified)
    });
    if (res.approvalRequired) {
      reply.status(202).send({
        approvalRequired: true,
        approvalRequest: res.approvalRequest ?? res.request,
        message: res.message
      });
      return false;
    }
    if (!res.approved) {
      reply.status(res.statusCode || res.status || res.errorStatus || 403).send({
        error:
          res.error ||
          res.errorMessage ||
          res.message ||
          'Dual-Control approval is required before revealing credentials.'
      });
      return false;
    }
    return true;
  }

  // Dedicated Step-Up MFA Gated BitLocker / LUKS / FileVault Escrow Reveal Endpoint
  server.get('/api/devices/:id/bitlocker', async (request, reply) => {
    const { id } = request.params as { id: string };
    if (!isTechnicianOrAbove(request.auth?.user.role)) {
      return reply.status(403).send({ error: 'Technician privileges required to reveal recovery keys.' });
    }
    const access = ensureDeviceTenantAccess(request, reply, id);
    if (!access.allowed || !access.device) return reply;

    if (!requireStepUpMfaIfEnforced(request, reply, id)) {
      return reply;
    }
    if (!(await enforceLapsDualControlApproval(request, reply, access.device, 'bitlocker'))) {
      return reply;
    }

    const decryptedRaw = decryptVaultSecret(access.device.bitlocker_key);
    let volumeKeys: Record<string, string> = {};
    let primaryKey: string | null = null;
    if (decryptedRaw) {
      const trimmed = decryptedRaw.trim();
      if (trimmed.startsWith('{')) {
        try {
          const parsed = JSON.parse(trimmed) as { __volumes?: Record<string, unknown> };
          if (parsed && parsed.__volumes && typeof parsed.__volumes === 'object') {
            for (const [mp, val] of Object.entries(parsed.__volumes)) {
              const s = String(val || '').trim();
              if (mp && s) volumeKeys[mp] = s;
            }
            const firstKey = Object.values(volumeKeys)[0];
            primaryKey = firstKey || null;
          } else {
            primaryKey = decryptedRaw;
          }
        } catch {
          primaryKey = decryptedRaw;
        }
      } else {
        primaryKey = decryptedRaw;
      }
    }

    let volumeStatuses: Array<Record<string, any>> = [];
    try {
      const parsedHw = JSON.parse(String(access.device.hardware_details_json || '{}'));
      if (Array.isArray(parsedHw?.storage?.volumes)) {
        volumeStatuses = parsedHw.storage.volumes.map((v: any) => ({
          mount: String(v?.mount || ''),
          label: String(v?.label || ''),
          bitlockerStatus: String(v?.bitlockerStatus || ''),
          protectionStatus: String(v?.protectionStatus || ''),
          encryptionPercentage: v?.encryptionPercentage ?? null,
          hasRecoveryKey: Boolean(v?.hasRecoveryKey || (v?.mount && volumeKeys[String(v.mount).toUpperCase()]))
        }));
      }
    } catch {
      volumeStatuses = [];
    }

    db.prepare(`
      INSERT INTO audit_logs (id, username, device_id, action, details)
      VALUES (?, ?, ?, 'Disk Encryption Recovery Key Revealed', ?)
    `).run(
      `aud-blk-${crypto.randomUUID()}`,
      getActorUsername(request),
      id,
      `Revealed escrowed disk encryption recovery key for ${access.device.hostname}`
    );

    return {
      success: true,
      deviceId: id,
      hostname: access.device.hostname,
      bitlocker_status: access.device.bitlocker_status,
      bitlocker_key: primaryKey,
      volume_keys: volumeKeys,
      volumes: volumeStatuses
    };
  });

  // Device Runbook Notes
  server.get('/api/devices/:id/notes', async (request, reply) => {
    const { id } = request.params as { id: string };
    if (!ensureDeviceTenantAccess(request, reply, id).allowed) return reply;
    return db
      .prepare('SELECT * FROM device_notes WHERE device_id = ? ORDER BY is_pinned DESC, created_at DESC')
      .all(id);
  });

  server.post('/api/devices/:id/notes', async (request, reply) => {
    const { id } = request.params as { id: string };
    if (!ensureDeviceTenantAccess(request, reply, id).allowed) return reply;
    const body = (request.body || {}) as { author?: string; content?: string; is_pinned?: boolean };
    if (!body.content?.trim()) {
      return reply.status(400).send({ error: 'Note content is required.' });
    }
    const noteId = `note-${crypto.randomUUID().slice(0, 8)}`;
    db.prepare(`
      INSERT INTO device_notes (id, device_id, author, content, is_pinned)
      VALUES (?, ?, ?, ?, ?)
    `).run(noteId, id, getActorUsername(request), body.content.trim(), body.is_pinned ? 1 : 0);
    return { success: true, note: db.prepare('SELECT * FROM device_notes WHERE id = ?').get(noteId) };
  });

  server.delete('/api/devices/:id/notes/:noteId', async (request, reply) => {
    const { id, noteId } = request.params as { id: string; noteId: string };
    if (!ensureDeviceTenantAccess(request, reply, id).allowed) return reply;
    db.prepare('DELETE FROM device_notes WHERE id = ? AND device_id = ?').run(noteId, id);
    return { success: true };
  });

  // Remote Event Viewer
  server.get('/api/devices/:id/eventlogs', async (request, reply) => {
    const { id } = request.params as { id: string };
    const access = ensureDeviceTenantAccess(request, reply, id);
    if (!access.allowed || !access.device) return reply;
    const query = (request.query || {}) as Record<string, string>;
    const channel = query.channel || 'System';
    const level = query.level || 'all';
    const limit = Math.min(200, Math.max(1, parseInt(query.limit || '50', 10) || 50));
    const logs = await deviceExecutor.getEventLogs(id, channel, level, limit);
    setBackgroundToolHeaders(
      reply,
      access.device,
      !Array.isArray(logs) || logs.length === 0,
      (logs as any)?.toolError ?? deviceExecutor.getToolError(id)
    );
    return logs;
  });

  // Device Remote Privacy & Consent Control
  server.get('/api/devices/:id/consent-status', async (request, reply) => {
    const { id } = request.params as { id: string };
    const access = ensureDeviceTenantAccess(request, reply, id);
    if (!access.allowed || !access.device) return reply;
    const evaluation = resolveDeviceRemoteConsentPolicy(id, 'screen');
    const policy = resolveEffectiveDevicePolicy(id);
    const actorKey = buildConsentActorKey({
      userId: request.auth?.user?.id,
      username: getActorUsername(request)
    });
    const grace = evaluation.required
      ? hasActiveConsentReconnectGrace({ deviceId: id, mode: 'screen', actorKey })
      : { valid: false, remainingSec: 0 };
    const screenLocked = Boolean(access.device.screen_locked);
    const atLoginScreen = Boolean(access.device.at_login_screen);
    const bypassedDueToLockScreen = evaluation.skippedReason === 'login_screen_or_locked';
    const bypassedByRole = evaluation.skippedReason === 'device_role_exempt';
    return {
      requireConsent: grace.valid ? false : evaluation.required,
      skippedReason: grace.valid ? 'reconnect_grace' : evaluation.skippedReason || null,
      matchedRole: evaluation.matchedRole || null,
      timeoutSec: evaluation.timeoutSec,
      timeoutAction: evaluation.timeoutAction,
      skipWhenLocked: evaluation.skipWhenLocked,
      skipRoles: evaluation.skipRoles,
      autoLockOnDisconnect: policy.autoLockOnDisconnect,
      bypassedDueToLockScreen,
      bypassedByRole,
      reconnectGraceActive: grace.valid,
      reconnectGraceRemainingSec: grace.remainingSec,
      screenLocked,
      atLoginScreen
    };
  });

  // Silent Background Process Manager
  server.get('/api/devices/:id/processes', async (request, reply) => {
    const { id } = request.params as { id: string };
    const access = ensureDeviceTenantAccess(request, reply, id);
    if (!access.allowed || !access.device) return reply;
    if (access.device.status !== 'online' && access.device.status !== 'isolated') {
      // Don't return a cached list for a device that can't be asked right now.
      reply.header('X-Vitrine-Tool-Status', 'offline');
      return reply.status(503).send({
        offline: true,
        code: 'DEVICE_OFFLINE',
        error: `${access.device.hostname || 'This device'} is offline. The process list is only available while the device is online.`
      });
    }
    const procs = await deviceExecutor.getProcesses(id);
    setBackgroundToolHeaders(
      reply,
      access.device,
      !Array.isArray(procs) || procs.length === 0,
      (procs as any)?.toolError ?? deviceExecutor.getToolError(id)
    );
    return procs;
  });

  server.post('/api/devices/:id/processes/:pid/kill', async (request, reply) => {
    const { id, pid } = request.params as { id: string; pid: string };
    if (!ensureDeviceTenantAccess(request, reply, id).allowed) return reply;
    try {
      const success = await deviceExecutor.killProcess(id, parseInt(pid, 10), getActorUsername(request));
      return { success };
    } catch (err: any) {
      return reply.status(400).send({ success: false, error: err?.message || 'Invalid PID' });
    }
  });

  // Silent Background Services Manager
  server.get('/api/devices/:id/services', async (request, reply) => {
    const { id } = request.params as { id: string };
    const access = ensureDeviceTenantAccess(request, reply, id);
    if (!access.allowed || !access.device) return reply;
    const svcs = await deviceExecutor.getServices(id);
    setBackgroundToolHeaders(
      reply,
      access.device,
      !Array.isArray(svcs) || svcs.length === 0,
      (svcs as any)?.toolError ?? deviceExecutor.getToolError(id)
    );
    return svcs;
  });

  server.post('/api/devices/:id/services/:name/:action', async (request, reply) => {
    const { id, name, action } = request.params as {
      id: string;
      name: string;
      action: 'start' | 'stop' | 'restart';
    };
    if (!ensureDeviceTenantAccess(request, reply, id).allowed) return reply;
    try {
      const success = await deviceExecutor.manageService(id, name, action, getActorUsername(request));
      return { success };
    } catch (err: any) {
      return reply.status(400).send({ success: false, error: err?.message || 'Service operation rejected' });
    }
  });

  // Remote Registry / sysctl / plist Browser
  server.get('/api/devices/:id/registry', async (request, reply) => {
    const { id } = request.params as { id: string };
    const access = ensureDeviceTenantAccess(request, reply, id);
    if (!access.allowed || !access.device) return reply;
    const query = (request.query || {}) as { path?: string };
    const reg = await deviceExecutor.getRegistryKeys(query.path || '', id);
    const isEmpty = (!reg?.subkeys || reg.subkeys.length === 0) && (!reg?.values || reg.values.length === 0);
    setBackgroundToolHeaders(
      reply,
      access.device,
      isEmpty,
      (reg as any)?.toolError ?? deviceExecutor.getToolError(id)
    );
    return reg;
  });

  server.post('/api/devices/:id/registry', async (request, reply) => {
    const { id } = request.params as { id: string };
    if (!ensureDeviceTenantAccess(request, reply, id).allowed) return reply;
    const body = (request.body || {}) as {
      path?: string;
      name?: string;
      type?: 'REG_SZ' | 'REG_DWORD' | 'REG_BINARY' | 'REG_MULTI_SZ';
      value?: string;
    };
    if (!body.name?.trim()) {
      return reply.status(400).send({ error: 'Registry value name is required.' });
    }
    const regPath = body.path || 'HKLM\\SOFTWARE\\VitrineRMM';
    try {
      const updated = await deviceExecutor.setRegistryValue(
        id,
        regPath,
        {
          path: regPath,
          name: body.name.trim(),
          type: body.type || 'REG_SZ',
          value: String(body.value ?? '')
        },
        getActorUsername(request)
      );
      return { success: true, ...updated };
    } catch (err: any) {
      return reply.status(400).send({ success: false, error: err?.message || 'Registry operation rejected' });
    }
  });

  server.delete('/api/devices/:id/registry', async (request, reply) => {
    const { id } = request.params as { id: string };
    if (!ensureDeviceTenantAccess(request, reply, id).allowed) return reply;
    const query = (request.query || {}) as { path?: string; name?: string };
    const regPath = query.path || 'HKLM\\SOFTWARE\\VitrineRMM';
    try {
      const updated = await deviceExecutor.deleteRegistryValue(id, regPath, query.name || '', getActorUsername(request));
      return { success: true, ...updated };
    } catch (err: any) {
      return reply.status(400).send({ success: false, error: err?.message || 'Registry delete rejected' });
    }
  });

  // Scheduled Tasks Manager
  server.get('/api/devices/:id/tasks', async (request, reply) => {
    const { id } = request.params as { id: string };
    const access = ensureDeviceTenantAccess(request, reply, id);
    if (!access.allowed || !access.device) return reply;
    const tasks = await deviceExecutor.getScheduledTasks(id);
    setBackgroundToolHeaders(
      reply,
      access.device,
      !Array.isArray(tasks) || tasks.length === 0,
      (tasks as any)?.toolError ?? deviceExecutor.getToolError(id)
    );
    return tasks;
  });

  server.post('/api/devices/:id/tasks', async (request, reply) => {
    const { id } = request.params as { id: string };
    if (!ensureDeviceTenantAccess(request, reply, id).allowed) return reply;
    const body = (request.body || {}) as { name?: string; taskPath?: string; action?: 'run' | 'enable' | 'disable' };
    const query = (request.query || {}) as { taskPath?: string };
    if (!body.name) return reply.status(400).send({ error: 'Task name is required' });
    const taskPath = String(body.taskPath || query.taskPath || '').trim() || undefined;
    try {
      const tasks = await deviceExecutor.manageScheduledTask(
        id,
        body.name,
        body.action || 'run',
        getActorUsername(request),
        taskPath
      );
      return { success: true, tasks };
    } catch (err: any) {
      return reply.status(400).send({ success: false, error: err?.message });
    }
  });

  // Remote File Manager (Browse, Upload, Download, Mkdir, Delete)
  server.get('/api/devices/:id/files', async (request, reply) => {
    const { id } = request.params as { id: string };
    const access = ensureDeviceTenantAccess(request, reply, id);
    if (!access.allowed || !access.device) return reply;
    const query = (request.query || {}) as { path?: string };
    if (typeof query.path === 'string' && query.path.includes('\0')) {
      return reply.status(400).send({ error: 'The path contains an invalid character.' });
    }
    const defaultRoot = access.device.os_type === 'windows' ? 'C:\\' : '/';
    const listing = await deviceExecutor.getDirectoryListing(id, query.path || defaultRoot);
    setBackgroundToolHeaders(
      reply,
      access.device,
      !Array.isArray(listing) || listing.length === 0,
      (listing as any)?.toolError ?? deviceExecutor.getToolError(id)
    );
    return listing;
  });

  server.post('/api/devices/:id/files', async (request, reply) => {
    const { id } = request.params as { id: string };
    const access = ensureDeviceTenantAccess(request, reply, id);
    if (!access.allowed || !access.device) return reply;
    const body = (request.body || {}) as {
      path?: string;
      action?: 'mkdir' | 'delete' | 'upload';
      name?: string;
      size?: number;
      contentBase64?: string;
    };
    if (!body.action || !body.name) {
      return reply.status(400).send({ error: 'action and name are required' });
    }
    if (String(body.name).includes('\0') || String(body.path || '').includes('\0')) {
      return reply.status(400).send({ error: 'The path contains an invalid character.' });
    }
    const defaultRoot = access.device.os_type === 'windows' ? 'C:\\' : '/';
    try {
      const files = await deviceExecutor.manageFile(
        id,
        body.path || defaultRoot,
        body.action,
        body.name,
        body.size || 0,
        body.contentBase64,
        getActorUsername(request)
      );
      return { success: true, files };
    } catch (err: any) {
      return reply.status(400).send({ success: false, error: err?.message || 'File operation failed' });
    }
  });

  server.get('/api/devices/:id/files/download', async (request, reply) => {
    const { id } = request.params as { id: string };
    if (!ensureDeviceTenantAccess(request, reply, id).allowed) return reply;
    const query = (request.query || {}) as { path?: string };
    if (!query.path) return reply.status(400).send({ error: 'File path is required' });
    if (query.path.includes('\0')) return reply.status(400).send({ error: 'The path contains an invalid character.' });
    let dl: Awaited<ReturnType<typeof deviceExecutor.downloadFile>>;
    try {
      dl = await deviceExecutor.downloadFile(id, query.path, getActorUsername(request));
    } catch (err: any) {
      const info = classifyFileTransferError(err);
      return reply.status(info.status).send({ error: info.error, detail: info.detail });
    }
    reply.header('Content-Type', 'application/octet-stream');
    reply.header('Content-Disposition', buildSafeContentDisposition(dl.filename));
    return reply.send(Buffer.from(dl.contentBase64, 'base64'));
  });

  // Cyber Isolation / Network Quarantine
  server.post('/api/devices/:id/quarantine', async (request, reply) => {
    const { id } = request.params as { id: string };
    if (!ensureDeviceTenantAccess(request, reply, id).allowed) return reply;
    const body = (request.body || {}) as { quarantine?: boolean };
    const quarantined = Boolean(body.quarantine);
    const res = await deviceExecutor.toggleQuarantine(id, quarantined, getActorUsername(request));
    if (res.enforced) {
      return { success: true, quarantined, detail: res.detail };
    }
    const current = db.prepare('SELECT quarantined FROM devices WHERE id = ?').get(id) as { quarantined?: number } | undefined;
    const currentlyQuarantined = Boolean(current?.quarantined);
    if (res.queued) {
      return reply.status(202).send({
        success: false,
        queued: true,
        quarantined: currentlyQuarantined,
        error: quarantined
          ? 'This device is offline. The isolation command is queued and will run when the device reconnects. Check the device status afterwards.'
          : 'This device is offline. The command to end isolation is queued and will run when the device reconnects.',
        detail: res.detail
      });
    }
    return reply.status(502).send({
      success: false,
      quarantined: currentlyQuarantined,
      error: quarantined
        ? 'Network isolation could not be applied on this device, so it is NOT isolated. See details below.'
        : 'Network isolation could not be removed on this device. See details below.',
      detail: res.detail
    });
  });

  // LAPS Vault (MFA-Gated & Dual-Control Gated on Reveal)
  server.get('/api/devices/:id/laps', async (request, reply) => {
    const { id } = request.params as { id: string };
    const access = ensureDeviceTenantAccess(request, reply, id);
    if (!access.allowed || !access.device) return reply;
    const query = (request.query || {}) as {
      reveal?: string;
      approvalRequestId?: string;
      soloSuperAdminBreakGlass?: string;
    };
    const reveal = String(query.reveal || '').trim().toLowerCase() === 'true';

    if (reveal) {
      if (!isTechnicianOrAbove(request.auth?.user.role) || !hasUserPermission(request.auth?.user, 'laps:reveal')) {
        return reply.status(403).send({
          error: "Forbidden: missing required permission 'laps:reveal' to reveal LAPS credentials.",
          requiredPermission: 'laps:reveal'
        });
      }
      if (!requireStepUpMfaIfEnforced(request, reply, id)) {
        return reply;
      }
      if (!(await enforceLapsDualControlApproval(request, reply, access.device, 'laps'))) {
        return reply;
      }
      db.prepare(`
        INSERT INTO audit_logs (id, username, device_id, action, details)
        VALUES (?, ?, ?, 'LAPS Password Revealed', 'Technician revealed local administrator password')
      `).run(`aud-laps-${crypto.randomUUID()}`, getActorUsername(request), id);
    }

    const cred = getLapsCredential(id, reveal, { actorUsername: getActorUsername(request) });
    if (!cred) return reply.status(404).send({ error: 'Device not found' });
    return cred;
  });

  server.post('/api/devices/:id/laps/rotate', async (request, reply) => {
    const { id } = request.params as { id: string };
    const access = ensureDeviceTenantAccess(request, reply, id);
    if (!access.allowed) return reply;
    const body = (request.body || {}) as {
      reveal?: boolean;
      approvalRequestId?: string;
      soloSuperAdminBreakGlass?: boolean;
    };
    const shouldReveal = Boolean(body.reveal);
    const scopeRow = db.prepare('SELECT device_scope FROM devices WHERE id = ?').get(id) as { device_scope?: string } | undefined;
    if (scopeRow?.device_scope === 'quicksupport') {
      return reply.status(409).send({
        error: 'QuickSupport sessions never create or change local accounts, so LAPS does not apply.',
        code: 'LAPS_NOT_FOR_QUICKSUPPORT'
      });
    }

    if (shouldReveal) {
      if (!hasUserPermission(request.auth?.user, 'laps:reveal')) {
        return reply.status(403).send({
          error: "Forbidden: missing required permission 'laps:reveal'.",
          requiredPermission: 'laps:reveal'
        });
      }
      if (!requireStepUpMfaIfEnforced(request, reply, id)) {
        return reply;
      }
      const approvalRes = evaluateOrConsumeApproval({
        actionKey: 'laps_reveal_export',
        actorUser: request.auth?.user,
        targetSummary: `Rotate & reveal LAPS password for ${access.device?.hostname || id}`,
        payloadForHash: { kind: 'laps_rotate_reveal', deviceId: id },
        tenantId: access.device?.tenant_id || null,
        approvalRequestId: body.approvalRequestId || null,
        soloSuperAdminBreakGlass: Boolean(body.soloSuperAdminBreakGlass),
        mfaVerified: Boolean(request.auth?.mfaVerified)
      });
      if (!approvalRes.approved) {
        if (approvalRes.approvalRequired) {
          return reply.status(202).send({
            approvalRequired: true,
            approvalRequest: approvalRes.approvalRequest ?? approvalRes.request,
            message: approvalRes.message
          });
        }
        return reply.status(approvalRes.statusCode || approvalRes.status || approvalRes.errorStatus || 403).send({
          error:
            approvalRes.error ||
            approvalRes.errorMessage ||
            approvalRes.message ||
            'Dual-Control approval is required before revealing rotated LAPS credentials.'
        });
      }
    }

    const cred = await rotateLapsPasswordVerifiedAsync(id, {
      reveal: shouldReveal,
      actorUsername: getActorUsername(request)
    });
    if (!cred) return reply.status(404).send({ error: 'Device not found' });
    return cred;
  });

  // ============================================================================
  // Device Maintenance Mute, Chat & Session Recordings
  // ============================================================================
  server.post('/api/devices/:id/maintenance', async (request, reply) => {
    const { id } = request.params as { id: string };
    const access = ensureDeviceTenantAccess(request, reply, id);
    if (!access.allowed || !access.device) return reply;
    const body = (request.body || {}) as {
      enabled?: boolean;
      mute?: boolean;
      hours?: number;
      durationMinutes?: number;
    };
    const enableMute = body.enabled !== undefined ? Boolean(body.enabled) : Boolean(body.mute ?? true);

    if (!enableMute) {
      db.prepare('UPDATE devices SET maintenance_until = NULL WHERE id = ?').run(id);
      db.prepare('UPDATE maintenance_windows SET is_active = 0 WHERE device_id = ? AND is_active = 1').run(id);
      return { success: true, maintenance_active: false, maintenance_until: null };
    }

    const settings = (db.prepare('SELECT maintenance_auto_clear_hours FROM settings WHERE id = 1').get() || {}) as any;
    const minutes =
      body.durationMinutes != null
        ? Number(body.durationMinutes)
        : Number(body.hours ?? settings.maintenance_auto_clear_hours ?? 4) * 60;
    const untilIso = new Date(Date.now() + Math.max(5, minutes) * 60_000).toISOString();

    db.prepare('UPDATE devices SET maintenance_until = ? WHERE id = ?').run(untilIso, id);
    db.prepare(`
      INSERT INTO audit_logs (id, username, device_id, action, details)
      VALUES (?, ?, ?, 'Maintenance Mute Enabled', ?)
    `).run(
      `aud-mw-${crypto.randomUUID()}`,
      getActorUsername(request),
      id,
      `Muted alerts on ${access.device.hostname} until ${untilIso}`
    );

    return { success: true, maintenance_active: true, maintenance_until: untilIso };
  });

  server.get('/api/devices/:id/chat', async (request, reply) => {
    const { id } = request.params as { id: string };
    if (!ensureDeviceTenantAccess(request, reply, id).allowed) return reply;
    const rows = db
      .prepare('SELECT * FROM chat_messages WHERE device_id = ? ORDER BY created_at ASC LIMIT 200')
      .all(id) as any[];
    return rows.map((r) => sanitizeChatMessageRow(r, id));
  });

  server.post('/api/devices/:id/chat', async (request, reply) => {
    const { id } = request.params as { id: string };
    const access = ensureDeviceTenantAccess(request, reply, id);
    if (!access.allowed || !access.device) return reply;
    const body = (request.body || {}) as {
      message?: string;
      sender?: string;
      attachmentId?: string;
    };
    const cleanMsg = String(body.message || '').trim().slice(0, 4000);
    const attRefId = body.attachmentId ? validateSafeChatId(String(body.attachmentId)) : null;

    let copiedAtt: {
      attachment_name: string;
      attachment_mime: string;
      attachment_size: number;
      attachment_data_path: string;
      attachment_kind: string;
    } | null = null;
    if (attRefId) {
      const refRow = db
        .prepare(
          `SELECT attachment_name, attachment_mime, attachment_size, attachment_data_path, attachment_kind
           FROM chat_messages WHERE id = ? AND device_id = ?`
        )
        .get(attRefId, id) as any;
      if (!refRow?.attachment_name) {
        return reply.status(404).send({ error: 'Referenced chat attachment not found.' });
      }
      copiedAtt = refRow;
    }

    if (!cleanMsg && !copiedAtt) {
      return reply.status(400).send({ error: 'Chat message cannot be empty.' });
    }

    const sender =
      String(body.sender || '').trim().slice(0, 120) ||
      getActorUsername(request).trim().slice(0, 120) ||
      'technician';
    const role = 'technician';
    const msgId = `chat-${crypto.randomUUID().slice(0, 8)}`;

    db.prepare(`
      INSERT INTO chat_messages (
        id, device_id, sender, sender_role, message, read_status,
        attachment_name, attachment_mime, attachment_size, attachment_data_path, attachment_kind
      )
      VALUES (?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?)
    `).run(
      msgId,
      id,
      sender,
      role,
      cleanMsg,
      copiedAtt?.attachment_name || null,
      copiedAtt?.attachment_mime || null,
      copiedAtt?.attachment_size ?? null,
      copiedAtt?.attachment_data_path || null,
      copiedAtt?.attachment_kind || null
    );

    const inserted = db.prepare('SELECT * FROM chat_messages WHERE id = ?').get(msgId) as any;
    const sanitized = sanitizeChatMessageRow(inserted, id);

    // Push to Vitrine Companion if installed
    if (access.device.companion_installed) {
      const chatTaskId = `task-chat-${crypto.randomUUID().slice(0, 8)}`;
      const chatPayload = JSON.stringify({
        title: `IT Support (${sender})`,
        message: cleanMsg || (copiedAtt ? `[Attachment: ${copiedAtt.attachment_name}]` : '')
      });
      db.prepare(`
        INSERT INTO agent_tasks (id, device_id, task_type, payload_json, status)
        VALUES (?, ?, 'tray_notify', ?, 'queued')
      `).run(chatTaskId, id, chatPayload);
      const pushedDirect = agentSocketHub.pushChatIfConnected(id, {
        id: msgId,
        sender,
        message: cleanMsg,
        createdAt: inserted?.created_at,
        ...(copiedAtt
          ? {
              attachment: {
                id: msgId,
                name: copiedAtt.attachment_name,
                mime: copiedAtt.attachment_mime || 'application/octet-stream',
                size: Number(copiedAtt.attachment_size || 0),
                kind: copiedAtt.attachment_kind || 'file',
                url: sanitized.attachment_url
              }
            }
          : {})
      });
      if (!pushedDirect) {
        agentSocketHub.dispatchTaskIfConnected(id, {
          id: chatTaskId,
          task_type: 'tray_notify',
          payload_json: chatPayload
        });
      } else {
        db.prepare('UPDATE chat_messages SET read_status = 1 WHERE id = ?').run(msgId);
        db.prepare("UPDATE agent_tasks SET status = 'completed', completed_at = CURRENT_TIMESTAMP WHERE id = ?").run(chatTaskId);
      }
    } else if (access.device.status === 'online') {
      const safePsSender = quotePowerShellLiteral(sender);
      const safePsMsg = quotePowerShellLiteral(cleanMsg);
      const safePosixTitle = `'${`IT Support (${sender})`.replace(/'/g, "'\\''")}'`;
      const safePosixMsg = `'${cleanMsg.replace(/'/g, "'\\''")}'`;
      await deviceExecutor.executeCommandOnNode(
        id,
        access.device.os_type === 'windows'
          ? `$s = ${safePsSender}; $m = ${safePsMsg}; Write-Output ("Vitrine Support Message from " + $s + ": " + $m)`
          : `command -v notify-send >/dev/null 2>&1 && notify-send ${safePosixTitle} ${safePosixMsg} || true`,
        { runAs: 'user' }
      );
    }

    agentSocketHub.broadcastChatMessage(id, sanitized);

    return {
      success: true,
      message: sanitized
    };
  });

  server.post('/api/devices/:id/chat/upload', { bodyLimit: 40 * 1024 * 1024 }, async (request, reply) => {
    const { id } = request.params as { id: string };
    const access = ensureDeviceTenantAccess(request, reply, id);
    if (!access.allowed || !access.device) return reply;

    const rawCt = String(request.headers['content-type'] || '');
    const ctLower = rawCt.toLowerCase();
    let filename = '';
    let mimeType = 'application/octet-stream';
    let kindRaw = '';
    let cleanMsg = '';
    let rawSender = '';
    let fileBuf: Buffer | null = null;

    if (ctLower.includes('multipart/form-data') && Buffer.isBuffer(request.body)) {
      const parsed = parseMultipartFormDataBuffer(request.body, rawCt);
      if (!parsed || !parsed.file) {
        return reply.status(400).send({ error: 'Multipart file upload is missing an attachment.' });
      }
      filename = parsed.file.filename;
      mimeType = parsed.file.mimeType || 'application/octet-stream';
      fileBuf = parsed.file.data;
      kindRaw = String(parsed.fields.kind || parsed.fields.attachmentKind || '').trim();
      cleanMsg = String(parsed.fields.message || '').trim().slice(0, 4000);
      rawSender = String(parsed.fields.sender || '').trim();
    } else {
      const body = (request.body || {}) as {
        filename?: string;
        mimeType?: string;
        size?: number;
        kind?: string;
        message?: string;
        sender?: string;
        base64Data?: string;
      };
      filename = String(body.filename || '').trim();
      mimeType = String(body.mimeType || 'application/octet-stream').trim().toLowerCase().slice(0, 128);
      kindRaw = String(body.kind || '').trim();
      cleanMsg = String(body.message || '').trim().slice(0, 4000);
      rawSender = String(body.sender || '').trim();
      if (body.base64Data) {
        const cleanB64 = String(body.base64Data).includes(',')
          ? String(body.base64Data).split(',').pop()!
          : String(body.base64Data);
        fileBuf = Buffer.from(cleanB64, 'base64');
      }
    }

    mimeType = String(mimeType || 'application/octet-stream').split(';')[0].trim().toLowerCase().slice(0, 128) || 'application/octet-stream';

    if (!filename || !fileBuf || fileBuf.length === 0) {
      return reply.status(400).send({ error: 'Attachment filename and non-empty file data are required.' });
    }
    if (fileBuf.length > MAX_CHAT_ATTACHMENT_BYTES) {
      return reply.status(400).send({ error: 'Attachment exceeds the 25 MiB limit.' });
    }

    const msgId = `chat-${crypto.randomUUID().slice(0, 8)}`;
    const { diskPath, cleanName } = saveChatAttachmentToDisk(id, msgId, filename, fileBuf);
    const attKind = normalizeChatAttachmentKind(kindRaw, mimeType);
    const sender =
      rawSender.slice(0, 120) ||
      getActorUsername(request).trim().slice(0, 120) ||
      'technician';

    db.prepare(`
      INSERT INTO chat_messages (
        id, device_id, sender, sender_role, message, read_status,
        attachment_name, attachment_mime, attachment_size, attachment_data_path, attachment_kind
      )
      VALUES (?, ?, ?, 'technician', ?, 0, ?, ?, ?, ?, ?)
    `).run(msgId, id, sender, cleanMsg, cleanName, mimeType, fileBuf.length, diskPath, attKind);

    const inserted = db.prepare('SELECT * FROM chat_messages WHERE id = ?').get(msgId) as any;
    const sanitized = sanitizeChatMessageRow(inserted, id);

    if (access.device.companion_installed) {
      const pushedDirect = agentSocketHub.pushChatIfConnected(id, {
        id: msgId,
        sender,
        message: cleanMsg,
        createdAt: inserted?.created_at,
        attachment: {
          id: msgId,
          name: cleanName,
          mime: mimeType,
          size: fileBuf.length,
          kind: attKind,
          url: sanitized.attachment_url
        }
      });
      if (pushedDirect) {
        db.prepare('UPDATE chat_messages SET read_status = 1 WHERE id = ?').run(msgId);
      } else {
        const chatTaskId = `task-chat-${crypto.randomUUID().slice(0, 8)}`;
        const chatPayload = JSON.stringify({
          title: `IT Support (${sender})`,
          message: cleanMsg || `[Attachment: ${cleanName}]`
        });
        db.prepare(`
          INSERT INTO agent_tasks (id, device_id, task_type, payload_json, status)
          VALUES (?, ?, 'tray_notify', ?, 'queued')
        `).run(chatTaskId, id, chatPayload);
      }
    }

    agentSocketHub.broadcastChatMessage(id, sanitized);

    return {
      success: true,
      message: sanitized
    };
  });

  server.post('/api/devices/:id/chat/typing', async (request, reply) => {
    const { id } = request.params as { id: string };
    const access = ensureDeviceTenantAccess(request, reply, id);
    if (!access.allowed || !access.device) return reply;
    const body = (request.body || {}) as { isTyping?: boolean };
    const sender = getActorUsername(request).trim().slice(0, 64) || 'IT Support';
    agentSocketHub.sendChatTypingToAgent(id, Boolean(body.isTyping), sender);
    return { success: true };
  });

  server.get('/api/devices/:id/chat/attachments/:attId', async (request, reply) => {
    const { id, attId } = request.params as { id: string; attId: string };
    const hasAgentHeader = Boolean(String(request.headers['x-vitrine-agent-token'] || '').trim());

    if (hasAgentHeader) {
      const agentAuth = authenticateAgentRequest(request, {
        deviceIdHint: id,
        requireDeviceIdMatch: true,
        allowTombstone: false
      });
      if (!agentAuth.valid || !agentAuth.device || agentAuth.device.id !== id) {
        return reply.status(403).send({ error: 'Invalid or unauthorized x-vitrine-agent-token for attachment' });
      }
    } else {
      if (!request.auth || request.auth.mfaEnrollmentOnly) {
        return reply.status(401).send({ error: 'Authentication required.', code: 'AUTH_REQUIRED' });
      }
      if (!hasUserPermission(request.auth.user, 'devices:read')) {
        return reply.status(403).send({ error: 'Forbidden: missing devices:read permission.' });
      }
      const access = ensureDeviceTenantAccess(request, reply, id);
      if (!access.allowed || !access.device) return reply;
    }

    const safeAttId = validateSafeChatId(attId);
    if (!safeAttId) {
      return reply.status(400).send({ error: 'Invalid attachment identifier.' });
    }

    const row = db
      .prepare(
        `SELECT id, device_id, attachment_name, attachment_mime, attachment_size, attachment_data_path
         FROM chat_messages
         WHERE id = ? AND device_id = ?`
      )
      .get(safeAttId, id) as
      | {
          id: string;
          device_id: string;
          attachment_name?: string | null;
          attachment_mime?: string | null;
          attachment_size?: number | null;
          attachment_data_path?: string | null;
        }
      | undefined;

    let resolvedRow = row;
    if (!resolvedRow) {
      // Fallback: check archived chat logs (enforcing 4-tier chat_archive_min_role for human callers)
      if (!hasAgentHeader) {
        const devForPol = db
          .prepare('SELECT id, tenant_id, site_id, device_role FROM devices WHERE id = ?')
          .get(id) as any;
        const effPol = devForPol ? resolveEffectiveDevicePolicy(devForPol.id) : null;
        if (!canUserViewChatArchives(request.auth?.user, effPol)) {
          return reply.status(403).send({ error: 'Forbidden: chat archive policy restricts access to this attachment.' });
        }
      }
      const archives = db
        .prepare('SELECT messages_json FROM device_chat_archives WHERE device_id = ? ORDER BY cleared_at DESC LIMIT 100')
        .all(id) as Array<{ messages_json: string }>;
      for (const arc of archives) {
        try {
          const parsed = JSON.parse(arc.messages_json || '[]');
          if (!Array.isArray(parsed)) continue;
          const hit = parsed.find((m: any) => m && m.id === safeAttId && m.attachment_data_path);
          if (hit) {
            resolvedRow = {
              id: String(hit.id),
              device_id: id,
              attachment_name: hit.attachment_name,
              attachment_mime: hit.attachment_mime,
              attachment_size: hit.attachment_size,
              attachment_data_path: hit.attachment_data_path
            };
            break;
          }
        } catch {}
      }
    }

    if (!resolvedRow || !resolvedRow.attachment_data_path || !fs.existsSync(CHAT_ATTACHMENTS_DIR_PATH)) {
      return reply.status(404).send({ error: 'Chat attachment not found.' });
    }

    let resolvedPath: string | null = null;
    try {
      const realRoot = fs.realpathSync(CHAT_ATTACHMENTS_DIR_PATH);
      if (!fs.lstatSync(resolvedRow.attachment_data_path).isSymbolicLink()) {
        const candidate = fs.realpathSync(resolvedRow.attachment_data_path);
        if (
          candidate.startsWith(realRoot + path.sep) &&
          !fs.lstatSync(candidate).isSymbolicLink() &&
          fs.statSync(candidate).isFile()
        ) {
          resolvedPath = candidate;
        }
      }
    } catch {
      resolvedPath = null;
    }

    if (!resolvedPath) {
      return reply.status(404).send({ error: 'Chat attachment file unavailable.' });
    }

    const rawMime = String(resolvedRow.attachment_mime || 'application/octet-stream').split(';')[0].trim().toLowerCase();
    const q = (request.query || {}) as { download?: string };
    const forceDownload = q.download === '1' || q.download === 'true';
    const isSafeRaster = SAFE_INLINE_RASTER_MIMES.has(rawMime);
    const outMime = ACTIVE_UNSAFE_ATTACHMENT_MIMES.has(rawMime)
      ? 'application/octet-stream'
      : rawMime || 'application/octet-stream';
    const cleanFilename = sanitizeChatAttachmentFilename(resolvedRow.attachment_name || 'attachment.bin');

    reply.header('X-Content-Type-Options', 'nosniff');
    reply.header('Content-Security-Policy', "default-src 'none'; sandbox");
    reply.header('Content-Type', outMime);
    if (!forceDownload && isSafeRaster) {
      reply.header('Content-Disposition', `inline; filename="${cleanFilename.replace(/"/g, '_')}"`);
    } else {
      reply.header('Content-Disposition', buildSafeContentDisposition(cleanFilename));
    }
    return reply.send(fs.createReadStream(resolvedPath));
  });

  server.get('/api/agent/chat', async (request, reply) => {
    const q = (request.query || {}) as { deviceId?: string };
    const auth = authenticateAgentRequest(request, {
      deviceIdHint: q.deviceId,
      allowTombstone: false
    });
    if (!auth.valid || !auth.device) {
      return reply.status(401).send({ error: 'Invalid x-vitrine-agent-token' });
    }
    const rows = db
      .prepare('SELECT * FROM chat_messages WHERE device_id = ? ORDER BY created_at ASC LIMIT 100')
      .all(auth.device.id) as any[];
    const messages = rows.map((r) => {
      const s = sanitizeChatMessageRow(r, auth.device.id);
      if (s.attachment_name) {
        s.attachment = {
          id: s.id,
          name: s.attachment_name,
          mime: s.attachment_mime || 'application/octet-stream',
          size: Number(s.attachment_size || 0),
          kind: s.attachment_kind || 'file',
          url: s.attachment_url
        };
      }
      return s;
    });
    return { success: true, messages };
  });

  const handleAgentChatTyping = async (request: FastifyRequest, reply: FastifyReply) => {
    const body = (request.body || {}) as {
      deviceId?: string;
      sender?: string;
      text?: string;
      active?: boolean;
      isTyping?: boolean;
    };
    const auth = authenticateAgentRequest(request, {
      deviceIdHint: body.deviceId,
      allowTombstone: false
    });
    if (!auth.valid || !auth.device) {
      return reply.status(401).send({ error: 'Invalid x-vitrine-agent-token' });
    }
    const sender =
      String(body.sender || '').trim().slice(0, 64) ||
      String(auth.device.logged_in_user || '').trim() ||
      'Desktop User';
    const text = typeof body.text === 'string' ? body.text.slice(0, 2000) : '';
    const active = body.active !== undefined ? Boolean(body.active) : Boolean(body.isTyping ?? text.length > 0);
    agentSocketHub.broadcastChatTypingPreview(auth.device.id, { sender, text, active });
    return { success: true };
  };
  server.post('/api/agent/chat/typing', handleAgentChatTyping);
  server.post('/api/agent/chat/typing-preview', handleAgentChatTyping);

  server.post('/api/agent/chat/window-state', async (request, reply) => {
    const body = (request.body || {}) as { deviceId?: string; open?: boolean; isOpen?: boolean };
    const auth = authenticateAgentRequest(request, {
      deviceIdHint: body.deviceId,
      allowTombstone: false
    });
    if (!auth.valid || !auth.device) {
      return reply.status(401).send({ error: 'Invalid x-vitrine-agent-token' });
    }
    agentSocketHub.setChatWindowOpen(auth.device.id, Boolean(body.open ?? body.isOpen));
    return { success: true };
  });

  server.get('/api/devices/:id/chat/status', async (request, reply) => {
    const { id } = request.params as { id: string };
    if (!ensureDeviceTenantAccess(request, reply, id).allowed) return reply;
    return { chatWindowOpen: agentSocketHub.isChatWindowOpen(id) };
  });

  server.post('/api/devices/:id/chat/clear', async (request, reply) => {
    const { id } = request.params as { id: string };
    if (!isTechnicianOrAbove(request.auth?.user.role)) {
      return reply.status(403).send({ error: 'Technician privileges required to clear chat logs.' });
    }
    const access = ensureDeviceTenantAccess(request, reply, id);
    if (!access.allowed || !access.device) return reply;

    const actor = getActorUsername(request).trim().slice(0, 120) || 'technician';
    let archivedMeta: {
      id: string;
      cleared_by: string;
      cleared_at: string;
      started_at: string | null;
      ended_at: string | null;
      message_count: number;
    } | null = null;

    const clearTx = db.transaction(() => {
      const existing = db
        .prepare('SELECT * FROM chat_messages WHERE device_id = ? ORDER BY created_at ASC')
        .all(id) as any[];
      if (existing.length > 0) {
        const archiveId = `carc-${crypto.randomUUID().slice(0, 12)}`;
        const startedAt = existing[0]?.created_at ? String(existing[0].created_at) : null;
        const endedAt = existing[existing.length - 1]?.created_at
          ? String(existing[existing.length - 1].created_at)
          : null;
        const nowIso = new Date().toISOString();
        db.prepare(`
          INSERT INTO device_chat_archives (
            id, device_id, tenant_id, cleared_by, cleared_at, started_at, ended_at, message_count, messages_json
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        `).run(
          archiveId,
          id,
          access.device.tenant_id || null,
          actor,
          nowIso,
          startedAt,
          endedAt,
          existing.length,
          JSON.stringify(existing)
        );
        db.prepare('DELETE FROM chat_messages WHERE device_id = ?').run(id);
        archivedMeta = {
          id: archiveId,
          cleared_by: actor,
          cleared_at: nowIso,
          started_at: startedAt,
          ended_at: endedAt,
          message_count: existing.length
        };
        db.prepare(`
          INSERT INTO audit_logs (id, username, device_id, action, details)
          VALUES (?, ?, ?, 'Live Chat Cleared & Archived', ?)
        `).run(
          `aud-chat-clr-${crypto.randomUUID().slice(0, 8)}`,
          actor,
          id,
          `Archived ${existing.length} chat message(s) (${archiveId}) and cleared active chat on ${access.device.hostname}`
        );
      }
    });
    clearTx();

    agentSocketHub.sendChatClearedToAgent(id);
    agentSocketHub.broadcastChatCleared(id, archivedMeta ? (archivedMeta as any).id : null, actor);

    return {
      success: true,
      archived: Boolean(archivedMeta),
      archive: archivedMeta
    };
  });

  server.get('/api/devices/:id/chat/archives', async (request, reply) => {
    const { id } = request.params as { id: string };
    const access = ensureDeviceTenantAccess(request, reply, id);
    if (!access.allowed || !access.device) return reply;
    const effPol = resolveEffectiveDevicePolicy(access.device.id);
    if (!canUserViewChatArchives(request.auth?.user, effPol)) {
      return {
        allowed: false,
        minRole: effPol.chatArchiveMinRole,
        archives: []
      };
    }
    const rows = db
      .prepare(
        `SELECT id, device_id, cleared_by, cleared_at, started_at, ended_at, message_count
         FROM device_chat_archives
         WHERE device_id = ?
         ORDER BY cleared_at DESC
         LIMIT 100`
      )
      .all(id);
    return {
      allowed: true,
      minRole: effPol.chatArchiveMinRole,
      archives: rows
    };
  });

  server.get('/api/devices/:id/chat/archives/:archiveId', async (request, reply) => {
    const { id, archiveId } = request.params as { id: string; archiveId: string };
    const access = ensureDeviceTenantAccess(request, reply, id);
    if (!access.allowed || !access.device) return reply;
    const effPol = resolveEffectiveDevicePolicy(access.device.id);
    if (!canUserViewChatArchives(request.auth?.user, effPol)) {
      return reply.status(403).send({
        error: 'Forbidden: policy restricts archived chat log access.',
        minRole: effPol.chatArchiveMinRole
      });
    }
    const safeArcId = validateSafeChatId(archiveId);
    if (!safeArcId) {
      return reply.status(400).send({ error: 'Invalid archive identifier.' });
    }
    const row = db
      .prepare(
        `SELECT id, device_id, cleared_by, cleared_at, started_at, ended_at, message_count, messages_json
         FROM device_chat_archives
         WHERE id = ? AND device_id = ?`
      )
      .get(safeArcId, id) as any;
    if (!row) {
      return reply.status(404).send({ error: 'Archived chat log not found.' });
    }
    let messages: any[] = [];
    try {
      const parsed = JSON.parse(row.messages_json || '[]');
      if (Array.isArray(parsed)) {
        messages = parsed.map((m) => sanitizeChatMessageRow(m, id));
      }
    } catch {
      messages = [];
    }
    return {
      id: row.id,
      device_id: row.device_id,
      cleared_by: row.cleared_by,
      cleared_at: row.cleared_at,
      started_at: row.started_at,
      ended_at: row.ended_at,
      message_count: row.message_count,
      messages
    };
  });

  server.get('/api/recordings', async (request, reply) => {
    const rate = checkRateLimit(`recordings-read:${request.auth?.user?.id || request.ip}`, 60, 60_000);
    if (!rate.allowed) {
      return reply.status(429).send({ error: 'Too many recording requests', retryAfterSec: rate.retryAfterSec });
    }
    const user = request.auth?.user;
    const allowedTenants = getAllowedTenantIds(user);
    const query = (request.query || {}) as { device_id?: string };
    if (query.device_id) {
      const access = ensureDeviceTenantAccess(request, reply, query.device_id);
      if (!access.allowed) return reply;
    } else if (allowedTenants !== null && allowedTenants.length === 0) {
      return [];
    }
    const rows = (query.device_id
      ? db
          .prepare(`
            SELECT r.*, d.hostname, d.tenant_id, t.name as tenant_name
            FROM session_recordings r
            LEFT JOIN devices d ON r.device_id = d.id
            LEFT JOIN tenants t ON d.tenant_id = t.id
            WHERE r.device_id = ?
            ORDER BY r.created_at DESC
          `)
          .all(query.device_id)
      : allowedTenants === null
        ? db
            .prepare(`
              SELECT r.*, d.hostname, d.tenant_id, t.name as tenant_name
              FROM session_recordings r
              LEFT JOIN devices d ON r.device_id = d.id
              LEFT JOIN tenants t ON d.tenant_id = t.id
              ORDER BY r.created_at DESC
              LIMIT 250
            `)
            .all()
        : db
            .prepare(`
              SELECT r.*, d.hostname, d.tenant_id, t.name as tenant_name
              FROM session_recordings r
              LEFT JOIN devices d ON r.device_id = d.id
              LEFT JOIN tenants t ON d.tenant_id = t.id
              WHERE d.tenant_id IN (${allowedTenants.map(() => '?').join(',')})
              ORDER BY r.created_at DESC
              LIMIT 250
            `)
            .all(...allowedTenants)) as any[];

    return Promise.all(
      rows.map(async (r) => {
        let hasVideo = false;
        if (r.video_path) {
          hasVideo = await fs.promises.access(r.video_path).then(() => true, () => false);
        }
        return {
          ...r,
          has_video: hasVideo
        };
      })
    );
  });

  server.post('/api/recordings', { bodyLimit: 50 * 1024 * 1024 }, async (request, reply) => {
    const rate = checkRateLimit(`recordings-write:${request.auth?.user?.id || request.ip}`, 20, 5 * 60_000);
    if (!rate.allowed) {
      return reply.status(429).send({ error: 'Too many recording uploads', retryAfterSec: rate.retryAfterSec });
    }
    const body = (request.body || {}) as {
      device_id?: string;
      duration_sec?: number;
      is_ghost_session?: boolean;
      video_base64?: string;
      mime_type?: string;
    };
    if (!body.device_id) {
      return reply.status(400).send({ error: 'A target device is required.' });
    }
    if (!ensureDeviceTenantAccess(request, reply, body.device_id).allowed) return reply;

    const id = `rec-${crypto.randomUUID().slice(0, 8)}`;
    const durationSec = Math.max(1, Number(body.duration_sec || 60));

    let mimeType = 'video/webm';
    let videoDiskPath: string | null = null;
    let fileSizeBytes = 0;
    let sizeMb = 0;
    let sha256 = '';

    if (typeof body.video_base64 === 'string' && body.video_base64.trim().length > 0) {
      const requestedMime =
        body.mime_type !== undefined ? String(body.mime_type).trim().toLowerCase() : 'video/webm';
      if (requestedMime !== 'video/webm' && requestedMime !== 'video/mp4') {
        return reply.status(400).send({
          error: 'Unsupported recording mime_type. Only video/webm and video/mp4 are allowed.'
        });
      }
      mimeType = requestedMime;

      const cleanedB64 = body.video_base64.replace(/^data:[^;]+;base64,/, '');
      const videoBuf = Buffer.from(cleanedB64, 'base64');
      if (videoBuf.length === 0) {
        return reply.status(400).send({ error: 'Uploaded video payload is empty.' });
      }

      const isValidWebm =
        videoBuf.length >= 4 &&
        videoBuf[0] === 0x1a &&
        videoBuf[1] === 0x45 &&
        videoBuf[2] === 0xdf &&
        videoBuf[3] === 0xa3;
      const isValidMp4 = videoBuf.length >= 8 && videoBuf.subarray(4, 8).toString('ascii') === 'ftyp';

      if ((mimeType === 'video/webm' && !isValidWebm) || (mimeType === 'video/mp4' && !isValidMp4)) {
        return reply.status(400).send({
          error: 'Invalid video container signature: uploaded bytes do not match declared mime_type.'
        });
      }

      fs.mkdirSync(RECORDINGS_DIR_PATH, { recursive: true });
      const ext = mimeType === 'video/mp4' ? 'mp4' : 'webm';
      videoDiskPath = path.join(RECORDINGS_DIR_PATH, `${id}.${ext}`);
      await fs.promises.writeFile(videoDiskPath, videoBuf, { mode: 0o600 });
      fileSizeBytes = videoBuf.length;
      sizeMb = Number((fileSizeBytes / (1024 * 1024)).toFixed(3));
      sha256 = crypto.createHash('sha256').update(videoBuf).digest('hex');
    }

    if (!sha256) {
      const metaPayload = JSON.stringify({
        id,
        deviceId: body.device_id,
        technician: getActorUsername(request),
        durationSec,
        recordedAt: new Date().toISOString()
      });
      fileSizeBytes = Buffer.byteLength(metaPayload, 'utf8');
      sizeMb = Number((fileSizeBytes / (1024 * 1024)).toFixed(4));
      sha256 = crypto.createHash('sha256').update(metaPayload).digest('hex');
    }

    const filePath = `/api/recordings/${id}/download`;

    db.prepare(`
      INSERT INTO session_recordings (
        id, device_id, technician, duration_sec, file_path, video_path, mime_type,
        file_size_bytes, file_size_mb, sha256_hash, is_ghost_session
      )
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      id,
      body.device_id,
      getActorUsername(request),
      durationSec,
      filePath,
      videoDiskPath,
      videoDiskPath ? mimeType : 'application/json',
      fileSizeBytes,
      sizeMb,
      sha256,
      body.is_ghost_session ? 1 : 0
    );

    const inserted = db.prepare('SELECT * FROM session_recordings WHERE id = ?').get(id) as any;
    return {
      success: true,
      recording: {
        ...inserted,
        has_video: Boolean(videoDiskPath && fs.existsSync(videoDiskPath))
      }
    };
  });

  server.get('/api/recordings/:id/download', async (request, reply) => {
    const rate = checkRateLimit(`recordings-dl:${request.auth?.user?.id || request.ip}`, 60, 60_000);
    if (!rate.allowed) {
      return reply.status(429).send({ error: 'Too many recording download requests', retryAfterSec: rate.retryAfterSec });
    }
    const { id } = request.params as { id: string };
    const query = (request.query || {}) as { format?: string };
    const rec = db
      .prepare(`
        SELECT r.*, d.hostname, d.tenant_id
        FROM session_recordings r
        LEFT JOIN devices d ON r.device_id = d.id
        WHERE r.id = ?
      `)
      .get(id) as any;
    if (!rec) return reply.status(404).send({ error: 'Session recording not found.' });
    const user = request.auth?.user;
    if (rec.tenant_id ? !canUserAccessTenant(user, rec.tenant_id) : getAllowedTenantIds(user) !== null) {
      return reply.status(403).send({ error: 'Forbidden' });
    }

    let resolvedVideoFile: string | null = null;
    if (query.format !== 'audit' && rec.video_path && fs.existsSync(RECORDINGS_DIR_PATH) && fs.existsSync(rec.video_path)) {
      try {
        const realRoot = fs.realpathSync(RECORDINGS_DIR_PATH);
        if (!fs.lstatSync(rec.video_path).isSymbolicLink()) {
          const resolved = fs.realpathSync(rec.video_path);
          if (
            resolved.startsWith(realRoot + path.sep) &&
            !fs.lstatSync(resolved).isSymbolicLink() &&
            fs.statSync(resolved).isFile()
          ) {
            resolvedVideoFile = resolved;
          }
        }
      } catch {
        resolvedVideoFile = null;
      }
    }

    if (resolvedVideoFile) {
      const ext = rec.mime_type === 'video/mp4' ? 'mp4' : 'webm';
      const contentType = rec.mime_type === 'video/mp4' ? 'video/mp4' : 'video/webm';
      reply.header('Content-Type', contentType);
      reply.header(
        'Content-Disposition',
        query.format === 'inline'
          ? 'inline'
          : buildSafeContentDisposition(`${rec.id}-${rec.hostname || 'session'}.${ext}`)
      );
      return reply.send(fs.createReadStream(resolvedVideoFile));
    }

    const auditPacket = JSON.stringify(
      {
        format: 'VITRINE_SESSION_AUDIT_RECORDING_METADATA',
        recordingId: rec.id,
        deviceId: rec.device_id,
        hostname: rec.hostname,
        technician: rec.technician,
        durationSec: rec.duration_sec,
        isGhostSession: Boolean(rec.is_ghost_session),
        hasVideoArtifact: Boolean(rec.video_path && fs.existsSync(rec.video_path)),
        fileSizeBytes: rec.file_size_bytes || 0,
        sha256Hash: rec.sha256_hash,
        recordedAt: rec.created_at
      },
      null,
      2
    );

    reply.header('Content-Type', 'application/json');
    reply.header('Content-Disposition', buildSafeContentDisposition(`${rec.id}-${rec.hostname || 'session'}.audit.json`));
    return reply.send(auditPacket);
  });

  server.delete('/api/recordings/:id', async (request, reply) => {
    if (!isSuperAdminRole(request.auth?.user?.role)) {
      return reply.status(403).send({ error: 'Forbidden: Super Admin privileges required to delete recordings.' });
    }
    if (!requireStepUpMfaIfEnforced(request, reply, null)) {
      return reply;
    }
    const { id } = request.params as { id: string };
    const rec = db.prepare('SELECT id, device_id, video_path FROM session_recordings WHERE id = ?').get(id) as any;
    if (!rec) return reply.status(404).send({ error: 'Session recording not found.' });

    if (rec.video_path && fs.existsSync(RECORDINGS_DIR_PATH) && fs.existsSync(rec.video_path)) {
      try {
        const realRoot = fs.realpathSync(RECORDINGS_DIR_PATH);
        if (!fs.lstatSync(rec.video_path).isSymbolicLink()) {
          const resolved = fs.realpathSync(rec.video_path);
          if (resolved.startsWith(realRoot + path.sep) && !fs.lstatSync(resolved).isSymbolicLink() && fs.statSync(resolved).isFile()) {
            fs.unlinkSync(resolved);
          }
        }
      } catch {}
    }

    db.prepare('DELETE FROM session_recordings WHERE id = ?').run(id);
    db.prepare(`
      INSERT INTO audit_logs (id, username, device_id, action, details)
      VALUES (?, ?, ?, 'Session Recording Deleted', ?)
    `).run(
      `aud-recdel-${crypto.randomUUID()}`,
      getActorUsername(request),
      rec.device_id || null,
      `Deleted compliance session recording '${id}'`
    );

    return { success: true };
  });

  // ============================================================================
  // OEM Warranty Lookup (Vendor API + Manual Override + Honest Unknown Fallback)
  // ============================================================================
  server.get('/api/devices/:id/warranty', async (request, reply) => {
    const { id } = request.params as { id: string };
    if (!ensureDeviceTenantAccess(request, reply, id).allowed) return reply;
    return getDeviceWarrantyRecord(id);
  });

  server.post('/api/devices/:id/warranty/lookup', async (request, reply) => {
    const { id } = request.params as { id: string };
    const access = ensureDeviceTenantAccess(request, reply, id);
    if (!access.allowed || !access.device) return reply;
    return await lookupDeviceWarranty(id, getActorUsername(request));
  });

  server.put('/api/devices/:id/warranty', async (request, reply) => {
    const { id } = request.params as { id: string };
    if (!isTechnicianOrAbove(request.auth?.user.role)) {
      return reply.status(403).send({ error: 'Technician or Super Admin access is required.' });
    }
    const access = ensureDeviceTenantAccess(request, reply, id);
    if (!access.allowed || !access.device) return reply;
    const body = (request.body || {}) as Record<string, any>;
    try {
      return updateManualDeviceWarranty(id, getActorUsername(request), body);
    } catch (err: any) {
      return reply.status(400).send({ success: false, error: err?.message || 'Failed to update warranty record.' });
    }
  });

  // ============================================================================
  // Notifications, History, Smart Groups & Software
  // ============================================================================
  server.get('/api/notifications', async (request) => {
    const user = request.auth?.user;
    const allowedTenants = getAllowedTenantIds(user);
    if (allowedTenants !== null && allowedTenants.length === 0) {
      return [];
    }
    const rows = (allowedTenants !== null
      ? db
          .prepare(
            `SELECT * FROM notifications WHERE tenant_id IN (${allowedTenants.map(() => '?').join(',')}) ORDER BY is_read ASC, created_at DESC LIMIT 100`
          )
          .all(...allowedTenants)
      : db
          .prepare('SELECT * FROM notifications ORDER BY is_read ASC, created_at DESC LIMIT 100')
          .all()) as any[];
    return rows
      .filter((r) => (!r.tenant_id ? allowedTenants === null : canUserAccessTenant(user, r.tenant_id)))
      .map((r) => ({
        ...r,
        is_read: Boolean(r.is_read),
        actions: safeJsonParse<any[]>(r.actions_json, [])
      }));
  });

  server.post('/api/notifications/:id/read', async (request) => {
    const { id } = request.params as { id: string };
    const user = request.auth?.user;
    const allowedTenants = getAllowedTenantIds(user);
    if (allowedTenants !== null) {
      if (allowedTenants.length === 0) {
        return { success: true };
      }
      const placeholders = allowedTenants.map(() => '?').join(',');
      if (id === 'all') {
        db.prepare(`UPDATE notifications SET is_read = 1 WHERE tenant_id IN (${placeholders})`).run(...allowedTenants);
      } else {
        db.prepare(`UPDATE notifications SET is_read = 1 WHERE id = ? AND tenant_id IN (${placeholders})`).run(
          id,
          ...allowedTenants
        );
      }
      return { success: true };
    }
    if (id === 'all') {
      db.prepare('UPDATE notifications SET is_read = 1').run();
    } else {
      db.prepare('UPDATE notifications SET is_read = 1 WHERE id = ?').run(id);
    }
    return { success: true };
  });

  server.post('/api/notifications/:id/action', async (request, reply) => {
    const { id } = request.params as { id: string };
    const notif = db.prepare('SELECT id, tenant_id FROM notifications WHERE id = ?').get(id) as
      | { id: string; tenant_id?: string | null }
      | undefined;
    if (!notif) {
      return reply.status(404).send({ error: 'Notification not found.' });
    }
    const user = request.auth?.user;
    const allowedTenants = getAllowedTenantIds(user);
    if (notif.tenant_id == null) {
      if (allowedTenants !== null) {
        return reply.status(403).send({ error: 'Forbidden' });
      }
    } else if (!canUserAccessTenant(user, notif.tenant_id)) {
      return reply.status(403).send({ error: 'Forbidden' });
    }

    const body = (request.body || {}) as {
      action?: 'uninstall' | 'move_to_unassigned';
      tenantId?: string;
      approvalRequestId?: string;
      soloSuperAdminBreakGlass?: boolean;
    };
    if (body.tenantId && !canUserAccessTenant(user, body.tenantId)) {
      return reply.status(403).send({ error: 'Forbidden for target tenant scope.' });
    }
    if (body.tenantId && notif.tenant_id && body.tenantId !== notif.tenant_id) {
      return reply.status(400).send({ error: 'Target tenant does not match notification tenant scope.' });
    }

    let result: any = null;
    if (body.tenantId && (body.action === 'uninstall' || body.action === 'move_to_unassigned')) {
      if (!isSuperAdminRole(user?.role)) {
        return reply.status(403).send({ error: 'Super Admin role is required to execute client deletion actions.' });
      }
      if (!requireStepUpMfaIfEnforced(request, reply, null)) {
        return reply;
      }
      const approvalRes = evaluateOrConsumeApproval({
        actionKey: 'device_offboard',
        actorUser: user,
        targetSummary: `Delete client tenant ${body.tenantId} via notification (action=${body.action})`,
        payloadForHash: { kind: 'tenant_delete', tenantId: body.tenantId, action: body.action },
        tenantId: body.tenantId,
        approvalRequestId: body.approvalRequestId || null,
        soloSuperAdminBreakGlass: Boolean(body.soloSuperAdminBreakGlass),
        mfaVerified: Boolean(request.auth?.mfaVerified)
      });
      if (!approvalRes.approved) {
        if (approvalRes.approvalRequired) {
          return reply.status(202).send({
            success: false,
            approvalRequired: true,
            approvalRequest: approvalRes.approvalRequest ?? approvalRes.request,
            message: approvalRes.message
          });
        }
        return reply.status(approvalRes.statusCode || approvalRes.status || approvalRes.errorStatus || 403).send({
          error: approvalRes.error || approvalRes.errorMessage || approvalRes.message || 'Dual-Control approval required.'
        });
      }
      result = await deviceExecutor.handleClientDeletion(body.tenantId, body.action, getActorUsername(request));
    }
    db.prepare('UPDATE notifications SET is_read = 1 WHERE id = ?').run(id);
    return { success: true, result };
  });

  server.get('/api/devices/:id/hardware-history', async (request, reply) => {
    const { id } = request.params as { id: string };
    if (!ensureDeviceTenantAccess(request, reply, id).allowed) return reply;
    return db.prepare('SELECT * FROM hardware_history WHERE device_id = ? ORDER BY timestamp DESC').all(id);
  });

  server.post('/api/devices/:id/hardware-history/:histId/ack', async (request, reply) => {
    const { id, histId } = request.params as { id: string; histId: string };
    if (!ensureDeviceTenantAccess(request, reply, id).allowed) return reply;
    db.prepare('UPDATE hardware_history SET acknowledged = 1 WHERE id = ? AND device_id = ?').run(histId, id);
    return { success: true };
  });

  server.get('/api/devices/:id/network-history', async (request, reply) => {
    const { id } = request.params as { id: string };
    if (!ensureDeviceTenantAccess(request, reply, id).allowed) return reply;
    const rows = db.prepare('SELECT * FROM network_history WHERE device_id = ? ORDER BY connected_at DESC').all(id) as any[];
    return rows.map((r) => {
      const connType =
        r.connection_type ||
        (r.ssid && String(r.ssid).trim() ? 'wifi' : 'ethernet');
      const approvalStatus =
        r.approval_status ||
        (r.is_flagged_drift ? 'rejected' : 'unrated');
      const subnet =
        r.subnet && String(r.subnet).trim()
          ? r.subnet
          : computeSubnetCidrFallback(r.local_ip, null, null) || '';
      return {
        ...r,
        connection_type: connType,
        approval_status: approvalStatus,
        approved_by: r.approved_by || null,
        approved_at: r.approved_at || null,
        subnet,
        gateway_mac: r.gateway_mac || '',
        local_ip: r.local_ip || '',
        public_ip: r.public_ip || ''
      };
    });
  });

  server.post('/api/devices/:id/network-history/:nhId/classification', async (request, reply) => {
    const { id, nhId } = request.params as { id: string; nhId: string };
    if (!isTechnicianOrAbove(request.auth?.user?.role)) {
      return reply.status(403).send({ error: 'Technician role required to classify network history.' });
    }
    const access = ensureDeviceTenantAccess(request, reply, id);
    if (!access.allowed || !access.device) return reply;

    const body = (request.body || {}) as { status?: string; rememberRule?: boolean };
    const status = String(body.status || '').trim().toLowerCase();
    if (status !== 'approved' && status !== 'rejected' && status !== 'unrated') {
      return reply.status(400).send({ error: "status must be 'approved', 'rejected', or 'unrated'." });
    }

    const existing = db
      .prepare('SELECT * FROM network_history WHERE id = ? AND device_id = ?')
      .get(nhId, id) as any;
    if (!existing) {
      return reply.status(404).send({ error: 'Network history entry not found.' });
    }

    const actor = getActorUsername(request);
    const isRejected = status === 'rejected' ? 1 : 0;
    if (status === 'unrated') {
      db.prepare(`
        UPDATE network_history
        SET approval_status = 'unrated',
            approved_by = NULL,
            approved_at = NULL,
            is_flagged_drift = 0
        WHERE id = ? AND device_id = ?
      `).run(nhId, id);
    } else {
      db.prepare(`
        UPDATE network_history
        SET approval_status = ?,
            approved_by = ?,
            approved_at = CURRENT_TIMESTAMP,
            is_flagged_drift = ?
        WHERE id = ? AND device_id = ?
      `).run(status, actor, isRejected, nhId, id);

      if (body.rememberRule) {
        if (existing.connection_type === 'wifi' && existing.ssid) {
          db.prepare(`
            UPDATE network_history
            SET approval_status = ?,
                approved_by = ?,
                approved_at = CURRENT_TIMESTAMP,
                is_flagged_drift = ?
            WHERE device_id = ? AND id != ? AND approval_status = 'unrated'
              AND LOWER(COALESCE(ssid, '')) = LOWER(?)
          `).run(status, actor, isRejected, id, nhId, existing.ssid);
        } else if (existing.subnet || existing.gateway_mac) {
          db.prepare(`
            UPDATE network_history
            SET approval_status = ?,
                approved_by = ?,
                approved_at = CURRENT_TIMESTAMP,
                is_flagged_drift = ?
            WHERE device_id = ? AND id != ? AND approval_status = 'unrated'
              AND (? = '' OR LOWER(COALESCE(subnet, '')) = LOWER(?))
              AND (? = '' OR LOWER(COALESCE(gateway_mac, '')) = LOWER(?))
          `).run(
            status,
            actor,
            isRejected,
            id,
            nhId,
            existing.subnet || '',
            existing.subnet || '',
            existing.gateway_mac || '',
            existing.gateway_mac || ''
          );
        }
      }
    }

    db.prepare(`
      INSERT INTO audit_logs (id, username, device_id, action, details)
      VALUES (?, ?, ?, 'Network Connection Classified', ?)
    `).run(
      `aud-nh-${crypto.randomUUID().slice(0, 8)}`,
      actor,
      id,
      `Marked network entry ${nhId} (${existing.ssid || existing.subnet || existing.local_ip || 'interface'}) on ${access.device.hostname} as '${status}'.`
    );

    const updated = db.prepare('SELECT * FROM network_history WHERE id = ? AND device_id = ?').get(nhId, id) as any;
    return { success: true, item: updated };
  });

  server.get('/api/smart-groups', async (request) => {
    const user = request.auth?.user;
    const isGlobalUser = getAllowedTenantIds(user) === null;
    const rows = db.prepare('SELECT * FROM smart_groups ORDER BY created_at DESC').all() as any[];
    return rows
      .filter((g) => (g.tenant_id ? canUserAccessTenant(user, g.tenant_id) : isGlobalUser))
      .map((g) => {
        const matched = evaluateSmartGroupDevices(g.criteria_json, g.tenant_id).filter((d: any) =>
          canUserAccessTenant(user, d.tenant_id)
        );
        return {
          ...g,
          criteria: safeJsonParse<Record<string, any>>(g.criteria_json, {}),
          matchedCount: matched.length,
          matchedDeviceIds: matched.map((d: any) => d.id)
        };
      });
  });

  server.get('/api/smart-groups/:id/devices', async (request, reply) => {
    const { id } = request.params as { id: string };
    const grp = db.prepare('SELECT * FROM smart_groups WHERE id = ?').get(id) as any;
    if (!grp) return reply.status(404).send({ error: 'Smart group not found.' });
    const user = request.auth?.user;
    if (grp.tenant_id ? !canUserAccessTenant(user, grp.tenant_id) : getAllowedTenantIds(user) !== null) {
      return reply.status(403).send({ error: 'Forbidden' });
    }
    const matched = evaluateSmartGroupDevices(grp.criteria_json, grp.tenant_id).filter((d: any) =>
      canUserAccessTenant(user, d.tenant_id)
    );
    return matched.map(sanitizeDeviceRowForResponse);
  });

  server.post('/api/smart-groups', async (request, reply) => {
    const user = request.auth?.user;
    const body = (request.body || {}) as {
      name?: string;
      description?: string;
      tenant_id?: string | null;
      criteria?: Record<string, any>;
      criteria_json?: string;
    };
    if (!body.name?.trim()) {
      return reply.status(400).send({ error: 'Smart group name is required.' });
    }
    const targetTenantId = body.tenant_id && body.tenant_id !== 'all' ? body.tenant_id : null;
    if (targetTenantId ? !canUserAccessTenant(user, targetTenantId) : getAllowedTenantIds(user) !== null) {
      return reply.status(403).send({ error: 'Forbidden for target smart group tenant scope.' });
    }
    const id = `sg-${crypto.randomUUID().slice(0, 8)}`;
    const criteriaJson = body.criteria ? JSON.stringify(body.criteria) : body.criteria_json || '{}';
    db.prepare(`
      INSERT INTO smart_groups (id, name, description, tenant_id, criteria_json)
      VALUES (?, ?, ?, ?, ?)
    `).run(id, body.name.trim(), body.description || '', targetTenantId, criteriaJson);
    const matched = evaluateSmartGroupDevices(criteriaJson, targetTenantId).filter((d: any) =>
      canUserAccessTenant(user, d.tenant_id)
    );
    return {
      success: true,
      id,
      matchedCount: matched.length,
      matchedDeviceIds: matched.map((d: any) => d.id)
    };
  });

  server.put('/api/smart-groups/:id', async (request, reply) => {
    const { id } = request.params as { id: string };
    const existing = db.prepare('SELECT * FROM smart_groups WHERE id = ?').get(id) as any;
    if (!existing) return reply.status(404).send({ error: 'Smart group not found.' });
    const user = request.auth?.user;
    const isGlobalUser = getAllowedTenantIds(user) === null;
    if (existing.tenant_id ? !canUserAccessTenant(user, existing.tenant_id) : !isGlobalUser) {
      return reply.status(403).send({ error: 'Forbidden' });
    }
    const body = (request.body || {}) as {
      name?: string;
      description?: string;
      tenant_id?: string | null;
      criteria?: Record<string, any>;
      criteria_json?: string;
    };
    const nextCriteriaJson =
      body.criteria !== undefined
        ? JSON.stringify(body.criteria)
        : body.criteria_json !== undefined
          ? body.criteria_json
          : existing.criteria_json;
    const nextTenantId =
      body.tenant_id !== undefined
        ? body.tenant_id && body.tenant_id !== 'all'
          ? body.tenant_id
          : null
        : existing.tenant_id;
    if (nextTenantId ? !canUserAccessTenant(user, nextTenantId) : !isGlobalUser) {
      return reply.status(403).send({ error: 'Forbidden for target tenant scope.' });
    }

    db.prepare(`
      UPDATE smart_groups
      SET name = COALESCE(?, name),
          description = COALESCE(?, description),
          tenant_id = ?,
          criteria_json = ?
      WHERE id = ?
    `).run(body.name?.trim() || null, body.description ?? null, nextTenantId, nextCriteriaJson, id);

    const matched = evaluateSmartGroupDevices(nextCriteriaJson, nextTenantId).filter((d: any) =>
      canUserAccessTenant(user, d.tenant_id)
    );
    return {
      success: true,
      id,
      matchedCount: matched.length,
      matchedDeviceIds: matched.map((d: any) => d.id)
    };
  });

  server.delete('/api/smart-groups/:id', async (request, reply) => {
    const { id } = request.params as { id: string };
    const existing = db.prepare('SELECT tenant_id FROM smart_groups WHERE id = ?').get(id) as any;
    if (!existing) return reply.status(404).send({ error: 'Smart group not found.' });
    const user = request.auth?.user;
    if (existing.tenant_id ? !canUserAccessTenant(user, existing.tenant_id) : getAllowedTenantIds(user) !== null) {
      return reply.status(403).send({ error: 'Forbidden' });
    }
    db.prepare('DELETE FROM smart_groups WHERE id = ?').run(id);
    return { success: true };
  });

  server.get('/api/devices/:id/software', async (request, reply) => {
    const { id } = request.params as { id: string };
    if (!ensureDeviceTenantAccess(request, reply, id).allowed) return reply;
    const rows = db
      .prepare('SELECT * FROM software_inventory WHERE device_id = ? ORDER BY highest_cvss DESC, name ASC')
      .all(id) as any[];
    return rows.map((s) => ({
      ...s,
      cve_check_status: s.cve_check_status || 'not_checked',
      cve_list: safeJsonParse<string[]>(s.cve_list_json, []),
      cve_details: safeJsonParse<any[]>(s.cve_details_json, [])
    }));
  });

  // Where the CVE data for this device comes from and whether a check is running.
  server.get('/api/devices/:id/software/cve-status', async (request, reply) => {
    const { id } = request.params as { id: string };
    if (!ensureDeviceTenantAccess(request, reply, id).allowed) return reply;
    const status = getDeviceVulnerabilityStatus(id);
    if (!status) return reply.status(404).send({ error: 'Device not found.' });
    return status;
  });

  // Queue an OSV.dev check now (runs in the background; poll cve-status).
  server.post('/api/devices/:id/software/cve-check', async (request, reply) => {
    const { id } = request.params as { id: string };
    const access = ensureDeviceTenantAccess(request, reply, id);
    if (!access.allowed || !access.device) return reply;
    if (!isOsvEnabled()) {
      return reply.status(409).send({ error: osvDisabledMessage() });
    }
    const queued = enqueueDeviceVulnerabilityCheck(id, true);
    return reply.status(202).send({ queued, status: getDeviceVulnerabilityStatus(id) });
  });

  server.post('/api/devices/:id/software/:softId/upgrade', async (request, reply) => {
    const { id, softId } = request.params as { id: string; softId: string };
    const access = ensureDeviceTenantAccess(request, reply, id);
    if (!access.allowed || !access.device) return reply;

    const soft = db
      .prepare('SELECT * FROM software_inventory WHERE id = ? AND device_id = ?')
      .get(softId, id) as any;
    if (!soft) return reply.status(404).send({ error: 'Software entry not found.' });

    const safePkg = String(soft.name || '')
      .replace(/[^a-zA-Z0-9 ._-]/g, '')
      .trim();
    if (!safePkg || safePkg.startsWith('-')) {
      return reply.status(400).send({ error: 'Invalid software package identifier for upgrade.' });
    }
    const shPkg = safePkg.replace(/'/g, '');
    const provider = String(soft.update_provider || soft.package_manager || '').trim().toLowerCase();
    const upgradeCmd =
      access.device.os_type === 'windows'
        ? provider === 'choco'
          ? `choco upgrade '${shPkg}' -y --no-progress`
          : `winget upgrade --name '${safePkg.replace(/'/g, "''")}' --silent --accept-package-agreements --accept-source-agreements`
        : access.device.os_type === 'macos'
          ? `brew upgrade -- '${shPkg}'`
          : provider === 'dnf'
            ? `dnf upgrade -y -- '${shPkg}'`
            : provider === 'apt'
              ? `apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install --only-upgrade -y -- '${shPkg}'`
              : `if command -v apt-get >/dev/null 2>&1; then apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install --only-upgrade -y -- '${shPkg}'; ` +
                `elif command -v dnf >/dev/null 2>&1; then dnf upgrade -y -- '${shPkg}'; ` +
                `elif command -v yum >/dev/null 2>&1; then yum update -y -- '${shPkg}'; ` +
                `elif command -v apk >/dev/null 2>&1; then apk upgrade -- '${shPkg}'; ` +
                `elif command -v pacman >/dev/null 2>&1; then pacman -S --noconfirm --needed -- '${shPkg}'; ` +
                `elif command -v zypper >/dev/null 2>&1; then zypper --non-interactive update -- '${shPkg}'; ` +
                `else echo 'No supported package manager found.' >&2; exit 127; fi`;

    const execRes = await deviceExecutor.executeCommandOnNode(id, upgradeCmd, { runAs: 'system' });
    const dispatched = execRes.live;
    const isQueued = execRes.output.startsWith('[Vitrine Companion Queue]') || (!execRes.live && execRes.exitCode === 0);
    const liveSucceeded = Boolean(execRes.live && execRes.exitCode === 0);

    const updatedVersion = liveSucceeded && soft.available_version ? soft.available_version : soft.version;
    if (liveSucceeded) {
      // Don't assume the upgrade fixed anything: the next inventory report carries the new version,
      // which resets this row and triggers a fresh CVE check.
      db.prepare(`
        UPDATE software_inventory
        SET cve_check_status = 'not_checked',
            cve_checked_at = NULL,
            available_version = NULL
        WHERE id = ?
      `).run(softId);
    }

    db.prepare(`
      INSERT INTO audit_logs (id, username, device_id, action, details)
      VALUES (?, ?, ?, 'Software CVE Upgrade Dispatched', ?)
    `).run(
      `aud-sw-${crypto.randomUUID()}`,
      getActorUsername(request),
      id,
      `Upgrade '${soft.name}' on ${access.device.hostname} (live=${dispatched}, exit=${execRes.exitCode})`
    );

    if (execRes.live && execRes.exitCode !== 0) {
      return reply.status(502).send({
        success: false,
        dispatched: true,
        exitCode: execRes.exitCode,
        output: execRes.output,
        error: `Package upgrade command exited with code ${execRes.exitCode}.`
      });
    }

    return {
      success: true,
      dispatched,
      queued: !liveSucceeded && isQueued,
      status: liveSucceeded ? 'upgraded' : 'queued',
      updatedVersion,
      output: execRes.output
    };
  });

  // ============================================================================
  // Remote Screen Session & 5-Tier Out-of-Band WoL / Intel vPro AMT Chain
  // ============================================================================
  server.post('/api/devices/:id/remote-session', async (request, reply) => {
    const { id } = request.params as { id: string };
    const access = ensureDeviceTenantAccess(request, reply, id);
    if (!access.allowed || !access.device) return reply;
    const dev = access.device;

    const body = (request.body || {}) as {
      mode?: 'interactive' | 'view_only' | 'ghost' | 'amt_kvm' | 'amt_sol';
      consentRequestId?: string;
      adminBypassConsent?: boolean;
      bypassReason?: string;
    };
    const mode = body.mode || 'interactive';
    if (
      mode === 'ghost' &&
      !isSuperAdminRole(request.auth?.user.role) &&
      !hasUserPermission(request.auth?.user, 'remote:unattended')
    ) {
      return reply.status(403).send({
        error: "Forbidden: missing required permission 'remote:unattended' for Ghost Sessions.",
        requiredPermission: 'remote:unattended'
      });
    }
    const settings = (db.prepare('SELECT * FROM settings WHERE id = 1').get() || {}) as any;
    const actor = getActorUsername(request);
    const actorKey = buildConsentActorKey({
      userId: request.auth?.user?.id,
      username: actor
    });

    const enforceRemoteConsentGate = (
      consentMode: 'screen' | 'ghost'
    ): { ok: true; requireConsent: boolean; grantGrace: boolean } | { ok: false } => {
      const consentPolicy = resolveDeviceRemoteConsentPolicy(id, consentMode);
      if (!consentPolicy.required) {
        return { ok: true, requireConsent: false, grantGrace: false };
      }
      if (body.adminBypassConsent === true) {
        if (!isSuperAdminRole(request.auth?.user.role) && !hasUserPermission(request.auth?.user, 'remote:unattended')) {
          reply.status(403).send({
            success: false,
            error: "Forbidden: missing required permission 'remote:unattended' to bypass remote consent.",
            requiredPermission: 'remote:unattended'
          });
          return { ok: false };
        }
        const reason = String(body.bypassReason || 'Unattended administrative override').trim().slice(0, 240);
        db.prepare(`
          INSERT INTO audit_logs (id, username, device_id, action, details)
          VALUES (?, ?, ?, 'Remote Consent Bypassed', ?)
        `).run(
          `aud-cbyp-${crypto.randomUUID()}`,
          actor,
          id,
          `Operator '${actor}' bypassed interactive consent on ${dev.hostname}: ${reason}`
        );
        return { ok: true, requireConsent: false, grantGrace: true };
      }
      if (!body.consentRequestId) {
        const grace = hasActiveConsentReconnectGrace({ deviceId: id, mode: consentMode, actorKey });
        if (grace.valid) {
          db.prepare(`
            INSERT INTO audit_logs (id, username, device_id, action, details)
            VALUES (?, ?, ?, 'Remote Consent Grace Reused', ?)
          `).run(
            `aud-cgrc-${crypto.randomUUID()}`,
            actor,
            id,
            `Operator '${actor}' reconnected to ${dev.hostname} using active same-user consent grace (${grace.remainingSec}s window).`
          );
          return { ok: true, requireConsent: false, grantGrace: true };
        }
      }
      const consentCheck = verifyApprovedConsentForMediaStart(id, consentMode, body.consentRequestId, actor);
      if (!consentCheck.allowed) {
        reply.status(403).send({
          success: false,
          consentRequired: true,
          timeoutSec: consentPolicy.timeoutSec,
          timeoutAction: consentPolicy.timeoutAction,
          error: consentCheck.error || 'User consent is required before starting this remote session.'
        });
        return { ok: false };
      }
      return { ok: true, requireConsent: true, grantGrace: true };
    };

    if (mode === 'amt_kvm' || mode === 'amt_sol') {
      if (!requireModuleEnabled('intel_amt', request, reply)) {
        return reply;
      }
      const cpuStr = String(dev.cpu_model || '');
      const nonIntel = /\b(amd|ryzen|epyc|threadripper|athlon|apple|arm|aarch64|qualcomm|snapdragon)\b/i.test(cpuStr);
      if (dev.os_type === 'macos' || nonIntel || (!dev.amt_supported && !dev.amt_provisioned)) {
        return reply.status(400).send({
          success: false,
          error:
            dev.os_type === 'macos'
              ? 'Intel vPro KVM/Serial Console is not supported on macOS hardware.'
              : nonIntel
                ? `Endpoint processor (${cpuStr}) does not support Intel vPro hardware management.`
                : 'Intel vPro has not been detected or provisioned on this endpoint.'
        });
      }
      const amtConsent = enforceRemoteConsentGate('screen');
      if (!amtConsent.ok) {
        return reply;
      }
      if (amtConsent.grantGrace) {
        grantConsentReconnectGrace({
          deviceId: id,
          mode: 'screen',
          actorKey,
          actorUsername: actor,
          active: false,
          durationMs: CONSENT_RECONNECT_GRACE_MS
        });
      }
      const amtSessionId = `rsess-amt-${crypto.randomUUID().slice(0, 8)}`;
      const amtWsToken = issueAmtWsToken({
        deviceId: id,
        userId: request.auth?.user?.id || actor,
        mode
      });
      const amtBasePath = mode === 'amt_sol' ? `/ws/amt-sol/${id}` : `/ws/amt-kvm/${id}`;
      const amtWsPath = `${amtBasePath}?amtToken=${encodeURIComponent(amtWsToken)}`;
      db.prepare(`
        INSERT INTO audit_logs (id, username, device_id, action, details)
        VALUES (?, ?, ?, 'Intel vPro Out-of-Band Session Initiated', ?)
      `).run(
        `aud-amt-${crypto.randomUUID()}`,
        actor,
        id,
        `Opened ${mode === 'amt_sol' ? 'Intel vPro Serial Console' : 'Intel vPro KVM'} session (${amtSessionId}) for ${dev.hostname}`
      );
      return {
        success: true,
        sessionId: amtSessionId,
        deviceId: id,
        hostname: dev.hostname,
        osType: dev.os_type,
        mode,
        transport: mode,
        nativeWssConnected: false,
        mediaWsPath: amtWsPath,
        displayDriver: mode === 'amt_sol' ? 'Intel vPro Serial Console' : 'Intel vPro Hardware KVM',
        meshRelayUrl: null,
        serverUrl: null,
        meshRelayError: null,
        shareLinkSource: 'vitrine_intel_amt',
        deviceExecutorConnected: false,
        ghostArchitecture: null,
        recordingEnabled: false,
        visualIndicator: false
      };
    }

    const consentMode: 'screen' | 'ghost' = mode === 'ghost' ? 'ghost' : 'screen';
    const consentResult = enforceRemoteConsentGate(consentMode);
    if (!consentResult.ok) {
      return reply;
    }
    const requireConsent = consentResult.requireConsent;

    const nativeWssConnected = agentSocketHub.isConnected(id);
    if (nativeWssConnected) {
      const sessionId = `rsess-${crypto.randomUUID().slice(0, 8)}`;
      const mediaMode = mode === 'ghost' ? 'ghost' : mode === 'view_only' ? 'view_only' : 'interactive';
      mediaHub.createMediaSession({
        sessionId,
        deviceId: id,
        mode: mediaMode,
        technician: actor,
        ownerUserId: request.auth?.user?.id || null,
        consentActorKey: consentResult.grantGrace ? actorKey : null,
        consentMode: consentResult.grantGrace ? consentMode : null,
        recordingEnabled: Boolean(settings.session_recording_enabled)
      });

      const ghostArchitecture =
        dev.os_type === 'windows'
          ? 'Ghost Session (Windows)'
          : dev.os_type === 'macos'
            ? 'Ghost Session (macOS)'
            : 'Ghost Session (Linux)';

      const displayDriver = mode === 'ghost' ? ghostArchitecture : 'Desktop Capture';

      db.prepare(`
        INSERT INTO audit_logs (id, username, device_id, action, details)
        VALUES (?, ?, ?, 'Remote Screen Session Initiated', ?)
      `).run(
        `aud-rem-${crypto.randomUUID()}`,
        actor,
        id,
        `Opened ${mode} session (${sessionId}) to ${dev.hostname}`
      );

      return {
        success: true,
        sessionId,
        deviceId: id,
        hostname: dev.hostname,
        osType: dev.os_type,
        mode,
        transport: 'native_wss',
        nativeWssConnected: true,
        mediaWsPath: `/ws/media/${sessionId}`,
        displayDriver,
        meshRelayUrl: null,
        serverUrl: null,
        meshRelayError: null,
        shareLinkSource: 'vitrine_native_wss',
        deviceExecutorConnected: false,
        ghostArchitecture: mode === 'ghost' ? ghostArchitecture : null,
        recordingEnabled: Boolean(settings.session_recording_enabled),
        visualIndicator: Boolean(settings.session_recording_visual_indicator)
      };
    }

    const ghostArchitecture =
      dev.os_type === 'windows'
        ? 'Ghost Session (Windows)'
        : dev.os_type === 'macos'
          ? 'Ghost Session (macOS)'
          : 'Ghost Session (Linux)';

    return {
      success: true,
      sessionId: `rsess-${crypto.randomUUID().slice(0, 8)}`,
      deviceId: id,
      hostname: dev.hostname,
      osType: dev.os_type,
      mode,
      meshRelayUrl: null,
      serverUrl: null,
      meshRelayError: `Native Vitrine agent WebSocket is not connected for ${dev.hostname}.`,
      shareLinkSource: 'unavailable',
      deviceExecutorConnected: false,
      ghostArchitecture: mode === 'ghost' ? ghostArchitecture : null,
      recordingEnabled: Boolean(settings.session_recording_enabled),
      visualIndicator: Boolean(settings.session_recording_visual_indicator)
    };
  });

  server.post('/api/remote-sessions/:sessionId/stop', async (request, reply) => {
    const { sessionId } = request.params as { sessionId: string };
    const user = request.auth?.user;
    if (!isTechnicianOrAbove(user?.role) || !hasUserPermission(user, 'remote:connect')) {
      return reply.status(403).send({ error: 'Technician role and remote:connect permission required.' });
    }
    const sess = mediaHub.getSession(sessionId);
    if (!sess) {
      return { success: true, saved: false };
    }
    if (!ensureDeviceTenantAccess(request, reply, sess.deviceId).allowed) return reply;
    if (!isSuperAdminRole(user?.role) && sess.ownerUserId && sess.ownerUserId !== user?.id) {
      return reply.status(403).send({
        success: false,
        error: 'Only the session owner or an MSP Super Admin may stop this remote session.'
      });
    }
    const res = await mediaHub.closeMediaSession(sessionId, 'Closed by technician');
    return { success: true, ...res };
  });

  server.post('/api/remote-sessions/:sessionId/recording', async (request, reply) => {
    const { sessionId } = request.params as { sessionId: string };
    const user = request.auth?.user;
    if (!isTechnicianOrAbove(user?.role) || !hasUserPermission(user, 'remote:connect')) {
      return reply.status(403).send({ error: 'Technician role and remote:connect permission required.' });
    }
    const sess = mediaHub.getSession(sessionId);
    if (!sess || sess.closing) {
      return reply.status(404).send({ success: false, error: 'Active remote media session not found.' });
    }
    const access = ensureDeviceTenantAccess(request, reply, sess.deviceId);
    if (!access.allowed) return reply;
    if (!isSuperAdminRole(user?.role) && sess.ownerUserId && sess.ownerUserId !== user?.id) {
      return reply.status(403).send({
        success: false,
        error: 'Only the session owner or an MSP Super Admin may control recording for this session.'
      });
    }

    const body = (request.body || {}) as { action?: 'start' | 'pause' | 'resume' | 'stop' };
    const action = body.action;
    if (action !== 'start' && action !== 'pause' && action !== 'resume' && action !== 'stop') {
      return reply.status(400).send({
        success: false,
        error: "Invalid recording action. Expected 'start', 'pause', 'resume', or 'stop'."
      });
    }

    const settings = (db
      .prepare('SELECT session_recording_enabled, session_recording_stealth_for_techs FROM settings WHERE id = 1')
      .get() || {}) as { session_recording_enabled?: number; session_recording_stealth_for_techs?: number };
    if (
      Boolean(settings.session_recording_enabled) &&
      Boolean(settings.session_recording_stealth_for_techs) &&
      (action === 'pause' || action === 'stop')
    ) {
      return reply.status(403).send({
        success: false,
        error: 'Compliance stealth recording is enforced; technicians cannot pause or stop recording.'
      });
    }

    const hubResult = await mediaHub.controlSessionRecording(sessionId, action, getActorUsername(request));
    if (!hubResult.success) {
      return reply.status(hubResult.error?.includes('Compliance') ? 403 : 400).send(hubResult);
    }

    const actionLabels: Record<'start' | 'pause' | 'resume' | 'stop', string> = {
      start: 'Started',
      pause: 'Paused',
      resume: 'Resumed',
      stop: 'Stopped'
    };
    db.prepare(`
      INSERT INTO audit_logs (id, username, device_id, action, details)
      VALUES (?, ?, ?, ?, ?)
    `).run(
      `aud-rec-${crypto.randomUUID()}`,
      getActorUsername(request),
      sess.deviceId,
      `Remote Session Recording ${actionLabels[action]}`,
      `Ad-hoc recording ${action} on session ${sessionId} (recordingId=${hubResult?.recordingId || sess.recordingId || 'none'})`
    );

    return {
      success: true,
      sessionId,
      action,
      recordingEnabled: hubResult?.recordingEnabled ?? sess.recordingEnabled,
      recordingPaused: hubResult?.recordingPaused ?? Boolean((sess as any).recordingPaused),
      recordingId: hubResult?.recordingId ?? sess.recordingId ?? null,
      saved: Boolean(hubResult?.saved)
    };
  });

  server.post('/api/devices/:id/lock-screen', async (request, reply) => {
    const { id } = request.params as { id: string };
    const user = request.auth?.user;
    if (!isTechnicianOrAbove(user?.role) || !hasUserPermission(user, 'remote:connect')) {
      return reply.status(403).send({ error: 'Technician role and remote:connect permission required to lock screen.' });
    }
    const access = ensureDeviceTenantAccess(request, reply, id);
    if (!access.allowed || !access.device) return reply;

    const actor = getActorUsername(request);
    const lockRes = await deviceExecutor.lockEndpointScreen(id, actor);
    db.prepare(`
      INSERT INTO audit_logs (id, username, device_id, action, details)
      VALUES (?, ?, ?, 'Endpoint Screen Locked', ?)
    `).run(
      `aud-lock-${crypto.randomUUID()}`,
      actor,
      id,
      `Triggered endpoint lock-screen on ${access.device.hostname} (dispatched=${lockRes.dispatched}, live=${lockRes.live})`
    );
    return {
      success: lockRes.dispatched,
      dispatched: lockRes.dispatched,
      live: lockRes.live,
      output: lockRes.output
    };
  });

  server.post('/api/devices/:id/remote-session/consent-bypass', async (request, reply) => {
    const { id } = request.params as { id: string };
    const user = request.auth?.user;
    if (!isSuperAdminRole(user?.role) && !hasUserPermission(user, 'remote:unattended')) {
      return reply.status(403).send({
        error: "Forbidden: missing required permission 'remote:unattended' to bypass remote consent.",
        requiredPermission: 'remote:unattended'
      });
    }
    const access = ensureDeviceTenantAccess(request, reply, id);
    if (!access.allowed || !access.device) return reply;

    const body = (request.body || {}) as { reason?: string; sessionId?: string; requestId?: string };
    const reason = String(body.reason || 'Unattended administrative override').trim().slice(0, 240);
    const actor = getActorUsername(request);

    dismissRemoteConsentPromptOnAgent(id, body.requestId || null, 'bypassed', actor);

    db.prepare(`
      INSERT INTO audit_logs (id, username, device_id, action, details)
      VALUES (?, ?, ?, 'Remote Consent Bypassed', ?)
    `).run(
      `aud-cbyp-${crypto.randomUUID()}`,
      actor,
      id,
      `Operator '${actor}' bypassed interactive consent on ${access.device.hostname}: ${reason}`
    );

    return {
      success: true,
      bypassed: true,
      deviceId: id,
      audited: true,
      reason
    };
  });

  const executeReachabilityChain = async (
    dev: any,
    actorUsername: string,
    bootTarget: 'normal' | 'bios_uefi' = 'normal'
  ) => {
    const subnetPrefix = String(dev.ip_address || '')
      .split('.')
      .slice(0, 3)
      .join('.');
    const siteRow = dev.site_id
      ? (db.prepare('SELECT subnet FROM sites WHERE id = ?').get(dev.site_id) as { subnet?: string } | undefined)
      : undefined;
    const siteSubnet =
      siteRow?.subnet && siteRow.subnet !== '0.0.0.0/0'
        ? siteRow.subnet
        : subnetPrefix
          ? `${subnetPrefix}.0/24`
          : undefined;

    // Discover real online subnet peers strictly within the same client tenant (prevents cross-tenant lateral relay)
    const peerRelay = subnetPrefix
      ? (db
          .prepare(
            "SELECT id, hostname, ip_address, device_role, os_type, companion_installed FROM devices WHERE id != ? AND tenant_id = ? AND status = 'online' AND ip_address LIKE ? ORDER BY CASE WHEN LOWER(device_role) LIKE '%server%' THEN 0 ELSE 1 END LIMIT 1"
          )
          .get(dev.id, dev.tenant_id, `${subnetPrefix}.%`) as any)
      : null;

    const recentNet = db
      .prepare('SELECT ssid, gateway_ip, local_ip, interface_name FROM network_history WHERE device_id = ? ORDER BY connected_at DESC LIMIT 1')
      .get(dev.id) as any;

    let wolBroadcastResult: { sent: boolean; targets: string[]; error?: string } = { sent: false, targets: [] };
    if (dev.mac_address && dev.mac_address !== '00:00:00:00:00:00') {
      try {
        const wolRes = await sendWakeOnLanMagicPacket({
          macAddress: dev.mac_address,
          ipAddress: dev.ip_address || siteSubnet?.split('/')[0] || null,
          tenantId: dev.tenant_id,
          deviceId: dev.id
        });
        wolBroadcastResult = { sent: wolRes.sent, targets: wolRes.broadcastTargets };
      } catch (err: any) {
        wolBroadcastResult = { sent: false, targets: [], error: err?.message };
      }
    }

    if (peerRelay && dev.mac_address && dev.mac_address !== '00:00:00:00:00:00') {
      const cleanHexMac = String(dev.mac_address).replace(/[^0-9A-Fa-f]/g, '');
      if (cleanHexMac.length === 12) {
        const peerWolCmd =
          peerRelay.os_type === 'windows'
            ? `$mac = '${cleanHexMac}'; $pkt = [byte[]](,0xFF * 6) + (($mac -split '(..)' | Where-Object { $_ }) | ForEach-Object { [Convert]::ToByte($_, 16) }) * 16; $u = New-Object System.Net.Sockets.UdpClient; $u.EnableBroadcast = $true; [void]$u.Send($pkt, $pkt.Length, '255.255.255.255', 9); $u.Close()`
            : `python3 -c "import socket; d=bytes.fromhex('ff'*6 + '${cleanHexMac}'*16); s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1); s.sendto(d, ('255.255.255.255', 9)); s.close()"`;
        void deviceExecutor.executeCommandOnNode(peerRelay.id, peerWolCmd, { runAs: 'system' });
      }
    }

    const intelAmtEnabled = isModuleEnabled('intel_amt');
    let amtTierStatus = !intelAmtEnabled
      ? 'module_disabled'
      : dev.amt_provisioned
        ? 'available'
        : dev.amt_supported
          ? 'unprovisioned'
          : 'unsupported';
    let amtTierDetail = !intelAmtEnabled
      ? 'Intel AMT / vPro module is disabled in system settings.'
      : dev.amt_supported
        ? 'Hardware supports Intel vPro, pending CIRA activation.'
        : 'Endpoint chipset does not report Intel vPro hardware support.';
    if (intelAmtEnabled && dev.amt_provisioned) {
      const amtAct = bootTarget === 'bios_uefi' ? 'boot_bios' : 'power_on';
      const amtRes = await dispatchAmtPowerAction(dev.id, amtAct).catch((e: any) => ({
        success: false,
        detail: e?.message || 'Intel vPro power command failed.'
      }));
      amtTierStatus = amtRes.success ? 'dispatched' : 'unavailable';
      amtTierDetail = amtRes.detail || (amtRes.success ? 'Intel vPro power-on command dispatched.' : 'Intel vPro hardware unreachable.');
    }

    const linkedVm = db
      .prepare(
        `SELECT v.host_id, v.vmid, v.name, v.status, h.name as host_name
         FROM virtualization_vms v
         JOIN virtualization_hosts h ON v.host_id = h.id
         WHERE h.tenant_id = ? AND (h.linked_device_id = ? OR LOWER(v.name) = LOWER(?))
         LIMIT 1`
      )
      .get(dev.tenant_id, dev.id, dev.hostname) as
      | { host_id: string; vmid: number | string; name: string; status?: string; host_name?: string }
      | undefined;
    let vmTierStatus =
      String(dev.manufacturer || '').toLowerCase().includes('qemu') ||
      String(dev.manufacturer || '').toLowerCase().includes('vmware') ||
      linkedVm
        ? 'available'
        : 'not_applicable';
    let vmTierDetail = 'No linked hypervisor VM found for this endpoint.';
    if (linkedVm) {
      if (dev.status !== 'online') {
        const vmRes = await dispatchLiveHypervisorVmAction(linkedVm.host_id, linkedVm.vmid, 'start').catch((e: any) => ({
          dispatchedLive: false,
          detail: e?.message || 'Hypervisor start command failed.'
        }));
        vmTierStatus = vmRes.dispatchedLive ? 'dispatched' : 'unavailable';
        vmTierDetail = `${linkedVm.host_name || 'Hypervisor'} VM '${linkedVm.name}': ${vmRes.detail}`;
      } else {
        vmTierStatus = 'reachable';
        vmTierDetail = `Linked VM '${linkedVm.name}' on ${linkedVm.host_name || 'hypervisor'} is online.`;
      }
    }

    const tiers = [
      {
        tier: 1,
        name: 'Primary Agent Connection',
        status: dev.status === 'online' ? 'reachable' : 'offline',
        detail:
          dev.status === 'online'
            ? `Active agent connection (${dev.ip_address})`
            : 'Agent connection is currently offline.'
      },
      {
        tier: 2,
        name: 'Subnet Peer Wake-on-LAN Relay',
        status: peerRelay && dev.wol_supported ? 'dispatched' : peerRelay ? 'wol_disabled_on_target' : 'no_online_peer',
        detail: peerRelay
          ? `Online subnet peer ${peerRelay.hostname} (${peerRelay.ip_address}) relayed wake packet to MAC ${dev.mac_address}.`
          : `No online managed peer found on subnet ${subnetPrefix || 'unknown'}.0/24 to relay wake packet.`
      },
      {
        tier: 3,
        name: 'Local Network Wake-on-LAN Relay',
        status: wolBroadcastResult.sent ? 'dispatched' : recentNet?.gateway_ip ? 'probed' : 'unavailable',
        detail: wolBroadcastResult.sent
          ? `Sent Wake-on-LAN packet to [${wolBroadcastResult.targets.join(', ')}] (Last gateway: ${recentNet?.gateway_ip || 'direct'}).`
          : recentNet?.gateway_ip
            ? `Last recorded gateway ${recentNet.gateway_ip} (Interface: ${recentNet.interface_name || 'eth0'}, IP: ${recentNet.local_ip || dev.ip_address}).`
            : wolBroadcastResult.error || 'No valid MAC or gateway history recorded yet for this endpoint.'
      },
      {
        tier: 4,
        name: 'Intel vPro Out-of-Band Power',
        status: amtTierStatus,
        detail: amtTierDetail
      },
      {
        tier: 5,
        name: 'Hypervisor Power Control Fallback',
        status: vmTierStatus,
        detail: vmTierDetail
      }
    ];

    db.prepare(`
      INSERT INTO audit_logs (id, username, device_id, action, details)
      VALUES (?, ?, ?, 'Wake & Reachability Executed', ?)
    `).run(
      `aud-wol-${crypto.randomUUID()}`,
      actorUsername,
      dev.id,
      `Executed out-of-band reachability & wake chain for ${dev.hostname} (bootTarget=${bootTarget}, broadcast=${wolBroadcastResult.sent}, peer=${peerRelay?.hostname || 'none'})`
    );

    return {
      success: true,
      deviceId: dev.id,
      hostname: dev.hostname,
      targetIp: dev.ip_address || siteSubnet?.split('/')[0] || null,
      macAddress: dev.mac_address,
      bootTarget,
      wolSent: wolBroadcastResult.sent,
      wolTargets: wolBroadcastResult.targets,
      peerRelayHost: peerRelay?.hostname || null,
      tiers
    };
  };

  server.post('/api/devices/:id/wake-on-lan', async (request, reply) => {
    const { id } = request.params as { id: string };
    const access = ensureDeviceTenantAccess(request, reply, id);
    if (!access.allowed || !access.device) return reply;
    const body = (request.body || {}) as { bootTarget?: string };
    const bootTarget = body.bootTarget === 'bios_uefi' ? 'bios_uefi' : 'normal';
    return await executeReachabilityChain(access.device, getActorUsername(request), bootTarget);
  });

  server.post('/api/devices/:id/wol', async (request, reply) => {
    const { id } = request.params as { id: string };
    const access = ensureDeviceTenantAccess(request, reply, id);
    if (!access.allowed || !access.device) return reply;
    const body = (request.body || {}) as { bootTarget?: string };
    const bootTarget = body.bootTarget === 'bios_uefi' ? 'bios_uefi' : 'normal';
    return await executeReachabilityChain(access.device, getActorUsername(request), bootTarget);
  });

  server.post('/api/devices/:id/wake', async (request, reply) => {
    const { id } = request.params as { id: string };
    const access = ensureDeviceTenantAccess(request, reply, id);
    if (!access.allowed || !access.device) return reply;
    const body = (request.body || {}) as { bootTarget?: string };
    const bootTarget = body.bootTarget === 'bios_uefi' ? 'bios_uefi' : 'normal';
    return await executeReachabilityChain(access.device, getActorUsername(request), bootTarget);
  });

  server.post('/api/devices/:id/reachability-chain', async (request, reply) => {
    const { id } = request.params as { id: string };
    const access = ensureDeviceTenantAccess(request, reply, id);
    if (!access.allowed || !access.device) return reply;
    const body = (request.body || {}) as { bootTarget?: string };
    const bootTarget = body.bootTarget === 'bios_uefi' ? 'bios_uefi' : 'normal';
    return await executeReachabilityChain(access.device, getActorUsername(request), bootTarget);
  });

  server.post('/api/devices/:id/enable-wol', async (request, reply) => {
    const { id } = request.params as { id: string };
    if (!isTechnicianOrAbove(request.auth?.user?.role)) {
      return reply.status(403).send({ error: 'Technician role required to enable Wake-on-LAN.' });
    }
    const access = ensureDeviceTenantAccess(request, reply, id);
    if (!access.allowed || !access.device) return reply;
    const dev = access.device;

    const existingActive = db
      .prepare(
        `SELECT id, status, payload_json FROM agent_tasks
         WHERE device_id = ? AND task_type = 'enable_wol' AND status IN ('queued', 'dispatched')
         ORDER BY created_at DESC LIMIT 1`
      )
      .get(id) as { id: string; status: string; payload_json?: string } | undefined;
    if (existingActive) {
      db.prepare("UPDATE devices SET wol_status = 'pending' WHERE id = ? AND LOWER(COALESCE(wol_status, '')) != 'pending'").run(id);
      const dispatchedLive =
        existingActive.status === 'queued'
          ? agentSocketHub.dispatchTaskIfConnected(id, {
              id: existingActive.id,
              task_type: 'enable_wol',
              payload_json: existingActive.payload_json
            })
          : true;
      return {
        success: true,
        queued: true,
        alreadyQueued: true,
        taskId: existingActive.id,
        wol_status: 'pending',
        dispatchedLive
      };
    }

    const cmd =
      dev.os_type === 'windows'
        ? `$adapters = Get-NetAdapter | Where-Object Status -eq 'Up'; if (-not $adapters) { Write-Error 'No active network adapter found'; exit 1 }; $adapters | Enable-NetAdapterPowerManagement -WakeOnMagicPacket -ErrorAction Stop`
        : dev.os_type === 'linux'
          ? `configured=0; for i in $(ls /sys/class/net | grep -v '^lo$'); do if ethtool -s "$i" wol g; then configured=$((configured+1)); fi; done; [ "$configured" -gt 0 ] || { echo "No NIC accepted Wake-on-LAN configuration" >&2; exit 1; }`
          : `pmset -a womp 1`;

    const actor = getActorUsername(request);
    const taskId = `task-wol-${crypto.randomUUID().slice(0, 10)}`;
    const payloadJson = JSON.stringify({
      action: 'enable_wol',
      command: cmd,
      code: cmd,
      shell: dev.os_type === 'windows' ? 'powershell' : 'bash',
      runAs: 'system'
    });

    db.prepare(`
      INSERT INTO agent_tasks (id, device_id, tenant_id, task_type, payload_json, status, created_by)
      VALUES (?, ?, ?, 'enable_wol', ?, 'queued', ?)
    `).run(taskId, id, dev.tenant_id || null, payloadJson, actor);

    db.prepare("UPDATE devices SET wol_status = 'pending' WHERE id = ?").run(id);

    const dispatchedLive = agentSocketHub.dispatchTaskIfConnected(id, {
      id: taskId,
      task_type: 'enable_wol',
      payload_json: payloadJson
    });

    db.prepare(`
      INSERT INTO audit_logs (id, username, device_id, action, details)
      VALUES (?, ?, ?, 'Wake-on-LAN Enablement Queued', ?)
    `).run(
      `aud-wolq-${crypto.randomUUID().slice(0, 8)}`,
      actor,
      id,
      `Queued persistent Wake-on-LAN enablement task ${taskId} on ${dev.hostname} (dispatchedLive=${dispatchedLive}).`
    );

    return {
      success: true,
      queued: true,
      taskId,
      wol_status: 'pending',
      dispatchedLive
    };
  });

  server.delete('/api/devices/:id/enable-wol/:taskId', async (request, reply) => {
    const { id, taskId } = request.params as { id: string; taskId: string };
    if (!isTechnicianOrAbove(request.auth?.user?.role)) {
      return reply.status(403).send({ error: 'Technician role required to cancel Wake-on-LAN task.' });
    }
    const access = ensureDeviceTenantAccess(request, reply, id);
    if (!access.allowed || !access.device) return reply;

    const task = db
      .prepare("SELECT * FROM agent_tasks WHERE id = ? AND device_id = ? AND task_type = 'enable_wol'")
      .get(taskId, id) as any;
    if (!task) {
      return reply.status(404).send({ success: false, error: 'Wake-on-LAN enablement task not found.' });
    }
    if (task.status !== 'queued' && task.status !== 'dispatched' && task.status !== 'cancelled') {
      return reply.status(409).send({
        success: false,
        error: `Cannot cancel Wake-on-LAN task in status '${task.status}'.`
      });
    }

    const actor = getActorUsername(request);
    db.transaction(() => {
      db.prepare(`
        UPDATE agent_tasks
        SET status = 'cancelled',
            stderr = COALESCE(NULLIF(stderr, ''), 'Cancelled by technician'),
            completed_at = COALESCE(completed_at, CURRENT_TIMESTAMP)
        WHERE id = ? AND device_id = ?
      `).run(taskId, id);

      db.prepare(`
        UPDATE devices
        SET wol_status = CASE
          WHEN LOWER(COALESCE(wol_status, '')) IN ('configured', 'enabled') AND wol_configured_at IS NOT NULL
            THEN wol_status
          ELSE 'Not Configured'
        END
        WHERE id = ?
      `).run(id);

      db.prepare(`
        INSERT INTO audit_logs (id, username, device_id, action, details)
        VALUES (?, ?, ?, 'Wake-on-LAN Enablement Cancelled', ?)
      `).run(
        `aud-wolc-${crypto.randomUUID().slice(0, 8)}`,
        actor,
        id,
        `Cancelled Wake-on-LAN enablement task ${taskId} on ${access.device.hostname}.`
      );
    })();

    const updated = db.prepare('SELECT wol_status FROM devices WHERE id = ?').get(id) as
      | { wol_status?: string }
      | undefined;

    return {
      success: true,
      taskId,
      wol_status: updated?.wol_status || 'Not Configured'
    };
  });

  server.delete('/api/devices/:id/agent-tasks/:taskId', async (request, reply) => {
    const { id, taskId } = request.params as { id: string; taskId: string };
    if (!isTechnicianOrAbove(request.auth?.user?.role)) {
      return reply.status(403).send({ error: 'Technician role required to cancel device tasks.' });
    }
    const access = ensureDeviceTenantAccess(request, reply, id);
    if (!access.allowed || !access.device) return reply;

    const cleanId = taskId.startsWith('at-') ? taskId.slice(3) : taskId;
    const task = db
      .prepare('SELECT * FROM agent_tasks WHERE id = ? AND device_id = ?')
      .get(cleanId, id) as any;
    if (!task) {
      return reply.status(404).send({ success: false, error: 'Task not found.' });
    }
    if (task.status !== 'queued' && task.status !== 'dispatched' && task.status !== 'cancelled') {
      return reply.status(409).send({
        success: false,
        error: `Cannot cancel task in status '${task.status}'.`
      });
    }

    const actor = getActorUsername(request);
    db.transaction(() => {
      db.prepare(`
        UPDATE agent_tasks
        SET status = 'cancelled',
            stderr = COALESCE(NULLIF(stderr, ''), ?),
            completed_at = COALESCE(completed_at, CURRENT_TIMESTAMP)
        WHERE id = ? AND device_id = ?
      `).run(`Cancelled by ${actor}`, cleanId, id);

      if (task.task_type === 'enable_wol') {
        db.prepare(`
          UPDATE devices
          SET wol_status = CASE
            WHEN LOWER(COALESCE(wol_status, '')) IN ('configured', 'enabled') AND wol_configured_at IS NOT NULL
              THEN wol_status
            ELSE 'Not Configured'
          END
          WHERE id = ?
        `).run(id);
      }

      db.prepare(`
        INSERT INTO audit_logs (id, username, device_id, action, details)
        VALUES (?, ?, ?, 'Agent Task Cancelled', ?)
      `).run(
        `aud-taskc-${crypto.randomUUID().slice(0, 8)}`,
        actor,
        id,
        `Cancelled queued task ${cleanId} (${task.task_type}) on ${access.device.hostname}.`
      );
    })();
    return { success: true, taskId: cleanId, status: 'cancelled' };
  });

  const handleProvisionAmt = async (request: any, reply: any) => {
    const { id } = request.params as { id: string };
    const access = ensureDeviceTenantAccess(request, reply, id);
    if (!access.allowed || !access.device) return reply;
    if (!requireModuleEnabled('intel_amt', request, reply)) return reply;
    const dev = access.device;

    if (dev.os_type === 'macos') {
      return reply.status(400).send({
        success: false,
        amt_supported: false,
        amt_provisioned: false,
        amt_version: '',
        probeOnly: true,
        message: 'macOS endpoints do not support Intel vPro / AMT hardware management.',
        error: 'macOS endpoints do not support Intel vPro / AMT hardware management.'
      });
    }

    const cpuStr = String(dev.cpu_model || '');
    if (/\b(amd|ryzen|epyc|threadripper|athlon|apple|arm|aarch64|qualcomm|snapdragon)\b/i.test(cpuStr)) {
      return reply.status(400).send({
        success: false,
        amt_supported: false,
        amt_provisioned: false,
        amt_version: '',
        probeOnly: true,
        message: `Endpoint CPU (${cpuStr}) is not an Intel vPro / AMT platform.`,
        error: `Endpoint CPU (${cpuStr}) is not an Intel vPro / AMT platform.`
      });
    }

    const probeCmd =
      dev.os_type === 'windows'
        ? `$mei = Get-PnpDevice -FriendlyName '*Management Engine*' -ErrorAction SilentlyContinue | Select-Object -First 1; if (-not $mei) { exit 2 }; Write-Output "AMT_PRESENT|$($mei.Status)"; $mc = "$env:ProgramFiles\\Mesh Agent\\meshcmd.exe"; if (Test-Path $mc) { & $mc amtinfo }`
        : `if [ -e /dev/mei0 ] || lspci 2>/dev/null | grep -qi 'Management Engine'; then echo 'AMT_PRESENT|Active'; if command -v meshcmd >/dev/null 2>&1; then meshcmd amtinfo || true; fi; else exit 2; fi`;

    const probeRes = await deviceExecutor.executeCommandOnNode(id, probeCmd, {
      runAs: 'system',
      shell: dev.os_type === 'windows' ? 'powershell' : 'bash',
      timeoutMs: 10_000
    });

    if (probeRes.live && probeRes.exitCode !== 0 && !dev.amt_supported) {
      return reply.status(400).send({
        success: false,
        amt_supported: false,
        amt_provisioned: false,
        amt_version: '',
        probeOnly: true,
        message: 'No Intel Management Engine (MEI / vPro) hardware interface detected on this endpoint.',
        error: 'No Intel Management Engine (MEI / vPro) hardware interface detected on this endpoint.'
      });
    }

    const verifiedHardware = Boolean(probeRes.live && probeRes.exitCode === 0 && probeRes.output.includes('AMT_PRESENT'));
    if (!verifiedHardware && !dev.amt_supported) {
      return reply.status(409).send({
        success: false,
        amt_supported: false,
        amt_provisioned: false,
        amt_version: '',
        probeOnly: true,
        queued: probeRes.output.startsWith('[Vitrine Companion Queue]'),
        message: 'Endpoint must be online with verified Intel vPro/MEI hardware before AMT probe or provisioning can run.',
        error: 'Endpoint must be online with verified Intel vPro/MEI hardware before AMT probe or provisioning can run.'
      });
    }

    const amtProvisioningConfirmed = Boolean(
      probeRes.live &&
        /(control\s*mode\s*:\s*(client|admin)|provisioning\s*state\s*:\s*post|cira\s*connected)/i.test(
          probeRes.output || ''
        )
    );
    const finalProvisioned = amtProvisioningConfirmed || Boolean(dev.amt_provisioned);
    const verMatch = String(probeRes.output || '').match(/(?:AMT\s*)?Version\s*[:=]\s*([0-9]+(?:\.[0-9]+)+)/i);
    const resolvedVersion = (verMatch && verMatch[1]) || dev.amt_version || '';

    db.prepare(`
      UPDATE devices
      SET amt_supported = 1,
          amt_provisioned = ?,
          amt_version = ?
      WHERE id = ?
    `).run(finalProvisioned ? 1 : 0, resolvedVersion, id);

    db.prepare(`
      INSERT INTO audit_logs (id, username, device_id, action, details)
      VALUES (?, ?, ?, ?, ?)
    `).run(
      `aud-amt-${crypto.randomUUID()}`,
      getActorUsername(request),
      id,
      finalProvisioned ? 'Intel vPro / AMT Verified' : 'Intel vPro / AMT Hardware Probe Completed',
      finalProvisioned
        ? `Confirmed AMT provisioning (${resolvedVersion || 'unknown'}) on ${dev.hostname}`
        : `Detected Intel MEI hardware capability on ${dev.hostname}; AMT CCM/CIRA provisioning not yet active`
    );

    const statusMessage = !probeRes.live
      ? finalProvisioned
        ? 'Endpoint is offline; returning last verified Intel vPro / AMT provisioning status.'
        : 'Endpoint is offline; Intel MEI capability previously detected, awaiting live AMT provisioning.'
      : finalProvisioned
        ? 'Intel vPro / AMT provisioning verified on endpoint.'
        : 'Intel MEI hardware capability detected, but AMT CIRA/CCM provisioning has not been activated yet.';

    return {
      success: true,
      amt_supported: true,
      amt_provisioned: finalProvisioned,
      amt_version: resolvedVersion,
      probeOnly: !finalProvisioned,
      message: statusMessage
    };
  };
  server.post('/api/devices/:id/provision-amt', handleProvisionAmt);
  server.post('/api/devices/:id/configure-amt', handleProvisionAmt);

  // ============================================================================
  // Server Hardware Acceleration Probe & Optional Endpoint Codec Packs
  // ============================================================================
  server.get('/api/media/hw-accel/status', async () => {
    const cached = getCachedServerHwAccelReport();
    const mediaSettings = getMediaHwSettings();
    return {
      success: true,
      report: cached,
      media_hw_accel_mode: mediaSettings.hwAccelMode,
      media_preferred_codec: mediaSettings.preferredCodec,
      codecPacks: getCodecPackStatus()
    };
  });

  server.post('/api/media/hw-accel/test', async (request, reply) => {
    const settingsRow = (db.prepare('SELECT is_onboarded, oobe_completed FROM settings WHERE id = 1').get() || {}) as any;
    const isOnboarded = Boolean(settingsRow.is_onboarded || settingsRow.oobe_completed);
    if (isOnboarded && !isSuperAdminRole(request.auth?.user?.role)) {
      return reply.status(403).send({ error: 'Super Admin privileges required to run hardware acceleration probes.' });
    }
    const rate = checkRateLimit(`hw-accel-probe:${request.auth?.user?.id || request.ip}`, 10, 5 * 60_000);
    if (!rate.allowed) {
      return reply.status(429).send({ error: 'Too many hardware probe attempts. Please wait a moment.' });
    }
    const report = await probeServerHardwareAcceleration({ forceRefresh: true });
    return { success: true, report };
  });

  server.get('/api/agent/codec-pack', async (request, reply) => {
    const agentAuth = authenticateAgentRequest(request, { allowTombstone: false });
    if (!agentAuth.valid || !agentAuth.device) {
      return reply.status(401).send({ error: 'Unauthorized agent token' });
    }
    const q = (request.query || {}) as { os?: string; arch?: string };
    const osName = String(q.os || agentAuth.device.os_type || '').trim();
    const archName = String(q.arch || 'x64').trim();
    const packPath = resolveCodecPackFilePath(osName, archName);
    if (!packPath) {
      return reply.status(404).send({
        error: 'No optional codec pack is installed on this server for the requested platform.'
      });
    }
    const buf = await fs.promises.readFile(packPath);
    const sha256 = crypto.createHash('sha256').update(buf).digest('hex');
    reply.header('Content-Type', 'application/octet-stream');
    reply.header('X-Vitrine-Codec-Sha256', sha256);
    reply.header('Content-Disposition', buildSafeContentDisposition(path.basename(packPath)));
    return reply.send(buf);
  });
}
