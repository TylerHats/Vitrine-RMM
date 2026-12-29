import nodemailer from 'nodemailer';
import net from 'net';
import { db, APP_VERSION } from '../../db/index.js';
import { decryptVaultSecret, validateOutboundHostSafety } from '../vault/index.js';
import { parseUtcSqlTimestampMs } from '../../utils/time.js';
import { trimChars } from '../../utils/safeTrim.js';

export interface SmtpConfig {
  host: string;
  port: number;
  user?: string;
  pass?: string;
  from: string;
  secure?: boolean;
  tls?: boolean;
  allowSelfSignedTls?: boolean;
}

export interface EmailPayload {
  to: string;
  subject: string;
  headline?: string;
  bodyContent: string;
  severity?: 'Info' | 'Warning' | 'Critical';
  targetDevice?: string;
  attachments?: Array<{ filename: string; content: Buffer; contentType?: string }>;
  /** Small label in the header (defaults to the severity). */
  badge?: string;
  /** Replaces the second footer line (account emails explain why the person got the email). */
  footerNote?: string;
  /** Optional button, e.g. "Set your password". Only http(s) links are rendered. */
  action?: { label: string; url: string };
}

export function escapeHtml(input?: string | null): string {
  if (!input) return '';
  return String(input)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function sanitizeHeaderValue(input?: string | null): string {
  if (!input) return '';
  return String(input).replace(/[\r\n]+/g, ' ').trim();
}

export function validateSmtpTargetHost(host: string): { valid: boolean; reason?: string } {
  const trimmed = (host || '').trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (!trimmed) return { valid: false, reason: 'SMTP host is empty.' };
  const strippedZone = trimmed.split('%', 1)[0];
  let checkTarget = strippedZone;
  const mappedDotted = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i.exec(strippedZone);
  if (mappedDotted) {
    checkTarget = mappedDotted[1];
  } else {
    const mappedHex = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i.exec(strippedZone);
    if (mappedHex) {
      const hi = parseInt(mappedHex[1], 16);
      const lo = parseInt(mappedHex[2], 16);
      checkTarget = `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
    }
  }
  // Block cloud metadata and link-local SSRF targets (including IPv4-mapped IPv6 forms)
  if (
    checkTarget === '169.254.169.254' ||
    checkTarget.startsWith('169.254.') ||
    checkTarget === 'metadata.google.internal' ||
    checkTarget === '100.100.100.200' ||
    checkTarget.startsWith('fe80:')
  ) {
    return { valid: false, reason: 'Link-local / cloud metadata addresses are not permitted for SMTP.' };
  }
  // Support public FQDNs, IPv4/IPv6 literals, localhost, AND single-label Docker service hostnames (e.g. mailpit, postfix)
  if (net.isIP(trimmed) === 0 && !/^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$/i.test(trimmed)) {
    return { valid: false, reason: 'Invalid SMTP hostname format.' };
  }
  return { valid: true };
}

export function createGlassmorphicEmailHtml(brandName: string, payload: EmailPayload): string {
  const accentColor =
    payload.severity === 'Critical' ? '#ef4444' : payload.severity === 'Warning' ? '#f59e0b' : '#00f2fe';
  const safeBrand = escapeHtml(brandName || 'Vitrine RMM');
  const safeSubject = escapeHtml(payload.subject);
  const safeHeadline = escapeHtml(payload.headline || payload.subject);
  const safeBody = escapeHtml(payload.bodyContent).replace(/\n/g, '<br/>');
  const safeSeverity = escapeHtml(payload.badge || payload.severity || 'System Alert');
  const actionUrl = payload.action && /^https?:\/\//i.test(payload.action.url) ? payload.action.url : '';
  const safeAction = actionUrl
    ? `<p style="margin: 24px 0;"><a href="${escapeHtml(actionUrl)}" style="display: inline-block; padding: 12px 22px; border-radius: 8px; background: ${accentColor}; color: #0b1120; font-weight: 700; text-decoration: none;">${escapeHtml(payload.action!.label)}</a></p><p style="font-size: 12px; color: #94a3b8;">If the button does not work, copy this link into your browser:<br/>${escapeHtml(actionUrl)}</p>`
    : '';
  const safeFooterNote = escapeHtml(
    payload.footerNote ?? `To change who receives these emails, update the notification settings in ${brandName || 'Vitrine RMM'}.`
  );
  const safeDevice = payload.targetDevice ? escapeHtml(payload.targetDevice) : '';

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>${safeSubject}</title>
  <style>
    body { margin: 0; padding: 0; background-color: #0b1120; font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; color: #f8fafc; }
    .email-container { max-width: 600px; margin: 30px auto; background: #0f172a; border: 1px solid rgba(255, 255, 255, 0.12); border-radius: 16px; overflow: hidden; box-shadow: 0 10px 30px rgba(0,0,0,0.5); }
    .header { padding: 25px 30px; background: linear-gradient(135deg, rgba(0, 242, 254, 0.15) 0%, rgba(127, 0, 255, 0.15) 100%); border-bottom: 1px solid rgba(255, 255, 255, 0.08); display: flex; align-items: center; justify-content: space-between; }
    .brand-title { font-size: 20px; font-weight: 700; color: #ffffff; letter-spacing: -0.02em; }
    .severity-badge { display: inline-block; padding: 4px 10px; border-radius: 9999px; font-size: 11px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.05em; background: ${accentColor}22; color: ${accentColor}; border: 1px solid ${accentColor}55; }
    .content { padding: 30px; line-height: 1.6; font-size: 15px; color: #cbd5e1; }
    .headline { font-size: 18px; font-weight: 600; color: #ffffff; margin-bottom: 15px; }
    .meta-box { background: rgba(0, 0, 0, 0.3); border-radius: 8px; border: 1px solid rgba(255, 255, 255, 0.06); padding: 15px; margin: 20px 0; font-family: 'JetBrains Mono', Courier, monospace; font-size: 13px; color: #38bdf8; }
    .footer { padding: 20px 30px; background: rgba(0, 0, 0, 0.2); border-top: 1px solid rgba(255, 255, 255, 0.06); font-size: 12px; color: #64748b; text-align: center; }
  </style>
</head>
<body>
  <div class="email-container">
    <div class="header">
      <div class="brand-title">${safeBrand}</div>
      <div class="severity-badge">${safeSeverity}</div>
    </div>
    <div class="content">
      <div class="headline">${safeHeadline}</div>
      <p>${safeBody}</p>
      ${safeAction}
      ${safeDevice ? `<div class="meta-box">Device: ${safeDevice}</div>` : ''}
    </div>
    <div class="footer">
      This message was sent automatically by ${safeBrand}.<br/>
      ${safeFooterNote}
    </div>
  </div>
</body>
</html>`;
}

const SMTP_EMAIL_REGEX =
  /^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$/;

function validateRecipientEmail(rawTo?: string | null): { valid: boolean; cleaned?: string; error?: string } {
  const rawStr = String(rawTo ?? '');
  if (!rawStr.trim() || /[\r\n\0]/.test(rawStr)) {
    return { valid: false, error: 'Recipient email address is invalid or contains control characters.' };
  }
  const trimmed = rawStr.trim();
  if (/[,;]/.test(trimmed)) {
    return { valid: false, error: 'Multiple recipient addresses or delimiters are not permitted.' };
  }
  const ltCount = (trimmed.match(/</g) || []).length;
  const gtCount = (trimmed.match(/>/g) || []).length;
  if (ltCount !== gtCount || ltCount > 1) {
    return { valid: false, error: 'Invalid recipient email bracket syntax.' };
  }

  if (ltCount === 1) {
    const angleMatch = trimmed.match(/^([^<>"]*?)<\s*([^<>\s"]+)\s*>$/);
    if (!angleMatch) {
      return { valid: false, error: 'Invalid recipient email address format.' };
    }
    const rawDisplay = angleMatch[1].trim();
    const addr = angleMatch[2].trim();
    if (/[@,;\\<>"]/.test(rawDisplay) || !SMTP_EMAIL_REGEX.test(addr)) {
      return { valid: false, error: 'Invalid recipient email address format.' };
    }
    return { valid: true, cleaned: rawDisplay ? `"${rawDisplay}" <${addr}>` : addr };
  }

  if (!SMTP_EMAIL_REGEX.test(trimmed)) {
    return { valid: false, error: 'Invalid recipient email address format.' };
  }
  return { valid: true, cleaned: trimmed };
}

function formatSafeSenderHeader(rawFrom: string | undefined, fallbackBrand: string): { valid: boolean; formatted?: string; error?: string } {
  const sanitized = sanitizeHeaderValue(rawFrom || 'alerts@vitrine.local');
  const sanitizeDisplay = (raw: string) => raw.replace(/[\r\n\0<>"]/g, '').replace(/\\/g, '').trim();

  // "Display <addr>": split on the last '<' (linear, no backtracking regex).
  const ltIdx = sanitized.endsWith('>') ? sanitized.lastIndexOf('<') : -1;
  const angleInner = ltIdx >= 0 ? sanitized.slice(ltIdx + 1, -1).trim() : '';
  if (angleInner && !/[<>"]/.test(angleInner)) {
    const rawDisplay = sanitizeDisplay(trimChars(sanitized.slice(0, ltIdx).trim(), '"'));
    const addr = angleInner;
    if (!SMTP_EMAIL_REGEX.test(addr)) {
      return { valid: false, error: 'Invalid sender email address in From header.' };
    }
    const display = rawDisplay || sanitizeDisplay(`${fallbackBrand} Alerts`) || 'Vitrine Alerts';
    return { valid: true, formatted: `"${display}" <${addr}>` };
  }

  const bareAddr = trimChars(sanitized, '"').trim();
  if (!SMTP_EMAIL_REGEX.test(bareAddr)) {
    return { valid: false, error: 'Invalid sender email address format.' };
  }
  const safeFallbackDisplay = sanitizeDisplay(`${fallbackBrand} Alerts`) || 'Vitrine Alerts';
  return { valid: true, formatted: `"${safeFallbackDisplay}" <${bareAddr}>` };
}

type SmtpTransporter = ReturnType<typeof nodemailer.createTransport>;

async function createValidatedSmtpTransport(
  config: SmtpConfig,
  options?: { pool?: boolean }
): Promise<{ ok: true; transporter: SmtpTransporter } | { ok: false; error: string }> {
  const hostCheck = validateSmtpTargetHost(config.host);
  if (!hostCheck.valid) {
    return { ok: false, error: hostCheck.reason || 'Invalid SMTP host.' };
  }
  const port = Number(config.port || 587);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    return { ok: false, error: 'Invalid SMTP port.' };
  }

  const cleanHost = config.host.trim().replace(/^\[|\]$/g, '');
  const urlHost = net.isIPv6(cleanHost) ? `[${cleanHost}]` : cleanHost;
  const dnsSafety = await validateOutboundHostSafety(`http://${urlHost}:${port}`, {
    allowLoopback: process.env.VITRINE_ALLOW_LOOPBACK_INTEGRATIONS === 'true',
    allowPrivateLan: true
  });
  if (!dnsSafety.safe) {
    return { ok: false, error: dnsSafety.reason || 'SMTP host blocked by outbound safety policy.' };
  }

  const pinnedIp = dnsSafety.resolvedAddresses?.[0];
  const pinnedFamily: 4 | 6 = pinnedIp && net.isIP(pinnedIp) === 6 ? 6 : 4;
  const pinnedLookup: net.LookupFunction | undefined = pinnedIp
    ? (_hostname, opts: any, cb: any) => {
        const callback = typeof opts === 'function' ? opts : cb;
        if (opts && typeof opts === 'object' && opts.all) {
          callback(null, [{ address: pinnedIp, family: pinnedFamily }]);
        } else {
          callback(null, pinnedIp, pinnedFamily);
        }
      }
    : undefined;

  const isImplicitTls = config.secure ?? port === 465;
  const requireStartTls = Boolean(config.tls && port !== 465);
  const trimmedUser = (config.user || '').trim();

  const transportOpts: any = {
    pool: Boolean(options?.pool),
    host: pinnedIp || cleanHost,
    port,
    secure: isImplicitTls,
    requireTLS: requireStartTls,
    lookup: pinnedLookup,
    connectionTimeout: 7000,
    greetingTimeout: 7000,
    socketTimeout: 10000,
    auth: trimmedUser ? { user: trimmedUser, pass: config.pass || '' } : undefined,
    tls: {
      servername: net.isIP(cleanHost) === 0 ? cleanHost : undefined,
      lookup: pinnedLookup,
      rejectUnauthorized: config.allowSelfSignedTls
        ? false
        : process.env.SMTP_ALLOW_SELF_SIGNED === 'true'
        ? false
        : true
    }
  };

  return { ok: true, transporter: nodemailer.createTransport(transportOpts) };
}

export async function verifySmtpConnection(
  config: SmtpConfig
): Promise<{ success: boolean; latencyMs?: number; error?: string }> {
  const startedAt = Date.now();
  let transporter: SmtpTransporter | null = null;
  try {
    const built = await createValidatedSmtpTransport(config);
    if (!built.ok) {
      return { success: false, error: built.error };
    }
    transporter = built.transporter;
    await transporter.verify();
    return { success: true, latencyMs: Math.max(1, Date.now() - startedAt) };
  } catch (err: any) {
    return { success: false, error: err?.message || 'SMTP connection or authentication failed' };
  } finally {
    try {
      transporter?.close();
    } catch {
      // Ignore cleanup errors
    }
  }
}

async function dispatchMailOverTransport(
  transporter: SmtpTransporter,
  fromFormatted: string,
  brandName: string,
  payload: EmailPayload
): Promise<{ success: boolean; messageId?: string; error?: string }> {
  try {
    const recipientCheck = validateRecipientEmail(payload.to);
    if (!recipientCheck.valid || !recipientCheck.cleaned) {
      return { success: false, error: recipientCheck.error || 'Invalid recipient email address format.' };
    }

    const cleanTo = recipientCheck.cleaned;
    const cleanSubject = sanitizeHeaderValue(payload.subject);
    const html = createGlassmorphicEmailHtml(brandName, payload);
    const actionText =
      payload.action && /^https?:\/\//i.test(payload.action.url) ? `${payload.action.label}: ${payload.action.url}\n\n` : '';
    const plainText = `${cleanSubject}\n\n${payload.bodyContent}\n\n${actionText}${
      payload.targetDevice ? `Device: ${payload.targetDevice}\n` : ''
    }-- Sent by ${brandName}${payload.footerNote ? `\n${payload.footerNote}` : ''}`;

    const info = await transporter.sendMail({
      from: fromFormatted,
      to: cleanTo,
      subject: cleanSubject,
      text: plainText,
      html,
      attachments: payload.attachments,
      headers: {
        'X-Mailer': `Vitrine-RMM-Engine/${APP_VERSION}`,
        'X-Auto-Response-Suppress': 'OOF, AutoReply',
        'Auto-Submitted': 'auto-generated'
      }
    });

    return { success: true, messageId: info.messageId };
  } catch (err: any) {
    return { success: false, error: err?.message || 'SMTP dispatch failed' };
  }
}

export async function sendAlertEmail(
  config: SmtpConfig,
  payload: EmailPayload
): Promise<{ success: boolean; messageId?: string; error?: string }> {
  let transporter: SmtpTransporter | null = null;
  try {
    const recipientCheck = validateRecipientEmail(payload.to);
    if (!recipientCheck.valid || !recipientCheck.cleaned) {
      return { success: false, error: recipientCheck.error || 'Invalid recipient email address format.' };
    }

    const settings = db.prepare('SELECT brand_name FROM settings WHERE id = 1').get() as any;
    const brandName = sanitizeHeaderValue(settings?.brand_name || 'Vitrine RMM').replace(/[\\"]/g, '');
    const fromParsed = formatSafeSenderHeader(config.from, brandName);
    if (!fromParsed.valid || !fromParsed.formatted) {
      return { success: false, error: fromParsed.error || 'Invalid SMTP From address.' };
    }

    const built = await createValidatedSmtpTransport(config);
    if (!built.ok) {
      return { success: false, error: built.error };
    }
    transporter = built.transporter;

    return await dispatchMailOverTransport(transporter, fromParsed.formatted, brandName, {
      ...payload,
      to: recipientCheck.cleaned
    });
  } catch (err: any) {
    return { success: false, error: err?.message || 'SMTP dispatch failed' };
  } finally {
    try {
      transporter?.close();
    } catch {
      // Ignore cleanup errors
    }
  }
}

export function parseRecipientList(raw?: string | string[] | null): string[] {
  const parts = Array.isArray(raw) ? raw : String(raw || '').split(/[,;\n]+/);
  const unique = new Set<string>();
  for (const part of parts) {
    const check = validateRecipientEmail(String(part || '').trim());
    if (check.valid && check.cleaned) {
      unique.add(check.cleaned);
    }
  }
  return Array.from(unique);
}

export async function sendAlertEmailUsingStoredSettings(payload: {
  subject: string;
  headline?: string;
  bodyContent: string;
  severity?: 'Info' | 'Warning' | 'Critical';
  targetDevice?: string;
  toOverride?: string;
  explicitRecipients?: string[];
  attachments?: Array<{ filename: string; content: Buffer; contentType?: string }>;
  badge?: string;
  footerNote?: string;
  action?: { label: string; url: string };
}): Promise<{ dispatched: boolean; sentCount?: number; error?: string }> {
  try {
    const settings = db.prepare('SELECT * FROM settings WHERE id = 1').get() as any;
    const decryptedPass = decryptVaultSecret(settings?.smtp_pass);
    const isUnconfiguredSeed =
      settings?.smtp_host === 'smtp.mailgun.org' && !settings?.smtp_user && !decryptedPass;
    if (!settings || !settings.smtp_host || isUnconfiguredSeed) {
      return { dispatched: false, error: 'SMTP server not configured' };
    }

    const explicitList = parseRecipientList(payload.explicitRecipients || []);
    let targets: string[] = [];
    if (payload.toOverride) {
      targets = parseRecipientList(payload.toOverride);
    } else if (explicitList.length > 0) {
      targets = explicitList;
    } else {
      const adminRow = db
        .prepare("SELECT email FROM users WHERE role IN ('msp_super_admin', 'super_admin', 'admin') ORDER BY created_at ASC LIMIT 1")
        .get() as { email?: string } | undefined;
      const fallback = adminRow?.email || settings.letsencrypt_email || settings.smtp_user;
      targets = parseRecipientList(fallback);
    }

    if (targets.length === 0) {
      return { dispatched: false, error: 'No valid recipient email configured' };
    }

    const smtpPort = Number(settings.smtp_port || 587);
    const smtpConfig: SmtpConfig = {
      host: settings.smtp_host,
      port: smtpPort,
      user: settings.smtp_user || undefined,
      pass: decryptedPass || undefined,
      from: settings.smtp_from || 'alerts@vitrine.local',
      secure: smtpPort === 465,
      tls: Boolean(settings.smtp_tls ?? 1)
    };

    const brandName = sanitizeHeaderValue(settings?.brand_name || 'Vitrine RMM').replace(/[\\"]/g, '');
    const fromParsed = formatSafeSenderHeader(smtpConfig.from, brandName);
    if (!fromParsed.valid || !fromParsed.formatted) {
      return { dispatched: false, error: fromParsed.error || 'Invalid SMTP From address.' };
    }

    const built = await createValidatedSmtpTransport(smtpConfig, { pool: targets.length > 1 });
    if (!built.ok) {
      return { dispatched: false, error: built.error };
    }
    const transporter = built.transporter;

    let sentCount = 0;
    let lastError: string | undefined;
    try {
      for (const toAddr of targets) {
        const res = await dispatchMailOverTransport(transporter, fromParsed.formatted, brandName, {
          to: toAddr,
          subject: payload.subject,
          headline: payload.headline,
          bodyContent: payload.bodyContent,
          severity: payload.severity,
          targetDevice: payload.targetDevice,
          attachments: payload.attachments,
          badge: payload.badge,
          footerNote: payload.footerNote,
          action: payload.action
        });
        if (res.success) sentCount++;
        else lastError = res.error;
      }
    } finally {
      try {
        transporter.close();
      } catch {
        // Ignore cleanup errors
      }
    }
    return { dispatched: sentCount > 0, sentCount, error: sentCount > 0 ? undefined : lastError };
  } catch (e: any) {
    return { dispatched: false, error: e?.message };
  }
}

export async function sendHealthDigestSummaryIfDue(force = false): Promise<{
  sent: boolean;
  recipients?: number;
  reason?: string;
}> {
  try {
    const settings = (db.prepare('SELECT * FROM settings WHERE id = 1').get() || {}) as any;
    if (!force && !settings.digest_enabled) {
      return { sent: false, reason: 'Scheduled digest disabled' };
    }

    const schedule = String(settings.digest_schedule || 'daily').toLowerCase();
    const minGapHours = schedule === 'weekly' ? 166 : 23;
    if (!force && settings.digest_last_sent_at) {
      const lastMs = parseUtcSqlTimestampMs(settings.digest_last_sent_at);
      if (!Number.isNaN(lastMs) && Date.now() - lastMs < minGapHours * 3600_000) {
        return { sent: false, reason: 'Digest interval not elapsed yet' };
      }
    }

    const recipients = parseRecipientList(settings.digest_recipients || settings.high_priority_email_recipients);
    const fallbackAdmin = db
      .prepare("SELECT email FROM users WHERE role IN ('msp_super_admin', 'super_admin', 'admin') ORDER BY created_at ASC LIMIT 1")
      .get() as { email?: string } | undefined;
    const targets = recipients.length > 0 ? recipients : parseRecipientList(fallbackAdmin?.email);
    if (targets.length === 0) {
      return { sent: false, reason: 'No digest recipients configured' };
    }

    const totalDevices = (db.prepare("SELECT COUNT(*) as c FROM devices WHERE COALESCE(lifecycle_state, 'active') = 'active'").get() as any)?.c || 0;
    const offlineServers = db
      .prepare("SELECT hostname FROM devices WHERE COALESCE(lifecycle_state, 'active') = 'active' AND status != 'online' AND LOWER(device_role) LIKE '%server%'")
      .all() as Array<{ hostname: string }>;
    const pendingReboots = (db.prepare("SELECT COUNT(*) as c FROM devices WHERE COALESCE(lifecycle_state, 'active') = 'active' AND pending_reboot = 1").get() as any)?.c || 0;
    const openCritical = (db.prepare("SELECT COUNT(*) as c FROM alert_incidents WHERE status != 'resolved' AND LOWER(severity) = 'critical'").get() as any)?.c || 0;
    const openAlerts = (db.prepare("SELECT COUNT(*) as c FROM alert_incidents WHERE status != 'resolved'").get() as any)?.c || 0;
    const failedBackups = (db.prepare("SELECT COUNT(*) as c FROM device_backup_jobs WHERE LOWER(status) LIKE '%fail%' AND datetime(COALESCE(NULLIF(NULLIF(started_at, ''), '1970-01-01T00:00:00Z'), executed_at)) >= datetime('now', '-24 hours')").get() as any)?.c || 0;

    const digestBrand =
      String((db.prepare('SELECT brand_name FROM settings WHERE id = 1').get() as any)?.brand_name || '').trim() || 'Vitrine RMM';
    const summaryBody = [
      `Here is your ${schedule === 'weekly' ? 'weekly' : 'daily'} summary:`,
      `- Managed devices: ${totalDevices}`,
      `- Servers offline (${offlineServers.length}): ${
        offlineServers.slice(0, 8).map((s) => s.hostname).join(', ') || 'none'
      }${offlineServers.length > 8 ? `, and ${offlineServers.length - 8} more` : ''}`,
      `- Open critical alerts: ${openCritical} (${openAlerts} open alerts in total)`,
      `- Devices waiting for a restart: ${pendingReboots}`,
      `- Failed backups in the last 24 hours: ${failedBackups}`
    ].join('\n');

    const res = await sendAlertEmailUsingStoredSettings({
      subject: `[${digestBrand}] ${schedule === 'weekly' ? 'Weekly' : 'Daily'} health summary`,
      headline: `Health summary for ${new Date().toLocaleDateString()}`,
      bodyContent: summaryBody,
      severity: openCritical > 0 || offlineServers.length > 0 ? 'Warning' : 'Info',
      explicitRecipients: targets
    });

    if (res.dispatched) {
      db.prepare('UPDATE settings SET digest_last_sent_at = ? WHERE id = 1').run(new Date().toISOString());
      return { sent: true, recipients: targets.length };
    }
    return { sent: false, reason: res.error };
  } catch (err: any) {
    return { sent: false, reason: err?.message };
  }
}
