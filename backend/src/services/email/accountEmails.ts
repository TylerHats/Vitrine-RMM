/**
 * Account and security emails: password reset, invites, and notices sent to the account owner
 * when something about their sign-in or access changes. Wording is plain so it also works for
 * client users who never see the MSP side of Vitrine.
 */
import crypto from 'crypto';
import { db } from '../../db/index.js';
import { sendAlertEmailUsingStoredSettings } from '../smtp/index.js';

export type EmailTokenPurpose = 'reset' | 'invite';

export const RESET_TOKEN_TTL_MS = 60 * 60 * 1000; // 1 hour
export const INVITE_TOKEN_TTL_MS = 72 * 60 * 60 * 1000; // 3 days

function sha256(v: string): string {
  return crypto.createHash('sha256').update(v, 'utf8').digest('hex');
}

function brand(): string {
  const row = db.prepare('SELECT brand_name FROM settings WHERE id = 1').get() as any;
  return String(row?.brand_name || '').trim() || 'Vitrine RMM';
}

const ROLE_NAMES: Record<string, string> = {
  msp_super_admin: 'MSP Super Admin',
  super_admin: 'Super Admin',
  admin: 'Admin',
  technician: 'Technician',
  client_admin: 'Client Admin',
  auditor: 'Auditor (read only)'
};
export function friendlyRole(role?: string | null): string {
  return ROLE_NAMES[String(role || '')] || String(role || 'unknown');
}

function tenantName(id?: string | null): string | null {
  if (!id) return null;
  const row = db.prepare('SELECT name FROM tenants WHERE id = ?').get(id) as any;
  return row?.name || id;
}

/** Creates a one-time token and invalidates older unused tokens of the same purpose. */
export function createEmailToken(userId: string, purpose: EmailTokenPurpose, createdBy?: string | null): { token: string; expiresAt: string } {
  const token = crypto.randomBytes(32).toString('base64url');
  const ttl = purpose === 'invite' ? INVITE_TOKEN_TTL_MS : RESET_TOKEN_TTL_MS;
  const expiresAt = new Date(Date.now() + ttl).toISOString();
  db.prepare("UPDATE user_email_tokens SET used_at = ? WHERE user_id = ? AND purpose = ? AND used_at IS NULL").run(
    new Date().toISOString(),
    userId,
    purpose
  );
  db.prepare(
    'INSERT INTO user_email_tokens (id, user_id, purpose, token_hash, expires_at, created_by) VALUES (?, ?, ?, ?, ?, ?)'
  ).run(`uet-${crypto.randomUUID()}`, userId, purpose, sha256(token), expiresAt, createdBy || null);
  return { token, expiresAt };
}

/** Looks up a token without using it. */
export function peekEmailToken(token: string): { userId: string; purpose: EmailTokenPurpose; username: string } | null {
  if (!token || token.length > 200) return null;
  const row = db
    .prepare(
      `SELECT t.user_id, t.purpose, t.expires_at, t.used_at, u.username FROM user_email_tokens t JOIN users u ON u.id = t.user_id WHERE t.token_hash = ?`
    )
    .get(sha256(token)) as any;
  if (!row || row.used_at || new Date(row.expires_at).getTime() <= Date.now()) return null;
  return { userId: row.user_id, purpose: row.purpose, username: row.username };
}

/** Marks the token used (atomically) and returns its user, or null when invalid, used or expired. */
export function consumeEmailToken(token: string): { userId: string; purpose: EmailTokenPurpose } | null {
  if (!token || token.length > 200) return null;
  const nowIso = new Date().toISOString();
  const row = db
    .prepare('SELECT id, user_id, purpose, expires_at FROM user_email_tokens WHERE token_hash = ? AND used_at IS NULL')
    .get(sha256(token)) as any;
  if (!row || new Date(row.expires_at).getTime() <= Date.now()) return null;
  const res = db.prepare('UPDATE user_email_tokens SET used_at = ? WHERE id = ? AND used_at IS NULL').run(nowIso, row.id);
  if (res.changes !== 1) return null;
  return { userId: row.user_id, purpose: row.purpose };
}

async function sendToUser(
  email: string,
  subject: string,
  headline: string,
  body: string,
  opts: { badge: string; action?: { label: string; url: string }; footerNote?: string; severity?: 'Info' | 'Warning' }
) {
  const b = brand();
  return sendAlertEmailUsingStoredSettings({
    subject: `${b}: ${subject}`,
    headline,
    bodyContent: body,
    severity: opts.severity || 'Info',
    badge: opts.badge,
    toOverride: email,
    action: opts.action,
    footerNote:
      opts.footerNote ??
      `You are getting this email because it is about your ${b} account. If something here looks wrong, contact your administrator.`
  });
}

export async function sendPasswordResetEmail(user: { email: string; username: string; oidc_sub?: string | null }, origin: string, token: string) {
  const b = brand();
  const sso = user.oidc_sub
    ? `\n\nYour account also signs in with single sign-on (SSO). If you normally use the "Sign in with SSO" button, you do not need a password.`
    : '';
  return sendToUser(
    user.email,
    'Reset your password',
    'Reset your password',
    `Someone (hopefully you) asked to reset the password for the ${b} account "${user.username}".\n\nUse the button below to choose a new password. The link works once and expires in 1 hour.${sso}\n\nIf you did not ask for this, you can ignore this email. Your password stays the same.`,
    { badge: 'Account', action: { label: 'Choose a new password', url: `${origin}/?reset_token=${encodeURIComponent(token)}` } }
  );
}

export async function sendInviteEmail(
  user: { email: string; username: string; role: string; tenant_id?: string | null },
  origin: string,
  token: string,
  invitedBy: string
) {
  const b = brand();
  const client = tenantName(user.tenant_id);
  const ssoOn = Boolean((db.prepare('SELECT oidc_enabled FROM settings WHERE id = 1').get() as any)?.oidc_enabled);
  return sendToUser(
    user.email,
    "You're invited",
    `You've been invited to ${b}`,
    `${invitedBy} created a ${b} account for you.\n\nUsername: ${user.username}\nAccess: ${friendlyRole(user.role)}${client ? ` for ${client}` : ''}\n\nUse the button below to choose your password. The link works once and expires in 3 days. After that you will be asked to set up two-factor sign-in with an authenticator app.${
      ssoOn ? `\n\nYour organization also uses single sign-on (SSO). If your administrator told you to use SSO, click "Sign in with SSO" instead.` : ''
    }`,
    {
      badge: 'Invitation',
      action: { label: 'Set your password', url: `${origin}/?invite_token=${encodeURIComponent(token)}` },
      footerNote: `You are getting this email because ${invitedBy} invited you. If you were not expecting it, you can ignore it.`
    }
  );
}

export type AccountEventKind =
  | 'none'
  | 'password_changed'
  | 'password_reset_done'
  | 'mfa_enrolled'
  | 'mfa_reset'
  | 'recovery_codes_regenerated'
  | 'sso_linked'
  | 'sso_created'
  | 'role_changed'
  | 'email_changed'
  | 'account_removed';

/** Sends the notice for an account event to the account owner. Never throws. */
export async function notifyAccountEvent(
  userId: string,
  kind: AccountEventKind,
  ctx: {
    ip?: string;
    by?: string;
    fromRole?: string;
    toRole?: string;
    fromTenant?: string | null;
    toTenant?: string | null;
    via?: string;
    oldEmail?: string;
    newEmail?: string;
    provider?: string;
  } = {}
): Promise<{ dispatched: boolean; error?: string }> {
  if (kind === 'none') return { dispatched: false };
  try {
    const u = db.prepare('SELECT id, username, email, role, tenant_id FROM users WHERE id = ?').get(userId) as any;
    if (!u) return { dispatched: false, error: 'user not found' };
    const b = brand();
    const when = new Date().toUTCString();
    const where = ctx.ip ? ` from IP address ${ctx.ip}` : '';
    const notYou = `\n\nIf this was not you, contact your administrator right away.`;
    const byText = ctx.by ? ` by ${ctx.by}` : '';
    let r: { dispatched: boolean; error?: string };
    switch (kind) {
      case 'password_changed':
        r = await sendToUser(u.email, 'Your password was changed', 'Your password was changed', `The password for your ${b} account "${u.username}" was changed${byText} on ${when}${where}.${notYou}`, { badge: 'Security', severity: 'Warning' });
        break;
      case 'password_reset_done':
        r = await sendToUser(u.email, 'Your password was reset', 'Your password was reset', `The password for your ${b} account "${u.username}" was reset with an email link on ${when}${where}. You were signed out everywhere else.${notYou}`, { badge: 'Security', severity: 'Warning' });
        break;
      case 'mfa_enrolled':
        r = await sendToUser(u.email, 'Two-factor sign-in is set up', 'Two-factor sign-in is set up', `An authenticator app was set up for your ${b} account "${u.username}" on ${when}${where}. From now on you will enter a code from that app when you sign in.${notYou}`, { badge: 'Security' });
        break;
      case 'mfa_reset':
        r = await sendToUser(u.email, 'Your two-factor sign-in was reset', 'Your two-factor sign-in was reset', `Two-factor sign-in for your ${b} account "${u.username}" was reset${byText} on ${when}. Your old authenticator codes and recovery codes no longer work, and you were signed out. You will set up your authenticator app again the next time you sign in.${notYou}`, { badge: 'Security', severity: 'Warning' });
        break;
      case 'recovery_codes_regenerated':
        r = await sendToUser(u.email, 'New recovery codes were created', 'New recovery codes were created', `New two-factor recovery codes were created for your ${b} account "${u.username}" on ${when}${where}. Your old recovery codes no longer work.${notYou}`, { badge: 'Security' });
        break;
      case 'sso_linked':
        r = await sendToUser(u.email, 'Single sign-on was connected to your account', 'Single sign-on was connected', `Your ${b} account "${u.username}" was signed in with single sign-on (SSO) for the first time on ${when}${where}. From now on you can use "Sign in with SSO".${notYou}`, { badge: 'Security' });
        break;
      case 'sso_created':
        r = await sendToUser(u.email, 'Your account was created', `Welcome to ${b}`, `An account "${u.username}" was created for you in ${b} when you signed in with single sign-on (SSO) on ${when}${where}. Your access is ${friendlyRole(u.role)}${tenantName(u.tenant_id) ? ` for ${tenantName(u.tenant_id)}` : ''}. Use "Sign in with SSO" next time.${notYou}`, { badge: 'Account' });
        break;
      case 'role_changed': {
        const from = `${friendlyRole(ctx.fromRole)}${tenantName(ctx.fromTenant) ? ` for ${tenantName(ctx.fromTenant)}` : ''}`;
        const to = `${friendlyRole(ctx.toRole || u.role)}${tenantName(ctx.toTenant ?? u.tenant_id) ? ` for ${tenantName(ctx.toTenant ?? u.tenant_id)}` : ''}`;
        r = await sendToUser(u.email, 'Your access was changed', 'Your access was changed', `Your access in ${b} changed from ${from} to ${to}${ctx.via ? `, based on ${ctx.via}` : byText} on ${when}.${notYou}`, { badge: 'Access' });
        break;
      }
      case 'email_changed':
        r = await sendToUser(ctx.oldEmail || u.email, 'The email address on your account was changed', 'Your email address was changed', `The email address for your ${b} account "${u.username}" was changed${byText} from ${ctx.oldEmail || 'the old address'} to ${ctx.newEmail || u.email} on ${when}. Future emails go to the new address.${notYou}`, { badge: 'Security', severity: 'Warning' });
        break;
      case 'account_removed':
        r = await sendToUser(u.email, 'Your account was removed', 'Your account was removed', `Your ${b} account "${u.username}" was removed${byText} on ${when}. You can no longer sign in.\n\nIf you think this is a mistake, contact your administrator.`, { badge: 'Account' });
        break;
      default:
        return { dispatched: false };
    }
    try {
      db.prepare(`INSERT INTO audit_logs (id, username, action, details) VALUES (?, ?, 'Account Email Sent', ?)`).run(
        `aud-acctmail-${crypto.randomUUID()}`,
        u.username,
        `${kind}: ${r.dispatched ? 'sent' : `not sent (${r.error || 'unknown'})`}`
      );
    } catch {}
    return r;
  } catch (err: any) {
    return { dispatched: false, error: err?.message };
  }
}
