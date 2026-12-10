import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'vitrine-test-qafix5-'));
process.env.DATA_DIR = path.join(tmpRoot, 'data');
process.env.BRANDING_DIR = path.join(tmpRoot, 'branding');
fs.mkdirSync(process.env.DATA_DIR, { recursive: true, mode: 0o700 });
fs.mkdirSync(process.env.BRANDING_DIR, { recursive: true });
process.env.VITRINE_MASTER_KEY = 'vitrine-test-master-key-qa-fixes5-32bytes';

let dbMod: typeof import('../src/db/index.js');
let oidc: typeof import('../src/services/auth/oidc.js');
let mail: typeof import('../src/services/email/accountEmails.js');
let policy: typeof import('../src/services/policy/index.js');

test.before(async () => {
  dbMod = await import('../src/db/index.js');
  const auditMod = await import('../src/services/audit/index.js');
  dbMod.registerAuditRowSealer(auditMod.sealAuditRowByRowId);
  dbMod.initDatabase();
  dbMod.runDatabaseMigrations();
  oidc = await import('../src/services/auth/oidc.js');
  mail = await import('../src/services/email/accountEmails.js');
  policy = await import('../src/services/policy/index.js');
  dbMod.db.prepare("INSERT OR IGNORE INTO tenants (id, name, slug) VALUES ('t-acme', 'Acme', 'acme')").run();
  for (const [id, role, tenant] of [
    ['u-tech', 'auditor', null],
    ['u-boss', 'msp_super_admin', null]
  ] as const) {
    dbMod.db
      .prepare("INSERT INTO users (id, username, email, role, tenant_id, password_hash) VALUES (?, ?, ?, ?, ?, 'x')")
      .run(id, id, `${id}@example.com`, role, tenant);
  }
});

test.after(() => {
  try {
    dbMod.db.close();
  } catch {}
  fs.rmSync(tmpRoot, { recursive: true, force: true });
});

const cfg = (rules: any[], noMatch: 'keep' | 'deny' = 'keep') => ({ enabled: true, rules, noMatch });

test('SSO role mapping: first matching rule wins, case-insensitive, list claims', () => {
  const user = dbMod.db.prepare("SELECT * FROM users WHERE id = 'u-tech'").get() as any;
  const res = oidc.applyOidcRoleMapping(user, { groups: ['Staff', 'Vitrine TECHS'] }, cfg([
    { claim: 'groups', value: 'vitrine techs', role: 'technician' },
    { claim: 'groups', value: 'staff', role: 'auditor' }
  ]));
  assert.equal(res.change?.toRole, 'technician');
  assert.equal((dbMod.db.prepare("SELECT role FROM users WHERE id = 'u-tech'").get() as any).role, 'technician');
});

test('SSO role mapping: client role uses rule tenant, nested claims work', () => {
  const user = dbMod.db.prepare("SELECT * FROM users WHERE id = 'u-tech'").get() as any;
  const res = oidc.applyOidcRoleMapping(user, { realm_access: { roles: ['acme-admin'] } }, cfg([
    { claim: 'realm_access.roles', value: 'acme-admin', role: 'client_admin', tenantId: 't-acme' }
  ]));
  assert.equal(res.change?.toRole, 'client_admin');
  assert.equal(res.change?.toTenant, 't-acme');
});

test('SSO role mapping never touches super admins; deny mode refuses when nothing matches', () => {
  const boss = dbMod.db.prepare("SELECT * FROM users WHERE id = 'u-boss'").get() as any;
  const r1 = oidc.applyOidcRoleMapping(boss, { groups: ['x'] }, cfg([{ claim: 'groups', value: 'x', role: 'auditor' }]));
  assert.equal(r1.change, undefined);
  assert.equal((dbMod.db.prepare("SELECT role FROM users WHERE id = 'u-boss'").get() as any).role, 'msp_super_admin');
  const tech = dbMod.db.prepare("SELECT * FROM users WHERE id = 'u-tech'").get() as any;
  const r2 = oidc.applyOidcRoleMapping(tech, { groups: ['other'] }, cfg([{ claim: 'groups', value: 'x', role: 'auditor' }], 'deny'));
  assert.ok(r2.denied);
  const r3 = oidc.applyOidcRoleMapping(tech, { groups: ['other'] }, cfg([{ claim: 'groups', value: 'x', role: 'auditor' }], 'keep'));
  assert.equal(r3.denied, undefined);
});

test('SSO role mapping rules cannot grant super admin', () => {
  assert.ok(oidc.validateOidcRoleMappingRules([{ claim: 'groups', value: 'a', role: 'msp_super_admin' }]).error);
  assert.ok(oidc.validateOidcRoleMappingRules([{ claim: 'bad claim!', value: 'a', role: 'technician' }]).error);
  assert.equal(oidc.validateOidcRoleMappingRules([{ claim: 'groups', value: 'a', role: 'technician' }]).rules.length, 1);
});

test('email links are single use and expire', () => {
  const { token } = mail.createEmailToken('u-tech', 'reset');
  assert.equal(mail.peekEmailToken(token)?.purpose, 'reset');
  assert.equal(mail.consumeEmailToken(token)?.userId, 'u-tech');
  assert.equal(mail.consumeEmailToken(token), null);
  const { token: t2 } = mail.createEmailToken('u-tech', 'invite');
  const { token: t3 } = mail.createEmailToken('u-tech', 'invite');
  assert.equal(mail.consumeEmailToken(t2), null, 'a newer invite replaces the older one');
  dbMod.db.prepare("UPDATE user_email_tokens SET expires_at = '2000-01-01T00:00:00Z' WHERE used_at IS NULL").run();
  assert.equal(mail.consumeEmailToken(t3), null);
});

test('servers get the 1 hour offline alert without a Role policy', () => {
  const eff = { alertRules: policy.getDefaultConditionAlertRules('global', null) };
  policy.applyServerRoleOfflineDefault(eff, null, 'Virtual Server');
  const rule = eff.alertRules.find((r) => r.conditionId === 'endpoint_offline')!;
  assert.equal(rule.thresholdValue, 1);
  assert.equal(rule.thresholdUnit, 'hours');
  const ws = { alertRules: policy.getDefaultConditionAlertRules('global', null) };
  policy.applyServerRoleOfflineDefault(ws, null, 'Workstation');
  assert.equal(ws.alertRules.find((r) => r.conditionId === 'endpoint_offline')!.thresholdUnit, 'days');
  const custom = { alertRules: policy.getDefaultConditionAlertRules('global', null) };
  policy.applyServerRoleOfflineDefault(custom, JSON.stringify([{ conditionId: 'endpoint_offline', thresholdValue: 3 }]), 'Server');
  assert.equal(custom.alertRules.find((r) => r.conditionId === 'endpoint_offline')!.thresholdUnit, 'days', 'a customised Global rule wins');
  assert.equal(policy.conditionDisplayLabel(rule), 'Endpoint Offline Over 1 hour');
});

test('open incidents remind once a day by default', () => {
  delete process.env.VITRINE_ALERT_REMINDER_HOURS;
  assert.equal(policy.resolveAlertReminderMs(), 24 * 3600 * 1000);
  process.env.VITRINE_ALERT_REMINDER_HOURS = '4';
  assert.equal(policy.resolveAlertReminderMs(), 4 * 3600 * 1000);
  delete process.env.VITRINE_ALERT_REMINDER_HOURS;
});

test('a role set by hand wins over SSO mapping, both higher and lower', () => {
  dbMod.db.prepare("INSERT INTO users (id, username, email, role, password_hash, role_manual) VALUES ('u-man', 'u-man', 'man@example.com', 'auditor', 'x', 1)").run();
  const u = dbMod.db.prepare("SELECT * FROM users WHERE id = 'u-man'").get() as any;
  const rules = cfg([{ claim: 'groups', value: 'g', role: 'technician' }], 'deny');
  const r = oidc.applyOidcRoleMapping(u, { groups: ['g'] }, rules);
  assert.equal(r.change, undefined);
  assert.equal(r.denied, undefined);
  assert.equal((dbMod.db.prepare("SELECT role FROM users WHERE id = 'u-man'").get() as any).role, 'auditor');
  dbMod.db.prepare("UPDATE users SET role_manual = 0 WHERE id = 'u-man'").run();
  const r2 = oidc.applyOidcRoleMapping({ ...u, role: 'auditor' }, { groups: ['g'] }, rules);
  assert.equal(r2.change?.toRole, 'technician');
});

test('just-in-time account creation is off by default, needs a rule, and never creates a super admin', () => {
  const claims = { groups: ['jit-group'], preferred_username: 'jit.person' };
  const rulesJson = JSON.stringify([{ claim: 'groups', value: 'jit-group', role: 'technician' }]);
  dbMod.db.prepare('UPDATE settings SET oidc_role_mapping_enabled = 1, oidc_role_mapping_json = ? WHERE id = 1').run(rulesJson);
  assert.equal(oidc.createJitAccountIfAllowed('jit@example.com', claims, 'https://idp', 'sub1').user, undefined, 'off by default');
  dbMod.db.prepare('UPDATE settings SET oidc_jit_enabled = 1 WHERE id = 1').run();
  assert.equal(oidc.createJitAccountIfAllowed('x@example.com', { groups: ['nope'] }, 'https://idp', 'sub0').user, undefined, 'no rule match');
  const made = oidc.createJitAccountIfAllowed('jit@example.com', claims, 'https://idp', 'sub1').user;
  assert.equal(made.role, 'technician');
  assert.equal(made.username, 'jit.person');
  assert.equal((dbMod.db.prepare('SELECT password_hash FROM users WHERE id = ?').get(made.id) as any).password_hash, null);
  const second = oidc.createJitAccountIfAllowed('jit2@example.com', claims, 'https://idp', 'sub2').user;
  assert.equal(second.username, 'jit.person2');
  dbMod.db.prepare("UPDATE settings SET oidc_role_mapping_json = ? WHERE id = 1").run(JSON.stringify([{ claim: 'groups', value: 'jit-group', role: 'msp_super_admin' }]));
  assert.equal(oidc.createJitAccountIfAllowed('boss@example.com', claims, 'https://idp', 'sub3').user, undefined);
});

test('the unlock window is clamped to 1-30 minutes', () => {
  dbMod.db.prepare('UPDATE settings SET oidc_stepup_window_min = 12 WHERE id = 1').run();
  assert.equal(oidc.getOidcStepUpWindowMs(), 12 * 60000);
  dbMod.db.prepare('UPDATE settings SET oidc_stepup_window_min = 999 WHERE id = 1').run();
  assert.equal(oidc.getOidcStepUpWindowMs(), 30 * 60000);
  dbMod.db.prepare('UPDATE settings SET oidc_stepup_window_min = 0 WHERE id = 1').run();
  assert.equal(oidc.getOidcStepUpWindowMs(), 60000);
});
