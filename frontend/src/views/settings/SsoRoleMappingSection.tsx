import React, { useEffect, useState } from 'react';
import { Plus, Trash2 } from 'lucide-react';
import { requestJson } from '../../services/api/client.js';
import { SectionHeader } from './SectionHeader.js';
import { getErrorMessage } from './helpers.js';
import type { RequestMfaRetryFn } from './types.js';

interface Rule {
  claim: string;
  value: string;
  role: string;
  tenantId?: string | null;
}
interface MappingState {
  enabled: boolean;
  rules: Rule[];
  noMatch: 'keep' | 'deny';
  rpLogoutEnabled: boolean;
  jitEnabled: boolean;
  stepUpAcrValues?: string;
  stepUpWindowMinutes: number;
  stepUpMinMinutes: number;
  stepUpMaxMinutes: number;
  mappableRoles: string[];
  error?: string;
}

const ROLE_LABELS: Record<string, string> = { technician: 'Technician', client_admin: 'Client Admin', auditor: 'Auditor (read only)' };

/** Map identity-provider groups or claims to Vitrine roles, plus the SSO sign-out switch. */
export const SsoRoleMappingSection: React.FC<{ requestMfaRetry?: RequestMfaRetryFn }> = ({ requestMfaRetry }) => {
  const [st, setSt] = useState<MappingState | null>(null);
  const [tenants, setTenants] = useState<Array<{ id: string; name: string }>>([]);
  useEffect(() => {
    requestJson<Array<{ id: string; name: string }> | { tenants?: Array<{ id: string; name: string }> }>('/tenants')
      .then((res) => setTenants(Array.isArray(res) ? res : res.tenants || []))
      .catch(() => setTenants([]));
  }, []);
  const [saving, setSaving] = useState(false);
  const [msg, setMsg] = useState<string | null>(null);

  useEffect(() => {
    requestJson<MappingState>('/settings/sso-role-mapping')
      .then(setSt)
      .catch((e: unknown) => setMsg(`⚠ ${getErrorMessage(e, 'Could not load SSO role mapping.')}`));
  }, []);

  if (!st) return msg ? <span style={{ fontSize: '0.8rem' }}>{msg}</span> : null;

  const update = (patch: Partial<MappingState>) => setSt({ ...st, ...patch });
  const updateRule = (i: number, patch: Partial<Rule>) => update({ rules: st.rules.map((r, j) => (j === i ? { ...r, ...patch } : r)) });

  const save = async () => {
    setSaving(true);
    setMsg(null);
    try {
      const res = await requestJson<MappingState & { mfaRequired?: boolean }>('/settings/sso-role-mapping', {
        method: 'PUT',
        body: JSON.stringify({
          enabled: st.enabled,
          rules: st.rules,
          noMatch: st.noMatch,
          rpLogoutEnabled: st.rpLogoutEnabled,
          jitEnabled: st.jitEnabled,
          stepUpWindowMinutes: st.stepUpWindowMinutes,
          stepUpAcrValues: st.stepUpAcrValues || ''
        }),
        returnErrorPayload: true
      });
      if (res.mfaRequired) {
        if (requestMfaRetry) {
          requestMfaRetry({
            title: 'Step-Up MFA: Update SSO Role Mapping',
            secretType: 'sso_role_mapping',
            onVerified: save
          });
        } else {
          setMsg('⚠ Step-up verification required. Complete the MFA prompt and retry saving.');
        }
      } else if (res.error) setMsg(`⚠ ${res.error}`);
      else {
        setSt(res);
        setMsg('✓ Saved.');
      }
    } catch (e: unknown) {
      setMsg(`⚠ ${getErrorMessage(e, 'Could not save.')}`);
    } finally {
      setSaving(false);
    }
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '0.6rem', marginTop: '1rem' }} id="sso-role-mapping-section">
      <SectionHeader title="SSO groups and roles" subtitle="Set a person's Vitrine role from their groups or other claims at your sign-in provider." />
      <label style={{ display: 'flex', gap: '0.5rem', alignItems: 'center', fontSize: '0.85rem' }}>
        <input type="checkbox" checked={st.enabled} onChange={(e) => update({ enabled: e.target.checked })} />
        Update roles from the sign-in provider each time someone signs in with SSO
      </label>
      <span style={{ fontSize: '0.78rem', color: 'var(--text-muted)' }}>
        A role you set by hand on a person always wins over these rules (shown on the Team list, with a way to return it to SSO). Rules are checked from top to bottom and the first match wins. The person needs a Vitrine account with the same verified email, unless account creation on first sign-in is turned on.
        Super admin accounts are never changed this way, and a rule cannot make someone a super admin. For Authentik, use the claim
        "groups" and the group name.
      </span>
      {st.rules.map((r, i) => (
        <div key={i} style={{ display: 'flex', gap: '0.4rem', flexWrap: 'wrap', alignItems: 'center' }}>
          <input className="glass-input" style={{ width: 110, fontSize: '0.78rem' }} placeholder="claim" value={r.claim} onChange={(e) => updateRule(i, { claim: e.target.value })} />
          <span style={{ fontSize: '0.78rem' }}>contains</span>
          <input className="glass-input" style={{ width: 170, fontSize: '0.78rem' }} placeholder="group or value" value={r.value} onChange={(e) => updateRule(i, { value: e.target.value })} />
          <span style={{ fontSize: '0.78rem' }}>→</span>
          <select className="glass-input" style={{ fontSize: '0.78rem' }} value={r.role} onChange={(e) => updateRule(i, { role: e.target.value })}>
            {st.mappableRoles.map((role) => (
              <option key={role} value={role}>
                {ROLE_LABELS[role] || role}
              </option>
            ))}
          </select>
          {r.role === 'client_admin' && (
            <select className="glass-input" style={{ fontSize: '0.78rem' }} value={r.tenantId || ''} onChange={(e) => updateRule(i, { tenantId: e.target.value || null })}>
              <option value="">Keep the account's client</option>
              {tenants.map((t) => (
                <option key={t.id} value={t.id}>
                  {t.name}
                </option>
              ))}
            </select>
          )}
          <button type="button" className="btn-glass btn-icon" aria-label="Remove rule" onClick={() => update({ rules: st.rules.filter((_, j) => j !== i) })}>
            <Trash2 size={14} />
          </button>
        </div>
      ))}
      <div>
        <button type="button" className="btn-glass" onClick={() => update({ rules: [...st.rules, { claim: 'groups', value: '', role: 'technician', tenantId: null }] })}>
          <Plus size={14} /> Add rule
        </button>
      </div>
      <label style={{ display: 'flex', gap: '0.5rem', alignItems: 'center', fontSize: '0.85rem' }}>
        When no rule matches:
        <select className="glass-input" style={{ fontSize: '0.8rem' }} value={st.noMatch} onChange={(e) => update({ noMatch: e.target.value === 'deny' ? 'deny' : 'keep' })}>
          <option value="keep">Keep the role set in Vitrine</option>
          <option value="deny">Don't let them sign in with SSO</option>
        </select>
      </label>
      <label style={{ display: 'flex', gap: '0.5rem', alignItems: 'center', fontSize: '0.85rem' }}>
        <input type="checkbox" checked={st.jitEnabled} onChange={(e) => update({ jitEnabled: e.target.checked })} />
        Create an account the first time someone signs in with SSO and matches a rule above
      </label>
      <span style={{ fontSize: '0.78rem', color: 'var(--text-muted)' }}>
        Off by default. The email address must be verified by the provider. The new account has no password, and it is never a super admin.
      </span>
      <label style={{ display: 'flex', gap: '0.5rem', alignItems: 'center', fontSize: '0.85rem' }}>
        After confirming with SSO, protected actions stay unlocked for
        <input
          className="glass-input"
          type="number"
          min={st.stepUpMinMinutes}
          max={st.stepUpMaxMinutes}
          style={{ width: 70, fontSize: '0.8rem' }}
          value={st.stepUpWindowMinutes}
          onChange={(e) => update({ stepUpWindowMinutes: Number(e.target.value) })}
        />
        minutes ({st.stepUpMinMinutes} to {st.stepUpMaxMinutes})
      </label>
      <label style={{ display: 'flex', gap: '0.5rem', alignItems: 'center', fontSize: '0.85rem' }}>
        <input type="checkbox" checked={st.rpLogoutEnabled} onChange={(e) => update({ rpLogoutEnabled: e.target.checked })} />
        Signing out of Vitrine also signs out of the sign-in provider
      </label>
      <div className="form-group" style={{ marginTop: '0.25rem', maxWidth: '480px' }}>
        <label className="form-label" style={{ fontSize: '0.78rem' }}>
          Step-Up ACR Values (optional — Keycloak / Entra ID / Okta)
        </label>
        <input
          className="glass-input"
          type="text"
          placeholder="Leave blank for Authentik (uses dedicated Authentication Flow)"
          value={st.stepUpAcrValues || ''}
          onChange={(e) => update({ stepUpAcrValues: e.target.value })}
          style={{ fontSize: '0.78rem' }}
        />
        <span style={{ display: 'block', marginTop: '0.25rem', fontSize: '0.72rem', color: 'var(--text-muted)' }}>
          Sent as <code>acr_values</code> during SSO step-up requests. Authentik ignores <code>acr_values</code>; assign a dedicated MFA-only Authentication Flow to the Vitrine OAuth2 Provider instead.
        </span>
      </div>
      <div>
        <button type="button" className="btn-glass btn-primary" disabled={saving} onClick={() => void save()}>
          {saving ? 'Saving...' : 'Save SSO role settings'}
        </button>
      </div>
      {msg && <span style={{ fontSize: '0.8rem' }}>{msg}</span>}
    </div>
  );
};
