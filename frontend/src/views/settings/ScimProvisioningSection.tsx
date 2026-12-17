import React, { useEffect, useState } from 'react';
import { Check, Copy, Key, RefreshCw, Shield, Users } from 'lucide-react';
import type { ScimConfig, ScimGroupSummary, Tenant } from '../../types/index.js';
import { getScimConfig, rotateScimToken, updateScimConfig } from '../../services/api.js';
import { copyToClipboard } from '../../utils/clipboard.js';
import { formatSafeLocaleDate, getErrorMessage } from './helpers.js';
import type { RequestMfaRetryFn } from './types.js';

interface ScimProvisioningSectionProps {
  tenants?: Tenant[];
  requestMfaRetry?: RequestMfaRetryFn;
}

export const ScimProvisioningSection: React.FC<ScimProvisioningSectionProps> = ({
  tenants = [],
  requestMfaRetry
}) => {
  const [config, setConfig] = useState<ScimConfig | null>(null);
  const [groups, setGroups] = useState<ScimGroupSummary[]>([]);
  const [enabled, setEnabled] = useState(false);
  const [defaultRole, setDefaultRole] = useState('technician');
  const [defaultTenantId, setDefaultTenantId] = useState('');
  const [mintedToken, setMintedToken] = useState<string | null>(null);
  const [copiedUrl, setCopiedUrl] = useState(false);
  const [copiedToken, setCopiedToken] = useState(false);
  const [saving, setSaving] = useState(false);
  const [rotating, setRotating] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [noticeIsError, setNoticeIsError] = useState(false);

  const scimBaseUrl = typeof window !== 'undefined' ? `${window.location.origin}/scim/v2` : '/scim/v2';

  useEffect(() => {
    let cancelled = false;
    getScimConfig()
      .then((res) => {
        if (cancelled) return;
        if (res?.config) {
          setConfig(res.config);
          setEnabled(Boolean(res.config.enabled));
          setDefaultRole(res.config.defaultRole || 'technician');
          setDefaultTenantId(res.config.defaultTenantId || '');
        }
        setGroups(Array.isArray(res?.groups) ? res.groups : []);
      })
      .catch(() => {
        // Only visible/authorized for super_admin
      });
    return () => {
      cancelled = true;
    };
  }, []);

  const handleSave = async () => {
    setSaving(true);
    setNotice(null);
    setNoticeIsError(false);
    try {
      const res = await updateScimConfig({
        enabled,
        defaultRole,
        defaultTenantId: defaultTenantId || null
      });
      if (res.mfaRequired) {
        if (requestMfaRetry) {
          requestMfaRetry({
            title: 'Step-Up MFA: Save SCIM 2.0 Provisioning Config',
            secretType: 'scim_config',
            onVerified: () => handleSave()
          });
        } else {
          setNoticeIsError(true);
          setNotice('Step-Up MFA verification required before saving SCIM settings.');
        }
        return;
      }
      if (!res.success) {
        setNoticeIsError(true);
        setNotice(res.error || 'Failed to save SCIM configuration.');
        return;
      }
      if (res.config) setConfig(res.config);
      setNoticeIsError(false);
      setNotice('✓ Saved SCIM 2.0 user and group provisioning settings.');
    } catch (err: unknown) {
      setNoticeIsError(true);
      setNotice(`Failed to save SCIM settings: ${getErrorMessage(err)}`);
    } finally {
      setSaving(false);
    }
  };

  const handleRotateToken = async () => {
    setRotating(true);
    setNotice(null);
    setNoticeIsError(false);
    try {
      const res = await rotateScimToken();
      if (res.mfaRequired) {
        if (requestMfaRetry) {
          requestMfaRetry({
            title: 'Step-Up MFA: Rotate SCIM Bearer Token',
            secretType: 'scim_token_rotate',
            onVerified: () => handleRotateToken()
          });
        } else {
          setNoticeIsError(true);
          setNotice('Step-Up MFA verification required to rotate the SCIM bearer token.');
        }
        return;
      }
      if (!res.success || !res.rawToken) {
        setNoticeIsError(true);
        setNotice(res.error || 'Failed to rotate SCIM bearer token.');
        return;
      }
      setMintedToken(res.rawToken);
      if (res.config) setConfig(res.config);
      setNoticeIsError(false);
      setNotice('✓ Generated new SCIM 2.0 Bearer token. Copy it now — it will not be shown again.');
    } catch (err: unknown) {
      setNoticeIsError(true);
      setNotice(`Failed to rotate SCIM bearer token: ${getErrorMessage(err)}`);
    } finally {
      setRotating(false);
    }
  };

  const handleCopyUrl = () => {
    void copyToClipboard(scimBaseUrl).then((ok) => {
      if (ok) {
        setCopiedUrl(true);
        setTimeout(() => setCopiedUrl(false), 2000);
      }
    });
  };

  const handleCopyToken = () => {
    if (!mintedToken) return;
    void copyToClipboard(mintedToken).then((ok) => {
      if (ok) {
        setCopiedToken(true);
        setTimeout(() => setCopiedToken(false), 2000);
      }
    });
  };

  return (
    <div className="glass-card" id="scim-provisioning-card">
      <div
        style={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          gap: '0.75rem',
          flexWrap: 'wrap',
          marginBottom: '1rem'
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.65rem' }}>
          <Users size={20} color="var(--primary)" />
          <div>
            <h3 style={{ fontSize: '1.1rem', fontWeight: 600 }}>SCIM 2.0 Directory Sync (Users &amp; Groups)</h3>
            <p style={{ fontSize: '0.78rem', color: 'var(--text-muted)' }}>
              Automatically provision, update, and deactivate technician accounts and role-mapped groups from Microsoft Entra ID, Okta, or Authentik.
            </p>
          </div>
        </div>
        {config && (
          <div style={{ display: 'flex', gap: '0.45rem', flexWrap: 'wrap' }}>
            <span className="status-pill status-online" style={{ fontSize: '0.72rem' }}>
              {config.userCount} Users ({config.disabledUserCount} Inactive)
            </span>
            <span className="status-pill" style={{ fontSize: '0.72rem', border: '1px solid var(--glass-border)' }}>
              {config.groupCount} Groups
            </span>
          </div>
        )}
      </div>

      {notice && (
        <div
          style={{
            marginBottom: '0.85rem',
            padding: '0.65rem 0.85rem',
            borderRadius: '8px',
            fontSize: '0.8rem',
            background: noticeIsError ? 'rgba(239, 68, 68, 0.14)' : 'rgba(16, 185, 129, 0.12)',
            border: `1px solid ${noticeIsError ? 'rgba(239, 68, 68, 0.35)' : 'rgba(16, 185, 129, 0.35)'}`,
            color: noticeIsError ? 'var(--accent-danger)' : 'var(--accent-success)'
          }}
        >
          {notice}
        </div>
      )}

      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(240px, 1fr))', gap: '0.9rem', marginBottom: '1rem' }}>
        <div className="form-group">
          <label className="form-label">SCIM 2.0 Base URL (Tenant URL)</label>
          <div style={{ display: 'flex', gap: '0.4rem' }}>
            <input type="text" className="glass-input" readOnly value={scimBaseUrl} style={{ fontFamily: 'var(--font-mono)', fontSize: '0.78rem' }} />
            <button type="button" className="btn-glass" onClick={handleCopyUrl} title="Copy SCIM Base URL">
              {copiedUrl ? <Check size={14} /> : <Copy size={14} />}
            </button>
          </div>
        </div>

        <div className="form-group">
          <label className="form-label">SCIM Provisioning Status</label>
          <select
            className="glass-select"
            value={enabled ? 'enabled' : 'disabled'}
            onChange={(e) => setEnabled(e.target.value === 'enabled')}
            id="scim-enabled-select"
          >
            <option value="disabled">Disabled (Block /scim/v2 requests)</option>
            <option value="enabled">Enabled (Accept Bearer-authenticated SCIM sync)</option>
          </select>
        </div>

        <div className="form-group">
          <label className="form-label">Default Role for New SCIM Users</label>
          <select
            className="glass-select"
            value={defaultRole}
            onChange={(e) => setDefaultRole(e.target.value)}
            id="scim-default-role-select"
          >
            <option value="technician">Technician</option>
            <option value="client_admin">Client Admin</option>
            <option value="auditor">Auditor (Read-Only)</option>
          </select>
        </div>

        {defaultRole === 'client_admin' && (
          <div className="form-group">
            <label className="form-label">Default Client Scope</label>
            <select
              className="glass-select"
              value={defaultTenantId}
              onChange={(e) => setDefaultTenantId(e.target.value)}
            >
              <option value="">Select client...</option>
              {tenants.map((t) => (
                <option key={t.id} value={t.id}>
                  {t.name}
                </option>
              ))}
            </select>
          </div>
        )}
      </div>

      <div
        style={{
          padding: '0.85rem',
          borderRadius: '8px',
          background: 'var(--surface-panel-muted)',
          border: '1px solid var(--glass-border)',
          marginBottom: '1rem',
          display: 'flex',
          flexDirection: 'column',
          gap: '0.6rem'
        }}
      >
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.6rem' }}>
          <div style={{ fontSize: '0.8rem' }}>
            <strong style={{ display: 'flex', alignItems: 'center', gap: '0.4rem' }}>
              <Key size={14} color="var(--primary)" /> Secret Bearer Token
            </strong>
            <span style={{ fontSize: '0.74rem', color: 'var(--text-muted)' }}>
              {config?.tokenConfigured
                ? `Active prefix: ${config.tokenPrefix}… · Rotated ${formatSafeLocaleDate(config.tokenCreatedAt)}`
                : 'No SCIM bearer token generated yet.'}
            </span>
          </div>
          <div style={{ display: 'flex', gap: '0.5rem' }}>
            <button
              type="button"
              className="btn-glass"
              disabled={rotating}
              onClick={() => void handleRotateToken()}
              id="btn-rotate-scim-token"
            >
              <RefreshCw size={13} /> {rotating ? 'Rotating...' : config?.tokenConfigured ? 'Rotate Bearer Token' : 'Generate Bearer Token'}
            </button>
            <button
              type="button"
              className="btn-glass btn-primary"
              disabled={saving}
              onClick={() => void handleSave()}
              id="btn-save-scim-config"
            >
              <Check size={13} /> {saving ? 'Saving...' : 'Save SCIM Settings'}
            </button>
          </div>
        </div>

        {mintedToken && (
          <div
            style={{
              display: 'flex',
              alignItems: 'center',
              gap: '0.5rem',
              padding: '0.55rem 0.75rem',
              borderRadius: '6px',
              background: 'rgba(16, 185, 129, 0.1)',
              border: '1px solid rgba(16, 185, 129, 0.35)'
            }}
          >
            <code style={{ flex: 1, fontSize: '0.78rem', wordBreak: 'break-all', color: 'var(--accent-success)' }}>
              {mintedToken}
            </code>
            <button type="button" className="btn-glass" onClick={handleCopyToken}>
              {copiedToken ? <Check size={13} /> : <Copy size={13} />}
              <span>{copiedToken ? 'Copied' : 'Copy'}</span>
            </button>
          </div>
        )}

        <div style={{ fontSize: '0.74rem', color: 'var(--text-muted)', display: 'flex', gap: '0.4rem', alignItems: 'flex-start' }}>
          <Shield size={13} style={{ flexShrink: 0, marginTop: '2px', color: 'var(--primary)' }} />
          <span>
            Configure Entra ID, Okta, or Authentik with Bearer authentication using this token and Base URL. Deactivating a user via SCIM (<code>active=false</code>) immediately revokes all active Vitrine sessions and API keys. SCIM group memberships synchronize with the OIDC Group-to-Role rules above; existing Super Admin accounts cannot be downgraded or deleted via SCIM.
          </span>
        </div>
      </div>

      {groups.length > 0 && (
        <div className="table-wrapper">
          <table className="glass-table glass-table-compact">
            <thead>
              <tr>
                <th>SCIM Group</th>
                <th>Members</th>
                <th>External ID</th>
                <th>Last Synced</th>
              </tr>
            </thead>
            <tbody>
              {groups.map((g) => (
                <tr key={g.id}>
                  <td style={{ fontWeight: 600 }}>{g.display_name}</td>
                  <td>{g.member_count}</td>
                  <td style={{ fontFamily: 'var(--font-mono)', fontSize: '0.74rem' }}>{g.external_id || '—'}</td>
                  <td style={{ fontSize: '0.74rem', color: 'var(--text-muted)' }}>
                    {formatSafeLocaleDate(g.updated_at)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
};
