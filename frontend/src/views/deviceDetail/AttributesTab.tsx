import React from 'react';
import { Eye, EyeOff, MapPin, Save, ShieldCheck } from 'lucide-react';
import type { CustomFieldDefinition, Site } from '../../types/index.js';
import { DEVICE_ROLE_OPTIONS, parseFieldOptions } from './helpers.js';

interface AttributesTabProps {
  customFields: CustomFieldDefinition[];
  fieldValues: Record<string, string>;
  onChangeFieldValue: (fieldId: string, value: string) => void;
  revealedSecretFields: Record<string, boolean>;
  onToggleRevealSecretField: (fieldId: string) => void;
  canMutate: boolean;
  savingFields: boolean;
  fieldsSavedNotice: boolean;
  fieldsErrorNotice: string | null;
  onSaveCustomFields: () => void;
  currentRole?: string;
  isManualRole?: boolean;
  savingRole?: boolean;
  onRoleChange?: (val: string) => void;
  currentSiteId?: string;
  availableSites?: Site[];
  savingSite?: boolean;
  onSiteChange?: (siteId: string) => void;
  siteRoleNotice?: string | null;
}

export const AttributesTab: React.FC<AttributesTabProps> = ({
  customFields,
  fieldValues,
  onChangeFieldValue,
  revealedSecretFields,
  onToggleRevealSecretField,
  canMutate,
  savingFields,
  onSaveCustomFields,
  currentRole = 'Workstation',
  isManualRole = false,
  savingRole = false,
  onRoleChange,
  currentSiteId = '',
  availableSites = [],
  savingSite = false,
  onSiteChange,
  siteRoleNotice = null
}) => {
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
      <div className="glass-card" style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.5rem' }}>
          <div>
            <h3 style={{ fontSize: '1.08rem', fontWeight: 600 }}>Device Classification &amp; Site Assignment</h3>
            <span style={{ fontSize: '0.78rem', color: 'var(--text-muted)' }}>
              Assign this endpoint to a client site and manage its policy role. Changes save immediately and push live tray/policy updates.
            </span>
          </div>
          {siteRoleNotice && (
            <span style={{ fontSize: '0.76rem', color: siteRoleNotice.startsWith('⚠') ? 'var(--accent-danger)' : 'var(--accent-success)' }}>
              {siteRoleNotice}
            </span>
          )}
        </div>

        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(260px, 1fr))', gap: '1.25rem' }}>
          <div className="form-group" style={{ marginBottom: 0 }}>
            <label className="form-label" style={{ display: 'flex', alignItems: 'center', gap: '0.35rem' }}>
              <MapPin size={14} color="var(--primary)" /> Client Site
            </label>
            <select
              className="glass-select"
              value={currentSiteId}
              disabled={!canMutate || savingSite || !onSiteChange}
              onChange={(e) => onSiteChange?.(e.target.value)}
            >
              <option value="">Unassigned (Client Root)</option>
              {availableSites.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.name}{s.subnet ? ` (${s.subnet})` : ''}
                </option>
              ))}
            </select>
            <span style={{ fontSize: '0.71rem', color: 'var(--text-dim)', marginTop: '0.25rem', display: 'block' }}>
              {savingSite
                ? 'Saving site assignment...'
                : availableSites.length === 0
                  ? 'No sites configured for this client yet (manage sites in Settings → Users & Clients).'
                  : 'Controls site-level policy inheritance and network grouping.'}
            </span>
          </div>

          <div className="form-group" style={{ marginBottom: 0 }}>
            <label className="form-label" style={{ display: 'flex', alignItems: 'center', gap: '0.35rem' }}>
              <ShieldCheck size={14} color="var(--primary)" /> Device Role
              <span className="status-pill" style={{ fontSize: '0.6rem', marginLeft: '0.25rem' }}>
                {isManualRole ? 'Manual' : 'Auto'}
              </span>
            </label>
            <select
              className="glass-select"
              value={currentRole}
              disabled={!canMutate || savingRole || !onRoleChange}
              onChange={(e) => onRoleChange?.(e.target.value)}
            >
              {!(DEVICE_ROLE_OPTIONS as readonly string[]).includes(currentRole) && (
                <option value={currentRole}>{currentRole}</option>
              )}
              {DEVICE_ROLE_OPTIONS.map((roleOpt) => (
                <option key={roleOpt} value={roleOpt}>
                  {roleOpt}
                </option>
              ))}
              {isManualRole && <option value="auto">Auto-Detect (Reset)</option>}
            </select>
            <span style={{ fontSize: '0.71rem', color: 'var(--text-dim)', marginTop: '0.25rem', display: 'block' }}>
              {savingRole
                ? 'Updating device role...'
                : 'Controls role-based policy overrides and unattended consent behavior.'}
            </span>
          </div>
        </div>
      </div>

      <div className="glass-card" style={{ display: 'flex', flexDirection: 'column', gap: '1.5rem' }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
        <div>
          <h3 style={{ fontSize: '1.15rem', fontWeight: 600 }}>Custom Attributes &amp; Inventory Parameters</h3>
          <span style={{ fontSize: '0.8rem', color: 'var(--text-muted)' }}>
            Custom endpoint attributes. Values are available to automation scripts and policies.
          </span>
        </div>
        {canMutate && (
          <button
            type="button"
            className="btn-glass btn-primary"
            onClick={onSaveCustomFields}
            disabled={savingFields}
          >
            <Save size={15} /> {savingFields ? 'Saving...' : 'Save Attributes'}
          </button>
        )}
      </div>

      <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '1.5rem' }}>
        {customFields.map((f) => {
          const currentVal = fieldValues[f.id] ?? '';
          const options = parseFieldOptions(f.options);

          return (
            <div key={f.id} className="form-group">
              <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '0.35rem' }}>
                <label className="form-label" style={{ margin: 0 }}>
                  {f.label}
                </label>
                <div style={{ display: 'flex', gap: '0.35rem', alignItems: 'center' }}>
                  {f.field_type === 'secret' && (
                    <span className="status-pill status-online" style={{ fontSize: '0.62rem' }}>
                      Encrypted Vault
                    </span>
                  )}
                  <span className="status-pill status-reboot" style={{ fontSize: '0.65rem' }}>
                    {f.category}
                  </span>
                </div>
              </div>

              {f.field_type === 'dropdown' ? (
                <select
                  className="glass-select"
                  value={currentVal}
                  disabled={!canMutate}
                  onChange={(e) => onChangeFieldValue(f.id, e.target.value)}
                >
                  <option value="">-- Unassigned --</option>
                  {options.map((opt) => (
                    <option key={opt} value={opt}>
                      {opt}
                    </option>
                  ))}
                </select>
              ) : f.field_type === 'checkbox' ? (
                <label
                  style={{
                    display: 'flex',
                    alignItems: 'center',
                    gap: '0.5rem',
                    cursor: canMutate ? 'pointer' : 'default',
                    fontSize: '0.85rem'
                  }}
                >
                  <input
                    type="checkbox"
                    checked={currentVal === 'true'}
                    disabled={!canMutate}
                    onChange={(e) => onChangeFieldValue(f.id, e.target.checked ? 'true' : 'false')}
                  />
                  <span>Enabled</span>
                </label>
              ) : f.field_type === 'secret' ? (
                <div style={{ display: 'flex', gap: '0.45rem' }}>
                  <input
                    type={revealedSecretFields[f.id] ? 'text' : 'password'}
                    className="glass-input"
                    placeholder="Enter secret value (AES-256-GCM encrypted at rest)"
                    value={currentVal}
                    disabled={!canMutate}
                    onChange={(e) => onChangeFieldValue(f.id, e.target.value)}
                  />
                  {canMutate && (f.has_secret || Boolean(currentVal)) && (
                    <button
                      type="button"
                      className="btn-glass"
                      style={{ whiteSpace: 'nowrap', fontSize: '0.75rem', padding: '0 0.7rem' }}
                      onClick={() => onToggleRevealSecretField(f.id)}
                    >
                      {revealedSecretFields[f.id] ? <EyeOff size={14} /> : <Eye size={14} />}
                      <span>{revealedSecretFields[f.id] ? 'Hide' : 'Reveal (MFA)'}</span>
                    </button>
                  )}
                </div>
              ) : (
                <input
                  type="text"
                  className="glass-input"
                  value={currentVal}
                  disabled={!canMutate}
                  onChange={(e) => onChangeFieldValue(f.id, e.target.value)}
                />
              )}
            </div>
          );
        })}
      </div>
      </div>
    </div>
  );
};
