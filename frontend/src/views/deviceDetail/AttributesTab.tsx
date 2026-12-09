import React from 'react';
import { CheckCircle2, Eye, EyeOff, Save } from 'lucide-react';
import type { CustomFieldDefinition } from '../../types/index.js';
import { parseFieldOptions } from './helpers.js';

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
}

export const AttributesTab: React.FC<AttributesTabProps> = ({
  customFields,
  fieldValues,
  onChangeFieldValue,
  revealedSecretFields,
  onToggleRevealSecretField,
  canMutate,
  savingFields,
  fieldsSavedNotice,
  fieldsErrorNotice,
  onSaveCustomFields
}) => {
  return (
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

      {fieldsSavedNotice && (
        <div
          style={{
            background: 'rgba(16, 185, 129, 0.15)',
            border: '1px solid rgba(16, 185, 129, 0.35)',
            padding: '0.65rem 1rem',
            borderRadius: '6px',
            color: 'var(--accent-success)',
            fontSize: '0.82rem',
            display: 'flex',
            alignItems: 'center',
            gap: '0.5rem'
          }}
        >
          <CheckCircle2 size={16} /> Attributes saved successfully and synchronized across policy inheritance hierarchy.
        </div>
      )}

      {fieldsErrorNotice && (
        <div
          style={{
            background: 'rgba(239, 68, 68, 0.15)',
            border: '1px solid rgba(239, 68, 68, 0.35)',
            padding: '0.65rem 1rem',
            borderRadius: '6px',
            color: 'var(--accent-danger)',
            fontSize: '0.82rem'
          }}
        >
          {fieldsErrorNotice}
        </div>
      )}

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
  );
};
