import React, { useState } from 'react';
import { CalendarClock, Edit3, HardDrive, ListChecks, Plus, Trash2 } from 'lucide-react';
import {
  createBackupPolicy,
  createMaintenanceWindow,
  deleteBackupPolicy,
  deleteCustomField,
  deleteMaintenanceWindow,
  saveCustomField,
  updateBackupPolicy,
  updateCustomField,
  updateMaintenanceWindow
} from '../../services/api.js';
import {
  extractApiError,
  formatDateTimeLocalInput,
  formatFieldOptionsForEditor,
  formatSafeLocaleDate,
  getErrorMessage,
  isAssignableTenant,
  isErrorMessage,
  parseLocalDateToIso,
  serializeFieldOptionsFromEditor
} from './helpers.js';
import { SectionHeader } from './SectionHeader.js';
import type { PoliciesFieldsBackupTabProps } from './types.js';

export const PoliciesFieldsBackupTab: React.FC<PoliciesFieldsBackupTabProps> = ({
  customFieldDefs,
  maintenanceWindows,
  backupPolicies,
  tenants,
  refreshResources,
  requestConfirm
}) => {
  const assignableTenants = tenants.filter(isAssignableTenant);

  const [newFieldLabel, setNewFieldLabel] = useState('');
  const [newFieldType, setNewFieldType] = useState<'text' | 'dropdown' | 'checkbox' | 'secret'>('text');
  const [newFieldOptions, setNewFieldOptions] = useState('');
  const [editingFieldId, setEditingFieldId] = useState<string | null>(null);
  const [editFieldLabel, setEditFieldLabel] = useState('');
  const [editFieldType, setEditFieldType] = useState<'text' | 'dropdown' | 'checkbox' | 'secret'>('text');
  const [editFieldOptions, setEditFieldOptions] = useState('');

  const [newWinTitle, setNewWinTitle] = useState('');
  const [newWinStartTime, setNewWinStartTime] = useState('');
  const [newWinDuration, setNewWinDuration] = useState(120);
  const [newWinTenantId, setNewWinTenantId] = useState('');
  const [editingWinId, setEditingWinId] = useState<string | null>(null);
  const [editWinTitle, setEditWinTitle] = useState('');
  const [editWinTenantId, setEditWinTenantId] = useState('');
  const [editWinStartTime, setEditWinStartTime] = useState('');
  const [editWinEndTime, setEditWinEndTime] = useState('');
  const [schemaFieldNotice, setSchemaFieldNotice] = useState<string | null>(null);

  const [newBpName, setNewBpName] = useState('');
  const [newBpEngine, setNewBpEngine] = useState('restic');
  const [newBpRepo, setNewBpRepo] = useState('');
  const [newBpCron, setNewBpCron] = useState('0 2 * * *');
  const [newBpRetention, setNewBpRetention] = useState<number | ''>(30);
  const [editingBpId, setEditingBpId] = useState<string | null>(null);
  const [editBpName, setEditBpName] = useState('');
  const [editBpEngine, setEditBpEngine] = useState('restic');
  const [editBpRepo, setEditBpRepo] = useState('');
  const [editBpCron, setEditBpCron] = useState('0 2 * * *');
  const [editBpRetention, setEditBpRetention] = useState<number | ''>(30);
  const [bpNotice, setBpNotice] = useState<string | null>(null);

  const handleAddCustomField = async () => {
    setSchemaFieldNotice(null);
    if (!newFieldLabel.trim()) {
      setSchemaFieldNotice('Error: Custom field label is required.');
      return;
    }
    const key = newFieldLabel
      .trim()
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, '_')
      .replace(/^_|_$/g, '');
    const opts =
      newFieldType === 'dropdown'
        ? JSON.stringify(
            newFieldOptions
              .split(',')
              .map((s) => s.trim())
              .filter(Boolean)
          )
        : undefined;
    try {
      const res = await saveCustomField({
        key,
        label: newFieldLabel.trim(),
        category: 'Operations',
        field_type: newFieldType,
        scope: 'device',
        options: opts
      });
      if (res.success) {
        setNewFieldLabel('');
        setNewFieldOptions('');
        setSchemaFieldNotice('✓ Custom attribute definition saved.');
        await refreshResources(['customFields']);
      } else {
        setSchemaFieldNotice(`Failed to save custom field: ${res.error || 'Unknown error'}`);
      }
    } catch (err: unknown) {
      setSchemaFieldNotice(`Failed to save custom field: ${getErrorMessage(err)}`);
    }
  };

  const handleSaveEditField = async (fieldId: string) => {
    setSchemaFieldNotice(null);
    if (!editFieldLabel.trim()) {
      setSchemaFieldNotice('Error: Attribute label is required.');
      return;
    }
    try {
      const res = await updateCustomField(fieldId, {
        label: editFieldLabel.trim(),
        field_type: editFieldType,
        options: editFieldType === 'dropdown' ? serializeFieldOptionsFromEditor(editFieldOptions) : null
      });
      if (res.success) {
        setEditingFieldId(null);
        setSchemaFieldNotice(`✓ Updated custom attribute "${editFieldLabel.trim()}".`);
        await refreshResources(['customFields']);
      } else {
        setSchemaFieldNotice(`Failed to update attribute: ${res.error || 'Unknown error'}`);
      }
    } catch (err: unknown) {
      setSchemaFieldNotice(`Failed to update attribute: ${getErrorMessage(err)}`);
    }
  };

  const handleAddMaintenanceWindow = async () => {
    setSchemaFieldNotice(null);
    if (!newWinTitle.trim()) {
      setSchemaFieldNotice('Error: Maintenance window title is required.');
      return;
    }
    let validStart = new Date();
    if (newWinStartTime.trim()) {
      const parsed = new Date(newWinStartTime);
      if (Number.isNaN(parsed.getTime())) {
        setSchemaFieldNotice('Error: Invalid maintenance window start time.');
        return;
      }
      validStart = parsed;
    }
    const end = new Date(validStart.getTime() + newWinDuration * 60 * 1000);
    if (Number.isNaN(end.getTime())) {
      setSchemaFieldNotice('Error: Invalid maintenance window end time.');
      return;
    }
    try {
      const res = await createMaintenanceWindow({
        title: newWinTitle.trim(),
        tenant_id: newWinTenantId || null,
        start_time: validStart.toISOString(),
        end_time: end.toISOString(),
        suppress_alerts: 1,
        durationMinutes: newWinDuration
      });
      if (res.success) {
        setNewWinTitle('');
        setNewWinStartTime('');
        setSchemaFieldNotice('✓ Maintenance window scheduled.');
        await refreshResources(['maintenanceWindows']);
      } else {
        setSchemaFieldNotice(`Failed to create maintenance window: ${res.error || 'Unknown error'}`);
      }
    } catch (err: unknown) {
      setSchemaFieldNotice(`Failed to create maintenance window: ${getErrorMessage(err)}`);
    }
  };

  const handleSaveEditWindow = async (winId: string) => {
    setSchemaFieldNotice(null);
    if (!editWinTitle.trim()) {
      setSchemaFieldNotice('Error: Maintenance window title is required.');
      return;
    }
    let startIso: string | undefined;
    let endIso: string | undefined;
    if (editWinStartTime.trim()) {
      const iso = parseLocalDateToIso(editWinStartTime);
      if (!iso) {
        setSchemaFieldNotice('Error: Invalid maintenance window start time.');
        return;
      }
      startIso = iso;
    }
    if (editWinEndTime.trim()) {
      const iso = parseLocalDateToIso(editWinEndTime);
      if (!iso) {
        setSchemaFieldNotice('Error: Invalid maintenance window end time.');
        return;
      }
      endIso = iso;
    }
    if (startIso && endIso && new Date(endIso).getTime() <= new Date(startIso).getTime()) {
      setSchemaFieldNotice('Error: Maintenance window end time must be after start time.');
      return;
    }
    try {
      const res = await updateMaintenanceWindow(winId, {
        title: editWinTitle.trim(),
        tenant_id: editWinTenantId || null,
        ...(startIso ? { start_time: startIso } : {}),
        ...(endIso ? { end_time: endIso } : {})
      });
      if (res.success) {
        setEditingWinId(null);
        setSchemaFieldNotice(`✓ Updated maintenance window "${editWinTitle.trim()}".`);
        await refreshResources(['maintenanceWindows']);
      } else {
        setSchemaFieldNotice(`Failed to update maintenance window: ${res.error || 'Unknown error'}`);
      }
    } catch (err: unknown) {
      setSchemaFieldNotice(`Failed to update maintenance window: ${getErrorMessage(err)}`);
    }
  };

  const handleCreateBackupPolicy = async () => {
    setBpNotice(null);
    if (!newBpName.trim() || !newBpRepo.trim()) {
      setBpNotice('Error: Policy name and repository URL are required.');
      return;
    }
    try {
      const res = await createBackupPolicy({
        name: newBpName.trim(),
        engine: newBpEngine,
        repository_url: newBpRepo.trim(),
        schedule_cron: newBpCron.trim() || '0 2 * * *',
        retention_days: Math.max(1, Number(newBpRetention) || 30)
      });
      if (res.success) {
        setNewBpName('');
        setNewBpRepo('');
        setBpNotice('✓ Endpoint backup vault policy created.');
        await refreshResources(['backupPolicies']);
      } else {
        setBpNotice(`Failed to create backup policy: ${res.error || 'Unknown error'}`);
      }
    } catch (err: unknown) {
      setBpNotice(`Failed to create backup policy: ${getErrorMessage(err)}`);
    }
  };

  const handleSaveEditBackupPolicy = async (bpId: string) => {
    setBpNotice(null);
    if (!editBpName.trim() || !editBpRepo.trim()) {
      setBpNotice('Error: Policy name and repository target are required.');
      return;
    }
    try {
      const res = await updateBackupPolicy(bpId, {
        name: editBpName.trim(),
        engine: editBpEngine,
        repository_url: editBpRepo.trim(),
        schedule_cron: editBpCron.trim() || '0 2 * * *',
        retention_days: Math.max(1, Number(editBpRetention) || 30)
      });
      if (res.success) {
        setEditingBpId(null);
        setBpNotice(`✓ Updated backup policy "${editBpName.trim()}".`);
        await refreshResources(['backupPolicies']);
      } else {
        setBpNotice(`Failed to update backup policy: ${res.error || 'Unknown error'}`);
      }
    } catch (err: unknown) {
      setBpNotice(`Failed to update backup policy: ${getErrorMessage(err)}`);
    }
  };

  return (
    <>
      <SectionHeader
        title="6. Custom Attributes, Maintenance Windows & Endpoint Backups"
        subtitle="Define custom metadata fields, fleet-wide alert suppression windows, and endpoint backup repositories."
        accentColor="var(--accent-warning)"
      />

      <div style={{ display: 'flex', flexDirection: 'column', gap: '1.5rem' }}>
        <div className="glass-card" style={{ display: 'flex', flexDirection: 'column', gap: '0.85rem' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.65rem' }}>
            <ListChecks size={20} color="var(--primary)" />
            <div>
              <h3 style={{ fontSize: '1.05rem', fontWeight: 600, margin: 0 }}>Custom Attributes &amp; Maintenance Windows</h3>
              <span style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>
                Fleet-wide custom fields ({customFieldDefs.length}) &amp; scheduled alert mute windows ({maintenanceWindows.length})
              </span>
            </div>
          </div>

          <div style={{ display: 'flex', gap: '0.45rem', flexWrap: 'wrap' }}>
            <input
              type="text"
              className="glass-input"
              style={{ flex: 1.2, fontSize: '0.76rem' }}
              placeholder="New Custom Field Label"
              value={newFieldLabel}
              onChange={(e) => setNewFieldLabel(e.target.value)}
            />
            <select
              className="glass-select"
              style={{ width: 'auto', fontSize: '0.76rem' }}
              value={newFieldType}
              onChange={(e) => setNewFieldType(e.target.value as 'text' | 'dropdown' | 'checkbox' | 'secret')}
            >
              <option value="text">Text</option>
              <option value="secret">Encrypted Secret (Vaulted + MFA)</option>
              <option value="dropdown">Dropdown</option>
              <option value="checkbox">Checkbox</option>
            </select>
            {newFieldType === 'dropdown' && (
              <input
                type="text"
                className="glass-input"
                style={{ flex: 1, fontSize: '0.76rem' }}
                placeholder="Options (comma-separated)"
                value={newFieldOptions}
                onChange={(e) => setNewFieldOptions(e.target.value)}
              />
            )}
            <button type="button" className="btn-glass" style={{ fontSize: '0.76rem' }} onClick={handleAddCustomField}>
              <Plus size={13} /> Field
            </button>
          </div>

          <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.35rem', maxHeight: '110px', overflowY: 'auto' }}>
            {customFieldDefs.map((cf) => (
              <span key={cf.id} style={{ display: 'inline-flex', alignItems: 'center', gap: '0.35rem', padding: '0.25rem 0.55rem', borderRadius: '6px', background: 'rgba(148, 163, 184, 0.08)', border: '1px solid var(--glass-border)', fontSize: '0.72rem' }}>
                <strong>{cf.label}</strong> ({cf.field_type})
                <button
                  type="button"
                  style={{ background: 'none', border: 'none', cursor: 'pointer', color: 'var(--primary)', padding: 0, display: 'inline-flex' }}
                  title="Edit Custom Attribute"
                  onClick={() => {
                    if (editingFieldId === cf.id) {
                      setEditingFieldId(null);
                    } else {
                      setEditingFieldId(cf.id);
                      setEditFieldLabel(cf.label);
                      const ft = cf.field_type;
                      setEditFieldType(
                        ft === 'dropdown' || ft === 'checkbox' || ft === 'secret' ? ft : 'text'
                      );
                      setEditFieldOptions(formatFieldOptionsForEditor(cf.options));
                    }
                  }}
                >
                  <Edit3 size={11} />
                </button>
                <button
                  type="button"
                  style={{ background: 'none', border: 'none', cursor: 'pointer', color: 'var(--accent-danger)', padding: 0, display: 'inline-flex' }}
                  title="Delete Custom Attribute"
                  onClick={() => {
                    requestConfirm({
                      title: `Delete Custom Field "${cf.label}"`,
                      description: `Delete custom field "${cf.label}"? Stored device values for this attribute will no longer be displayed.`,
                      confirmLabel: 'Delete Custom Field',
                      variant: 'danger',
                      onConfirm: async () => {
                        setSchemaFieldNotice(null);
                        try {
                          const res = await deleteCustomField(cf.id);
                          if (!res.success) {
                            setSchemaFieldNotice(`Failed to delete custom field: ${extractApiError(res)}`);
                            return;
                          }
                          setSchemaFieldNotice(`✓ Deleted custom field "${cf.label}".`);
                          await refreshResources(['customFields']);
                        } catch (err: unknown) {
                          setSchemaFieldNotice(`Failed to delete custom field: ${getErrorMessage(err)}`);
                        }
                      }
                    });
                  }}
                >
                  ×
                </button>
              </span>
            ))}
          </div>

          {editingFieldId && (
            <div style={{ display: 'flex', gap: '0.45rem', flexWrap: 'wrap', padding: '0.55rem 0.7rem', borderRadius: '6px', background: 'rgba(56, 189, 248, 0.08)', border: '1px solid rgba(56, 189, 248, 0.25)' }}>
              <input
                type="text"
                className="glass-input"
                style={{ flex: 1, fontSize: '0.74rem' }}
                value={editFieldLabel}
                onChange={(e) => setEditFieldLabel(e.target.value)}
                placeholder="Attribute Label"
              />
              <select
                className="glass-select"
                style={{ width: 'auto', fontSize: '0.74rem' }}
                value={editFieldType}
                onChange={(e) =>
                  setEditFieldType(e.target.value as 'text' | 'dropdown' | 'checkbox' | 'secret')
                }
              >
                <option value="text">Text</option>
                <option value="secret">Encrypted Secret (Vaulted + MFA)</option>
                <option value="dropdown">Dropdown</option>
                <option value="checkbox">Checkbox</option>
              </select>
              {editFieldType === 'dropdown' && (
                <input
                  type="text"
                  className="glass-input"
                  style={{ flex: 1, fontSize: '0.74rem' }}
                  value={editFieldOptions}
                  onChange={(e) => setEditFieldOptions(e.target.value)}
                  placeholder="Options (comma-separated)"
                />
              )}
              <button type="button" className="btn-glass btn-primary" style={{ fontSize: '0.72rem', padding: '0.28rem 0.6rem' }} onClick={() => handleSaveEditField(editingFieldId)}>
                Save
              </button>
              <button type="button" className="btn-glass" style={{ fontSize: '0.72rem', padding: '0.28rem 0.55rem' }} onClick={() => setEditingFieldId(null)}>
                Cancel
              </button>
            </div>
          )}

          <div style={{ borderTop: '1px solid var(--glass-border)', paddingTop: '0.65rem', display: 'flex', gap: '0.45rem', flexWrap: 'wrap' }}>
            <CalendarClock size={16} color="#f59e0b" style={{ alignSelf: 'center' }} />
            <input
              type="text"
              className="glass-input"
              style={{ flex: 1.2, minWidth: '130px', fontSize: '0.76rem' }}
              placeholder="Maintenance Window Title"
              value={newWinTitle}
              onChange={(e) => setNewWinTitle(e.target.value)}
            />
            <input
              type="datetime-local"
              className="glass-input"
              style={{ width: 'auto', fontSize: '0.74rem' }}
              title="Optional scheduled start time (defaults to Now)"
              value={newWinStartTime}
              onChange={(e) => setNewWinStartTime(e.target.value)}
            />
            <select
              className="glass-select"
              style={{ width: 'auto', fontSize: '0.76rem' }}
              value={newWinTenantId}
              onChange={(e) => setNewWinTenantId(e.target.value)}
            >
              <option value="">Global Fleet</option>
              {assignableTenants.map((t) => (
                <option key={t.id} value={t.id}>
                  {t.name}
                </option>
              ))}
            </select>
            <select
              className="glass-select"
              style={{ width: 'auto', fontSize: '0.76rem' }}
              value={newWinDuration}
              onChange={(e) => setNewWinDuration(Number(e.target.value))}
            >
              <option value={60}>1h</option>
              <option value={120}>2h</option>
              <option value={240}>4h</option>
              <option value={480}>8h</option>
            </select>
            <button type="button" className="btn-glass" style={{ fontSize: '0.76rem' }} onClick={handleAddMaintenanceWindow}>
              <Plus size={13} /> Window
            </button>
          </div>

          {schemaFieldNotice && (
            <div
              style={{
                fontSize: '0.74rem',
                padding: '0.45rem 0.7rem',
                borderRadius: '6px',
                background: isErrorMessage(schemaFieldNotice) ? 'rgba(239, 68, 68, 0.14)' : 'rgba(16, 185, 129, 0.12)',
                border: `1px solid ${isErrorMessage(schemaFieldNotice) ? 'rgba(239, 68, 68, 0.35)' : 'rgba(16, 185, 129, 0.35)'}`,
                color: isErrorMessage(schemaFieldNotice) ? 'var(--accent-danger)' : 'var(--accent-success)'
              }}
            >
              {schemaFieldNotice}
            </div>
          )}

          {maintenanceWindows.length > 0 && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '0.35rem', maxHeight: '165px', overflowY: 'auto' }}>
              {maintenanceWindows.map((mw) => (
                <div key={mw.id} style={{ padding: '0.35rem 0.55rem', borderRadius: '6px', background: 'rgba(245, 158, 11, 0.08)', border: '1px solid rgba(245, 158, 11, 0.18)', fontSize: '0.72rem' }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.5rem' }}>
                    <span>
                      <strong>{mw.title}</strong> ({mw.tenant_id ? tenants.find((t) => t.id === mw.tenant_id)?.name || 'Tenant' : 'Global'}) — {formatSafeLocaleDate(mw.start_time)} &rarr; {formatSafeLocaleDate(mw.end_time)}
                    </span>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '0.3rem' }}>
                      <button
                        type="button"
                        className="btn-glass btn-icon"
                        title="Edit Maintenance Window"
                        onClick={() => {
                          if (editingWinId === mw.id) {
                            setEditingWinId(null);
                          } else {
                            setEditingWinId(mw.id);
                            setEditWinTitle(mw.title);
                            setEditWinTenantId(mw.tenant_id || '');
                            setEditWinStartTime(formatDateTimeLocalInput(mw.start_time));
                            setEditWinEndTime(formatDateTimeLocalInput(mw.end_time));
                          }
                        }}
                      >
                        <Edit3 size={11} />
                      </button>
                      <button
                        type="button"
                        className="btn-glass btn-icon"
                        title="Delete Maintenance Window"
                        onClick={() => {
                          requestConfirm({
                            title: `Delete Maintenance Window "${mw.title}"`,
                            description: `Delete maintenance window "${mw.title}"? Alert suppression during this window will end.`,
                            confirmLabel: 'Delete Window',
                            variant: 'danger',
                            onConfirm: async () => {
                              setSchemaFieldNotice(null);
                              try {
                                const res = await deleteMaintenanceWindow(mw.id);
                                if (!res.success) {
                                  setSchemaFieldNotice(`Failed to delete maintenance window: ${extractApiError(res)}`);
                                  return;
                                }
                                setSchemaFieldNotice(`✓ Deleted maintenance window "${mw.title}".`);
                                await refreshResources(['maintenanceWindows']);
                              } catch (err: unknown) {
                                setSchemaFieldNotice(`Failed to delete maintenance window: ${getErrorMessage(err)}`);
                              }
                            }
                          });
                        }}
                      >
                        <Trash2 size={11} color="var(--accent-danger)" />
                      </button>
                    </div>
                  </div>
                  {editingWinId === mw.id && (
                    <div style={{ marginTop: '0.45rem', paddingTop: '0.45rem', borderTop: '1px solid var(--glass-border)', display: 'flex', gap: '0.4rem', flexWrap: 'wrap', alignItems: 'center' }}>
                      <input
                        type="text"
                        className="glass-input"
                        style={{ flex: 1.2, minWidth: '130px', fontSize: '0.72rem' }}
                        value={editWinTitle}
                        onChange={(e) => setEditWinTitle(e.target.value)}
                        placeholder="Window Title"
                      />
                      <select
                        className="glass-select"
                        style={{ width: 'auto', fontSize: '0.72rem' }}
                        value={editWinTenantId}
                        onChange={(e) => setEditWinTenantId(e.target.value)}
                      >
                        <option value="">Global Fleet</option>
                        {tenants
                          .filter((t) => isAssignableTenant(t) || t.id === editWinTenantId)
                          .map((t) => (
                            <option key={t.id} value={t.id}>
                              {t.name}
                            </option>
                          ))}
                      </select>
                      <input
                        type="datetime-local"
                        className="glass-input"
                        style={{ width: 'auto', fontSize: '0.7rem' }}
                        value={editWinStartTime}
                        onChange={(e) => setEditWinStartTime(e.target.value)}
                      />
                      <input
                        type="datetime-local"
                        className="glass-input"
                        style={{ width: 'auto', fontSize: '0.7rem' }}
                        value={editWinEndTime}
                        onChange={(e) => setEditWinEndTime(e.target.value)}
                      />
                      <button type="button" className="btn-glass btn-primary" style={{ fontSize: '0.7rem', padding: '0.24rem 0.55rem' }} onClick={() => handleSaveEditWindow(mw.id)}>
                        Save
                      </button>
                      <button type="button" className="btn-glass" style={{ fontSize: '0.7rem', padding: '0.24rem 0.5rem' }} onClick={() => setEditingWinId(null)}>
                        Cancel
                      </button>
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>

        {/* Endpoint Backup Policies */}
        <div className="glass-card" style={{ display: 'flex', flexDirection: 'column', gap: '0.85rem' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.65rem' }}>
            <HardDrive size={20} color="var(--accent-success)" />
            <div>
              <h3 style={{ fontSize: '1.05rem', fontWeight: 600, margin: 0 }}>Endpoint Backup Policies</h3>
              <span style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>
                Cross-platform backup policies ({backupPolicies.length})
              </span>
            </div>
          </div>

          <div style={{ display: 'flex', gap: '0.45rem', flexWrap: 'wrap' }}>
            <input
              type="text"
              className="glass-input"
              style={{ flex: 1, fontSize: '0.76rem' }}
              placeholder="Policy Name (e.g. Daily Cloud Backup)"
              value={newBpName}
              onChange={(e) => setNewBpName(e.target.value)}
            />
            <select
              className="glass-select"
              style={{ width: 'auto', fontSize: '0.76rem' }}
              value={newBpEngine}
              onChange={(e) => setNewBpEngine(e.target.value)}
            >
              <option value="restic">Cloud / S3 Backup (Cross-OS)</option>
              <option value="vss_wbadmin">Windows System Image</option>
              <option value="borg">Linux Encrypted Snapshot</option>
              <option value="timemachine">macOS Time Machine</option>
            </select>
            <input
              type="text"
              className="glass-input"
              style={{ flex: 1.3, fontSize: '0.76rem' }}
              placeholder="Repo Target (s3:https://.../bucket or \\nas\backups)"
              value={newBpRepo}
              onChange={(e) => setNewBpRepo(e.target.value)}
            />
            <input
              type="text"
              className="glass-input"
              style={{ width: '95px', fontSize: '0.76rem' }}
              placeholder="Cron"
              value={newBpCron}
              onChange={(e) => setNewBpCron(e.target.value)}
            />
            <input
              type="number"
              min={1}
              className="glass-input"
              style={{ width: '75px', fontSize: '0.76rem' }}
              title="Retention Days"
              placeholder="30"
              value={newBpRetention}
              onChange={(e) => setNewBpRetention(e.target.value === '' ? '' : parseInt(e.target.value, 10) || '')}
            />
            <button type="button" className="btn-glass btn-primary" style={{ fontSize: '0.76rem' }} onClick={handleCreateBackupPolicy}>
              <Plus size={13} /> Add
            </button>
          </div>

          {bpNotice && (
            <div
              style={{
                fontSize: '0.74rem',
                padding: '0.45rem 0.7rem',
                borderRadius: '6px',
                background: isErrorMessage(bpNotice) ? 'rgba(239, 68, 68, 0.14)' : 'rgba(16, 185, 129, 0.12)',
                border: `1px solid ${isErrorMessage(bpNotice) ? 'rgba(239, 68, 68, 0.35)' : 'rgba(16, 185, 129, 0.35)'}`,
                color: isErrorMessage(bpNotice) ? 'var(--accent-danger)' : 'var(--accent-success)'
              }}
            >
              {bpNotice}
            </div>
          )}

          <div style={{ display: 'flex', flexDirection: 'column', gap: '0.4rem', maxHeight: '185px', overflowY: 'auto' }}>
            {backupPolicies.map((bp) => (
              <div key={bp.id} style={{ padding: '0.45rem 0.65rem', borderRadius: '6px', background: 'rgba(148, 163, 184, 0.06)', border: '1px solid var(--glass-border)', fontSize: '0.73rem' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.5rem' }}>
                  <div>
                    <strong>{bp.name}</strong> ({bp.engine}) • <code>{bp.schedule_cron}</code> • {bp.retention_days}d
                  </div>
                  <div style={{ display: 'flex', gap: '0.3rem' }}>
                    <button
                      type="button"
                      className="btn-glass btn-icon"
                      title="Edit Backup Policy"
                      onClick={() => {
                        if (editingBpId === bp.id) {
                          setEditingBpId(null);
                        } else {
                          setEditingBpId(bp.id);
                          setEditBpName(bp.name || '');
                          setEditBpEngine(bp.engine || 'restic');
                          setEditBpRepo(bp.repository_url || bp.target_repo || '');
                          setEditBpCron(bp.schedule_cron || '0 2 * * *');
                          setEditBpRetention(bp.retention_days || 30);
                        }
                      }}
                    >
                      <Edit3 size={12} />
                    </button>
                    <button
                      type="button"
                      className="btn-glass btn-icon"
                      title="Delete Backup Policy"
                      onClick={() => {
                        requestConfirm({
                          title: `Delete Backup Policy "${bp.name}"`,
                          description: `Delete endpoint backup policy "${bp.name}"? Devices using this policy will no longer execute scheduled runs under it.`,
                          confirmLabel: 'Delete Policy',
                          variant: 'danger',
                          onConfirm: async () => {
                            setBpNotice(null);
                            try {
                              const res = await deleteBackupPolicy(bp.id);
                              if (!res.success) {
                                setBpNotice(`Failed to delete backup policy: ${extractApiError(res)}`);
                                return;
                              }
                              setBpNotice(`✓ Deleted backup policy "${bp.name}".`);
                              await refreshResources(['backupPolicies']);
                            } catch (err: unknown) {
                              setBpNotice(`Failed to delete backup policy: ${getErrorMessage(err)}`);
                            }
                          }
                        });
                      }}
                    >
                      <Trash2 size={12} color="var(--accent-danger)" />
                    </button>
                  </div>
                </div>
                {editingBpId === bp.id && (
                  <div style={{ marginTop: '0.5rem', display: 'flex', gap: '0.4rem', flexWrap: 'wrap', alignItems: 'center', paddingTop: '0.45rem', borderTop: '1px solid var(--glass-border)' }}>
                    <input type="text" className="glass-input" style={{ flex: 1, fontSize: '0.72rem' }} value={editBpName} onChange={(e) => setEditBpName(e.target.value)} placeholder="Name" />
                    <select className="glass-select" style={{ width: 'auto', fontSize: '0.72rem' }} value={editBpEngine} onChange={(e) => setEditBpEngine(e.target.value)}>
                      <option value="restic">Cloud / S3 Backup</option>
                      <option value="vss_wbadmin">Windows System Image</option>
                      <option value="borg">Linux Encrypted Snapshot</option>
                      <option value="timemachine">Time Machine</option>
                    </select>
                    <input type="text" className="glass-input" style={{ flex: 1.3, fontSize: '0.72rem' }} value={editBpRepo} onChange={(e) => setEditBpRepo(e.target.value)} placeholder="Repo URL" />
                    <input type="text" className="glass-input" style={{ width: '88px', fontSize: '0.72rem' }} value={editBpCron} onChange={(e) => setEditBpCron(e.target.value)} />
                    <input
                      type="number"
                      min={1}
                      className="glass-input"
                      style={{ width: '65px', fontSize: '0.72rem' }}
                      placeholder="30"
                      value={editBpRetention}
                      onChange={(e) => setEditBpRetention(e.target.value === '' ? '' : parseInt(e.target.value, 10) || '')}
                    />
                    <button type="button" className="btn-glass btn-primary" style={{ fontSize: '0.7rem', padding: '0.24rem 0.55rem' }} onClick={() => handleSaveEditBackupPolicy(bp.id)}>Save</button>
                    <button type="button" className="btn-glass" style={{ fontSize: '0.7rem', padding: '0.24rem 0.5rem' }} onClick={() => setEditingBpId(null)}>Cancel</button>
                  </div>
                )}
              </div>
            ))}
          </div>
        </div>
      </div>
    </>
  );
};
