import crypto from 'crypto';
import { db } from '../../db/index.js';
import { encryptVaultSecret } from '../vault/index.js';

export interface ScriptCustomFieldExtractionConfig {
  custom_field_key?: string | null;
  custom_field_mode?: string | null;
  custom_field_pattern?: string | null;
}

export interface IngestedCustomFieldUpdate {
  key: string;
  label: string;
  value: string;
  source: 'marker' | 'json' | 'regex' | 'raw';
}

function sanitizeFieldKey(raw: string): string | null {
  const cleaned = String(raw || '')
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9_.-]+/g, '_')
    .replace(/^_+|_+$/g, '');
  if (!cleaned || cleaned.length > 64) return null;
  return cleaned;
}

function upsertDeviceCustomFieldValue(deviceId: string, rawKey: string, rawValue: unknown): { key: string; label: string; value: string } | null {
  const key = sanitizeFieldKey(rawKey);
  if (!key || !deviceId) return null;

  let def = db
    .prepare('SELECT id, key, label, field_type FROM custom_field_definitions WHERE LOWER(key) = LOWER(?) LIMIT 1')
    .get(key) as { id: string; key: string; label: string; field_type: string } | undefined;

  if (!def) {
    const defId = `cf-${crypto.randomUUID()}`;
    const label = key
      .split('_')
      .filter(Boolean)
      .map((p) => p.charAt(0).toUpperCase() + p.slice(1))
      .join(' ') || key;
    db.prepare(`
      INSERT OR IGNORE INTO custom_field_definitions (id, key, label, category, field_type, scope, description)
      VALUES (?, ?, ?, 'Script Automation', 'text', 'device', 'Auto-created from script custom field ingestion')
    `).run(defId, key, label);
    def = db
      .prepare('SELECT id, key, label, field_type FROM custom_field_definitions WHERE LOWER(key) = LOWER(?) LIMIT 1')
      .get(key) as { id: string; key: string; label: string; field_type: string } | undefined;
  }
  if (!def) return null;

  const stringVal =
    typeof rawValue === 'string'
      ? rawValue.trim()
      : typeof rawValue === 'number' || typeof rawValue === 'boolean'
        ? String(rawValue)
        : JSON.stringify(rawValue);

  const boundedVal = stringVal.slice(0, 8192);
  const storedVal = def.field_type === 'secret' ? encryptVaultSecret(boundedVal) : boundedVal;

  const existing = db
    .prepare('SELECT id FROM custom_field_values WHERE field_id = ? AND entity_id = ?')
    .get(def.id, deviceId) as { id: string } | undefined;

  if (existing) {
    db.prepare('UPDATE custom_field_values SET value = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?').run(storedVal, existing.id);
  } else {
    db.prepare(`
      INSERT INTO custom_field_values (id, field_id, entity_id, value, updated_at)
      VALUES (?, ?, ?, ?, CURRENT_TIMESTAMP)
    `).run(`cfv-${crypto.randomUUID()}`, def.id, deviceId, storedVal);
  }

  return {
    key: def.key,
    label: def.label,
    value: def.field_type === 'secret' ? '[Encrypted]' : boundedVal
  };
}

/**
 * Extract custom field values from script stdout using:
 * 1) Explicit inline markers: `VITRINE_CF_SET:<key>=<value>` or `CF_SET:<key>=<value>`
 * 2) Optional script-level extraction rule (`custom_field_key`, `custom_field_mode`, `custom_field_pattern`):
 *    - `raw`: sets `custom_field_key` to trimmed stdout
 *    - `regex`: extracts first capture group (or full match) via `custom_field_pattern`
 *    - `json`: parses JSON object from stdout (extracting every key or `custom_field_pattern` dot-path into `custom_field_key`)
 *    - `markers` (default): scans inline markers and optional `VITRINE_CF_JSON:{...}` lines
 */
export function ingestScriptCustomFieldsFromOutput(
  deviceId: string,
  stdout: string,
  config?: ScriptCustomFieldExtractionConfig | null
): IngestedCustomFieldUpdate[] {
  const output = String(stdout || '');
  if (!deviceId || !output.trim()) return [];

  const updates: IngestedCustomFieldUpdate[] = [];
  const lines = output.split(/\r?\n/);

  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed) continue;

    const markerMatch = trimmed.match(/^(?:VITRINE_CF_SET|CF_SET):([a-zA-Z0-9_.-]+)=(.*)$/);
    if (markerMatch) {
      const updated = upsertDeviceCustomFieldValue(deviceId, markerMatch[1], markerMatch[2]);
      if (updated) updates.push({ ...updated, source: 'marker' });
      continue;
    }

    const jsonMarker = trimmed.match(/^(?:VITRINE_CF_JSON|CF_JSON):(\{.*\})$/);
    if (jsonMarker) {
      try {
        const parsed = JSON.parse(jsonMarker[1]);
        if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
          for (const [k, v] of Object.entries(parsed)) {
            const updated = upsertDeviceCustomFieldValue(deviceId, k, v);
            if (updated) updates.push({ ...updated, source: 'json' });
          }
        }
      } catch {
        // Ignore malformed inline JSON lines
      }
    }
  }

  const mode = String(config?.custom_field_mode || 'markers').toLowerCase();
  const targetKey = String(config?.custom_field_key || '').trim();
  const pattern = String(config?.custom_field_pattern || '').trim();

  if (mode === 'raw' && targetKey) {
    const updated = upsertDeviceCustomFieldValue(deviceId, targetKey, output.trim());
    if (updated) updates.push({ ...updated, source: 'raw' });
  } else if (mode === 'regex' && targetKey && pattern) {
    // ReDoS protection: bound pattern complexity and target slice length
    const looksUnsafeReDos =
      pattern.length > 200 ||
      /\((?:[^()\\]|\\.)*[+*?][^)]*\)\s*[+*{]/.test(pattern) ||
      /([+*?])\s*\1/.test(pattern) ||
      /(\[[^\]]+\])\s*[+*]\s*\1/.test(pattern);
    if (!looksUnsafeReDos) {
      try {
        const re = new RegExp(pattern, 'm');
        const m = output.slice(0, 65_536).match(re);
        if (m) {
          const extracted = m[1] !== undefined ? m[1] : m[0];
          const updated = upsertDeviceCustomFieldValue(deviceId, targetKey, extracted);
          if (updated) updates.push({ ...updated, source: 'regex' });
        }
      } catch {
        // Ignore invalid user regex without breaking execution
      }
    }
  } else if (mode === 'json') {
    const trimmedOutput = output.trim();
    const jsonStart = trimmedOutput.indexOf('{');
    const jsonEnd = trimmedOutput.lastIndexOf('}');
    if (jsonStart >= 0 && jsonEnd > jsonStart) {
      try {
        const parsed = JSON.parse(trimmedOutput.slice(jsonStart, jsonEnd + 1));
        if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
          if (targetKey && pattern) {
            const pathParts = pattern.split('.').filter(Boolean);
            let cur: any = parsed;
            for (const part of pathParts) {
              if (cur && typeof cur === 'object' && part in cur) cur = cur[part];
              else {
                cur = undefined;
                break;
              }
            }
            if (cur !== undefined) {
              const updated = upsertDeviceCustomFieldValue(deviceId, targetKey, cur);
              if (updated) updates.push({ ...updated, source: 'json' });
            }
          } else {
            for (const [k, v] of Object.entries(parsed)) {
              const updated = upsertDeviceCustomFieldValue(deviceId, k, v);
              if (updated) updates.push({ ...updated, source: 'json' });
            }
          }
        }
      } catch {
        // Not valid JSON output
      }
    }
  }

  return updates;
}

export function ensureInitialScriptVersion(scriptRow: {
  id: string;
  name?: string;
  language?: string;
  code?: string;
  created_at?: string;
}): void {
  if (!scriptRow?.id || scriptRow.code === undefined) return;
  const existing = db
    .prepare('SELECT COUNT(*) as c FROM script_versions WHERE script_id = ?')
    .get(scriptRow.id) as { c: number };
  if ((existing?.c || 0) === 0) {
    db.prepare(`
      INSERT INTO script_versions (id, script_id, version_number, name, language, code, change_note, created_by, created_at)
      VALUES (?, ?, 1, ?, ?, ?, 'Initial version baseline', 'system', COALESCE(?, CURRENT_TIMESTAMP))
    `).run(
      `sv-${crypto.randomUUID()}`,
      scriptRow.id,
      String(scriptRow.name || ''),
      String(scriptRow.language || 'powershell'),
      String(scriptRow.code || ''),
      scriptRow.created_at || null
    );
  }
}

export function recordScriptVersion(params: {
  scriptId: string;
  name: string;
  language: string;
  code: string;
  changeNote?: string;
  createdBy?: string;
}): { id: string; version_number: number } {
  const maxRow = db
    .prepare('SELECT COALESCE(MAX(version_number), 0) as max_v FROM script_versions WHERE script_id = ?')
    .get(params.scriptId) as { max_v: number };
  const nextVer = Number(maxRow?.max_v || 0) + 1;
  const id = `sv-${crypto.randomUUID()}`;
  db.prepare(`
    INSERT INTO script_versions (id, script_id, version_number, name, language, code, change_note, created_by)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    id,
    params.scriptId,
    nextVer,
    params.name,
    params.language,
    params.code,
    String(params.changeNote || '').trim(),
    String(params.createdBy || 'system')
  );
  return { id, version_number: nextVer };
}

export function rollbackScriptToVersion(
  scriptId: string,
  versionId: string,
  actorUsername: string
): { success: boolean; script?: any; newVersion?: number; restoredFromVersion?: number; error?: string } {
  const script = db.prepare('SELECT * FROM scripts WHERE id = ?').get(scriptId) as any;
  if (!script) return { success: false, error: 'Script not found' };

  const target = db
    .prepare('SELECT * FROM script_versions WHERE id = ? AND script_id = ?')
    .get(versionId, scriptId) as any;
  if (!target) return { success: false, error: 'Script version not found' };

  ensureInitialScriptVersion(script);

  db.prepare(`
    UPDATE scripts
    SET name = COALESCE(NULLIF(?, ''), name),
        language = COALESCE(NULLIF(?, ''), language),
        code = ?,
        updated_at = CURRENT_TIMESTAMP
    WHERE id = ?
  `).run(target.name, target.language, target.code, scriptId);

  const created = recordScriptVersion({
    scriptId,
    name: target.name || script.name,
    language: target.language || script.language,
    code: target.code,
    changeNote: `Rolled back to v${target.version_number}`,
    createdBy: actorUsername
  });

  const updated = db.prepare('SELECT * FROM scripts WHERE id = ?').get(scriptId);
  return {
    success: true,
    script: updated,
    newVersion: created.version_number,
    restoredFromVersion: target.version_number
  };
}
