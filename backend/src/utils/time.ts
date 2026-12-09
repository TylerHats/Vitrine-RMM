/**
 * Parses SQLite UTC timestamps (`YYYY-MM-DD HH:MM:SS`) and ISO-8601 strings consistently as UTC.
 * SQLite's `CURRENT_TIMESTAMP` omits a trailing `Z`; passing it directly to `new Date(...)`
 * causes JavaScript to interpret it in the host's local timezone.
 */
export function parseUtcSqlTimestampMs(ts?: string | null): number {
  const raw = String(ts || '').trim();
  if (!raw) return Number.NaN;
  if (/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}(?:\.\d+)?$/.test(raw)) {
    return Date.parse(raw.replace(' ', 'T') + 'Z');
  }
  if (/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?$/.test(raw)) {
    return Date.parse(raw + 'Z');
  }
  return Date.parse(raw);
}

export function formatUtcSqlTimestamp(date: Date = new Date()): string {
  return date.toISOString().slice(0, 19).replace('T', ' ');
}
