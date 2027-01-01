export type RebootFrequency =
  | 'daily'
  | 'weekly'
  | 'biweekly'
  | 'monthly'
  | 'quarterly'
  | 'semiannual'
  | 'annually';

export type MonthlyMode = 'day_of_month' | 'nth_weekday';

export interface DeviceRebootSchedule {
  enabled: boolean;
  frequency: RebootFrequency;
  /** 24-hour local wall-clock time formatted as HH:MM */
  time: string;
  /** Valid IANA timezone name (defaults to UTC) */
  timezone: string;
  /** 0 = Sunday .. 6 = Saturday (used by weekly & biweekly) */
  dayOfWeek?: number;
  /** YYYY-MM-DD anchor date (used by biweekly to keep 14-day cadence) */
  anchorDate?: string;
  /** Used by monthly, quarterly, semiannual, annually */
  monthlyMode?: MonthlyMode;
  /** 1..31, clamped to last day of shorter months */
  dayOfMonth?: number;
  /** 1, 2, 3, 4, or -1 (Last) */
  nthWeek?: number;
  /** 0 = Sunday .. 6 = Saturday */
  nthWeekday?: number;
  /** 1..3 for quarterly, 1..6 for semiannual, 1..12 for annually */
  monthOfYear?: number;
  /** Skip firing when the device is offline at the scheduled time (default true) */
  skipIfOffline?: boolean;
  /** Only fire when pending_reboot = 1 (default false) */
  onlyIfPendingReboot?: boolean;
}

const VALID_FREQUENCIES = new Set<RebootFrequency>([
  'daily',
  'weekly',
  'biweekly',
  'monthly',
  'quarterly',
  'semiannual',
  'annually'
]);

const VALID_MONTHLY_MODES = new Set<MonthlyMode>(['day_of_month', 'nth_weekday']);
const VALID_NTH_WEEKS = new Set<number>([1, 2, 3, 4, -1]);

const WEEKDAY_NAMES = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'];
const MONTH_NAMES = [
  'January',
  'February',
  'March',
  'April',
  'May',
  'June',
  'July',
  'August',
  'September',
  'October',
  'November',
  'December'
];
const MONTH_SHORT = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

function isValidTimeZone(tz: string): boolean {
  if (!tz || typeof tz !== 'string') return false;
  try {
    Intl.DateTimeFormat('en-US', { timeZone: tz });
    return true;
  } catch {
    return false;
  }
}

function ordinal(n: number): string {
  const abs = Math.abs(Math.floor(n));
  const mod100 = abs % 100;
  if (mod100 >= 11 && mod100 <= 13) return `${abs}th`;
  switch (abs % 10) {
    case 1:
      return `${abs}st`;
    case 2:
      return `${abs}nd`;
    case 3:
      return `${abs}rd`;
    default:
      return `${abs}th`;
  }
}

function daysInMonth(year: number, month1To12: number): number {
  return new Date(Date.UTC(year, month1To12, 0)).getUTCDate();
}

function pad2(n: number): string {
  return String(n).padStart(2, '0');
}

function todayYmdUtc(): string {
  const now = new Date();
  return `${now.getUTCFullYear()}-${pad2(now.getUTCMonth() + 1)}-${pad2(now.getUTCDate())}`;
}

interface ZonedParts {
  year: number;
  month: number; // 1..12
  day: number; // 1..31
  hour: number; // 0..23
  minute: number; // 0..59
  second: number; // 0..59
  weekday: number; // 0..6 (Sunday..Saturday)
}

function getZonedParts(utcMs: number, timeZone: string): ZonedParts {
  const fmt = new Intl.DateTimeFormat('en-US', {
    timeZone,
    hour12: false,
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    weekday: 'short'
  });
  const parts = fmt.formatToParts(new Date(utcMs));
  const map: Record<string, string> = {};
  for (const p of parts) {
    if (p.type !== 'literal') map[p.type] = p.value;
  }
  const weekdayMap: Record<string, number> = {
    Sun: 0,
    Mon: 1,
    Tue: 2,
    Wed: 3,
    Thu: 4,
    Fri: 5,
    Sat: 6
  };
  const rawHour = Number(map.hour || 0);
  return {
    year: Number(map.year || 1970),
    month: Number(map.month || 1),
    day: Number(map.day || 1),
    hour: rawHour === 24 ? 0 : rawHour % 24,
    minute: Number(map.minute || 0),
    second: Number(map.second || 0),
    weekday: weekdayMap[map.weekday || 'Sun'] ?? 0
  };
}

/**
 * Convert a wall-clock date/time in an IANA timezone to a UTC timestamp (ms).
 * Uses a 2-pass offset refinement to handle DST transitions accurately.
 */
function zonedLocalToUtcMs(
  year: number,
  month1To12: number,
  day: number,
  hour: number,
  minute: number,
  timeZone: string
): number {
  const targetAsUtcMs = Date.UTC(year, month1To12 - 1, day, hour, minute, 0, 0);
  let guess = targetAsUtcMs;
  for (let i = 0; i < 3; i++) {
    const p = getZonedParts(guess, timeZone);
    const guessAsUtcMs = Date.UTC(p.year, p.month - 1, p.day, p.hour, p.minute, p.second, 0);
    const diff = targetAsUtcMs - guessAsUtcMs;
    if (diff === 0) break;
    guess += diff;
  }
  return guess;
}

/**
 * Resolve the target day-of-month (1..daysInMonth) for a given year/month
 * using either fixed day-of-month (clamped) or Nth weekday (1..4 or -1 Last).
 */
function resolveMonthTargetDay(
  year: number,
  month1To12: number,
  schedule: DeviceRebootSchedule
): number {
  const maxDay = daysInMonth(year, month1To12);
  if (schedule.monthlyMode === 'nth_weekday') {
    const targetWeekday = Math.max(0, Math.min(6, Number(schedule.nthWeekday ?? 0)));
    const nthWeek = schedule.nthWeek ?? 1;
    if (nthWeek === -1) {
      const lastDow = new Date(Date.UTC(year, month1To12 - 1, maxDay)).getUTCDay();
      const offset = (lastDow - targetWeekday + 7) % 7;
      return maxDay - offset;
    }
    const clampedNth = Math.max(1, Math.min(4, nthWeek));
    const firstDow = new Date(Date.UTC(year, month1To12 - 1, 1)).getUTCDay();
    const firstMatch = 1 + ((targetWeekday - firstDow + 7) % 7);
    const day = firstMatch + (clampedNth - 1) * 7;
    return day > maxDay ? day - 7 : day;
  }
  const fixedDay = Math.max(1, Math.min(31, Number(schedule.dayOfMonth ?? 1)));
  return Math.min(fixedDay, maxDay);
}

function getAllowedMonths(schedule: DeviceRebootSchedule): number[] {
  switch (schedule.frequency) {
    case 'quarterly': {
      const offset = Math.max(1, Math.min(3, Number(schedule.monthOfYear ?? 1)));
      return [offset, offset + 3, offset + 6, offset + 9];
    }
    case 'semiannual': {
      const offset = Math.max(1, Math.min(6, Number(schedule.monthOfYear ?? 1)));
      return [offset, offset + 6];
    }
    case 'annually': {
      const m = Math.max(1, Math.min(12, Number(schedule.monthOfYear ?? 1)));
      return [m];
    }
    default:
      return [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
  }
}

export function normalizeAndValidateRebootSchedule(
  input: unknown
): { schedule: DeviceRebootSchedule | null; error?: string } {
  if (input === null || input === undefined) {
    return { schedule: null };
  }
  if (typeof input !== 'object' || Array.isArray(input)) {
    return { schedule: null, error: 'Reboot schedule must be an object or null.' };
  }

  const raw = input as Record<string, unknown>;
  const enabled = Boolean(raw.enabled);
  const frequencyRaw = String(raw.frequency || 'weekly').toLowerCase().trim() as RebootFrequency;
  if (!VALID_FREQUENCIES.has(frequencyRaw)) {
    return { schedule: null, error: `Unsupported reboot frequency: "${frequencyRaw}".` };
  }

  const timeRaw = String(raw.time || '03:00').trim();
  const timeMatch = /^([01]\d|2[0-3]):([0-5]\d)$/.exec(timeRaw);
  if (!timeMatch) {
    return { schedule: null, error: 'Time must be in 24-hour HH:MM format (00:00 to 23:59).' };
  }
  const time = `${timeMatch[1]}:${timeMatch[2]}`;

  const tzRaw = String(raw.timezone || 'UTC').trim() || 'UTC';
  if (!isValidTimeZone(tzRaw)) {
    return { schedule: null, error: `Invalid IANA timezone: "${tzRaw}".` };
  }

  const schedule: DeviceRebootSchedule = {
    enabled,
    frequency: frequencyRaw,
    time,
    timezone: tzRaw,
    skipIfOffline: raw.skipIfOffline === undefined ? true : Boolean(raw.skipIfOffline),
    onlyIfPendingReboot: Boolean(raw.onlyIfPendingReboot)
  };

  if (frequencyRaw === 'weekly' || frequencyRaw === 'biweekly') {
    const dow = Number(raw.dayOfWeek ?? 0);
    if (!Number.isInteger(dow) || dow < 0 || dow > 6) {
      return { schedule: null, error: 'dayOfWeek must be an integer between 0 (Sunday) and 6 (Saturday).' };
    }
    schedule.dayOfWeek = dow;
    if (frequencyRaw === 'biweekly') {
      const anchorRaw = raw.anchorDate ? String(raw.anchorDate).trim() : todayYmdUtc();
      if (!/^\d{4}-\d{2}-\d{2}$/.test(anchorRaw)) {
        return { schedule: null, error: 'anchorDate must be in YYYY-MM-DD format.' };
      }
      const [ay, am, ad] = anchorRaw.split('-').map(Number);
      const check = new Date(Date.UTC(ay, am - 1, ad));
      if (
        check.getUTCFullYear() !== ay ||
        check.getUTCMonth() + 1 !== am ||
        check.getUTCDate() !== ad
      ) {
        return { schedule: null, error: `Invalid anchorDate: "${anchorRaw}".` };
      }
      schedule.anchorDate = anchorRaw;
    }
  }

  if (
    frequencyRaw === 'monthly' ||
    frequencyRaw === 'quarterly' ||
    frequencyRaw === 'semiannual' ||
    frequencyRaw === 'annually'
  ) {
    const modeRaw = String(raw.monthlyMode || 'day_of_month').trim() as MonthlyMode;
    if (!VALID_MONTHLY_MODES.has(modeRaw)) {
      return { schedule: null, error: `Invalid monthlyMode: "${modeRaw}".` };
    }
    schedule.monthlyMode = modeRaw;
    if (modeRaw === 'day_of_month') {
      const dom = Number(raw.dayOfMonth ?? 1);
      if (!Number.isInteger(dom) || dom < 1 || dom > 31) {
        return { schedule: null, error: 'dayOfMonth must be an integer between 1 and 31.' };
      }
      schedule.dayOfMonth = dom;
    } else {
      const nth = Number(raw.nthWeek ?? 1);
      if (!VALID_NTH_WEEKS.has(nth)) {
        return { schedule: null, error: 'nthWeek must be 1, 2, 3, 4, or -1 (Last).' };
      }
      const dow = Number(raw.nthWeekday ?? 0);
      if (!Number.isInteger(dow) || dow < 0 || dow > 6) {
        return { schedule: null, error: 'nthWeekday must be an integer between 0 (Sunday) and 6 (Saturday).' };
      }
      schedule.nthWeek = nth;
      schedule.nthWeekday = dow;
    }

    if (frequencyRaw === 'quarterly') {
      const m = Number(raw.monthOfYear ?? 1);
      if (!Number.isInteger(m) || m < 1 || m > 3) {
        return { schedule: null, error: 'monthOfYear for quarterly must be 1, 2, or 3.' };
      }
      schedule.monthOfYear = m;
    } else if (frequencyRaw === 'semiannual') {
      const m = Number(raw.monthOfYear ?? 1);
      if (!Number.isInteger(m) || m < 1 || m > 6) {
        return { schedule: null, error: 'monthOfYear for semiannual must be between 1 and 6.' };
      }
      schedule.monthOfYear = m;
    } else if (frequencyRaw === 'annually') {
      const m = Number(raw.monthOfYear ?? 1);
      if (!Number.isInteger(m) || m < 1 || m > 12) {
        return { schedule: null, error: 'monthOfYear for annually must be between 1 and 12.' };
      }
      schedule.monthOfYear = m;
    }
  }

  return { schedule };
}

export function parseStoredRebootSchedule(raw: string | null | undefined): DeviceRebootSchedule | null {
  if (!raw || typeof raw !== 'string') return null;
  try {
    const parsed = JSON.parse(raw);
    const { schedule } = normalizeAndValidateRebootSchedule(parsed);
    return schedule;
  } catch {
    return null;
  }
}

export function computeNextRebootRunIso(
  schedule: DeviceRebootSchedule | null,
  afterDate: Date = new Date()
): string | null {
  if (!schedule || !schedule.enabled) return null;
  const tz = isValidTimeZone(schedule.timezone) ? schedule.timezone : 'UTC';
  const [hourStr, minStr] = (schedule.time || '03:00').split(':');
  const hour = Number(hourStr);
  const minute = Number(minStr);
  if (!Number.isFinite(hour) || !Number.isFinite(minute)) return null;

  const afterMs = afterDate.getTime();
  const startParts = getZonedParts(afterMs, tz);

  if (schedule.frequency === 'daily') {
    for (let addDays = 0; addDays <= 3; addDays++) {
      const d = new Date(Date.UTC(startParts.year, startParts.month - 1, startParts.day + addDays));
      const candidateMs = zonedLocalToUtcMs(
        d.getUTCFullYear(),
        d.getUTCMonth() + 1,
        d.getUTCDate(),
        hour,
        minute,
        tz
      );
      if (candidateMs > afterMs) return new Date(candidateMs).toISOString();
    }
    return null;
  }

  if (schedule.frequency === 'weekly') {
    const targetDow = Math.max(0, Math.min(6, Number(schedule.dayOfWeek ?? 0)));
    for (let addDays = 0; addDays <= 14; addDays++) {
      const d = new Date(Date.UTC(startParts.year, startParts.month - 1, startParts.day + addDays));
      if (d.getUTCDay() !== targetDow) continue;
      const candidateMs = zonedLocalToUtcMs(
        d.getUTCFullYear(),
        d.getUTCMonth() + 1,
        d.getUTCDate(),
        hour,
        minute,
        tz
      );
      if (candidateMs > afterMs) return new Date(candidateMs).toISOString();
    }
    return null;
  }

  if (schedule.frequency === 'biweekly') {
    const targetDow = Math.max(0, Math.min(6, Number(schedule.dayOfWeek ?? 0)));
    const anchorStr = schedule.anchorDate || todayYmdUtc();
    const [ay, am, ad] = anchorStr.split('-').map(Number);
    const anchorDateUtc = Date.UTC(ay, am - 1, ad);
    const anchorDow = new Date(anchorDateUtc).getUTCDay();
    const alignOffsetDays = (targetDow - anchorDow + 7) % 7;
    const alignedAnchorDayMs = anchorDateUtc + alignOffsetDays * 86_400_000;

    const startDayMs = Date.UTC(startParts.year, startParts.month - 1, startParts.day);
    const daysSince = Math.floor((startDayMs - alignedAnchorDayMs) / 86_400_000);
    let stepIndex = daysSince <= 0 ? 0 : Math.floor(daysSince / 14);
    for (let i = 0; i < 6; i++) {
      const dayMs = alignedAnchorDayMs + (stepIndex + i) * 14 * 86_400_000;
      const d = new Date(dayMs);
      const candidateMs = zonedLocalToUtcMs(
        d.getUTCFullYear(),
        d.getUTCMonth() + 1,
        d.getUTCDate(),
        hour,
        minute,
        tz
      );
      if (candidateMs > afterMs) return new Date(candidateMs).toISOString();
    }
    return null;
  }

  // monthly / quarterly / semiannual / annually
  const allowedMonths = getAllowedMonths(schedule);
  for (let yearOffset = 0; yearOffset <= 2; yearOffset++) {
    const year = startParts.year + yearOffset;
    for (const month of allowedMonths) {
      if (yearOffset === 0 && month < startParts.month) continue;
      const day = resolveMonthTargetDay(year, month, schedule);
      const candidateMs = zonedLocalToUtcMs(year, month, day, hour, minute, tz);
      if (candidateMs > afterMs) return new Date(candidateMs).toISOString();
    }
  }
  return null;
}

export function formatRebootScheduleSummary(schedule: DeviceRebootSchedule | null): string | null {
  if (!schedule || !schedule.enabled) return null;
  const tz = schedule.timezone || 'UTC';
  const timePart = `at ${schedule.time} (${tz})`;

  const describeMonthDay = (): string => {
    if (schedule.monthlyMode === 'nth_weekday') {
      const nthLabel = schedule.nthWeek === -1 ? 'last' : ordinal(schedule.nthWeek ?? 1);
      const dowLabel = WEEKDAY_NAMES[Math.max(0, Math.min(6, schedule.nthWeekday ?? 0))];
      return `the ${nthLabel} ${dowLabel}`;
    }
    return `the ${ordinal(schedule.dayOfMonth ?? 1)}`;
  };

  switch (schedule.frequency) {
    case 'daily':
      return `Daily ${timePart}`;
    case 'weekly': {
      const dowLabel = WEEKDAY_NAMES[Math.max(0, Math.min(6, schedule.dayOfWeek ?? 0))];
      return `Weekly on ${dowLabel} ${timePart}`;
    }
    case 'biweekly': {
      const dowLabel = WEEKDAY_NAMES[Math.max(0, Math.min(6, schedule.dayOfWeek ?? 0))];
      return `Biweekly on ${dowLabel} ${timePart}`;
    }
    case 'monthly':
      return `Monthly on ${describeMonthDay()} ${timePart}`;
    case 'quarterly': {
      const months = getAllowedMonths(schedule).map((m) => MONTH_SHORT[m - 1]).join(', ');
      return `Quarterly (${months}) on ${describeMonthDay()} ${timePart}`;
    }
    case 'semiannual': {
      const months = getAllowedMonths(schedule).map((m) => MONTH_SHORT[m - 1]).join(' & ');
      return `Semiannually (${months}) on ${describeMonthDay()} ${timePart}`;
    }
    case 'annually': {
      const monthName = MONTH_NAMES[Math.max(0, Math.min(11, (schedule.monthOfYear ?? 1) - 1))];
      return `Annually in ${monthName} on ${describeMonthDay()} ${timePart}`;
    }
    default:
      return null;
  }
}
