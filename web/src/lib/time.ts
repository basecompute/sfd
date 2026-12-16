/** Time formatting. */

const absFmt = new Intl.DateTimeFormat(undefined, {
  year: 'numeric',
  month: 'short',
  day: '2-digit',
  hour: '2-digit',
  minute: '2-digit',
  second: '2-digit',
  hour12: false,
});

const timeFmt = new Intl.DateTimeFormat(undefined, {
  hour: '2-digit',
  minute: '2-digit',
  second: '2-digit',
  hour12: false,
});

export function parseTime(value: string | number | Date | null | undefined): Date | null {
  if (value === null || value === undefined) return null;
  const d = value instanceof Date ? value : new Date(value);
  return Number.isNaN(d.getTime()) ? null : d;
}

export function formatAbsolute(value: string | number | Date | null | undefined): string {
  const d = parseTime(value);
  return d ? absFmt.format(d) : '—';
}

const shortFmt = new Intl.DateTimeFormat(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', hour12: false });

/** "16 Dec, 10:18": for ranges, where seconds and the year are noise. */
export function formatShort(value: string | number | Date | null | undefined): string {
  const d = parseTime(value);
  return d ? shortFmt.format(d) : '—';
}

const dayFmt = new Intl.DateTimeFormat(undefined, { year: 'numeric', month: 'short', day: '2-digit' });

/** "17 Dec 2026": the day alone, for a cell that puts the clock time on a second line. */
export function formatDay(value: string | number | Date | null | undefined): string {
  const d = parseTime(value);
  return d ? dayFmt.format(d) : '—';
}

export function formatClock(value: string | number | Date | null | undefined): string {
  const d = parseTime(value);
  return d ? timeFmt.format(d) : '—';
}

export function formatIso(value: string | number | Date | null | undefined): string {
  const d = parseTime(value);
  return d ? d.toISOString() : '';
}

/** "12 s ago", "5 min ago", "3 h ago", "2 d ago"; future values read "in …". */
export function formatRelative(value: string | number | Date | null | undefined, now: number = Date.now()): string {
  const d = parseTime(value);
  if (!d) return 'never';
  const diff = Math.round((now - d.getTime()) / 1000);
  const abs = Math.abs(diff);
  let text: string;
  if (abs < 5) return 'just now';
  if (abs < 60) text = `${abs} s`;
  else if (abs < 3600) text = `${Math.floor(abs / 60)} min`;
  else if (abs < 86400) text = `${Math.floor(abs / 3600)} h`;
  else text = `${Math.floor(abs / 86400)} d`;
  return diff >= 0 ? `${text} ago` : `in ${text}`;
}

/** Seconds to a compact duration such as "4 min 10 s" or "2 h". */
export function formatDuration(seconds: number | null | undefined): string {
  if (seconds === null || seconds === undefined || !Number.isFinite(seconds)) return '—';
  const s = Math.max(0, Math.round(seconds));
  if (s < 60) return `${s} s`;
  if (s < 3600) {
    const m = Math.floor(s / 60);
    const r = s % 60;
    return r ? `${m} min ${r} s` : `${m} min`;
  }
  if (s < 86400) {
    const h = Math.floor(s / 3600);
    const m = Math.floor((s % 3600) / 60);
    return m ? `${h} h ${m} min` : `${h} h`;
  }
  const d = Math.floor(s / 86400);
  const h = Math.floor((s % 86400) / 3600);
  return h ? `${d} d ${h} h` : `${d} d`;
}

export const TIME_RANGES = [
  { value: '1h', label: 'Last hour', seconds: 3600 },
  { value: '24h', label: 'Last 24 hours', seconds: 86400 },
  { value: '7d', label: 'Last 7 days', seconds: 7 * 86400 },
  { value: '30d', label: 'Last 30 days', seconds: 30 * 86400 },
] as const;

export type TimeRangeValue = (typeof TIME_RANGES)[number]['value'];

export function isTimeRange(v: unknown): v is TimeRangeValue {
  return TIME_RANGES.some((r) => r.value === v);
}

export function timeRangeStart(range: TimeRangeValue, now: number = Date.now()): string {
  const r = TIME_RANGES.find((x) => x.value === range) ?? TIME_RANGES[1];
  return new Date(now - r.seconds * 1000).toISOString();
}
