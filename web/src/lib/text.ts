/** Untrusted text handling. */

const BIDI = '\u061C\u200E\u200F\u202A-\u202E\u2066-\u2069';
const INVISIBLE = '\u00AD\u034F\u115F\u1160\u17B4\u17B5\u180B-\u180F\u200B-\u200D\u2060-\u2064\u206A-\u206F\u3164\uFE00-\uFE0F\uFEFF\uFFA0\uFFF9-\uFFFB';
const CONTROL = '\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F';

// The classes deliberately list combining and variation-selector code points on their own.
// eslint-disable-next-line no-misleading-character-class
const SUSPICIOUS = new RegExp(`[${BIDI}${INVISIBLE}${CONTROL}]`, 'gu');
// eslint-disable-next-line no-misleading-character-class
const SUSPICIOUS_TEST = new RegExp(`[${BIDI}${INVISIBLE}${CONTROL}]`, 'u');
/** Line breaks, for strings that must stay on one line (titles, identifiers). */
const LINE_BREAKS = /[\r\n\u2028\u2029\u0085]+/gu;

function marker(ch: string): string {
  const cp = ch.codePointAt(0) ?? 0;
  return `⟨U+${cp.toString(16).toUpperCase().padStart(4, '0')}⟩`;
}

/** True when the string contains characters that `neutralize` would replace. */
export function hasSuspiciousCharacters(value: string): boolean {
  return SUSPICIOUS_TEST.test(value);
}

/** Drops the characters that `neutralize` would mark, for places too small to show a marker (avatar initials). */
export function stripSuspicious(value: string): string {
  return value.replace(SUSPICIOUS, '');
}

/** Replaces bidi controls, invisible characters and control characters with visible markers. */
export function neutralize(value: string, options: { singleLine?: boolean } = {}): string {
  let out = value.replace(SUSPICIOUS, marker);
  if (options.singleLine) out = out.replace(LINE_BREAKS, ' ');
  return out;
}

/** Converts any value to a display string without ever producing markup. */
export function toDisplayString(value: unknown): string {
  if (value === null || value === undefined) return '';
  if (typeof value === 'string') return value;
  if (typeof value === 'number' || typeof value === 'boolean' || typeof value === 'bigint') {
    return String(value);
  }
  try {
    return JSON.stringify(value, null, 2) ?? '';
  } catch {
    return '[unserialisable value]';
  }
}

/** Truncates to at most `max` UTF-16 code units without splitting a surrogate pair. */
export function truncate(value: string, max: number): { text: string; truncated: boolean } {
  if (value.length <= max) return { text: value, truncated: false };
  let end = max;
  const code = value.charCodeAt(end - 1);
  if (code >= 0xd800 && code <= 0xdbff) end -= 1;
  return { text: value.slice(0, end), truncated: true };
}

/** A human-readable size for a string length, e.g. "1.2 MB". */
export function formatSize(chars: number): string {
  if (chars < 1000) return `${chars} characters`;
  if (chars < 1_000_000) return `${(chars / 1000).toFixed(1)} k characters`;
  return `${(chars / 1_000_000).toFixed(1)} M characters`;
}

/** Turns an identifier such as `false_positive` or `security.suspected_beaconing` into words. */
export function humanize(value: string): string {
  const words = value.replace(/[._-]+/g, ' ').trim();
  if (!words) return value;
  return words.charAt(0).toUpperCase() + words.slice(1);
}

/** Display text for an arbitrary JSON value from the API (never `[object Object]`). */
export function txt(v: unknown, fallback = '—'): string {
  if (v === null || v === undefined) return fallback;
  if (typeof v === 'string') return v;
  if (typeof v === 'number' || typeof v === 'boolean' || typeof v === 'bigint') return String(v);
  try {
    return JSON.stringify(v);
  } catch {
    return fallback;
  }
}
