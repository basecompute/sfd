/** Links that come from data (external incident URLs, evidence URIs, pack metadata) are untrusted. */

export type SafeUrl = { href: string; display: string };

export function safeExternalUrl(raw: unknown): SafeUrl | null {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (trimmed.length === 0 || trimmed.length > 4096) return null;
  // Reject anything with control or whitespace characters inside, which browsers strip
  // (`java\tscript:`), before parsing.
  // eslint-disable-next-line no-control-regex
  if (/[\u0000- \u007F-\u009F]/u.test(trimmed)) return null;
  let url: URL;
  try {
    url = new URL(trimmed);
  } catch {
    return null;
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') return null;
  if (url.username !== '' || url.password !== '') return null;
  if (url.hostname === '') return null;
  return { href: url.href, display: url.href };
}

/** Only same-origin relative paths are accepted as a return path after sign-in. */
export function safeReturnPath(raw: unknown): string {
  if (typeof raw !== 'string') return '/';
  if (!raw.startsWith('/') || raw.startsWith('//') || raw.startsWith('/\\')) return '/';
  if (raw.startsWith('/sign-in') || raw.startsWith('/setup')) return '/';
  return raw;
}
