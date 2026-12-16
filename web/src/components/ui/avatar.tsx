/** Avatar fallback, after shadcn/ui's Avatar: initials on a muted circle (no remote images under the CSP). */
import { stripSuspicious } from '@/lib/text';
import { cn } from '@/lib/utils';

/**
 * Up to two initials from an untrusted name. Hidden, direction-changing and control characters are
 * dropped first (two letters have no room for a ⟨U+…⟩ marker), and letters are taken by code point
 * so a character outside the BMP is never split in half.
 */
export function initials(name: string): string {
  const clean = stripSuspicious(name).trim();
  const parts = clean.split(/[\s._-]+/).filter(Boolean);
  const first = (s: string | undefined) => Array.from(s ?? '')[0] ?? '';
  const letters = parts.length > 1 ? `${first(parts[0])}${first(parts[1])}` : Array.from(clean).slice(0, 2).join('');
  return letters.toUpperCase() || '?';
}

export function Avatar({ name, className }: { name: string; className?: string }) {
  return (
    <span aria-hidden="true" className={cn('flex size-8 shrink-0 items-center justify-center rounded-lg bg-surface-3 text-xs font-semibold text-fg', className)}>
      {initials(name)}
    </span>
  );
}
