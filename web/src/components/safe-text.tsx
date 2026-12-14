/** Rendering of untrusted strings. */
import { ExternalLink, TriangleAlert } from 'lucide-react';
import * as React from 'react';
import { cn } from '@/lib/utils';
import { formatSize, hasSuspiciousCharacters, neutralize, toDisplayString, truncate } from '@/lib/text';
import { safeExternalUrl } from '@/lib/url';

/** A single-line untrusted string (title, identifier, name). */
export function SafeText({
  value,
  max = 240,
  className,
  mono,
  expandable = true,
}: {
  value: unknown;
  max?: number;
  className?: string;
  mono?: boolean;
  expandable?: boolean;
}) {
  const [expanded, setExpanded] = React.useState(false);
  const raw = toDisplayString(value);
  const suspicious = hasSuspiciousCharacters(raw);
  const { text, truncated } = truncate(raw, expanded ? 200_000 : max);
  const shown = neutralize(text, { singleLine: true });
  return (
    <span className={cn('untrusted', mono && 'font-mono text-[0.92em]', className)} data-untrusted="">
      {shown}
      {truncated ? <span aria-hidden="true">…</span> : null}
      {suspicious ? (
        <span className="ml-1 inline-flex align-middle text-warn-fg" title="Contains hidden or direction-changing characters, shown as ⟨U+…⟩">
          <TriangleAlert aria-hidden="true" className="size-3.5" />
          <span className="sr-only">(contains hidden or direction-changing characters)</span>
        </span>
      ) : null}
      {truncated && expandable ? (
        <button
          type="button"
          className="ml-1 text-xs text-link underline"
          onClick={(e) => {
            e.preventDefault();
            e.stopPropagation();
            setExpanded(true);
          }}
        >
          show full ({formatSize(raw.length)})
        </button>
      ) : null}
    </span>
  );
}

/** A multi-line untrusted block (evidence excerpts, summaries, log lines). */
export function LongText({
  value,
  max = 4000,
  className,
  mono = false,
  label,
}: {
  value: unknown;
  max?: number;
  className?: string;
  mono?: boolean;
  label?: string;
}) {
  const [expanded, setExpanded] = React.useState(false);
  const [copied, setCopied] = React.useState(false);
  const raw = toDisplayString(value);
  const { text, truncated } = truncate(raw, expanded ? 2_000_000 : max);
  const shown = neutralize(text);
  return (
    <div className={cn('min-w-0', className)}>
      <pre
        // eslint-disable-next-line jsx-a11y/no-noninteractive-tabindex
        tabIndex={0}
        aria-label={label}
        className={cn(
          'untrusted max-h-80 overflow-auto rounded-md border border-border bg-surface-2 p-2.5 text-xs whitespace-pre-wrap',
          mono ? 'font-mono' : 'font-sans text-sm',
        )}
        data-untrusted=""
      >
        {shown}
        {truncated ? '\n…' : ''}
      </pre>
      {truncated || raw.length > 200 ? (
        <div className="mt-1 flex flex-wrap gap-3 text-xs">
          {truncated ? (
            <button type="button" className="text-link underline" onClick={() => setExpanded(true)}>
              Show full value ({formatSize(raw.length)})
            </button>
          ) : null}
          {typeof navigator !== 'undefined' && navigator.clipboard ? (
            <button
              type="button"
              className="text-link underline"
              onClick={() => {
                void navigator.clipboard.writeText(raw).then(
                  () => setCopied(true),
                  () => setCopied(false),
                );
              }}
            >
              {copied ? 'Copied' : 'Copy'}
            </button>
          ) : null}
        </div>
      ) : null}
    </div>
  );
}

/** A link that came from data. */
export function SafeLink({ href, label, className }: { href: unknown; label?: unknown; className?: string }) {
  const safe = safeExternalUrl(href);
  if (!safe) {
    return (
      <span className={cn('inline-flex flex-wrap items-baseline gap-1', className)}>
        <SafeText value={label ?? href} mono />
        <span className="text-xs text-fg-subtle">(not a web link; not opened)</span>
      </span>
    );
  }
  return (
    <span className={cn('inline-flex min-w-0 flex-wrap items-baseline gap-x-1.5', className)}>
      {label !== undefined && label !== null && label !== '' ? <SafeText value={label} /> : null}
      <a href={safe.href} target="_blank" rel="noopener noreferrer" className="inline-flex min-w-0 items-baseline gap-1 underline">
        <SafeText value={safe.display} mono expandable={false} max={160} />
        <ExternalLink aria-hidden="true" className="size-3 shrink-0 self-center" />
        <span className="sr-only">(opens in a new tab)</span>
      </a>
    </span>
  );
}
