/**
 * Accordion item, after shadcn/ui's Accordion, built on native
 * <details>/<summary> (keyboard and screen-reader support for free, no script under the CSP).
 * The header carries a one-line summary so a closed item still says whether it needs attention.
 * Open or closed is remembered per browser under `storageKey`; until the user chooses, `defaultOpen`
 * decides (callers open an item by default when it reports a problem).
 */
import { ArrowRight, ChevronRight, type LucideIcon } from 'lucide-react';
import { Link } from '@tanstack/react-router';
import * as React from 'react';
import { cn } from '@/lib/utils';

/** The user's remembered choice for this item, or null when they have not chosen. */
function readStored(key: string): boolean | null {
  try {
    const v = localStorage.getItem(key);
    if (v === 'open') return true;
    if (v === 'closed') return false;
  } catch {
    /* storage unavailable */
  }
  return null;
}

export function AccordionItem({
  storageKey,
  title,
  icon: Icon,
  summary,
  defaultOpen = false,
  more,
  children,
  className,
  ...rest
}: {
  storageKey: string;
  title: string;
  icon: LucideIcon;
  summary?: React.ReactNode;
  defaultOpen?: boolean;
  /** A link to the full page, shown at the foot of the open item (never inside the summary). */
  more?: { to: string; label: string };
  children: React.ReactNode;
  className?: string;
} & Omit<React.DetailsHTMLAttributes<HTMLDetailsElement>, 'open' | 'onToggle' | 'title'>) {
  const [open, setOpen] = React.useState(() => readStored(storageKey) ?? defaultOpen);
  // A problem often arrives after the first render (its data was still loading), so `defaultOpen`
  // turning true later opens the item too, unless the user has chosen open or closed themselves.
  const [lastDefault, setLastDefault] = React.useState(defaultOpen);
  if (defaultOpen !== lastDefault) {
    setLastDefault(defaultOpen);
    if (defaultOpen && !open && readStored(storageKey) === null) setOpen(true);
  }
  return (
    <details
      open={open}
      onToggle={(e) => {
        const next = e.currentTarget.open;
        if (next === open) return;
        setOpen(next);
        try {
          localStorage.setItem(storageKey, next ? 'open' : 'closed');
        } catch {
          /* storage unavailable */
        }
      }}
      className={cn('group/acc', className)}
      {...rest}
    >
      <summary className="flex cursor-pointer list-none flex-wrap items-center gap-x-3 gap-y-1 px-5 py-3.5 transition-colors select-none hover:bg-surface-2/60 [&::-webkit-details-marker]:hidden">
        <ChevronRight aria-hidden="true" className="size-4 shrink-0 text-fg-subtle transition-transform duration-150 group-open/acc:rotate-90" />
        <Icon aria-hidden="true" className="size-4 shrink-0 text-fg-muted" />
        <span className="text-sm font-medium text-fg">{title}</span>
        {summary ? <span className="ml-auto flex min-w-0 flex-wrap items-center justify-end gap-2 text-xs text-fg-muted">{summary}</span> : null}
      </summary>
      <div className="px-5 pt-1 pb-5 sm:pl-12">
        {children}
        {more ? (
          <Link to={more.to as '/'} className="mt-3 inline-flex items-center gap-1 text-sm">
            {more.label} <ArrowRight aria-hidden="true" className="size-3.5" />
          </Link>
        ) : null}
      </div>
    </details>
  );
}
