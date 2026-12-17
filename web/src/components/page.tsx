/** Page scaffolding shared by every page: heading, description, actions and sections. */
import * as React from 'react';
import { cn } from '@/lib/utils';

export function PageHeader({
  title,
  description,
  actions,
  meta,
  className,
}: {
  title: React.ReactNode;
  description?: React.ReactNode;
  actions?: React.ReactNode;
  meta?: React.ReactNode;
  className?: string;
}) {
  return (
    <header className={cn('mb-6 flex flex-wrap items-end justify-between gap-x-6 gap-y-3', className)}>
      {/* Full width below lg, so the actions wrap under the description instead of squeezing it. */}
      <div className="min-w-0 basis-full lg:basis-0 lg:flex-1">
        <h1 className="text-[2rem] leading-tight font-semibold tracking-tight text-fg">{title}</h1>
        {description ? <p className="mt-2 max-w-3xl text-base text-fg-muted">{description}</p> : null}
        {meta ? <div className="mt-1.5 flex flex-wrap items-center gap-2">{meta}</div> : null}
      </div>
      {actions ? <div className="flex flex-wrap items-center gap-2">{actions}</div> : null}
    </header>
  );
}

/**
 * The line under a page's title: when its data was updated (and any counts) at the left, the page's own
 * controls at the right, centred on one row. It is always a control's height, so the gap from the title
 * to "Updated …" is the same on every page. Use with `PageHeader className={pageHeaderWithStatus}`.
 */
export function PageStatus({ children, actions, className }: { children?: React.ReactNode; actions?: React.ReactNode; className?: string }) {
  return (
    <div className={cn('mb-4 flex min-h-8 flex-wrap items-center justify-between gap-x-6 gap-y-2', className)}>
      <div className="flex min-w-0 flex-wrap items-center gap-x-3 gap-y-1 text-xs text-fg-muted">{children}</div>
      {actions ? <div className="flex flex-wrap items-center gap-2">{actions}</div> : null}
    </div>
  );
}

/** The header's margin when a PageStatus line follows it. */
export const pageHeaderWithStatus = 'mb-2';

/** The style of a small label over a group of content; for a label that is not a heading (the sidebar's group names). */
export const sectionLabel = 'text-xs font-medium text-fg-muted';

/**
 * A small label over a group of content inside a card or a page section ("Coverage gaps",
 * "Specialists (4)"): one style everywhere, sentence case. Pass `as` for the heading level.
 */
export function SectionLabel({ as: Tag = 'h3', className, ...props }: React.HTMLAttributes<HTMLHeadingElement> & { as?: 'h2' | 'h3' | 'h4' }) {
  return <Tag className={cn(sectionLabel, className)} {...props} />;
}

/** Definition list for record properties. */
export function Properties({ items, className }: { items: [React.ReactNode, React.ReactNode][]; className?: string }) {
  return (
    <dl className={cn('grid grid-cols-[minmax(8rem,auto)_1fr] gap-x-4 gap-y-1.5 text-sm', className)}>
      {items.map(([k, v], i) => (
        <React.Fragment key={i}>
          <dt className="text-fg-muted">{k}</dt>
          <dd className="min-w-0 text-fg">{v}</dd>
        </React.Fragment>
      ))}
    </dl>
  );
}

/**
 * A metric tile, after the section cards of shadcn/ui's dashboard: label, a large value coloured by
 * its tone, an optional badge under it, and a muted footer line (the hint says why).
 *
 * Stat is a page's headline number and stands on its own (the Overview's row of tiles). A card's
 * own numbers use MetricGrid (components/ui/card) instead, so a figure is never set larger than the
 * card title above it.
 */
export function Stat({
  label,
  value,
  hint,
  tone,
  badge,
  children,
}: {
  label: string;
  value: React.ReactNode;
  hint?: React.ReactNode;
  tone?: 'warn' | 'danger' | 'ok';
  badge?: React.ReactNode;
  children?: React.ReactNode;
}) {
  return (
    <div className="@container/card flex min-w-0 flex-col gap-3 rounded-xl bg-linear-to-t from-primary/[0.035] to-surface px-5 py-4 shadow-card">
      <div className="min-w-0">
        <div className="text-sm text-fg-muted">{label}</div>
        <div
          className={cn(
            'mt-1.5 text-2xl leading-none font-semibold tabular-nums @[220px]/card:text-3xl',
            tone === 'danger' ? 'text-danger-fg' : tone === 'warn' ? 'text-warn-fg' : tone === 'ok' ? 'text-ok-fg' : undefined,
          )}
        >
          {value}
        </div>
        {badge ? <div className="mt-2">{badge}</div> : null}
      </div>
      {hint ? <div className="text-xs leading-snug text-fg-muted">{hint}</div> : null}
      {children}
    </div>
  );
}

/** Shown in place of a feature the connected API does not provide yet. */
export function NotAvailable({ what, children }: { what: string; children?: React.ReactNode }) {
  return (
    <div className="rounded-lg bg-surface-2 px-4 py-3 text-sm text-fg-muted">
      <p className="font-medium text-fg">{what} is not available on this server.</p>
      {children ? <div className="mt-1">{children}</div> : null}
    </div>
  );
}
