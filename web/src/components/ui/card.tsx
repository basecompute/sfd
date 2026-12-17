/**
 * Card, after shadcn/ui's Card (header, title, description, action, content, footer), on our
 * tokens. No outline and no shadow: a soft surface step from the page (see styles.css).
 */
import * as React from 'react';
import { cn } from '@/lib/utils';

/** The card surface, for an element that cannot be a Card (a <details>, an <li>, a scrolling list): pad it px-5, as CardContent is. */
export const cardSurface = 'rounded-xl bg-surface text-fg shadow-card';

/**
 * A panel inside a card (a policy, an output, a specialist, a stage): a soft fill one step up from
 * the card, no outline, as styles.css asks of surfaces. Something inside it that needs its own fill
 * uses surface-3.
 */
export const nestedPanel = 'rounded-lg bg-surface-2 p-4';

export function Card({ className, ...props }: React.HTMLAttributes<HTMLElement>) {
  return <section data-slot="card" className={cn('@container/card', cardSurface, className)} {...props} />;
}

/** A row: title (and description) on the left, CardAction or a link on the right. */
export function CardHeader({ className, ...props }: React.HTMLAttributes<HTMLDivElement>) {
  return <div data-slot="card-header" className={cn('flex flex-wrap items-start justify-between gap-x-4 gap-y-1 px-5 pt-5 pb-1', className)} {...props} />;
}

export function CardTitle({
  className,
  as: Tag = 'h2',
  ...props
}: React.HTMLAttributes<HTMLHeadingElement> & { as?: 'h2' | 'h3' | 'h4' }) {
  return <Tag data-slot="card-title" className={cn('text-sm leading-tight font-semibold text-fg', className)} {...props} />;
}

export function CardDescription({ className, ...props }: React.HTMLAttributes<HTMLParagraphElement>) {
  return <p data-slot="card-description" className={cn('mt-1 text-sm text-fg-muted', className)} {...props} />;
}

export function CardAction({ className, ...props }: React.HTMLAttributes<HTMLDivElement>) {
  return <div data-slot="card-action" className={cn('flex shrink-0 items-center gap-2', className)} {...props} />;
}

export function CardContent({ className, ...props }: React.HTMLAttributes<HTMLDivElement>) {
  return <div data-slot="card-content" className={cn('px-5 py-4', className)} {...props} />;
}

export function CardFooter({ className, ...props }: React.HTMLAttributes<HTMLDivElement>) {
  return <div data-slot="card-footer" className={cn('flex items-center gap-2 px-5 pb-5', className)} {...props} />;
}

/**
 * The header every card uses: an optional icon, the title, one line of description in muted text
 * beneath it, and an action (a button, a link, a badge) on the right. Only the Overview's two hero
 * cards set their own, larger header.
 */
export function CardHead({
  icon: Icon,
  title,
  description,
  action,
  className,
  as,
  id,
}: {
  icon?: React.ComponentType<{ className?: string; 'aria-hidden'?: boolean | 'true' }>;
  title: React.ReactNode;
  description?: React.ReactNode;
  action?: React.ReactNode;
  className?: string;
  as?: 'h2' | 'h3';
  /** The title's id, for an aria-labelledby on the card. */
  id?: string;
}) {
  return (
    <CardHeader className={cn('items-center', className)}>
      <div className="min-w-0">
        <CardTitle as={as} id={id} className="flex items-center gap-2">
          {Icon ? <Icon aria-hidden="true" className="size-4 shrink-0 text-fg-muted" /> : null}
          {title}
        </CardTitle>
        {description ? <p className="mt-1 text-xs text-fg-muted">{description}</p> : null}
      </div>
      {action ? <CardAction>{action}</CardAction> : null}
    </CardHeader>
  );
}

/**
 * Label-and-value pairs in a compact grid, for a card's numbers (usage and limits).
 * A page's headline numbers, standing on their own, are Stat tiles (components/page) instead.
 */
export function MetricGrid({
  items,
  className,
}: {
  items: { label: string; value: React.ReactNode; hint?: React.ReactNode; tone?: 'warn' | 'danger' | 'ok' }[];
  className?: string;
}) {
  return (
    <dl className={cn('grid grid-cols-2 gap-x-6 gap-y-4 sm:grid-cols-3 xl:grid-cols-6', className)}>
      {items.map((m) => (
        <div key={m.label} className="min-w-0">
          <dt className="truncate text-xs text-fg-muted">{m.label}</dt>
          <dd
            className={cn(
              'mt-1 text-lg leading-tight font-semibold tabular-nums',
              m.tone === 'danger' ? 'text-danger-fg' : m.tone === 'warn' ? 'text-warn-fg' : m.tone === 'ok' ? 'text-ok-fg' : 'text-fg',
            )}
          >
            {m.value}
          </dd>
          {m.hint ? <dd className="mt-0.5 truncate text-xs text-fg-muted">{m.hint}</dd> : null}
        </div>
      ))}
    </dl>
  );
}
