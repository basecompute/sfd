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
    <header className={cn('mb-4 flex flex-wrap items-start justify-between gap-x-6 gap-y-2', className)}>
      <div className="min-w-0 flex-1">
        <h1 className="text-lg leading-tight font-semibold text-fg">{title}</h1>
        {description ? <p className="mt-0.5 max-w-3xl text-sm text-fg-muted">{description}</p> : null}
        {meta ? <div className="mt-1.5 flex flex-wrap items-center gap-2">{meta}</div> : null}
      </div>
      {actions ? <div className="flex flex-wrap items-center gap-2">{actions}</div> : null}
    </header>
  );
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

/** A compact metric tile (Overview). */
export function Stat({
  label,
  value,
  hint,
  tone,
  children,
}: {
  label: string;
  value: React.ReactNode;
  hint?: React.ReactNode;
  tone?: 'warn' | 'danger' | 'ok';
  children?: React.ReactNode;
}) {
  return (
    <div
      className={cn(
        'min-w-0 rounded-lg border bg-surface px-3.5 py-2.5',
        tone === 'danger' ? 'border-danger-border' : tone === 'warn' ? 'border-warn-border' : 'border-border',
      )}
    >
      <div className="text-xs font-medium text-fg-muted">{label}</div>
      <div className="mt-0.5 text-2xl leading-tight font-semibold tabular-nums">{value}</div>
      {hint ? <div className="mt-0.5 text-xs text-fg-muted">{hint}</div> : null}
      {children}
    </div>
  );
}

/** Shown in place of a feature the connected API does not provide yet. */
export function NotAvailable({ what, children }: { what: string; children?: React.ReactNode }) {
  return (
    <div className="rounded-md border border-dashed border-border-strong px-4 py-3 text-sm text-fg-muted">
      <p className="font-medium text-fg">{what} is not available on this server.</p>
      {children ? <div className="mt-1">{children}</div> : null}
    </div>
  );
}
