import type { UseQueryResult } from '@tanstack/react-query';
import { CircleAlert, Clock, RefreshCw, Unplug } from 'lucide-react';
import * as React from 'react';
import { Alert } from '@/components/ui/alert';
import { Button } from '@/components/ui/button';
import { Skeleton } from '@/components/ui/skeleton';
import { describeError } from '@/api/errors';
import { isCurrent, useLive } from '@/live/live-provider';
import { formatAbsolute, formatClock, formatIso, formatRelative } from '@/lib/time';
import { useNow } from '@/lib/use-now';
import { cn } from '@/lib/utils';

/** "Updated 12:01:03 (5 s ago)", with the full timestamp in a <time> element. */
export function FreshnessStamp({ at, label = 'Updated', className }: { at: number | string | null | undefined; label?: string; className?: string }) {
  const now = useNow();
  if (!at) return <span className={cn('text-xs text-fg-subtle', className)}>{label} never</span>;
  return (
    <span className={cn('inline-flex items-center gap-1 text-xs text-fg-subtle', className)}>
      <Clock aria-hidden="true" className="size-3" />
      <span>
        {label}{' '}
        <time dateTime={formatIso(at)} title={formatAbsolute(at)}>
          {formatClock(at)}
        </time>{' '}
        ({formatRelative(at, now)})
      </span>
    </span>
  );
}

/**
 * A region's "Updated …" stamp, with a spinner while it refreshes. DataRegion shows it above its
 * content; a page whose filter bar sits right above the region can hide that (hideFreshness) and
 * place this in the bar instead, so the controls and the status share one row.
 */
export function RegionFreshness({ query, className }: { query: Pick<UseQueryResult, 'data' | 'isFetching' | 'dataUpdatedAt'>; className?: string }) {
  if (query.data === undefined) return null;
  return (
    <span className={cn('inline-flex items-center gap-1.5', className)} data-freshness="">
      {query.isFetching ? <RefreshCw aria-hidden="true" className="size-3 animate-spin text-fg-subtle motion-reduce:animate-none" /> : null}
      <FreshnessStamp at={query.dataUpdatedAt} />
    </span>
  );
}

type QueryLike<T> = Pick<
  UseQueryResult<T>,
  'data' | 'error' | 'isPending' | 'isError' | 'isFetching' | 'dataUpdatedAt' | 'refetch'
>;

export type DataRegionProps<T> = {
  query: QueryLike<T>;
  label: string;
  children: (data: T) => React.ReactNode;
  isEmpty?: (data: T) => boolean;
  empty?: React.ReactNode;
  partial?: (data: T) => string[] | null | undefined;
  skeleton?: React.ReactNode;
  className?: string;
  hideFreshness?: boolean;
  toolbar?: React.ReactNode;
};

export function DataRegion<T>({
  query,
  label,
  children,
  isEmpty,
  empty,
  partial,
  skeleton,
  className,
  hideFreshness,
  toolbar,
}: DataRegionProps<T>) {
  const { status } = useLive();
  const current = isCurrent(status);
  const regionId = React.useId();

  let body: React.ReactNode;
  if (query.isPending) {
    body = (
      <div role="status" aria-live="polite" className="space-y-2 py-1">
        <span className="sr-only">Loading {label}…</span>
        {skeleton ?? (
          <>
            <Skeleton className="h-4 w-2/3" />
            <Skeleton className="h-4 w-1/2" />
            <Skeleton className="h-4 w-3/5" />
          </>
        )}
      </div>
    );
  } else if (query.data === undefined) {
    body = <ErrorPanel error={query.error} onRetry={() => void query.refetch()} what={label} />;
  } else {
    const data = query.data;
    const reasons = partial?.(data) ?? [];
    body = (
      <>
        {query.isError ? (
          <Alert tone="warn" className="mb-2" role="status">
            <CircleAlert aria-hidden="true" />
            <div>
              <strong className="font-semibold">Refresh failed.</strong> Showing data from{' '}
              {formatAbsolute(query.dataUpdatedAt)}. {describeError(query.error).message}{' '}
              <Button variant="link" className="h-auto" onClick={() => void query.refetch()}>
                Retry
              </Button>
            </div>
          </Alert>
        ) : null}
        {reasons.length > 0 ? (
          <Alert tone="warn" className="mb-2">
            <CircleAlert aria-hidden="true" />
            <div>
              <strong className="font-semibold">Partial data.</strong>
              <ul className="mt-0.5 list-disc pl-4">
                {reasons.map((r) => (
                  <li key={r}>{r}</li>
                ))}
              </ul>
            </div>
          </Alert>
        ) : null}
        {isEmpty?.(data) ? empty : children(data)}
      </>
    );
  }

  const showStale = !current && status.state !== 'idle' && query.data !== undefined;
  return (
    <div role="region" aria-labelledby={`${regionId}-label`} className={cn('min-w-0', className)} data-region={label}>
      <span id={`${regionId}-label`} className="sr-only">
        {label}
      </span>
      {!hideFreshness || toolbar ? (
        <div className="mb-2 flex flex-wrap items-center justify-end gap-x-3 gap-y-1">
          {toolbar}
          {!hideFreshness ? <RegionFreshness query={query} /> : null}
        </div>
      ) : null}
      {showStale ? <StaleNotice dataUpdatedAt={query.dataUpdatedAt} /> : null}
      {body}
    </div>
  );
}

/** Shown on every region while the live connection is down: the data may be out of date. */
export function StaleNotice({ dataUpdatedAt }: { dataUpdatedAt: number }) {
  const { status } = useLive();
  return (
    <Alert tone="warn" className="mb-2" data-stale="">
      <Unplug aria-hidden="true" />
      <div>
        <strong className="font-semibold">Not live.</strong> This shows data as of {formatAbsolute(dataUpdatedAt)}
        {status.disconnectedAt ? <>; connection lost at {formatAbsolute(status.disconnectedAt)}</> : null}. It may be out of
        date.
      </div>
    </Alert>
  );
}

export function ErrorPanel({ error, onRetry, what }: { error: unknown; onRetry?: () => void; what: string }) {
  const d = describeError(error);
  return (
    <Alert tone="danger" role="alert">
      <CircleAlert aria-hidden="true" />
      <div className="min-w-0">
        <p className="font-semibold">Could not load {what}.</p>
        <p className="mt-0.5">{d.message}</p>
        {d.detail ? <p className="mt-0.5 text-xs opacity-90">{d.detail}</p> : null}
        {onRetry && d.retryable ? (
          <Button variant="secondary" className="mt-2" onClick={onRetry}>
            <RefreshCw aria-hidden="true" /> Try again
          </Button>
        ) : null}
      </div>
    </Alert>
  );
}

/**
 * An empty state that tells the operator what it means and what to do next.
 *
 * The boxed form is for a list a page stands on (the inbox, incidents, tokens). Inside a card, pass
 * `inline`: the card is already the box, so the state is a plain muted line, as every other empty
 * section in a card is.
 */
export function EmptyState({
  icon: Icon,
  title,
  children,
  action,
  inline,
}: {
  icon?: React.ComponentType<{ className?: string; 'aria-hidden'?: boolean | 'true' }>;
  title: string;
  children?: React.ReactNode;
  action?: React.ReactNode;
  inline?: boolean;
}) {
  if (inline) {
    return (
      <div className="space-y-1 text-sm text-fg-muted">
        <p>{title}</p>
        {children ? <div>{children}</div> : null}
        {action ? <div className="pt-1">{action}</div> : null}
      </div>
    );
  }
  return (
    <div className="flex flex-col items-start gap-1.5 rounded-lg bg-surface-2 px-4 py-5">
      <p className="flex items-center gap-2 font-medium">
        {Icon ? <Icon aria-hidden="true" className="size-4 text-fg-subtle" /> : null}
        {title}
      </p>
      {children ? <div className="text-sm text-fg-muted">{children}</div> : null}
      {action ? <div className="mt-1">{action}</div> : null}
    </div>
  );
}
