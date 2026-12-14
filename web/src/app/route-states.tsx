import { Link, type ErrorComponentProps } from '@tanstack/react-router';
import { SearchX } from 'lucide-react';
import { ErrorPanel } from '@/components/data-region';
import { PageHeader } from '@/components/page';

/** A record the server answered 404 for: missing, or above the caller's clearance. */
export function NotFoundOrNoAccess() {
  return (
    <div className="flex items-start gap-2 rounded-md border border-border bg-surface p-3 text-sm" role="status" data-testid="not-found-or-no-access">
      <SearchX aria-hidden="true" className="mt-0.5 size-4 shrink-0" />
      <span>Not found, or you do not have access to it.</span>
    </div>
  );
}

export function NotFoundPage() {
  return (
    <main id="main" className="mx-auto max-w-2xl px-6 py-12">
      <PageHeader title="Page not found" description="The address does not match any page of this dashboard." />
      <Link to="/" className="underline">
        Go to the overview
      </Link>
    </main>
  );
}

export function RouteErrorPage({ error, reset }: ErrorComponentProps) {
  return (
    <div className="mx-auto max-w-2xl px-6 py-12">
      <PageHeader title="This page failed to load" />
      <ErrorPanel error={error} what="this page" onRetry={reset} />
      <p className="mt-4 text-sm">
        <Link to="/" className="underline">
          Go to the overview
        </Link>
      </p>
    </div>
  );
}
