/** Investigations: queue and run history with filters; sampled model dismissals for human review. */
import { useInfiniteQuery } from '@tanstack/react-query';
import { Link, useNavigate, useSearch } from '@tanstack/react-router';
import { CalendarDays, CircleDot, Hourglass, ScanSearch, ShieldQuestion, Zap } from 'lucide-react';
import * as React from 'react';
import { investigationsInfinite, type InvestigationListParams } from '@/api/queries';
import { canSeeApprovals, useAccess } from '@/app/auth';
import { useDocumentTitle } from '@/app/title';
import { DataRegion, EmptyState, RegionFreshness } from '@/components/data-region';
import { AnalysisBadge, Pill } from '@/components/indicators';
import { PageHeader } from '@/components/page';
import { SafeText } from '@/components/safe-text';
import { Button, buttonVariants } from '@/components/ui/button';
import { FilterMenu } from '@/components/ui/filter-menu';
import { ResetButton, Toolbar, ToolbarRow } from '@/components/ui/toolbar';
import { Table, TBody, TD, TH, THead, TR, rowLink } from '@/components/ui/table';
import { InvestigationStatusBadge, waitingReasonText } from '@/features/investigations/shared';
import { formatAbsolute, formatRelative, TIME_RANGES, timeRangeStart } from '@/lib/time';
import { humanize } from '@/lib/text';
import { useNow } from '@/lib/use-now';
import { cn } from '@/lib/utils';
import { Eye } from 'lucide-react';

const STATUSES = ['queued', 'running', 'waiting', 'completed', 'failed', 'cancelled', 'budget_exhausted'] as const;
const WAITING = ['approval_required', 'route_unavailable', 'budget_window', 'rate_limited'] as const;
const TRIGGERS = ['observation', 'external_alert', 'schedule', 'manual'] as const;

export function InvestigationsPage() {
  useDocumentTitle('Investigations');
  const search = useSearch({ from: '/app/investigations' });
  const navigate = useNavigate({ from: '/investigations' });
  const access = useAccess();
  const now = useNow();
  const from = React.useMemo(() => (search.range ? timeRangeStart(search.range) : undefined), [search.range]);
  const params = React.useMemo<InvestigationListParams>(
    () => ({
      ...(search.status && (STATUSES as readonly string[]).includes(search.status) ? { status: [search.status as (typeof STATUSES)[number]] } : {}),
      ...(search.waiting && (WAITING as readonly string[]).includes(search.waiting) ? { waiting_reason: [search.waiting as (typeof WAITING)[number]] } : {}),
      ...(search.trigger ? { trigger: [search.trigger] } : {}),
      ...(search.pack ? { pack: [search.pack] } : {}),
      ...(search.finding ? { finding: search.finding } : {}),
      ...(search.sampled ? { sampled: true } : {}),
      ...(from ? { from } : {}),
    }),
    [search, from],
  );
  const q = useInfiniteQuery(investigationsInfinite(params));
  const items = q.data?.pages.flatMap((p) => p.items) ?? [];
  const set = (patch: Record<string, unknown>) => void navigate({ search: (s) => ({ ...s, ...patch }), replace: true });

  return (
    <>
      <PageHeader
        title="Investigations"
        description="Bounded, auditable analyses of findings. A model's dismissal never closes or lowers a finding; it is recorded as an unconfirmed assessment."
        actions={
          canSeeApprovals(access) && access.has('escalations') ? (
            <Link to="/investigations/approvals" className={cn(buttonVariants({ variant: 'secondary' }), 'no-underline')}>
              <ShieldQuestion aria-hidden="true" /> Approvals queue
            </Link>
          ) : undefined
        }
      />
      <Toolbar label="Filter investigations" className="flex-col items-stretch">
        <ToolbarRow>
          <span className="text-xs text-fg-muted sm:ml-auto" aria-live="polite">
            {q.data ? `${String(items.length)} shown${q.hasNextPage ? ' (more available)' : ''}` : null}
          </span>
          <RegionFreshness query={q} />
        </ToolbarRow>
        <ToolbarRow className="flex-nowrap items-start">
          <div className="flex min-w-0 flex-1 flex-wrap items-center gap-2">
            <FilterMenu
              facets={[
                { id: 'status', label: 'Status', icon: CircleDot, single: true, value: search.status ? [search.status] : undefined, onChange: (v) => set({ status: v?.[0] || undefined }), options: [{ value: '', label: 'Any' }, ...STATUSES.map((st) => ({ value: st, label: humanize(st) }))] },
                { id: 'waiting', label: 'Waiting for', icon: Hourglass, single: true, value: search.waiting ? [search.waiting] : undefined, onChange: (v) => set({ waiting: v?.[0] || undefined }), options: [{ value: '', label: 'Anything' }, ...WAITING.map((st) => ({ value: st, label: humanize(st) }))] },
                { id: 'trigger', label: 'Trigger', icon: Zap, single: true, value: search.trigger ? [search.trigger] : undefined, onChange: (v) => set({ trigger: v?.[0] || undefined }), options: [{ value: '', label: 'Any' }, ...TRIGGERS.map((st) => ({ value: st, label: humanize(st) }))] },
                { id: 'range', label: 'Created', icon: CalendarDays, single: true, value: search.range ? [search.range] : undefined, onChange: (v) => set({ range: v?.[0] || undefined }), options: [{ value: '', label: 'Any time' }, ...TIME_RANGES] },
              ]}
              toggles={[{ id: 'sampled', label: 'Only dismissals sampled for human review', chip: 'Sampled dismissals', checked: Boolean(search.sampled), onChange: (on) => set({ sampled: on || undefined }) }]}
            />
            {search.finding ? (
              <Button variant="ghost" onClick={() => set({ finding: undefined })}>
                Clear finding filter
              </Button>
            ) : null}
          </div>
          {search.status || search.waiting || search.trigger || search.range || search.sampled || search.finding ? (
            <ResetButton onClick={() => set({ status: undefined, waiting: undefined, trigger: undefined, range: undefined, sampled: undefined, finding: undefined })}>
              Clear filters
            </ResetButton>
          ) : null}
        </ToolbarRow>
      </Toolbar>
      {search.sampled ? (
        <p className="mb-2 text-xs text-fg-muted">
          A sample of model dismissals is kept for people to audit: they are how missed detections (false negatives) are found.
        </p>
      ) : null}
      <DataRegion query={q} label="Investigations" hideFreshness isEmpty={() => items.length === 0 && !q.hasNextPage} empty={<EmptyState icon={ScanSearch} title="No investigations match." />}>
        {() => (
          <>
            <Table framed>
              <caption className="sr-only">Investigations, newest first</caption>
              <THead>
                <TR>
                  <TH>Investigation</TH>
                  <TH>Finding</TH>
                  <TH>Status</TH>
                  <TH>Stage</TH>
                  <TH>Analysis</TH>
                  <TH>Updated</TH>
                </TR>
              </THead>
              <TBody>
                {items.map((i) => (
                  <TR key={i.investigation_id}>
                    <TD>
                      <Link to="/investigations/$investigationId" params={{ investigationId: i.investigation_id }} className={rowLink}>
                        <SafeText value={i.investigation_id} mono max={40} expandable={false} />
                      </Link>
                      <span className="block text-xs text-fg-subtle">{humanize(i.priority)} priority</span>
                    </TD>
                    <TD>
                      {i.finding_id ? (
                        <Link to="/findings/$findingId" params={{ findingId: i.finding_id }}>
                          <SafeText value={i.finding_id} mono max={40} expandable={false} />
                        </Link>
                      ) : (
                        '—'
                      )}
                    </TD>
                    <TD>
                      <div className="flex flex-wrap items-center gap-1">
                        <InvestigationStatusBadge value={i.status} />
                        {i.sampled_for_review ? <Pill tone="info" icon={Eye} label="Sampled for review" /> : null}
                      </div>
                      {i.status === 'waiting' ? <span className="block text-xs text-fg-muted">{waitingReasonText(i.waiting_reason)}</span> : null}
                    </TD>
                    <TD className="text-xs">
                      {humanize(i.stage)} · {humanize(i.phase).toLowerCase()}
                    </TD>
                    <TD>{i.analysis_state ? <AnalysisBadge value={i.analysis_state} compact /> : <span className="text-xs text-fg-muted">In progress</span>}</TD>
                    <TD className="text-xs whitespace-nowrap">
                      <time dateTime={i.updated_at} title={formatAbsolute(i.updated_at)}>
                        {formatRelative(i.updated_at, now)}
                      </time>
                    </TD>
                  </TR>
                ))}
              </TBody>
            </Table>
            {q.hasNextPage ? (
              <Button variant="secondary" className="mt-2" onClick={() => void q.fetchNextPage()} disabled={q.isFetchingNextPage}>
                {q.isFetchingNextPage ? 'Loading…' : 'Load more'}
              </Button>
            ) : null}
          </>
        )}
      </DataRegion>
    </>
  );
}
