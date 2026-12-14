/** Investigations: queue and run history with filters; sampled model dismissals for human review. */
import { useInfiniteQuery } from '@tanstack/react-query';
import { Link, useNavigate, useSearch } from '@tanstack/react-router';
import { ScanSearch } from 'lucide-react';
import * as React from 'react';
import { investigationsInfinite, type InvestigationListParams } from '@/api/queries';
import { canSeeApprovals, useAccess } from '@/app/auth';
import { useDocumentTitle } from '@/app/title';
import { DataRegion, EmptyState } from '@/components/data-region';
import { AnalysisBadge, Pill } from '@/components/indicators';
import { PageHeader } from '@/components/page';
import { SafeText } from '@/components/safe-text';
import { Button } from '@/components/ui/button';
import { Checkbox, Label, Select } from '@/components/ui/input';
import { Table, TBody, TD, TH, THead, TR } from '@/components/ui/table';
import { InvestigationStatusBadge, waitingReasonText } from '@/features/investigations/shared';
import { formatAbsolute, formatRelative, TIME_RANGES, timeRangeStart } from '@/lib/time';
import { humanize } from '@/lib/text';
import { useNow } from '@/lib/use-now';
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
            <Link to="/investigations/approvals" className="text-sm">
              Approvals queue
            </Link>
          ) : undefined
        }
      />
      <form role="search" aria-label="Filter investigations" className="mb-3 flex flex-wrap items-end gap-2" onSubmit={(e) => e.preventDefault()}>
        <div className="flex flex-col gap-0.5">
          <Label htmlFor="i-status">Status</Label>
          <Select id="i-status" value={search.status ?? ''} onChange={(e) => set({ status: e.target.value || undefined })}>
            <option value="">Any status</option>
            {STATUSES.map((s) => (
              <option key={s} value={s}>
                {humanize(s)}
              </option>
            ))}
          </Select>
        </div>
        <div className="flex flex-col gap-0.5">
          <Label htmlFor="i-wait">Waiting for</Label>
          <Select id="i-wait" value={search.waiting ?? ''} onChange={(e) => set({ waiting: e.target.value || undefined })}>
            <option value="">Anything</option>
            {WAITING.map((s) => (
              <option key={s} value={s}>
                {humanize(s)}
              </option>
            ))}
          </Select>
        </div>
        <div className="flex flex-col gap-0.5">
          <Label htmlFor="i-trigger">Trigger</Label>
          <Select id="i-trigger" value={search.trigger ?? ''} onChange={(e) => set({ trigger: e.target.value || undefined })}>
            <option value="">Any trigger</option>
            {TRIGGERS.map((s) => (
              <option key={s} value={s}>
                {humanize(s)}
              </option>
            ))}
          </Select>
        </div>
        <div className="flex flex-col gap-0.5">
          <Label htmlFor="i-range">Created</Label>
          <Select id="i-range" value={search.range ?? ''} onChange={(e) => set({ range: e.target.value || undefined })}>
            <option value="">Any time</option>
            {TIME_RANGES.map((r) => (
              <option key={r.value} value={r.value}>
                {r.label}
              </option>
            ))}
          </Select>
        </div>
        <label className="flex h-8 items-center gap-2 text-sm">
          <Checkbox checked={Boolean(search.sampled)} onChange={(e) => set({ sampled: e.target.checked || undefined })} />
          Only dismissals sampled for human review
        </label>
        {search.finding ? (
          <Button size="sm" variant="ghost" onClick={() => set({ finding: undefined })}>
            Clear finding filter
          </Button>
        ) : null}
      </form>
      {search.sampled ? (
        <p className="mb-2 text-xs text-fg-muted">
          A sample of model dismissals is kept for people to audit: they are how missed detections (false negatives) are found.
        </p>
      ) : null}
      <DataRegion query={q} label="Investigations" isEmpty={() => items.length === 0 && !q.hasNextPage} empty={<EmptyState icon={ScanSearch} title="No investigations match." />}>
        {() => (
          <>
            <Table>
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
                      <Link to="/investigations/$investigationId" params={{ investigationId: i.investigation_id }}>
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
              <Button variant="outline" size="sm" className="mt-2" onClick={() => void q.fetchNextPage()} disabled={q.isFetchingNextPage}>
                {q.isFetchingNextPage ? 'Loading…' : 'Load more'}
              </Button>
            ) : null}
          </>
        )}
      </DataRegion>
    </>
  );
}
