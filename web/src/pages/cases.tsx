/** Case memory: one compact case per finding. */
import { useInfiniteQuery, useQuery } from '@tanstack/react-query';
import { Link, useParams } from '@tanstack/react-router';
import { Archive, ArrowLeft } from 'lucide-react';
import { ApiError } from '@/api/errors';
import { caseRecord, casesInfinite, useCursorRestart } from '@/api/queries';
import type * as S from '@/api/schemas';
import { useAccess } from '@/app/auth';
import { NotFoundOrNoAccess } from '@/app/route-states';
import { useDocumentTitle } from '@/app/title';
import { DataRegion, EmptyState } from '@/components/data-region';
import { ClassificationBadge, SeverityBadge, StatusBadge } from '@/components/indicators';
import { PageHeader, Properties } from '@/components/page';
import { SafeText } from '@/components/safe-text';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Table, TBody, TD, TH, THead, TR } from '@/components/ui/table';
import { EntityLink } from '@/features/findings/components';
import { ModelText } from '@/features/investigations/shared';
import { CaseReviewBadge, KnowledgeTabs } from '@/features/knowledge/shared';
import { useDisplay } from '@/features/packs/display';
import { humanize, txt } from '@/lib/text';
import { formatAbsolute, formatRelative } from '@/lib/time';
import { useNow } from '@/lib/use-now';

export function CasesPage() {
  useDocumentTitle('Case memory');
  const display = useDisplay();
  const now = useNow();
  const options = casesInfinite();
  const q = useInfiniteQuery(options);
  useCursorRestart(q.data?.pages, options.queryKey);
  const items = q.data?.pages.flatMap((p) => p.items) ?? [];
  return (
    <>
      <PageHeader
        title="Case memory"
        description="What happened the last time something similar was seen: one compact case per finding. Only an operator's verdict gives a case weight; a model's conclusion is kept as unreviewed."
      />
      <KnowledgeTabs current="cases" />
      <DataRegion
        query={q}
        label="Cases"
        isEmpty={() => items.length === 0 && !q.hasNextPage}
        empty={
          <EmptyState icon={Archive} title="No cases yet.">
            A case is written when an investigation finishes, and when a finding is closed or given feedback. Cases above your clearance are not listed.
          </EmptyState>
        }
      >
        {() => (
          <>
            <Table>
              <caption className="sr-only">Cases, most recently updated first</caption>
              <THead>
                <TR>
                  <TH>Case</TH>
                  <TH>Review</TH>
                  <TH>Severity</TH>
                  <TH>Entities</TH>
                  <TH>Updated</TH>
                </TR>
              </THead>
              <TBody>
                {items.map((c) => (
                  <TR key={c.case_id} data-case-id={c.case_id}>
                    <TD>
                      <Link to="/knowledge/cases/$caseId" params={{ caseId: c.case_id }} className="font-medium">
                        {display.findingTypeLabel(c.finding_type)}
                      </Link>
                      <span className="block text-xs text-fg-muted">
                        <SafeText value={c.case_id} mono max={48} expandable={false} /> · {display.packLabel(c.pack_id)}
                      </span>
                    </TD>
                    <TD>
                      <CaseReviewBadge c={c} />
                      {!c.verdict && c.model_conclusion ? <span className="mt-0.5 block text-xs text-fg-muted">Model's decision: {humanize(c.model_conclusion.decision).toLowerCase()}</span> : null}
                    </TD>
                    <TD>
                      <SeverityBadge value={c.severity} />
                    </TD>
                    <TD className="text-xs">
                      {c.entities.length ? (
                        <span className="flex flex-col gap-0.5">
                          {c.entities.slice(0, 3).map((e) => (
                            <EntityLink key={`${e.type}:${e.id}`} entity={e} className="text-xs" />
                          ))}
                          {c.entities.length > 3 ? <span className="text-fg-muted">+{c.entities.length - 3} more</span> : null}
                        </span>
                      ) : (
                        '—'
                      )}
                    </TD>
                    <TD className="text-xs whitespace-nowrap">
                      <time dateTime={c.updated_at} title={formatAbsolute(c.updated_at)}>
                        {formatRelative(c.updated_at, now)}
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

export function CaseDetailPage() {
  const { caseId } = useParams({ from: '/app/knowledge/cases/$caseId' });
  useDocumentTitle('Case');
  const q = useQuery({ ...caseRecord(caseId), retry: false });
  return (
    <>
      <Link to="/knowledge/cases" className="mb-2 inline-flex items-center gap-1 text-sm">
        <ArrowLeft aria-hidden="true" className="size-4" /> Case memory
      </Link>
      {q.error instanceof ApiError && q.error.kind === 'not_found' ? (
        <NotFoundOrNoAccess />
      ) : (
        <DataRegion query={q} label="Case">
          {(c) => <CaseView c={c} />}
        </DataRegion>
      )}
    </>
  );
}

function dispositionSummary(d: Record<string, unknown>): string {
  const state = d.state === 'active' ? 'unconfirmed' : txt(d.state, 'unknown');
  return `${humanize(txt(d.kind, 'disposition'))}: ${humanize(state).toLowerCase()}`;
}

function CaseView({ c }: { c: S.Case }) {
  const display = useDisplay();
  const access = useAccess();
  const mc = c.model_conclusion ?? null;
  return (
    <div className="space-y-4" data-testid="case">
      <PageHeader
        title={
          <span className="flex flex-wrap items-baseline gap-2">
            Case: {display.findingTypeLabel(c.finding_type)} <SafeText value={c.case_id} mono className="text-sm font-normal text-fg-muted" />
          </span>
        }
        meta={
          <>
            <CaseReviewBadge c={c} />
            <SeverityBadge value={c.severity} />
            <ClassificationBadge value={c.classification} />
          </>
        }
      />
      <div className="grid gap-4 xl:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle>Operator verdict</CardTitle>
          </CardHeader>
          <CardContent className="space-y-2 text-sm" data-testid="case-verdict">
            {c.verdict ? (
              <p>
                <strong className="font-semibold">{humanize(c.verdict)}</strong>
                {c.verdict_by ? (
                  <>
                    {' '}
                    by <SafeText value={c.verdict_by} mono max={80} expandable={false} />
                  </>
                ) : null}
                {c.verdict_at ? ` on ${formatAbsolute(c.verdict_at)}` : ''}. This is the weight the case carries when a later investigation is shown similar cases.
              </p>
            ) : (
              <p>
                <strong className="font-semibold">None yet.</strong> No operator has given a verdict, so this case counts as unreviewed. Feedback on the finding, confirming a likely-benign mark or
                closing it as a false positive records one.
              </p>
            )}
          </CardContent>
        </Card>
        <Card>
          <CardHeader>
            <CardTitle>Model conclusion, unreviewed</CardTitle>
            <span className="text-xs text-fg-muted">Not a fact; a later model sees only the decision word</span>
          </CardHeader>
          <CardContent className="space-y-2 text-sm" data-testid="case-model-conclusion">
            {mc ? (
              <>
                <p>
                  Decision: <strong className="font-semibold">{humanize(mc.decision).toLowerCase()}</strong>
                  <span className="text-xs text-fg-muted">
                    {mc.stage ? ` · ${humanize(mc.stage).toLowerCase()} stage` : ''}
                    {mc.model ? (
                      <>
                        {' '}
                        · model <SafeText value={mc.model} mono max={80} expandable={false} />
                      </>
                    ) : null}{' '}
                    · {formatAbsolute(mc.at)}
                  </span>
                </p>
                {mc.summary ? <ModelText text={mc.summary} withheld={null} classification={c.classification} label="Model's rationale (unverified, unreviewed)" /> : null}
              </>
            ) : (
              <p className="text-fg-muted">No investigation has concluded for this finding.</p>
            )}
          </CardContent>
        </Card>
      </div>
      <Card>
        <CardHeader>
          <CardTitle>What the case records</CardTitle>
        </CardHeader>
        <CardContent>
          <Properties
            items={[
              [
                'Finding',
                <span key="f" className="flex flex-wrap items-center gap-2">
                  <Link to="/findings/$findingId" params={{ findingId: c.finding_id }}>
                    <SafeText value={c.finding_id} mono max={60} expandable={false} />
                  </Link>
                  <StatusBadge value={c.finding_status} quiet />
                  {c.closed_by ? <span className="text-xs text-fg-muted">closed by {humanize(c.closed_by).toLowerCase()}</span> : null}
                </span>,
              ],
              ['Type', <span key="t">{display.findingTypeLabel(c.finding_type)} <span className="font-mono text-xs">({c.finding_type})</span></span>],
              ['Pack', display.packLabel(c.pack_id)],
              [
                'Investigation',
                c.investigation_id ? (
                  access.has('investigations') ? (
                    <Link key="i" to="/investigations/$investigationId" params={{ investigationId: c.investigation_id }}>
                      <SafeText value={c.investigation_id} mono max={60} expandable={false} />
                    </Link>
                  ) : (
                    <SafeText key="i" value={c.investigation_id} mono max={60} expandable={false} />
                  )
                ) : (
                  'None'
                ),
              ],
              ['Disposition', c.disposition ? dispositionSummary(c.disposition) : 'None'],
              ['Entities', c.entities.length ? <span key="e" className="flex flex-col gap-0.5">{c.entities.map((e) => <EntityLink key={`${e.type}:${e.id}`} entity={e} />)}</span> : 'None'],
              ['Indicators', c.indicators.length ? <SafeText key="n" value={c.indicators.join(', ')} mono max={600} /> : 'None found in its evidence'],
              ['Signal types', c.signal_types.length ? <SafeText key="s" value={c.signal_types.join(', ')} mono max={600} /> : 'None'],
              ['Created', formatAbsolute(c.created_at)],
              ['Updated', formatAbsolute(c.updated_at)],
            ]}
          />
        </CardContent>
      </Card>
    </div>
  );
}
