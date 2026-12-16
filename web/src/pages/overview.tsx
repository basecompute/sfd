import { useQuery } from '@tanstack/react-query';
import { HealthProblems } from '@/features/health-problems';
import { DemoInferenceNote } from '@/features/demo';
import { Link, useNavigate, useSearch } from '@tanstack/react-router';
import { Activity, Blocks, CalendarDays, CircleAlert, CircleCheck, Clock, Database, Grid3x3, OctagonAlert, Radar, ScanSearch, Send, ShieldQuestion, TriangleAlert } from 'lucide-react';
import * as React from 'react';
import { overview } from '@/api/queries';
import type * as S from '@/api/schemas';
import { useDocumentTitle } from '@/app/title';
import { Chart } from '@/components/charts/chart';
import { DataRegion, FreshnessStamp } from '@/components/data-region';
import { HealthBadge, Pill, SEVERITIES, SeverityBadge, severityLabel, statusLabel } from '@/components/indicators';
import { PageHeader, Stat, SectionLabel } from '@/components/page';
import { SafeText } from '@/components/safe-text';
import { Alert } from '@/components/ui/alert';
import { AccordionItem } from '@/components/ui/accordion';
import { Badge } from '@/components/ui/badge';
import { Card, CardAction, CardContent, CardDescription, CardHead, CardHeader, CardTitle } from '@/components/ui/card';
import { FilterSelect } from '@/components/ui/filter-select';
import { Table, TBody, TD, TH, THead, TR } from '@/components/ui/table';
import { CompactFindingList } from '@/features/findings/components';
import { CoverageStatusBadge, SourceModeBadge } from '@/features/coverage';
import { estimate } from '@/features/investigations/shared';
import { useDisplay } from '@/features/packs/display';
import { humanize } from '@/lib/text';
import { formatAbsolute, formatClock, formatDuration, formatIso, formatRelative, formatShort, TIME_RANGES, timeRangeStart, type TimeRangeValue } from '@/lib/time';
import { useNow } from '@/lib/use-now';
import { cn } from '@/lib/utils';
import { buttonVariants } from '@/components/ui/button';

const ACTIVE = ['open', 'acknowledged', 'investigating'];
/** Runtime states that open the Runtime health item by default. */
const RUNTIME_TROUBLE = ['degraded', 'failed', 'failing', 'down', 'error', 'unhealthy'];
const STATUS_COLUMNS = ['open', 'acknowledged', 'investigating', 'resolved', 'suppressed', 'false_positive'];

export function OverviewPage() {
  useDocumentTitle('Overview');
  const search = useSearch({ from: '/app/' });
  const navigate = useNavigate({ from: '/' });
  const range: TimeRangeValue = search.range ?? '24h';
  const from = React.useMemo(() => {
    const t = new Date(timeRangeStart(range));
    t.setSeconds(0, 0);
    return t.toISOString();
  }, [range]);
  const params = React.useMemo(() => ({ from, ...(search.pack ? { pack: search.pack } : {}) }), [from, search.pack]);
  const q = useQuery(overview(params));
  const display = useDisplay();

  return (
    <>
      <PageHeader
        title="Overview"
        description="What needs attention now, and how much of the environment is actually being watched."
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <FilterSelect
              id="ov-range"
              label="Time range"
              icon={CalendarDays}
              value={range}
              onChange={(v) => void navigate({ search: (s) => ({ ...s, range: v }) })}
              options={TIME_RANGES.map((r) => ({ value: r.value, label: r.label }))}
            />
            <FilterSelect
              id="ov-pack"
              label="Pack"
              icon={Blocks}
              value={search.pack ?? ''}
              onChange={(v) => void navigate({ search: (s) => ({ ...s, pack: v || undefined }) })}
              options={[
                { value: '', label: 'All packs' },
                ...(q.data?.packs ?? []).map((p) => ({ value: p.id, label: display.packLabel(p.id) })),
                ...(search.pack && !(q.data?.packs ?? []).some((p) => p.id === search.pack) ? [{ value: search.pack, label: search.pack }] : []),
              ]}
            />
          </div>
        }
      />
      <DataRegion query={q} label="Overview" hideFreshness>
        {(data) => <OverviewBody data={data} dataUpdatedAt={q.dataUpdatedAt} />}
      </DataRegion>
    </>
  );
}

function sum(c: S.SeverityCounts): number {
  return c.info + c.low + c.medium + c.high + c.critical;
}

function OverviewBody({ data, dataUpdatedAt }: { data: S.Overview; dataUpdatedAt: number }) {
  const now = useNow();
  const display = useDisplay();
  const openTotal = sum(data.open_by_severity);
  const urgent = data.open_by_severity.high + data.open_by_severity.critical;
  const staleSources = data.sources.filter((s) => s.stale);
  const failingSources = data.sources.filter((s) => s.failing);
  const blindGaps = data.coverage_gaps.filter((g) => g.status === 'blind');
  const nothingOpen = openTotal === 0;
  const coverageUnknown = !data.coverage_as_of;
  const activeTotal = data.status_counts.filter((c) => ACTIVE.includes(c.status)).reduce((n, c) => n + c.count, 0);

  return (
    <div className="space-y-8">
      {/* One quiet "updated" status line, not three stamps and a paragraph. */}
      <p className="-mt-3 flex flex-wrap items-center gap-x-2 gap-y-1 text-xs text-fg-subtle">
        <Clock aria-hidden="true" className="size-3.5" />
        <span>
          Updated{' '}
          <time dateTime={formatIso(data.generated_at)} title={`Computed ${formatAbsolute(data.generated_at)}; fetched ${formatAbsolute(dataUpdatedAt)}`}>
            {formatRelative(data.generated_at, now)}
          </time>
        </span>
        <span aria-hidden="true">·</span>
        <span>
          <span className="sr-only">Range </span>
          {formatShort(data.from)} – {formatShort(data.to)}
          {data.pack ? ` · ${display.packLabel(data.pack)}` : ''}
        </span>
        <span aria-hidden="true">·</span>
        <span data-testid="synthetic-excluded">
          <span aria-hidden="true">Excludes test findings</span>
          <span className="sr-only">Test findings from the end-to-end check are not counted here (the server leaves them out).</span>
        </span>
      </p>
      {data.counts_truncated ? (
        <Alert tone="warn">
          <CircleAlert aria-hidden="true" />
          <span>Counts for this pack stopped at the server's scan limit; totals may be higher.</span>
        </Alert>
      ) : null}

      {nothingOpen ? (
        <NoFindingsCoverage
          data={data}
          staleSources={staleSources.length}
          failingSources={failingSources.length}
          blind={blindGaps.length}
          coverageUnknown={coverageUnknown}
        />
      ) : null}

      {/* The two hero components: what has been happening, and what just happened. */}
      <div className="grid gap-4 xl:grid-cols-5">
        <Card className="xl:col-span-3" data-testid="overview-hero-chart">
          <CardHeader className="px-6 pt-6">
            <div className="min-w-0">
              <CardTitle className="text-base">Findings over time</CardTitle>
              <CardDescription>
                <span className="font-medium text-fg tabular-nums">{data.findings_over_time.reduce((n, b) => n + sum(b.counts), 0)}</span> created in the range · per {formatDuration(data.bucket_seconds)}, by severity
              </CardDescription>
            </div>
            <CardAction>
              <Badge tone="outline" size="md" className="font-normal text-fg">
                <span className="font-semibold tabular-nums">{openTotal}</span> open
              </Badge>
              {urgent > 0 ? (
                <Badge tone="danger" size="md" className="font-normal">
                  <OctagonAlert aria-hidden="true" />
                  <span className="font-semibold tabular-nums">{urgent}</span> high or critical
                </Badge>
              ) : null}
            </CardAction>
          </CardHeader>
          <CardContent className="px-6 pt-4 pb-6">
            <FindingsOverTime data={data} height={300} />
          </CardContent>
        </Card>
        <Card className="flex flex-col xl:col-span-2" data-testid="overview-hero-recent">
          <CardHeader className="px-6 pt-6">
            <div className="min-w-0">
              <CardTitle className="text-base">Recent findings</CardTitle>
              <CardDescription>Newest first</CardDescription>
            </div>
            <CardAction>
              <Link to="/findings" className={cn(buttonVariants(), 'no-underline')}>
                Open the inbox
              </Link>
            </CardAction>
          </CardHeader>
          {/* On wide screens the list scrolls inside the card, so the chart sets the row height. */}
          <div className="relative min-h-0 flex-1 xl:min-h-72">
            <div className="px-6 pt-2 pb-5 xl:absolute xl:inset-0 xl:overflow-y-auto">
              <CompactFindingList findings={data.recent_findings} emptyText="No findings have been created yet." />
            </div>
          </div>
        </Card>
      </div>

      <section aria-labelledby="ov-glance" className="space-y-3">
        <SectionLabel as="h2" id="ov-glance">
          At a glance
        </SectionLabel>
        <div className="grid grid-cols-2 gap-4 md:grid-cols-3 xl:grid-cols-5">
          <Stat label="Open findings" value={openTotal} hint="Open, acknowledged or investigating" />
          <Stat
            label="High and critical open"
            value={urgent}
            tone={urgent > 0 ? 'danger' : undefined}
            hint={urgent > 0 ? 'Needs triage first' : 'None open'}
            badge={urgent > 0 ? <ToneBadge tone="danger" label="Triage" /> : <ToneBadge tone="ok" label="Clear" />}
          />
          <Stat
            label="Coverage gaps"
            value={coverageUnknown ? '—' : data.coverage_gaps.length}
            tone={blindGaps.length > 0 || coverageUnknown ? 'warn' : undefined}
            hint={coverageUnknown ? 'Coverage not computed yet' : `${String(blindGaps.length)} cannot run`}
            badge={blindGaps.length > 0 || coverageUnknown ? <ToneBadge tone="warn" label="Check" /> : undefined}
          />
          <Stat
            label="Sources"
            value={data.sources.length}
            tone={staleSources.length + failingSources.length > 0 ? 'warn' : undefined}
            hint={`${String(staleSources.length)} stale · ${String(failingSources.length)} failing`}
            badge={failingSources.length > 0 ? <ToneBadge tone="danger" label="Failing" /> : staleSources.length > 0 ? <ToneBadge tone="warn" label="Stale" /> : undefined}
          />
          <Stat
            label="Failed deliveries"
            value={data.delivery.dead_total}
            tone={data.delivery.dead_total > 0 ? 'danger' : undefined}
            hint={`${String(data.delivery.pending_total)} pending`}
            badge={data.delivery.dead_total > 0 ? <ToneBadge tone="danger" label="Retry" /> : undefined}
          />
        </div>
      </section>

      <section aria-labelledby="ov-detail" className="space-y-3">
        <SectionLabel as="h2" id="ov-detail">
          Detail
        </SectionLabel>
        <Card className="divide-y divide-divider overflow-hidden">
          <AccordionItem
            storageKey="sfd.overview.matrix"
            title="Findings by severity and status"
            icon={Grid3x3}
            summary={<span>{activeTotal} active · all time</span>}
          >
            <SeverityStatusMatrix data={data} />
          </AccordionItem>
          {!nothingOpen ? (
            <AccordionItem
              storageKey="sfd.overview.sources"
              title="Source freshness and lag"
              icon={Database}
              defaultOpen={staleSources.length + failingSources.length > 0}
              more={{ to: '/sources', label: 'Open Sources' }}
              summary={
                <>
                  <span>
                    {data.sources.length} {data.sources.length === 1 ? 'source' : 'sources'}
                  </span>
                  {failingSources.length ? <ToneBadge tone="danger" label={`${String(failingSources.length)} failing`} /> : null}
                  {staleSources.length ? <ToneBadge tone="warn" label={`${String(staleSources.length)} stale`} /> : null}
                </>
              }
            >
              <SourceFreshnessTable sources={data.sources} />
            </AccordionItem>
          ) : null}
          {!nothingOpen ? (
            <AccordionItem
              storageKey="sfd.overview.coverage"
              title="Coverage gaps"
              icon={Radar}
              summary={
                coverageUnknown ? (
                  <ToneBadge tone="warn" label="Not computed" />
                ) : (
                  <>
                    <span>
                      {data.coverage_gaps.length} {data.coverage_gaps.length === 1 ? 'gap' : 'gaps'}
                    </span>
                    {blindGaps.length ? <ToneBadge tone="warn" label={`${String(blindGaps.length)} cannot run`} /> : null}
                  </>
                )
              }
            >
              {data.coverage_as_of ? (
                <p className="mb-2 text-xs text-fg-subtle">
                  <FreshnessStamp at={data.coverage_as_of} label="As of" />
                </p>
              ) : null}
              <CoverageGaps data={data} />
            </AccordionItem>
          ) : null}
          <AccordionItem
            storageKey="sfd.overview.deliveries"
            title="Deliveries"
            icon={Send}
            defaultOpen={data.delivery.dead_total > 0}
            more={{ to: '/integrations', label: 'Open Integrations' }}
            summary={
              <>
                <span>{data.delivery.pending_total} pending</span>
                {data.delivery.dead_total ? <ToneBadge tone="danger" label={`${String(data.delivery.dead_total)} failed`} /> : null}
              </>
            }
          >
            <DeliveryHealth data={data} />
          </AccordionItem>
          {data.investigations ? (
            <AccordionItem
              storageKey="sfd.overview.investigations"
              title="Investigations"
              icon={ScanSearch}
              data-testid="overview-investigations"
              more={{ to: '/investigations', label: 'Open Investigations' }}
              summary={
                <>
                  <span>{Object.values(data.investigations.by_status).reduce((n, c) => n + c, 0)} total</span>
                  {data.investigations.pending_approvals ? (
                    <ToneBadge tone="warn" label={`${String(data.investigations.pending_approvals)} awaiting approval`} />
                  ) : null}
                </>
              }
            >
              <InvestigationsBody inv={data.investigations} />
            </AccordionItem>
          ) : null}
          <AccordionItem
            storageKey="sfd.overview.runtime"
            title="Runtime health"
            icon={Activity}
            defaultOpen={RUNTIME_TROUBLE.includes(data.runtime.status)}
            more={{ to: '/runtime', label: 'Open Runtime' }}
            summary={<HealthBadge value={data.runtime.status} />}
          >
            <div className="flex flex-wrap items-center gap-2">
              <FreshnessStamp at={data.runtime.taken_at} label="Checked" />
              {data.runtime.config_revision ? <span className="text-xs text-fg-muted">Configuration revision {data.runtime.config_revision}</span> : null}
            </div>
            {data.runtime.problems.length || data.runtime.problem_details.length ? (
              <div className="mt-2">
                <HealthProblems problems={data.runtime.problems} details={data.runtime.problem_details} status={data.runtime.status} compact />
              </div>
            ) : (
              <p className="mt-2 text-sm text-fg-muted">No runtime problems reported.</p>
            )}
            {data.inference ? (
              <p className="mt-2 text-sm">
                Inference: <HealthBadge value={data.inference.state} /> · {data.inference.queued} queued
              </p>
            ) : null}
          </AccordionItem>
        </Card>
      </section>
    </div>
  );
}

/** A stat's badge: an icon and a word, so the tone is never carried by colour alone. */
function ToneBadge({ tone, label }: { tone: 'danger' | 'warn' | 'ok'; label: string }) {
  const Icon = tone === 'danger' ? OctagonAlert : tone === 'warn' ? TriangleAlert : CircleCheck;
  return (
    <Badge tone="outline">
      <Icon aria-hidden="true" className={tone === 'danger' ? 'text-danger-fg' : tone === 'warn' ? 'text-warn-fg' : 'text-ok-fg'} />
      {label}
    </Badge>
  );
}

/** Shown instead of an "all clear" when nothing is open: an empty inbox says nothing about what is not monitored, so coverage and source state come first. */
function NoFindingsCoverage({
  data,
  staleSources,
  failingSources,
  blind,
  coverageUnknown,
}: {
  data: S.Overview;
  staleSources: number;
  failingSources: number;
  blind: number;
  coverageUnknown: boolean;
}) {
  const problems = staleSources + failingSources + blind + (coverageUnknown ? 1 : 0) + (data.sources.length === 0 ? 1 : 0);
  return (
    <Card className={problems ? 'ring-1 ring-warn-border' : undefined} data-testid="no-findings-coverage">
      <CardHead icon={ShieldQuestion} title="No open findings. That is not the same as safe." />
      <CardContent className="space-y-3">
        <p className="text-sm text-fg-muted">
          Findings can only come from telemetry that arrives and detectors that can run. Check what is being watched before
          concluding anything from an empty inbox.
        </p>
        <ul className="grid gap-2 text-sm sm:grid-cols-2 xl:grid-cols-4">
          <li>
            <Pill
              tone={data.sources.length === 0 ? 'danger' : 'neutral'}
              icon={Radar}
              label={data.sources.length === 0 ? 'No sources reporting' : `${String(data.sources.length)} sources configured`}
            />
          </li>
          <li>
            <Pill tone={staleSources ? 'warn' : 'ok'} icon={Radar} label={`${String(staleSources)} sources stale`} />
          </li>
          <li>
            <Pill tone={failingSources ? 'danger' : 'ok'} icon={Radar} label={`${String(failingSources)} sources failing`} />
          </li>
          <li>
            <Pill
              tone={coverageUnknown ? 'warn' : blind ? 'danger' : 'ok'}
              icon={Radar}
              label={coverageUnknown ? 'Coverage not computed yet' : `${String(blind)} detectors cannot run`}
            />
          </li>
        </ul>
        <div className="grid gap-4 xl:grid-cols-2">
          <section aria-label="Source freshness">
            <SectionLabel as="h3" className="mb-1.5">Source freshness and lag</SectionLabel>
            <SourceFreshnessTable sources={data.sources} />
          </section>
          <section aria-label="Coverage gaps">
            <SectionLabel as="h3" className="mb-1.5">Coverage gaps</SectionLabel>
            <CoverageGaps data={data} />
          </section>
        </div>
      </CardContent>
    </Card>
  );
}

function FindingsOverTime({ data, height }: { data: S.Overview; height?: number }) {
  const buckets = data.findings_over_time;
  const categories = React.useMemo(() => buckets.map((b) => b.start), [buckets]);
  const series = React.useMemo(
    () =>
      (['critical', 'high', 'medium', 'low', 'info'] as const).map((sev) => ({
        name: severityLabel(sev),
        values: buckets.map((b) => b.counts[sev]),
        color: `var(--chart-${sev})`,
      })),
    [buckets],
  );
  const total = buckets.reduce((n, b) => n + sum(b.counts), 0);
  const peak = buckets.reduce<{ n: number; at: string | null }>(
    (best, b) => {
      const n = sum(b.counts);
      return n > best.n ? { n, at: b.start } : best;
    },
    { n: 0, at: null },
  );
  const fmt = React.useCallback(
    (c: string) => (data.bucket_seconds >= 86400 ? new Date(c).toLocaleDateString() : formatClock(c).slice(0, 5)),
    [data.bucket_seconds],
  );
  if (buckets.length === 0) return <p className="text-sm text-fg-muted">No time buckets in this range.</p>;
  const summary =
    total === 0
      ? `No findings were created between ${formatAbsolute(data.from)} and ${formatAbsolute(data.to)}.`
      : `${String(total)} findings created in the range; the busiest period started ${formatAbsolute(peak.at)} with ${String(peak.n)}.`;
  return (
    <>
      {data.findings_over_time_truncated ? (
        <p className="mb-2 text-xs text-warn-fg" data-testid="histogram-truncated">
          This range has more findings than the server scans for this chart, so the bars undercount. Choose a shorter range for exact counts.
        </p>
      ) : null}
      <Chart
        kind="stacked-bar"
        title="Findings created over time, by severity"
        summary={summary}
        categories={categories}
        categoryLabels={buckets.map((b) => formatAbsolute(b.start))}
        formatCategory={fmt}
        series={series}
        categoryHeader="Period start"
        height={height}
        summaryHidden
      />
    </>
  );
}

function SeverityStatusMatrix({ data }: { data: S.Overview }) {
  const counts = new Map<string, number>();
  const statuses = new Set(STATUS_COLUMNS);
  for (const c of data.status_counts) {
    counts.set(`${c.severity}:${c.status}`, c.count);
    statuses.add(c.status);
  }
  const columns = [...statuses];
  return (
    <Table>
      <caption className="sr-only">Number of findings by severity (rows) and status (columns), all time</caption>
      <THead>
        <TR>
          <TH>Severity</TH>
          {columns.map((s) => (
            <TH key={s} className="text-right">
              {statusLabel(s)}
            </TH>
          ))}
        </TR>
      </THead>
      <TBody>
        {SEVERITIES.map((sev) => (
          <TR key={sev}>
            <TH scope="row">
              <SeverityBadge value={sev} />
            </TH>
            {columns.map((st) => {
              const n = counts.get(`${sev}:${st}`) ?? 0;
              return (
                <TD key={st} className="text-right tabular-nums">
                  {n > 0 ? (
                    <Link to="/findings" search={{ severity: [sev], status: [st] }} aria-label={`${String(n)} ${severityLabel(sev)} ${statusLabel(st)} findings`}>
                      {n}
                    </Link>
                  ) : (
                    <span className="text-fg-subtle">0</span>
                  )}
                </TD>
              );
            })}
          </TR>
        ))}
      </TBody>
      <tfoot>
        <TR>
          <TH scope="row">Active total</TH>
          <TD colSpan={columns.length} className="text-sm text-fg-muted">
            {ACTIVE.map((s) => `${statusLabel(s)} ${String(data.status_counts.filter((c) => c.status === s).reduce((n, c) => n + c.count, 0))}`).join(' · ')}
          </TD>
        </TR>
      </tfoot>
    </Table>
  );
}

export function SourceFreshnessTable({ sources }: { sources: S.Overview['sources'] }) {
  const now = useNow();
  if (sources.length === 0) {
    return (
      <p className="text-sm text-fg-muted">
        No sources are configured. Nothing is being monitored. <Link to="/getting-started">Connect a source</Link>.
      </p>
    );
  }
  return (
    <Table>
      <caption className="sr-only">Source freshness and ingestion lag</caption>
      <THead>
        <TR>
          <TH>Source</TH>
          <TH>State</TH>
          <TH>Last event</TH>
          <TH className="text-right">Lag</TH>
          <TH className="text-right">Rate</TH>
        </TR>
      </THead>
      <TBody>
        {sources.map((s) => (
          <TR key={s.id}>
            <TD>
              <SafeText value={s.id} mono max={60} />
              <span className="flex flex-wrap items-center gap-1 text-xs text-fg-subtle">
                {s.type}
                {s.mode ? <SourceModeBadge mode={s.mode} quiet /> : null}
              </span>
            </TD>
            <TD>
              <div className="flex flex-wrap gap-1">
                <HealthBadge value={s.failing ? 'failing' : s.stale ? 'stale' : s.state === 'running' ? 'live' : s.state} />
              </div>
              {s.idle ? (
                <span className="block text-xs text-fg-muted" data-testid="source-idle" title="An idle source no longer holds back event-time processing for the others">
                  Treated as idle{s.idle_since ? ` since ${formatAbsolute(s.idle_since)}` : ''}
                </span>
              ) : null}
            </TD>
            <TD>
              {s.last_event_at ? (
                <time dateTime={s.last_event_at} title={formatAbsolute(s.last_event_at)}>
                  {formatRelative(s.last_event_at, now)}
                </time>
              ) : (
                <span className="text-fg-muted">Never</span>
              )}
            </TD>
            <TD className="text-right tabular-nums">{s.lag_seconds !== null && s.lag_seconds !== undefined ? formatDuration(s.lag_seconds) : '—'}</TD>
            <TD className="text-right tabular-nums">
              {s.events_per_second !== null && s.events_per_second !== undefined ? `${s.events_per_second.toFixed(1)}/s` : '—'}
            </TD>
          </TR>
        ))}
      </TBody>
    </Table>
  );
}

function CoverageGaps({ data }: { data: S.Overview }) {
  const display = useDisplay();
  if (!data.coverage_as_of) {
    return <p className="text-sm text-warn-fg">Coverage has not been computed yet, so gaps are unknown. Treat coverage as unverified.</p>;
  }
  const packsDown = data.packs.filter((p) => p.enabled && p.coverage !== 'full');
  if (data.coverage_gaps.length === 0 && packsDown.length === 0) {
    return <p className="text-sm text-fg-muted">Every enabled detector receives the telemetry it needs.</p>;
  }
  return (
    <ul className="space-y-1.5 text-sm">
      {data.coverage_gaps.map((g) => (
        <li key={`${g.kind}:${g.id}`} className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5">
          <CoverageStatusBadge value={g.status} />
          <SafeText value={g.id} mono max={60} />
          <span className="text-xs text-fg-subtle">
            {g.kind}
            {g.pack_id ? ` · ${display.packLabel(g.pack_id)}` : ''}
          </span>
          {g.kinds.length ? <span className="text-xs text-fg-muted">needs {g.kinds.join(', ')}</span> : null}
        </li>
      ))}
    </ul>
  );
}

function DeliveryHealth({ data }: { data: S.Overview }) {
  const d = data.delivery;
  if (d.outputs.length === 0) {
    return <p className="text-sm text-fg-muted">No pending or failed deliveries.</p>;
  }
  return (
    <Table>
      <caption className="sr-only">Delivery backlog by output</caption>
      <THead>
        <TR>
          <TH>Output</TH>
          <TH className="text-right">Failed</TH>
          <TH className="text-right">Pending</TH>
          <TH className="text-right">Oldest pending</TH>
        </TR>
      </THead>
      <TBody>
        {d.outputs.map((o) => (
          <TR key={o.output_id}>
            <TD>
              <Link to="/integrations" search={{ output: o.output_id }}>
                <SafeText value={o.output_id} mono max={60} expandable={false} />
              </Link>
            </TD>
            <TD className={o.dead > 0 ? 'text-right font-semibold text-danger-fg tabular-nums' : 'text-right tabular-nums'}>{o.dead}</TD>
            <TD className="text-right tabular-nums">{o.pending + o.leased}</TD>
            <TD className="text-right tabular-nums">{formatDuration(o.oldest_pending_age_seconds)}</TD>
          </TR>
        ))}
      </TBody>
    </Table>
  );
}

function InvestigationsBody({ inv }: { inv: NonNullable<S.Overview['investigations']> }) {
  const spend = inv.hosted_spend_today_usd_micros;
  const limit = inv.hosted_limit_today_usd_micros;
  const util = limit && spend !== null && spend !== undefined ? spend / limit : 0;
  return (
      <div className="space-y-2 text-sm">
        <DemoInferenceNote />
        <p>
          {Object.entries(inv.by_status).map(([k, n]) => `${humanize(k)} ${String(n)}`).join(' · ') || 'None yet'}
        </p>
        {Object.keys(inv.waiting_by_reason).length ? (
          <p className="text-warn-fg">Waiting: {Object.entries(inv.waiting_by_reason).map(([k, n]) => `${String(n)} ${humanize(k).toLowerCase()}`).join(', ')}</p>
        ) : null}
        {inv.pending_approvals !== null && inv.pending_approvals !== undefined ? (
          <p>
            {inv.pending_approvals ? (
              <Link to="/investigations/approvals">
                {inv.pending_approvals} {inv.pending_approvals === 1 ? 'approval' : 'approvals'} waiting
              </Link>
            ) : (
              'No approvals waiting'
            )}
          </p>
        ) : null}
        {inv.truncated ? (
          <p className="text-xs text-warn-fg" data-testid="investigations-truncated">
            These counts stopped at the server&apos;s scan limit and cover only the first investigations.
          </p>
        ) : null}
        {spend !== null && spend !== undefined ? (
          <p className="text-xs text-fg-muted">
            Hosted spend today {estimate(spend)} of {estimate(limit ?? 0)} ({(util * 100).toFixed(1)} %).
          </p>
        ) : null}
      </div>
  );
}
