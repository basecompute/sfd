/** Findings inbox: the primary daily workflow. */
import { ExternalReportFlag } from '@/features/findings/external-assertions';
import { useInfiniteQuery } from '@tanstack/react-query';
import { Link, useNavigate, useSearch } from '@tanstack/react-router';
import { createColumnHelper, flexRender, getCoreRowModel, useReactTable, type Cell, type RowData, type VisibilityState } from '@tanstack/react-table';
import { useVirtualizer } from '@tanstack/react-virtual';
import { ArrowDownToLine, CircleCheck, Eye, Loader, MoreHorizontal, RefreshCw, Search, Sparkles, X } from 'lucide-react';
import * as React from 'react';

declare module '@tanstack/react-table' {
  // eslint-disable-next-line @typescript-eslint/no-unused-vars
  interface ColumnMeta<TData extends RowData, TValue> {
    className?: string;
  }
}
import { findingsInfinite, PAGE_SIZE, useCursorRestart, type FindingListParams } from '@/api/queries';
import type * as S from '@/api/schemas';
import { useAccess } from '@/app/auth';
import { effectiveStatuses, type FindingsSearch } from '@/app/search';
import { useKeys } from '@/app/shortcuts';
import { useDocumentTitle } from '@/app/title';
import { DataRegion, EmptyState } from '@/components/data-region';
import {
  ANALYSIS_STATES,
  AnalysisBadge,
  analysisNeedsWarning,
  CONFIDENCE_LEVELS,
  ConfidenceBadge,
  FINDING_STATUSES,
  SEVERITIES,
  SeverityBadge,
  StatusBadge,
  statusLabel,
} from '@/components/indicators';
import { PageHeader } from '@/components/page';
import { CheckboxFilter, Menu } from '@/components/popover';
import { SafeText } from '@/components/safe-text';
import { Button } from '@/components/ui/button';
import { Dialog } from '@/components/ui/dialog';
import { Input, Label, Select } from '@/components/ui/input';
import { CoverageSummary } from '@/features/coverage-summary';
import { ACTIONS, availableActions, useFindingActions, type FindingAction } from '@/features/findings/actions';
import { DISPOSITION_FILTERS, DispositionBadge, dispositionParam, dispositionState, PRIORITIES, PriorityBadge } from '@/features/findings/disposition';
import { IncidentLink } from '@/features/incidents/shared';
import { useStableOrder, type StableRow } from '@/features/findings/stable-order';
import { isSynthetic, TestBadge } from '@/features/findings/synthetic';
import { useDisplay } from '@/features/packs/display';
import { humanize, neutralize } from '@/lib/text';
import { formatAbsolute, formatRelative, TIME_RANGES, timeRangeStart } from '@/lib/time';
import { useNow } from '@/lib/use-now';
import { cn } from '@/lib/utils';

const ROW_HEIGHT = 56;

/** Keeps only values the API knows (a hand-edited URL must not turn into a 400). */
function known<T extends string>(values: string[] | undefined, allowed: readonly T[]): T[] | undefined {
  const out = (values ?? []).filter((v): v is T => (allowed as readonly string[]).includes(v));
  return out.length ? out : undefined;
}

function toParams(search: FindingsSearch, rangeStart: string | undefined): FindingListParams {
  const status = known(effectiveStatuses(search), FINDING_STATUSES);
  const severity = known(search.severity, SEVERITIES);
  const confidence = known(search.confidence, CONFIDENCE_LEVELS);
  const analysis = known(search.analysis, ANALYSIS_STATES);
  const disposition = known(search.disposition, DISPOSITION_FILTERS)?.map(dispositionParam);
  const priority = known(search.priority, PRIORITIES);
  return {
    ...(status ? { status } : {}),
    ...(severity ? { severity } : {}),
    ...(confidence ? { confidence } : {}),
    ...(search.pack ? { pack: search.pack } : {}),
    ...(search.type ? { type: search.type } : {}),
    ...(analysis ? { analysis_state: analysis } : {}),
    ...(disposition ? { disposition } : {}),
    ...(priority ? { priority } : {}),
    ...(search.entity_type && search.entity_id ? { entity_type: search.entity_type, entity_id: search.entity_id } : {}),
    ...(rangeStart ? { from: rangeStart } : {}),
    ...(search.q ? { q: search.q } : {}),
    ...(search.sort ? { sort: search.sort } : {}),
    ...(search.test === 'include' ? { include_synthetic: true } : {}),
  };
}

export function FindingsInboxPage() {
  useDocumentTitle('Findings');
  const search = useSearch({ from: '/app/findings' });
  const navigate = useNavigate({ from: '/findings' });
  const access = useAccess();
  const range = search.range ?? 'all';
  const rangeStart = React.useMemo(() => {
    if (range === 'all') return undefined;
    const t = new Date(timeRangeStart(range));
    t.setSeconds(0, 0);
    return t.toISOString();
  }, [range]);
  const params = React.useMemo(() => toParams(search, rangeStart), [search, rangeStart]);
  const viewKey = JSON.stringify(params);
  const q = useInfiniteQuery(findingsInfinite(params));
  useCursorRestart(q.data?.pages, findingsInfinite(params).queryKey);
  const latest = React.useMemo(() => q.data?.pages.flatMap((p) => p.items), [q.data]);
  const stable = useStableOrder(latest, viewKey, q.data?.pages.length ?? 0);
  const rows = React.useMemo(
    () => stable.rows.filter((r) => search.external !== 'pending' || (r.finding.external_assertions_pending ?? 0) > 0),
    [stable.rows, search.external],
  );
  const loaded = latest?.length ?? 0;
  const pages = q.data?.pages.length ?? 0;
  React.useEffect(() => {
    if (q.hasNextPage && !q.isFetchingNextPage && !q.isError && loaded < PAGE_SIZE && pages < 20) void q.fetchNextPage();
  }, [q, loaded, pages]);
  const stillSearching = q.hasNextPage && loaded < PAGE_SIZE && !q.isError;

  const setSearch = (patch: Partial<FindingsSearch>) => void navigate({ search: (s) => ({ ...s, ...patch }), replace: true });
  const [paged, setPaged] = usePagedListPreference();

  return (
    <>
      <PageHeader
        title="Findings"
        description="Triage what the runtime found. New findings appear live; your place in the list never moves under you."
        actions={
          <label className="flex items-center gap-2 text-sm" title="A plain, paginated table with every row of the page in the document: best with screen readers">
            <input type="checkbox" className="size-4 accent-[var(--primary)]" checked={paged} onChange={(e) => setPaged(e.target.checked)} data-testid="paged-toggle" />
            Paged list
          </label>
        }
      />
      <Filters search={search} setSearch={setSearch} packsSeen={latest} />
      <DataRegion
        query={q}
        label="Findings list"
        toolbar={
          <span className="text-xs text-fg-muted" aria-live="polite">
            {q.data
              ? `${String(rows.length)} shown${search.external === 'pending' ? ' with an external report to confirm, among the loaded findings' : ''}${q.hasNextPage ? ' (more available)' : ''}`
              : null}
          </span>
        }
      >
        {() => (
          <>
            {stable.newCount > 0 ? (
              <div className="mb-2 flex items-center justify-between gap-2 rounded-md border border-low-border bg-low-bg px-3 py-1.5 text-sm text-low-fg" role="status">
                <span className="flex items-center gap-1.5">
                  <Sparkles aria-hidden="true" className="size-4" />
                  {stable.newCount} new {stable.newCount === 1 ? 'finding' : 'findings'} or changes in order since you loaded this view.
                </span>
                <Button size="sm" variant="outline" onClick={stable.showNew}>
                  <RefreshCw aria-hidden="true" /> Show (n)
                </Button>
              </div>
            ) : null}
            {rows.length === 0 && stable.ready && stillSearching ? (
              <p role="status" className="text-sm text-fg-muted">
                Searching further for matching findings…
              </p>
            ) : rows.length === 0 && stable.ready ? (
              <EmptyInbox filtered={Boolean(search.q || search.severity || search.status || search.pack || search.type || search.analysis || search.entity_id || search.confidence || search.range || search.external || search.disposition || search.priority)} />
            ) : paged ? (
              <PagedInboxTable
                rows={rows}
                canOperate={access.can('triage_findings')}
                hasNextPage={q.hasNextPage}
                fetchingNext={q.isFetchingNextPage}
                fetchNext={() => void q.fetchNextPage()}
                markSeen={stable.markSeen}
                sortLabel={SORT_LABELS[search.sort ?? 'updated_desc']}
              />
            ) : (
              <InboxTable
                rows={rows}
                canOperate={access.can('triage_findings')}
                hasNextPage={q.hasNextPage}
                fetchingNext={q.isFetchingNextPage}
                fetchNext={() => void q.fetchNextPage()}
                onShowNew={stable.showNew}
                markSeen={stable.markSeen}
              />
            )}
          </>
        )}
      </DataRegion>
    </>
  );
}

function EmptyInbox({ filtered }: { filtered: boolean }) {
  return (
    <div className="space-y-3">
      <EmptyState icon={Search} title={filtered ? 'No findings match these filters.' : 'No active findings.'}>
        {filtered ? 'Change or clear the filters to see more.' : 'Nothing is open, acknowledged or under investigation right now.'}
      </EmptyState>
      <CoverageSummary title="What this list cannot tell you" />
    </div>
  );
}

function Filters({
  search,
  setSearch,
  packsSeen,
}: {
  search: FindingsSearch;
  setSearch: (p: Partial<FindingsSearch>) => void;
  packsSeen: S.Finding[] | undefined;
}) {
  const display = useDisplay();
  const [text, setText] = React.useState(search.q ?? '');
  React.useEffect(() => setText(search.q ?? ''), [search.q]);
  React.useEffect(() => {
    const t = setTimeout(() => {
      if ((search.q ?? '') !== text.trim()) setSearch({ q: text.trim() || undefined });
    }, 300);
    return () => clearTimeout(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [text]);

  const packIds = React.useMemo(() => {
    const ids = new Set<string>(search.pack ?? []);
    for (const f of packsSeen ?? []) ids.add(f.pack_id);
    for (const [id] of display.packs()) ids.add(id);
    return [...ids].sort();
  }, [packsSeen, search.pack, display]);

  const statusPreset = !search.status ? 'active' : search.status.includes('all') ? 'all' : 'custom';
  const anyFilter = Boolean(
    search.q || search.status || search.severity || search.confidence || search.analysis || search.pack || search.type || search.entity_id || search.range || search.sort || search.test || search.external || search.disposition || search.priority,
  );

  return (
    <form role="search" aria-label="Filter findings" className="mb-3 flex flex-wrap items-end gap-2" onSubmit={(e) => e.preventDefault()}>
      <div className="flex min-w-48 flex-1 basis-48 flex-col gap-0.5">
        <Label htmlFor="f-q">Search title or summary</Label>
        <div className="relative">
          <Search aria-hidden="true" className="pointer-events-none absolute top-2 left-2 size-4 text-fg-subtle" />
          <Input
            id="f-q"
            data-page-search=""
            value={text}
            maxLength={200}
            onChange={(e) => setText(e.target.value)}
            placeholder="Search…  ( / )"
            className="pl-7"
          />
        </div>
      </div>
      <div className="flex flex-col gap-0.5">
        <Label htmlFor="f-status">Status</Label>
        <Select
          id="f-status"
          value={statusPreset === 'custom' ? (search.status?.[0] ?? 'active') : statusPreset}
          onChange={(e) => {
            const v = e.target.value;
            setSearch({ status: v === 'active' ? undefined : v === 'all' ? ['all'] : [v] });
          }}
          title="Active: open, acknowledged or investigating"
        >
          <option value="active">Active</option>
          <option value="all">All statuses</option>
          {FINDING_STATUSES.map((s) => (
            <option key={s} value={s}>
              {statusLabel(s)}
            </option>
          ))}
        </Select>
      </div>
      <CheckboxFilter
        label="Severity"
        value={search.severity}
        onChange={(v) => setSearch({ severity: v })}
        options={SEVERITIES.map((s) => ({ value: s, label: <SeverityBadge value={s} /> }))}
      />
      <CheckboxFilter
        label="Confidence"
        value={search.confidence}
        onChange={(v) => setSearch({ confidence: v })}
        options={CONFIDENCE_LEVELS.map((c) => ({ value: c, label: humanize(c) }))}
      />
      <CheckboxFilter
        label="Analysis"
        value={search.analysis}
        onChange={(v) => setSearch({ analysis: v })}
        options={ANALYSIS_STATES.map((a) => ({ value: a, label: <AnalysisBadge value={a} /> }))}
      />
      <CheckboxFilter
        label="Pack"
        value={search.pack}
        onChange={(v) => setSearch({ pack: v })}
        options={packIds.map((p) => ({ value: p, label: display.packLabel(p) }))}
        note={
          packIds.length === 0
            ? 'Packs appear here once findings are loaded.'
            : (search.pack ?? []).some((p) => display.filterableFields(p).length)
              ? `Fields these packs declare: ${(search.pack ?? []).flatMap((p) => display.filterableFields(p)).join(', ')} (visible in evidence; findings cannot be filtered by them).`
              : undefined
        }
      />
      <CheckboxFilter
        label="Likely benign"
        value={search.disposition}
        onChange={(v) => setSearch({ disposition: v })}
        options={DISPOSITION_FILTERS.map((d) => ({ value: d, label: d === 'none' ? 'Not marked' : d === 'unconfirmed' ? 'Marked, unconfirmed' : d === 'confirmed' ? 'Confirmed by an operator' : 'Mark cleared' }))}
      />
      <CheckboxFilter
        label="Priority"
        value={search.priority}
        onChange={(v) => setSearch({ priority: v })}
        options={PRIORITIES.map((p) => ({ value: p, label: humanize(p) }))}
        note="Priority is low while a likely-benign mark or a model stage's lowered priority is in force."
      />
      <div className="flex flex-col gap-0.5">
        <Label htmlFor="f-range">Updated</Label>
        <Select id="f-range" value={search.range ?? 'all'} onChange={(e) => setSearch({ range: e.target.value === 'all' ? undefined : (e.target.value as FindingsSearch['range']) })}>
          <option value="all">Any time</option>
          {TIME_RANGES.map((r) => (
            <option key={r.value} value={r.value}>
              {r.label}
            </option>
          ))}
        </Select>
      </div>
      <div className="flex flex-col gap-0.5">
        <Label htmlFor="f-sort">Sort</Label>
        <Select id="f-sort" value={search.sort ?? 'updated_desc'} onChange={(e) => setSearch({ sort: e.target.value === 'updated_desc' ? undefined : (e.target.value as 'created_desc' | 'severity_desc') })}>
          <option value="updated_desc">Recently changed</option>
          <option value="severity_desc">Most severe first</option>
          <option value="created_desc">Newest first</option>
        </Select>
      </div>
      <label className="flex items-center gap-2 self-end pb-1.5 text-sm">
        <input
          type="checkbox"
          className="size-4 accent-[var(--primary)]"
          checked={search.test === 'include'}
          onChange={(e) => setSearch({ test: e.target.checked ? 'include' : undefined })}
        />
        Include test findings
      </label>
      <label className="flex items-center gap-2 self-end pb-1.5 text-sm">
        <input
          type="checkbox"
          className="size-4 accent-[var(--primary)]"
          checked={search.external === 'pending'}
          onChange={(e) => setSearch({ external: e.target.checked ? 'pending' : undefined })}
          data-testid="filter-external"
        />
        External reports to confirm
      </label>
      {anyFilter ? (
        <Button
          variant="ghost"
          size="sm"
          onClick={() =>
            setSearch({ q: undefined, status: undefined, severity: undefined, confidence: undefined, analysis: undefined, pack: undefined, type: undefined, entity_id: undefined, entity_type: undefined, range: undefined, sort: undefined, test: undefined, external: undefined, disposition: undefined, priority: undefined })
          }
        >
          <X aria-hidden="true" /> Clear filters
        </Button>
      ) : null}
      {(search.entity_type && search.entity_id) || search.type ? (
        <div className="flex w-full flex-wrap gap-2">
          {search.entity_type && search.entity_id ? (
            <FilterChip label={`${display.entityTypeLabel(search.entity_type)} ${neutralize(search.entity_id, { singleLine: true })}`} onRemove={() => setSearch({ entity_type: undefined, entity_id: undefined })} />
          ) : null}
          {search.type?.map((t) => (
            <FilterChip key={t} label={`Type: ${display.findingTypeLabel(t)}`} onRemove={() => setSearch({ type: search.type?.filter((x) => x !== t) })} />
          ))}
        </div>
      ) : null}
    </form>
  );
}

function FilterChip({ label, onRemove }: { label: string; onRemove: () => void }) {
  return (
    <span className="inline-flex max-w-full items-center gap-1 rounded-full border border-border-strong bg-surface-2 py-0.5 pr-1 pl-2.5 text-xs">
      <span className="untrusted truncate">{label}</span>
      <button type="button" onClick={onRemove} aria-label={`Remove filter ${label}`} className="rounded-full p-0.5 hover:bg-surface-3">
        <X aria-hidden="true" className="size-3" />
      </button>
    </span>
  );
}

const col = createColumnHelper<StableRow>();

function InboxTable({
  rows,
  canOperate,
  hasNextPage,
  fetchingNext,
  fetchNext,
  onShowNew,
  markSeen,
}: {
  rows: StableRow[];
  canOperate: boolean;
  hasNextPage: boolean;
  fetchingNext: boolean;
  fetchNext: () => void;
  onShowNew: () => void;
  markSeen: (id: string, rev: number) => void;
}) {
  const navigate = useNavigate();
  const display = useDisplay();
  const now = useNow();
  const { run, pending, conflictDialog } = useFindingActions();
  const [selected, setSelected] = React.useState(0);
  const [confirm, setConfirm] = React.useState<{ finding: S.Finding; action: FindingAction } | null>(null);
  const scrollRef = React.useRef<HTMLDivElement>(null);
  const tableRef = React.useRef<HTMLTableElement>(null);
  const focusAfterRender = React.useRef<number | null>(null);

  const act = React.useCallback(
    (finding: S.Finding, action: FindingAction) => {
      if (ACTIONS[action].confirm) setConfirm({ finding, action });
      else run(finding, action);
    },
    [run],
  );

  const columns = React.useMemo(
    () => [
      col.accessor((r) => r.finding.severity, {
        id: 'severity',
        header: 'Severity',
        cell: (c) => <SeverityBadge value={c.getValue()} />,
        meta: { className: 'w-28' },
      }),
      col.display({
        id: 'finding',
        header: 'Finding',
        cell: (c) => {
          const { finding: f, updated, matches } = c.row.original;
          const entities = f.entities.slice(0, 2);
          return (
            <div className="min-w-0">
              <div className="flex min-w-0 items-center gap-1.5">
                <Link
                  to="/findings/$findingId"
                  params={{ findingId: f.finding_id }}
                  data-row-link={c.row.index}
                  className="min-w-0 truncate font-medium text-fg no-underline hover:underline"
                  aria-describedby={`row-meta-${String(c.row.index)}`}
                  onFocus={() => setSelected(c.row.index)}
                  onClick={() => markSeen(f.finding_id, f.revision)}
                >
                  <SafeText value={f.title} max={180} expandable={false} />
                </Link>
                {isSynthetic(f) ? <TestBadge /> : null}
                <ExternalReportFlag count={f.external_assertions_pending} />
                <DispositionBadge disposition={f.disposition} compact />
                <PriorityBadge priority={f.priority} />
                {updated ? (
                  <span className="shrink-0 rounded bg-low-bg px-1 text-[0.7rem] font-semibold text-low-fg">Updated</span>
                ) : null}
                {!matches ? (
                  <span className="shrink-0 rounded bg-neutral-bg px-1 text-[0.7rem] font-semibold text-neutral-fg">No longer matches filters</span>
                ) : null}
              </div>
              <div className="flex min-w-0 items-center gap-2 truncate text-xs text-fg-muted">
                {f.incident_id ? <IncidentLink incidentId={f.incident_id} /> : null}
                <span className="shrink-0">{display.findingTypeLabel(f.type)}</span>
                <span className="shrink-0 2xl:hidden">· {display.packLabel(f.pack_id)}</span>
                {entities.map((e) => (
                  <span key={`${e.type}:${e.id}`} className="min-w-0 truncate">
                    · {display.entityTypeLabel(e.type)} <SafeText value={e.id} mono max={48} expandable={false} />
                  </span>
                ))}
                {f.entities.length > 2 ? <span className="shrink-0">+{f.entities.length - 2}</span> : null}
              </div>
              <span className="sr-only" id={`row-meta-${String(c.row.index)}`}>
                {`Severity ${f.severity}, status ${statusLabel(f.status)}, ${humanize(f.analysis_state)} analysis, ${f.confidence.level} confidence${f.priority === 'low' ? ', low priority' : ''}${f.disposition ? `, likely benign ${dispositionState(f.disposition) ?? ''}` : ''}${f.incident_id ? ', part of an incident' : ''}${updated ? ', updated since loaded' : ''}${matches ? '' : ', no longer matches filters'}`}
              </span>
            </div>
          );
        },
      }),
      col.accessor((r) => r.finding.status, {
        id: 'status',
        header: 'Status',
        cell: (c) => (
          <span className="inline-flex items-center gap-1">
            <StatusBadge value={c.getValue()} />
            {pending.has(c.row.original.finding.finding_id) ? (
              <Loader aria-label="Saving" className="size-3.5 animate-spin text-fg-subtle motion-reduce:animate-none" />
            ) : null}
          </span>
        ),
        meta: { className: 'w-34' },
      }),
      col.accessor((r) => r.finding.analysis_state, {
        id: 'analysis',
        header: 'Analysis',
        cell: (c) => (analysisNeedsWarning(c.getValue()) ? <AnalysisBadge value={c.getValue()} compact /> : <AnalysisBadge value={c.getValue()} quiet compact />),
        meta: { className: 'w-36' },
      }),
      col.accessor((r) => r.finding.confidence.level, {
        id: 'confidence',
        header: 'Confidence',
        cell: (c) => <ConfidenceBadge level={c.getValue()} calibrated={c.row.original.finding.confidence.calibrated} quiet compact />,
        meta: { className: 'w-32' },
      }),
      col.accessor((r) => r.finding.pack_id, {
        id: 'pack',
        header: 'Pack',
        cell: (c) => <span className="block truncate text-xs text-fg-muted">{display.packLabel(c.getValue())}</span>,
        meta: { className: 'w-40' },
      }),
      col.accessor((r) => r.finding.updated_at ?? r.finding.created_at, {
        id: 'updated',
        header: 'Changed',
        cell: (c) => (
          <time dateTime={c.getValue()} title={formatAbsolute(c.getValue())} className="text-xs whitespace-nowrap text-fg-muted">
            {formatRelative(c.getValue(), now)}
          </time>
        ),
        meta: { className: 'w-24' },
      }),
      col.display({
        id: 'actions',
        header: () => <span className="sr-only">Actions</span>,
        cell: (c) => <RowActions finding={c.row.original.finding} onAct={act} busy={pending.has(c.row.original.finding.finding_id)} />,
        meta: { className: 'w-32' },
      }),
    ],
    [display, now, pending, act, markSeen],
  );

  const [visibility, setVisibility] = React.useState<VisibilityState>({});
  React.useEffect(() => {
    const mq = window.matchMedia('(min-width: 1280px)');
    const wide = window.matchMedia('(min-width: 1600px)');
    const apply = () => setVisibility({ pack: wide.matches, confidence: mq.matches, actions: canOperate });
    apply();
    mq.addEventListener('change', apply);
    wide.addEventListener('change', apply);
    return () => {
      mq.removeEventListener('change', apply);
      wide.removeEventListener('change', apply);
    };
  }, [canOperate]);

  const table = useReactTable({
    data: rows,
    columns,
    getCoreRowModel: getCoreRowModel(),
    getRowId: (r) => r.finding.finding_id,
    state: { columnVisibility: visibility },
    manualSorting: true,
  });
  const tableRows = table.getRowModel().rows;

  const virtualizer = useVirtualizer({
    count: tableRows.length,
    getScrollElement: () => scrollRef.current,
    estimateSize: () => ROW_HEIGHT,
    overscan: 12,
  });
  const items = virtualizer.getVirtualItems();
  const paddingTop = items[0]?.start ?? 0;
  const paddingBottom = items.length ? virtualizer.getTotalSize() - (items[items.length - 1]?.end ?? 0) : 0;

  const lastIndex = items[items.length - 1]?.index ?? -1;
  React.useEffect(() => {
    if (hasNextPage && !fetchingNext && lastIndex >= tableRows.length - 5) fetchNext();
  }, [lastIndex, tableRows.length, hasNextPage, fetchingNext, fetchNext]);

  const clamp = (i: number) => Math.max(0, Math.min(tableRows.length - 1, i));
  const focusRow = React.useCallback(
    (i: number) => {
      const idx = clamp(i);
      setSelected(idx);
      virtualizer.scrollToIndex(idx, { align: 'auto' });
      focusAfterRender.current = idx;
      requestAnimationFrame(() => {
        const el = tableRef.current?.querySelector<HTMLElement>(`[data-row-link="${String(idx)}"]`);
        if (el) {
          el.focus({ preventScroll: true });
          focusAfterRender.current = null;
        }
      });
    },
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [tableRows.length, virtualizer],
  );
  React.useEffect(() => {
    if (focusAfterRender.current === null) return;
    const el = tableRef.current?.querySelector<HTMLElement>(`[data-row-link="${String(focusAfterRender.current)}"]`);
    if (el) {
      el.focus({ preventScroll: true });
      focusAfterRender.current = null;
    }
  });

  const current = tableRows[clamp(selected)]?.original.finding;
  useKeys((key, e) => {
    const inTable = tableRef.current?.contains(document.activeElement) ?? false;
    switch (key) {
      case 'j':
        focusRow(inTable ? selected + 1 : selected);
        return true;
      case 'k':
        focusRow(inTable ? selected - 1 : selected);
        return true;
      case 'ArrowDown':
        if (!inTable || (e.target as HTMLElement).getAttribute('role') === 'menuitem') return false;
        focusRow(selected + 1);
        return true;
      case 'ArrowUp':
        if (!inTable || (e.target as HTMLElement).getAttribute('role') === 'menuitem') return false;
        focusRow(selected - 1);
        return true;
      case 'PageDown':
        if (!inTable) return false;
        focusRow(selected + 10);
        return true;
      case 'PageUp':
        if (!inTable) return false;
        focusRow(selected - 10);
        return true;
      case 'Home':
        if (!inTable) return false;
        focusRow(0);
        return true;
      case 'End':
        if (!inTable) return false;
        focusRow(tableRows.length - 1);
        return true;
      case 'o':
      case 'Enter':
        if (key === 'Enter' && inTable) return false;
        if (!current) return false;
        markSeen(current.finding_id, current.revision);
        void navigate({ to: '/findings/$findingId', params: { findingId: current.finding_id } });
        return true;
      case 'n':
        onShowNew();
        return true;
      default: {
        if (!canOperate || !current) return false;
        const action = (Object.keys(ACTIONS) as FindingAction[]).find((a) => ACTIONS[a].key === key);
        if (!action) return false;
        act(current, action);
        return true;
      }
    }
  });

  return (
    <>
      <div
        ref={scrollRef}
        className="h-[calc(100vh-17rem)] min-h-96 overflow-auto rounded-lg border border-border bg-surface"
        data-testid="findings-scroll"
      >
        <table
          ref={tableRef}
          className="w-full table-fixed border-collapse text-sm"
          aria-label="Findings"
          aria-describedby="findings-summary"
          aria-rowcount={hasNextPage ? -1 : tableRows.length + 1}
        >
          <caption id="findings-summary" className="sr-only">
            {`${String(tableRows.length)} findings loaded${hasNextPage ? ', more available on the server' : ''}. Only the rows near the selection are rendered; use j and k, arrow keys, Page Up, Page Down, Home and End to move through all of them.`}
          </caption>
          <thead className="sticky top-0 z-10 bg-surface-2">
            {table.getHeaderGroups().map((hg) => (
              <tr key={hg.id} className="border-b border-border" aria-rowindex={1}>
                {hg.headers.map((h) => (
                  <th
                    key={h.id}
                    scope="col"
                    className={cn('h-8 px-3 text-left text-xs font-semibold text-fg-muted', (h.column.columnDef.meta)?.className)}
                  >
                    {flexRender(h.column.columnDef.header, h.getContext())}
                  </th>
                ))}
              </tr>
            ))}
          </thead>
          <tbody>
            {paddingTop > 0 ? (
              <tr aria-hidden="true">
                <td style={{ height: paddingTop }} colSpan={table.getVisibleLeafColumns().length} />
              </tr>
            ) : null}
            {items.map((vi) => {
              const row = tableRows[vi.index]!;
              const r = row.original;
              const isSel = vi.index === selected;
              return (
                <tr
                  key={row.id}
                  aria-rowindex={vi.index + 2}
                  aria-selected={isSel}
                  data-finding-id={r.finding.finding_id}
                  data-selected={isSel ? '' : undefined}
                  className={cn(
                    'h-14 border-b border-border align-middle',
                    isSel ? 'bg-selection' : 'hover:bg-surface-2',
                    !r.matches && 'opacity-60',
                    r.updated && 'row-updated',
                  )}
                  onClick={() => setSelected(vi.index)}
                >
                  {row.getVisibleCells().map((cell) => (
                    <td key={cell.id} className="overflow-hidden px-3 py-1.5">
                      {renderCell(cell)}
                    </td>
                  ))}
                </tr>
              );
            })}
            {paddingBottom > 0 ? (
              <tr aria-hidden="true">
                <td style={{ height: paddingBottom }} colSpan={table.getVisibleLeafColumns().length} />
              </tr>
            ) : null}
          </tbody>
        </table>
        <div className="flex items-center justify-center gap-2 px-3 py-2 text-xs text-fg-muted">
          {hasNextPage ? (
            <Button variant="outline" size="sm" onClick={fetchNext} disabled={fetchingNext}>
              <ArrowDownToLine aria-hidden="true" /> {fetchingNext ? 'Loading…' : `Load ${String(PAGE_SIZE)} more`}
            </Button>
          ) : (
            <span>End of list.</span>
          )}
        </div>
      </div>
      <p className="mt-1.5 text-xs text-fg-subtle">
        Keys: <kbd>j</kbd>/<kbd>k</kbd> move · <kbd>Enter</kbd> open
        {canOperate ? (
          <>
            {' '}
            · <kbd>a</kbd> acknowledge · <kbd>r</kbd> resolve · <kbd>u</kbd> reopen · <kbd>f</kbd> false positive · <kbd>s</kbd> suppress
          </>
        ) : null}{' '}
        · <kbd>?</kbd> all shortcuts
      </p>
      {conflictDialog}
      <ConfirmActionDialog
        pending={confirm}
        onCancel={() => setConfirm(null)}
        onConfirm={() => {
          if (confirm) run(confirm.finding, confirm.action);
          setConfirm(null);
        }}
      />
    </>
  );
}

function RowActions({ finding, onAct, busy }: { finding: S.Finding; onAct: (f: S.Finding, a: FindingAction) => void; busy: boolean }) {
  const allowed = availableActions(finding.status);
  const title = neutralize(finding.title, { singleLine: true }).slice(0, 80);
  const primary: FindingAction | null = allowed.includes('acknowledge') ? 'acknowledge' : allowed.includes('reopen') ? 'reopen' : null;
  const rest = allowed.filter((a) => a !== primary);
  return (
    <div className="flex items-center justify-end gap-1">
      {primary ? (
        <Button size="sm" variant="outline" disabled={busy} onClick={() => onAct(finding, primary)} aria-label={`${ACTIONS[primary].label}: ${title}`} title={`${ACTIONS[primary].label} (${ACTIONS[primary].key ?? ''})`}>
          {primary === 'acknowledge' ? <Eye aria-hidden="true" /> : <RefreshCw aria-hidden="true" />}
          <span className="hidden 2xl:inline">{ACTIONS[primary].label}</span>
        </Button>
      ) : null}
      {allowed.includes('resolve') ? (
        <Button size="sm" variant="outline" disabled={busy} onClick={() => onAct(finding, 'resolve')} aria-label={`Resolve: ${title}`} title="Resolve (r)">
          <CircleCheck aria-hidden="true" />
        </Button>
      ) : null}
      {rest.filter((a) => a !== 'resolve').length ? (
        <Menu
          label={<MoreHorizontal aria-hidden="true" />}
          buttonProps={{ 'aria-label': `More actions: ${title}`, disabled: busy, size: 'sm' }}
          items={rest
            .filter((a) => a !== 'resolve')
            .map((a) => ({ id: a, label: ACTIONS[a].label, onSelect: () => onAct(finding, a), destructive: Boolean(ACTIONS[a].confirm) }))}
        />
      ) : null}
    </div>
  );
}

export function ConfirmActionDialog({
  pending,
  onCancel,
  onConfirm,
}: {
  pending: { finding: S.Finding; action: FindingAction } | null;
  onCancel: () => void;
  onConfirm: () => void;
}) {
  const a = pending ? ACTIONS[pending.action] : null;
  return (
    <Dialog
      open={pending !== null}
      onClose={onCancel}
      role="alertdialog"
      title={a ? `${a.label}?` : ''}
      description={pending ? <SafeText value={pending.finding.title} max={200} /> : null}
      footer={
        <>
          <Button variant="outline" onClick={onCancel} data-autofocus="">
            Cancel
          </Button>
          <Button variant="destructive" onClick={onConfirm}>
            {a?.label}
          </Button>
        </>
      }
    >
      <p className="text-sm">{a?.confirm}</p>
      {pending ? (
        <p className="mt-2 text-xs text-fg-muted">
          Applies to revision {pending.finding.revision}. If the finding changed in the meantime you will be asked again.
        </p>
      ) : null}
    </Dialog>
  );
}

const SORT_LABELS: Record<string, string> = { updated_desc: 'most recently changed first', severity_desc: 'most severe first', created_desc: 'newest first' };
const PAGED_KEY = 'sfd.inbox.paged';
const PAGED_SIZE = 25;

/** "Paged list": an explicit user setting, remembered in this browser. */
export function usePagedListPreference(): [boolean, (v: boolean) => void] {
  const [paged, setPagedState] = React.useState(() => {
    try {
      return window.localStorage.getItem(PAGED_KEY) === '1';
    } catch {
      return false;
    }
  });
  const set = React.useCallback((v: boolean) => {
    setPagedState(v);
    try {
      window.localStorage.setItem(PAGED_KEY, v ? '1' : '0');
    } catch {
      /* storage unavailable: the setting lasts for this page only */
    }
  }, []);
  return [paged, set];
}

function PagedInboxTable({
  rows,
  canOperate,
  hasNextPage,
  fetchingNext,
  fetchNext,
  markSeen,
  sortLabel,
}: {
  rows: StableRow[];
  canOperate: boolean;
  hasNextPage: boolean;
  fetchingNext: boolean;
  fetchNext: () => void;
  markSeen: (id: string, rev: number) => void;
  sortLabel: string | undefined;
}) {
  const display = useDisplay();
  const now = useNow();
  const { run, pending, conflictDialog } = useFindingActions();
  const [confirm, setConfirm] = React.useState<{ finding: S.Finding; action: FindingAction } | null>(null);
  const [page, setPage] = React.useState(0);
  const captionRef = React.useRef<HTMLTableCaptionElement>(null);
  const pageCount = Math.max(1, Math.ceil(rows.length / PAGED_SIZE));
  const lastKnown = !hasNextPage;
  const start = page * PAGED_SIZE;
  const pageRows = rows.slice(start, start + PAGED_SIZE);
  React.useEffect(() => {
    if (hasNextPage && !fetchingNext && (page + 1) * PAGED_SIZE >= rows.length) fetchNext();
  }, [page, rows.length, hasNextPage, fetchingNext, fetchNext]);
  React.useEffect(() => {
    if (page > 0 && page >= pageCount) setPage(pageCount - 1);
  }, [page, pageCount]);
  const go = (p: number) => {
    setPage(p);
    requestAnimationFrame(() => captionRef.current?.focus());
  };
  const act = (finding: S.Finding, action: FindingAction) => {
    if (ACTIONS[action].confirm) setConfirm({ finding, action });
    else run(finding, action);
  };
  const pager = (
    <nav aria-label="Findings pages" className="flex flex-wrap items-center gap-2 text-sm">
      <Button size="sm" variant="outline" onClick={() => go(page - 1)} disabled={page === 0}>
        Previous page
      </Button>
      <span>
        Page {page + 1} of {pageCount}
        {lastKnown ? '' : ' or more'}
      </span>
      <Button size="sm" variant="outline" onClick={() => go(page + 1)} disabled={page + 1 >= pageCount && lastKnown}>
        Next page
      </Button>
    </nav>
  );
  return (
    <div className="space-y-2" data-testid="paged-inbox">
      {pager}
      <div className="overflow-x-auto rounded-md border border-border">
        <table className="w-full text-sm" aria-label="Findings">
          <caption ref={captionRef} tabIndex={-1} className="px-3 py-2 text-left text-sm text-fg-muted">
            Findings {start + 1} to {start + pageRows.length} of {rows.length}
            {lastKnown ? '' : ' loaded so far'}, {sortLabel ?? 'in server order'}. Page {page + 1} of {pageCount}
            {lastKnown ? '' : ' or more'}.
          </caption>
          <thead className="bg-surface-2 text-left text-xs text-fg-muted">
            <tr>
              <th scope="col" className="px-3 py-2">Finding</th>
              <th scope="col" className="px-3 py-2">Severity</th>
              <th scope="col" className="px-3 py-2">Status</th>
              <th scope="col" className="px-3 py-2">Analysis</th>
              <th scope="col" className="px-3 py-2">Confidence</th>
              <th scope="col" className="px-3 py-2">Pack</th>
              <th scope="col" className="px-3 py-2">Changed</th>
              {canOperate ? (
                <th scope="col" className="px-3 py-2">
                  Actions
                </th>
              ) : null}
            </tr>
          </thead>
          <tbody>
            {pageRows.map(({ finding: f, updated, matches }) => (
              <tr key={f.finding_id} data-finding-id={f.finding_id} className="border-t border-border align-top">
                <th scope="row" className="px-3 py-2 text-left font-normal">
                  <Link to="/findings/$findingId" params={{ findingId: f.finding_id }} className="font-medium" onClick={() => markSeen(f.finding_id, f.revision)}>
                    <SafeText value={f.title} max={180} expandable={false} />
                  </Link>
                  {isSynthetic(f) ? <TestBadge /> : null}
                <ExternalReportFlag count={f.external_assertions_pending} />
                  <span className="ml-1 inline-flex flex-wrap gap-1 align-middle empty:hidden">
                    <DispositionBadge disposition={f.disposition} compact />
                    <PriorityBadge priority={f.priority} />
                  </span>
                  {updated ? <span className="ml-1 rounded bg-low-bg px-1 text-[0.7rem] font-semibold text-low-fg">Updated</span> : null}
                  {!matches ? <span className="ml-1 rounded bg-neutral-bg px-1 text-[0.7rem] font-semibold text-neutral-fg">No longer matches filters</span> : null}
                  <div className="text-xs text-fg-muted">
                    {display.findingTypeLabel(f.type)}
                    {f.entities.slice(0, 2).map((e) => (
                      <span key={`${e.type}:${e.id}`}>
                        {' '}
                        · {display.entityTypeLabel(e.type)} <SafeText value={e.id} mono max={48} expandable={false} />
                      </span>
                    ))}
                    {f.incident_id ? (
                      <>
                        {' '}
                        · <IncidentLink incidentId={f.incident_id} />
                      </>
                    ) : null}
                  </div>
                </th>
                <td className="px-3 py-2">
                  <SeverityBadge value={f.severity} />
                </td>
                <td className="px-3 py-2">
                  <StatusBadge value={f.status} />
                  {pending.has(f.finding_id) ? <span className="sr-only">Saving</span> : null}
                </td>
                <td className="px-3 py-2">
                  <AnalysisBadge value={f.analysis_state} quiet={!analysisNeedsWarning(f.analysis_state)} compact />
                </td>
                <td className="px-3 py-2">
                  <ConfidenceBadge level={f.confidence.level} calibrated={f.confidence.calibrated} quiet compact />
                </td>
                <td className="px-3 py-2 text-xs">{display.packLabel(f.pack_id)}</td>
                <td className="px-3 py-2 text-xs whitespace-nowrap">
                  <time dateTime={f.updated_at ?? f.created_at} title={formatAbsolute(f.updated_at ?? f.created_at)}>
                    {formatRelative(f.updated_at ?? f.created_at, now)}
                  </time>
                </td>
                {canOperate ? (
                  <td className="px-3 py-2">
                    <RowActions finding={f} onAct={act} busy={pending.has(f.finding_id)} />
                  </td>
                ) : null}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {pager}
      {fetchingNext ? (
        <p role="status" className="text-xs text-fg-muted">
          Loading more findings…
        </p>
      ) : null}
      {conflictDialog}
      <ConfirmActionDialog
        pending={confirm}
        onCancel={() => setConfirm(null)}
        onConfirm={() => {
          if (confirm) run(confirm.finding, confirm.action);
          setConfirm(null);
        }}
      />
    </div>
  );
}

function renderCell<T>(cell: Cell<T, unknown>): React.ReactNode {
  const def = cell.column.columnDef.cell;
  if (typeof def !== 'function') return def ?? null;
  const out: unknown = def(cell.getContext());
  return out as React.ReactNode;
}
