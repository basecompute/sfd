/** Entities: search and a minimal linked profile (no graph visualisation in this phase). */
import { NotFoundOrNoAccess } from '@/app/route-states';
import { useInfiniteQuery, useQuery, useQueryClient } from '@tanstack/react-query';
import { Link, useNavigate, useParams, useSearch } from '@tanstack/react-router';
import { Boxes, Tag } from 'lucide-react';
import * as React from 'react';
import { ApiError, describeError, isInvalidCursor } from '@/api/errors';
import { qk } from '@/api/keys';
import { entities, entity, useCursorRestart } from '@/api/queries';
import { api, call } from '@/api/client';
import * as S from '@/api/schemas';
import { useDocumentTitle } from '@/app/title';
import { DataRegion, EmptyState, ErrorPanel, RegionFreshness } from '@/components/data-region';
import { ClassificationBadge, Pill } from '@/components/indicators';
import { BackLink } from '@/components/back-link';
import { PageHeader, PageStatus, pageHeaderWithStatus, Properties, SectionLabel } from '@/components/page';
import { LongText, SafeText } from '@/components/safe-text';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHead } from '@/components/ui/card';
import { FilterMenu } from '@/components/ui/filter-menu';
import { ResetButton, Toolbar, ToolbarSearch } from '@/components/ui/toolbar';
import { Skeleton } from '@/components/ui/skeleton';
import { Table, TBody, TD, TH, THead, TR, rowLink } from '@/components/ui/table';
import { EntityLink, FindingList } from '@/features/findings/components';
import { useDisplay } from '@/features/packs/display';
import { humanize, neutralize } from '@/lib/text';
import { formatAbsolute, formatRelative } from '@/lib/time';
import { useNow } from '@/lib/use-now';

export function EntitiesPage() {
  useDocumentTitle('Entities');
  const search = useSearch({ from: '/app/entities' });
  const navigate = useNavigate({ from: '/entities' });
  const display = useDisplay();
  const now = useNow();
  const [text, setText] = React.useState(search.q ?? '');
  React.useEffect(() => setText(search.q ?? ''), [search.q]);
  // Search as you type, as on Findings: the address changes once typing pauses.
  React.useEffect(() => {
    const t = setTimeout(() => {
      if ((search.q ?? '') !== text.trim()) void navigate({ search: (s) => ({ ...s, q: text.trim() || undefined }), replace: true });
    }, 300);
    return () => clearTimeout(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [text]);
  const typeOptions = React.useMemo(() => {
    const known = display.entityTypes().map(([value, label]) => ({ value, label }));
    return search.type && !known.some((o) => o.value === search.type) ? [{ value: search.type, label: display.entityTypeLabel(search.type) }, ...known] : known;
  }, [display, search.type]);
  const params = React.useMemo(() => ({ ...(search.type ? { type: search.type } : {}), ...(search.q ? { q: search.q } : {}) }), [search.type, search.q]);
  const q = useInfiniteQuery(entities(params));
  useCursorRestart(q.data?.pages, entities(params).queryKey);
  const items = q.data?.pages.flatMap((p) => p.items);

  return (
    <>
      <PageHeader title="Entities" className={pageHeaderWithStatus} />
      <PageStatus>
        <RegionFreshness query={q} />
      </PageStatus>
      {/* Filters at the left, the search box at the right, centred on one row. */}
      <Toolbar label="Search entities">
        <div className="flex min-w-0 flex-1 flex-wrap items-center gap-2">
          <FilterMenu
            facets={[
              {
                id: 'type',
                label: 'Type',
                icon: Tag,
                single: true,
                value: search.type ? [search.type] : undefined,
                onChange: (v) => void navigate({ search: (s) => ({ ...s, type: v?.[0] || undefined }), replace: true }),
                options: [{ value: '', label: 'Any type' }, ...typeOptions],
              },
            ]}
          />
          {search.type || search.q ? (
            <ResetButton
              onClick={() => {
                setText('');
                void navigate({ search: {} });
              }}
            >
              Clear filters
            </ResetButton>
          ) : null}
        </div>
        <ToolbarSearch id="e-q" label="Identifier starts with" data-page-search="" value={text} onChange={(e) => setText(e.target.value)} maxLength={512} />
      </Toolbar>
      <DataRegion
        query={q}
        label="Entities"
        hideFreshness
        isEmpty={() => (items?.length ?? 0) === 0}
        empty={
          <EmptyState icon={Boxes} title="No entities match.">
            Entities appear as sources report telemetry about them. Matching is by identifier prefix, optionally within one type.
          </EmptyState>
        }
      >
        {() => (
          <>
            <Table framed>
              <caption className="sr-only">Entities</caption>
              <THead>
                <TR>
                  <TH>Entity</TH>
                  <TH>Type</TH>
                  <TH>Last seen</TH>
                  <TH className="text-right">Aliases</TH>
                  <TH className="text-right">Relationships</TH>
                  <TH>Classification</TH>
                </TR>
              </THead>
              <TBody>
                {(items ?? []).map((e, i) => (
                  <TR key={`${e.type}:${e.id}:${String(i)}`}>
                    <TD className="max-w-md">
                      <Link to="/entities/$entityType/$entityId" params={{ entityType: e.type, entityId: e.id }} className={rowLink}>
                        <SafeText value={e.id} mono max={120} expandable={false} />
                      </Link>
                    </TD>
                    <TD className="text-fg-muted">{display.entityTypeLabel(e.type)}</TD>
                    <TD className="text-xs whitespace-nowrap text-fg-muted">
                      <time dateTime={e.last_seen} title={formatAbsolute(e.last_seen)}>
                        {formatRelative(e.last_seen, now)}
                      </time>
                    </TD>
                    <TD className="text-right tabular-nums">{e.alias_count}</TD>
                    <TD className="text-right tabular-nums">{e.relationship_count}</TD>
                    <TD>
                      <ClassificationBadge value={e.classification} />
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

export function EntityDetailPage() {
  const { entityType, entityId } = useParams({ from: '/app/entities/$entityType/$entityId' });
  const display = useDisplay();
  useDocumentTitle(`${display.entityTypeLabel(entityType)} ${neutralize(entityId, { singleLine: true })}`);
  const q = useQuery(entity(entityType, entityId));
  const back = (
    <BackLink to="/entities" className="mb-4">Entities</BackLink>
  );
  if (q.isPending) {
    return (
      <div role="status">
        <span className="sr-only">Loading entity…</span>
        <Skeleton className="h-6 w-1/2" />
      </div>
    );
  }
  if (!q.data) {
    return (
      <div className="max-w-2xl">
        {back}
        {q.error instanceof ApiError && q.error.kind === 'not_found' ? (
          <NotFoundOrNoAccess />
        ) : (
          <ErrorPanel error={q.error} what="this entity" onRetry={() => void q.refetch()} />
        )}
      </div>
    );
  }
  return (
    <>
      {back}
      <DataRegion query={q} label="Entity profile">
        {(d) => <EntityView d={d} />}
      </DataRegion>
    </>
  );
}

function EntityView({ d }: { d: S.EntityDetail }) {
  const e = d.entity;
  const display = useDisplay();
  const attrs = e.attributes && typeof e.attributes === 'object' ? Object.entries(e.attributes as Record<string, unknown>) : [];
  return (
    <div className="space-y-4">
      <PageHeader
        title={
          <span className="flex flex-wrap items-baseline gap-2">
            <span className="text-fg-muted">{display.entityTypeLabel(e.type)}</span>
            <SafeText value={e.id} mono max={200} />
          </span>
        }
        meta={
          <>
            <ClassificationBadge value={e.classification} />
            <span className="text-xs text-fg-muted">
              Seen {formatAbsolute(e.first_seen)} to {formatAbsolute(e.last_seen)}
            </span>
          </>
        }
        actions={
          <Link to="/findings" search={{ entity_type: e.type, entity_id: e.id, status: ['all'] }} className="text-sm">
            All findings for this entity
          </Link>
        }
      />
      <div className="grid gap-4 xl:grid-cols-2">
        <Card>
          <CardHead title="Profile" />
          <CardContent className="space-y-3">
            {attrs.length ? (
              <Properties items={attrs.slice(0, 50).map(([k, v]) => [<SafeText key={k} value={k} mono max={80} />, typeof v === 'object' && v !== null ? <LongText value={v} mono /> : <SafeText value={v} max={300} />])} />
            ) : (
              <p className="text-sm text-fg-muted">No attributes recorded.</p>
            )}
            {e.provenance.length ? (
              <div>
                <SectionLabel as="h3" className="mb-1">Seen by sources</SectionLabel>
                <ul className="space-y-0.5 text-sm">
                  {e.provenance.map((p) => (
                    <li key={p.source_id}>
                      <SafeText value={p.source_id} mono /> <span className="text-xs text-fg-muted">{formatAbsolute(p.first_seen)} to {formatAbsolute(p.last_seen)}</span>
                    </li>
                  ))}
                </ul>
              </div>
            ) : null}
            {e.baselines.length ? (
              <div>
                <SectionLabel as="h3" className="mb-1">Baselines</SectionLabel>
                <ul className="space-y-0.5 text-sm">
                  {e.baselines.map((b) => (
                    <li key={b.name} className="flex flex-wrap items-center gap-2">
                      <SafeText value={b.name} mono />
                      <Pill tone={b.coverage === 'sufficient' ? 'ok' : 'warn'} icon={Boxes} label={b.coverage === 'sufficient' ? 'Enough history' : 'Warming up'} />
                    </li>
                  ))}
                </ul>
              </div>
            ) : null}
          </CardContent>
        </Card>
        <Card>
          <CardHead title="Aliases" />
          <CardContent>
            {e.aliases.length === 0 ? (
              <p className="text-sm text-fg-muted">No aliases.</p>
            ) : (
              <ul className="space-y-1 text-sm">
                {e.aliases.map((a, i) => (
                  <li key={i}>
                    <span className="text-fg-muted">{humanize(a.type)}</span> <SafeText value={a.value} mono /> <span className="text-xs text-fg-subtle">from <SafeText value={a.source_id} mono /></span>
                  </li>
                ))}
              </ul>
            )}
          </CardContent>
        </Card>
      </div>
      <Card>
        <CardHead title="Relationships" />
        <CardContent>
          {e.relationships.length === 0 && d.incoming_relationships.length === 0 ? (
            <p className="text-sm text-fg-muted">No relationships recorded.</p>
          ) : (
            <Table>
              <caption className="sr-only">Relationships of this entity</caption>
              <THead>
                <TR>
                  <TH>Direction</TH>
                  <TH>Relationship</TH>
                  <TH>Other entity</TH>
                  <TH>Confidence</TH>
                  <TH>Last seen</TH>
                </TR>
              </THead>
              <TBody>
                {e.relationships.map((r, i) => (
                  <TR key={`out-${String(i)}`}>
                    <TD>Outgoing</TD>
                    <TD>{humanize(r.kind)}</TD>
                    <TD>
                      <EntityLink entity={r.target} />
                    </TD>
                    <TD>{r.confidence !== null && r.confidence !== undefined ? `${Math.round(r.confidence * 100)} %` : 'Observed'}</TD>
                    <TD>{formatAbsolute(r.last_seen)}</TD>
                  </TR>
                ))}
                {d.incoming_relationships.map((r, i) => (
                  <TR key={`in-${String(i)}`}>
                    <TD>Incoming</TD>
                    <TD>{humanize(r.relationship.kind)}</TD>
                    <TD>
                      <EntityLink entity={r.from} />
                    </TD>
                    <TD>{r.relationship.confidence !== null && r.relationship.confidence !== undefined ? `${Math.round(r.relationship.confidence * 100)} %` : 'Observed'}</TD>
                    <TD>{formatAbsolute(r.relationship.last_seen)}</TD>
                  </TR>
                ))}
              </TBody>
            </Table>
          )}
        </CardContent>
      </Card>
      <div className="grid gap-4 xl:grid-cols-2">
        <Card>
          <CardHead
            title="Associated findings"
            action={
              d.findings_next_cursor ? (
                <Link to="/findings" search={{ entity_type: e.type, entity_id: e.id, status: ['all'] }} className="text-xs">
                  See all
                </Link>
              ) : null
            }
          />
          <CardContent>
            <MoreFromEntity<S.Finding> kind="findings" entity={e} first={d.findings} firstCursor={d.findings_next_cursor}>
              {(items, more) => (
                <>
                  <FindingList findings={items} emptyText="No findings reference this entity." />
                  {more}
                </>
              )}
            </MoreFromEntity>
          </CardContent>
        </Card>
        <Card>
          <CardHead title="Recent observations" />
          <CardContent>
            <MoreFromEntity<S.Observation>
              kind="observations"
              entity={e}
              first={d.recent_observations}
              firstCursor={d.observations_next_cursor}
            >
              {(items, more) => (
                <>
                  {items.length === 0 ? (
              <p className="text-sm text-fg-muted">No recent observations.</p>
            ) : (
              <ul className="divide-y divide-divider text-sm">
                {items.map((o) => (
                  <li key={o.observation_id} className="py-1.5">
                    <SafeText value={o.signal_type} mono max={80} />{' '}
                    <span className="text-xs text-fg-muted">
                      score {o.score.toFixed(2)}
                      {o.score_calibrated ? ' (calibrated)' : ''} · {formatAbsolute(o.window.start)}
                    </span>
                  </li>
                ))}
              </ul>
            )}
                  {more}
                </>
              )}
            </MoreFromEntity>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}

function MoreFromEntity<T>({
  kind,
  entity: e,
  first,
  firstCursor,
  children,
}: {
  kind: 'findings' | 'observations';
  entity: S.Entity;
  first: T[];
  firstCursor: string | null | undefined;
  children: (items: T[], more: React.ReactNode) => React.ReactNode;
}) {
  const client = useQueryClient();
  const [extra, setExtra] = React.useState<{ items: T[]; cursor: string | null }>({ items: [], cursor: firstCursor ?? null });
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);
  React.useEffect(() => setExtra({ items: [], cursor: firstCursor ?? null }), [firstCursor, e.type, e.id]);
  const load = async () => {
    setBusy(true);
    setError(null);
    try {
      let cursor: string | null = extra.cursor;
      const items: T[] = [];
      // At most 20 pages per click, so a long run of fully withheld pages cannot spin forever.
      for (let i = 0; i < 20 && cursor && items.length === 0; i++) {
        const params = { path: { type: e.type, id: e.id }, query: { cursor, limit: 50 } };
        const page =
          kind === 'findings'
            ? await call(api.GET('/v1/entities/{type}/{id}/findings', { params }), S.FindingPage)
            : await call(api.GET('/v1/entities/{type}/{id}/observations', { params }), S.ObservationPage);
        items.push(...(page.items as T[]));
        cursor = page.next_cursor ?? null;
      }
      setExtra((x) => ({ items: [...x.items, ...items], cursor }));
    } catch (err) {
      if (isInvalidCursor(err)) {
        setExtra({ items: [], cursor: null });
        void client.invalidateQueries({ queryKey: qk.entities.detail(e.type, e.id) });
        return;
      }
      setError(describeError(err).message);
    } finally {
      setBusy(false);
    }
  };
  const more = (
    <>
      {extra.cursor ? (
        <Button variant="secondary" className="mt-2" onClick={() => void load()} disabled={busy} data-testid={`more-${kind}`}>
          {busy ? 'Loading…' : `Load more ${kind}`}
        </Button>
      ) : null}
      {error ? <p className="mt-1 text-xs text-danger-fg" role="alert">{error}</p> : null}
    </>
  );
  return <>{children([...first, ...extra.items], more)}</>;
}
