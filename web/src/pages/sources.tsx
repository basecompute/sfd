/** Sources: health, freshness, lag, errors, data gaps; configuration, test and coverage. */
import { ExternalLinks } from '@/features/external-links';
import { useMutation, useQuery } from '@tanstack/react-query';
import { Link, useNavigate, useParams, useSearch } from '@tanstack/react-router';
import { Database, FlaskConical, Plus, Power } from 'lucide-react';
import * as React from 'react';
import { api, call } from '@/api/client';
import { describeError } from '@/api/errors';
import { qk } from '@/api/keys';
import { coverage, health, packs, source, sources } from '@/api/queries';
import * as S from '@/api/schemas';
import { useAccess } from '@/app/auth';
import { useDocumentTitle } from '@/app/title';
import { DataRegion, EmptyState, ErrorPanel, RegionFreshness } from '@/components/data-region';
import { ClassificationBadge, HealthBadge } from '@/components/indicators';
import { BackLink } from '@/components/back-link';
import { NotAvailable, PageHeader, PageStatus, pageHeaderWithStatus, Properties, SectionLabel } from '@/components/page';
import { BrandLogo, brandOf } from '@/components/logos';
import { LongText, SafeText } from '@/components/safe-text';
import { Alert } from '@/components/ui/alert';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHead } from '@/components/ui/card';
import { Table, TBody, TD, TH, THead, TR, rowLink } from '@/components/ui/table';
import { tabClass, tabList } from '@/components/ui/tabs';
import { ConfigChangeDialog } from '@/features/config-change';
import { useConfigRevision } from '@/features/config-revision';
import { CreateResourceDialog } from '@/features/create-resource';
import { CoverageStatusBadge, KindStateBadge, SourceModeBadge } from '@/features/coverage';
import { useDisplay } from '@/features/packs/display';
import { LiveEventsView } from '@/live-events/view';
import { humanize } from '@/lib/text';
import { formatAbsolute, formatDuration, formatRelative } from '@/lib/time';
import { useNow } from '@/lib/use-now';

function sourceHealth(s: S.SourceView, staleKinds: Set<string>): { value: string; label: string } {
  if (!s.enabled) return { value: 'disabled', label: 'Disabled' };
  if (s.failing) return { value: 'failing', label: 'Failing' };
  if (s.kinds.some((k) => staleKinds.has(k))) return { value: 'stale', label: 'Stale' };
  return { value: s.state === 'running' ? 'ok' : s.state, label: humanize(s.state) };
}

export function SourcesPage() {
  useDocumentTitle('Sources');
  const access = useAccess();
  const q = useQuery({ ...sources(), enabled: access.can('read_sources') });
  const cov = useQuery({ ...coverage(), enabled: access.can('read_sources') });
  const h = useQuery(health());
  const now = useNow();
  const staleKinds = React.useMemo(() => new Set((cov.data?.coverage?.kinds ?? []).filter((k) => k.state !== 'receiving').map((k) => k.kind)), [cov.data]);
  const baseRevision = useConfigRevision();
  const [adding, setAdding] = React.useState(false);
  if (!access.can('read_sources')) {
    return (
      <>
        <PageHeader title="Sources" />
        <NotAvailable what="Source configuration">You cannot view source configuration on this server. Source freshness is on the overview.</NotAvailable>
      </>
    );
  }
  const gaps = h.data?.report?.pipeline.open_data_gaps ?? null;
  const waiting = h.data?.report?.waiting_for_sources ?? [];
  return (
    <>
      <PageHeader
        title="Sources"
        className={pageHeaderWithStatus}
        actions={
          <Button onClick={() => setAdding(true)} disabled={baseRevision === undefined}>
            <Plus aria-hidden="true" /> Add source
          </Button>
        }
      />
      <PageStatus>
        <RegionFreshness query={q} />
      </PageStatus>
      <CreateResourceDialog kind="sources" open={adding} onClose={() => setAdding(false)} baseRevision={baseRevision} />
      {gaps ? (
        <Alert tone="warn" className="mb-3">
          <Database aria-hidden="true" />
          <span>
            {gaps} open data {gaps === 1 ? 'gap' : 'gaps'}: a source went quiet past its idle timeout. A gap is missing data, not quiet behaviour.
          </span>
        </Alert>
      ) : null}
      {waiting.length ? (
        <Alert tone="warn" className="mb-3">
          <Database aria-hidden="true" />
          <span>Waiting for the first event from: {waiting.join(', ')}.</span>
        </Alert>
      ) : null}
      <DataRegion
        query={q}
        label="Sources"
        hideFreshness
        isEmpty={(d) => d.items.length === 0}
        empty={
          <EmptyState icon={Database} title="No sources configured.">
            Nothing is being monitored until a source is connected.
          </EmptyState>
        }
      >
        {(d) => (
          <Table framed>
            <caption className="sr-only">Configured sources</caption>
            <THead>
              <TR>
                <TH>Source</TH>
                <TH>Mode</TH>
                <TH>Health</TH>
                <TH>Last event</TH>
                <TH className="text-right">Rate</TH>
                <TH className="text-right">Lag</TH>
                <TH className="text-right">Rejected</TH>
                <TH>Last error</TH>
              </TR>
            </THead>
            <TBody>
              {d.items.map((s) => {
                const hs = sourceHealth(s, staleKinds);
                return (
                  <TR key={s.id}>
                    <TD className="whitespace-nowrap">
                      <div className="flex items-center gap-3">
                        <BrandLogo brand={brandOf(s.type, s.id)} className="size-8" />
                        <div className="min-w-0">
                          <Link to="/sources/$sourceId" params={{ sourceId: s.id }} className={rowLink}>
                            <SafeText value={s.id} mono max={60} expandable={false} />
                          </Link>
                          <span className="block text-xs text-fg-muted">{s.type}</span>
                        </div>
                      </div>
                    </TD>
                    <TD>
                      <SourceModeBadge mode={s.mode} />
                    </TD>
                    <TD>
                      <HealthBadge value={hs.value} label={hs.label} />
                      <IdleNote source={s} detail={h.data?.report?.detail} />
                    </TD>
                    <TD className="text-xs whitespace-nowrap text-fg-muted">
                      {s.last_event_at ? (
                        <time dateTime={s.last_event_at} title={formatAbsolute(s.last_event_at)}>
                          {formatRelative(s.last_event_at, now)}
                        </time>
                      ) : (
                        <span className="text-fg-muted">Never</span>
                      )}
                    </TD>
                    <TD className="text-right whitespace-nowrap tabular-nums">{s.events_per_second != null ? `${s.events_per_second.toFixed(1)}/s` : '—'}</TD>
                    <TD className="text-right whitespace-nowrap tabular-nums">{s.lag_seconds != null ? formatDuration(s.lag_seconds) : '—'}</TD>
                    <TD className="text-right tabular-nums">{s.records_rejected}</TD>
                    <TD className="min-w-48 max-w-64 text-xs text-danger-fg">{s.last_error ? <SafeText value={s.last_error} max={120} /> : <span className="text-fg-subtle">—</span>}</TD>
                  </TR>
                );
              })}
            </TBody>
          </Table>
        )}
      </DataRegion>
    </>
  );
}

export function SourceDetailPage() {
  const { sourceId } = useParams({ from: '/app/sources/$sourceId' });
  const { tab = 'overview' } = useSearch({ from: '/app/sources/$sourceId' });
  const navigateTab = useNavigate({ from: '/sources/$sourceId' });

  useDocumentTitle(`Source ${sourceId}`);
  const access = useAccess();
  const canTail = access.has('event_tail') && access.can('open_event_tail');
  const health_ = useQuery(health());
  const q = useQuery({ ...source(sourceId), enabled: access.can('read_sources') });
  const cov = useQuery({ ...coverage(), enabled: access.can('read_sources') });
  const pk = useQuery({ ...packs(), enabled: access.can('read_packs') && access.has('packs') });
  const baseRevision = useConfigRevision();
  const [toggle, setToggle] = React.useState(false);
  const display = useDisplay();
  const now = useNow();
  return (
    <>
      <BackLink to="/sources" className="mb-4">Sources</BackLink>
      <DataRegion query={q} label="Source">
        {(s) => (
          <div className="space-y-4">
            <PageHeader
              title={
                <span className="flex items-center gap-3">
                  <BrandLogo brand={brandOf(s.type, s.id)} className="size-10" />
                  <SafeText value={s.id} mono />
                </span>
              }
              meta={
                <>
                  <SourceModeBadge mode={s.mode} />
                  <HealthBadge value={!s.enabled ? 'disabled' : s.failing ? 'failing' : s.state === 'running' ? 'ok' : s.state} label={!s.enabled ? 'Disabled' : s.failing ? 'Failing' : humanize(s.state)} />
                  <ClassificationBadge value={s.classification} />
                  <IdleNote source={s} detail={health_.data?.report?.detail} />
                </>
              }
              actions={
                <Button variant="secondary" onClick={() => setToggle(true)} disabled={baseRevision === undefined}>
                  <Power aria-hidden="true" /> {s.enabled ? 'Disable source' : 'Enable source'}
                </Button>
              }
            />
            {canTail ? (
              <div role="tablist" aria-label="Source views" className={tabList}>
                {(['overview', 'live'] as const).map((t) => (
                  <button
                    key={t}
                    type="button"
                    role="tab"
                    aria-selected={tab === t}
                    aria-controls={`source-tab-${t}`}
                    id={`source-tabbtn-${t}`}
                    onClick={() => void navigateTab({ search: { tab: t === 'overview' ? undefined : t }, replace: true })}
                    className={tabClass(tab === t)}
                  >
                    {t === 'overview' ? 'Overview' : 'Live events'}
                  </button>
                ))}
              </div>
            ) : null}
            {tab === 'live' && canTail ? (
              <div role="tabpanel" id="source-tab-live" aria-labelledby="source-tabbtn-live">
                <LiveEventsView filters={{ sources: [s.id] }} compact />
              </div>
            ) : (
            <div role="tabpanel" id="source-tab-overview" aria-labelledby="source-tabbtn-overview" className="space-y-4">
            <div className="grid gap-4 xl:grid-cols-2">
              <Card>
                <CardHead title="Ingestion" />
                <CardContent>
                  <Properties
                    items={[
                      ['Type', s.type],
                      ['Last event', s.last_event_at ? `${formatAbsolute(s.last_event_at)} (${formatRelative(s.last_event_at, now)})` : 'Never'],
                      ['Ingestion rate', s.events_per_second != null ? `${s.events_per_second.toFixed(2)} events/s (last minute)` : 'Unknown'],
                      ['Lag', s.lag_seconds != null ? formatDuration(s.lag_seconds) : 'Unknown'],
                      ['Accepted', s.events_accepted.toLocaleString()],
                      ['Rejected', s.records_rejected.toLocaleString()],
                      ['Restarts', String(s.restarts)],
                      ['Event kinds', s.kinds.length ? s.kinds.join(', ') : 'None declared'],
                      ['Last error', s.last_error ? <SafeText key="e" value={s.last_error} max={500} /> : 'None'],
                    ]}
                  />
                </CardContent>
              </Card>
              <Card>
                <CardHead title="Configuration" />
                <CardContent>
                  <LongText value={s.config} mono label="Source configuration" />
                </CardContent>
              </Card>
            </div>
            <SourceCoverage s={s} cov={cov.data?.coverage ?? null} covLoading={cov.isPending} packs={pk.data?.items ?? []} packLabel={display.packLabel} />
            <SourceTest id={s.id} />
            <SourceToolLinks sourceId={s.id} />
            </div>
            )}
            <ConfigChangeDialog
              open={toggle}
              onClose={() => setToggle(false)}
              title={s.enabled ? `Disable source ${s.id}?` : `Enable source ${s.id}?`}
              summary={s.enabled ? 'Its telemetry stops being ingested. Detectors that depend only on it will stop being able to run.' : 'Telemetry from it will be ingested again.'}
              invalidate={[qk.sources.all, qk.packs.all]}
              confirmLabel={s.enabled ? 'Disable source' : 'Enable source'}
              submit={(dry, comment, key, confirmWidening) =>
                call(
                  api.PATCH('/v1/sources/{id}', {
                    params: { path: { id: s.id }, header: { 'Idempotency-Key': key } },
                    body: { base_revision: baseRevision ?? null, enabled: !s.enabled, dry_run: dry, ...(comment ? { comment } : {}), ...(confirmWidening ? { confirm_egress_widening: true } : {}) },
                  }),
                  S.ConfigWriteResult,
                )
              }
            />
          </div>
        )}
      </DataRegion>
    </>
  );
}

function SourceCoverage({
  s,
  cov,
  covLoading,
  packs,
  packLabel,
}: {
  s: S.SourceView;
  cov: S.CoverageView | null;
  covLoading: boolean;
  packs: S.PackView[];
  packLabel: (id: string) => string;
}) {
  const kinds = (cov?.kinds ?? []).filter((k) => k.sources.includes(s.id) || s.kinds.includes(k.kind));
  const fed = packs.filter((p) => p.required_kinds.some((k) => s.kinds.includes(k)) || p.optional_kinds.some((k) => s.kinds.includes(k)));
  const feeds = (cov?.plugins ?? []).filter((p) => [...p.required_kinds, ...p.optional_kinds].some((k) => s.kinds.includes(k)));
  const affected = (cov?.plugins ?? []).filter((p) => [...p.missing_required, ...p.stale_required, ...p.missing_optional].some((k) => s.kinds.includes(k)));
  return (
    <Card>
      <CardHead title="Coverage" description={cov ? <>As of {formatAbsolute(cov.as_of)}</> : null} />
      <CardContent className="space-y-3">
        {!cov ? (
          <p className="text-sm text-warn-fg">{covLoading ? 'Loading coverage…' : 'Coverage has not been computed yet.'}</p>
        ) : (
          <Table>
            <caption className="sr-only">Event kinds from this source</caption>
            <THead>
              <TR>
                <TH>Event kind</TH>
                <TH>Arrival</TH>
                <TH>Last event time</TH>
                <TH className="text-right">Events</TH>
              </TR>
            </THead>
            <TBody>
              {kinds.map((k) => (
                <TR key={k.kind}>
                  <TD className="font-mono text-xs">{k.kind}</TD>
                  <TD>
                    <KindStateBadge value={k.state} />
                  </TD>
                  <TD>{formatAbsolute(k.last_event_time)}</TD>
                  <TD className="text-right tabular-nums">{k.events.toLocaleString()}</TD>
                </TR>
              ))}
            </TBody>
          </Table>
        )}
        <div>
          <SectionLabel as="h3" className="mb-1">Packs this source feeds</SectionLabel>
          {fed.length === 0 ? (
            <p className="text-sm text-fg-muted">No enabled pack uses the event kinds this source provides.</p>
          ) : (
            <ul className="flex flex-wrap gap-2 text-sm">
              {fed.map((p) => (
                <li key={p.id} className="flex items-center gap-1.5">
                  <Link to="/packs/$packId" params={{ packId: p.id }}>
                    {packLabel(p.id)}
                  </Link>
                  <CoverageStatusBadge value={p.coverage} />
                </li>
              ))}
            </ul>
          )}
        </div>
        <div>
          <SectionLabel as="h3" className="mb-1">Detectors and correlators this source feeds</SectionLabel>
          {feeds.length === 0 ? (
            <p className="text-sm text-fg-muted">{cov ? 'No detector consumes the event kinds this source provides.' : 'Unknown until coverage is computed.'}</p>
          ) : (
            <Table>
              <caption className="sr-only">Detectors and correlators fed by this source</caption>
              <THead>
                <TR>
                  <TH>Component</TH>
                  <TH>Pack</TH>
                  <TH>Uses</TH>
                  <TH>Coverage</TH>
                </TR>
              </THead>
              <TBody>
                {feeds.map((p) => {
                  const req = p.required_kinds.filter((k) => s.kinds.includes(k));
                  const opt = p.optional_kinds.filter((k) => s.kinds.includes(k));
                  return (
                    <TR key={p.id}>
                      <TD>
                        <SafeText value={p.id} mono />
                        <span className="block text-xs text-fg-subtle">{p.kind}</span>
                      </TD>
                      <TD>{p.pack_id ? packLabel(p.pack_id) : '—'}</TD>
                      <TD className="text-xs">{[...req.map((k) => `${k} (required)`), ...opt.map((k) => `${k} (optional)`)].join(', ')}</TD>
                      <TD>
                        <CoverageStatusBadge value={p.status} />
                      </TD>
                    </TR>
                  );
                })}
              </TBody>
            </Table>
          )}
        </div>
        {affected.length ? (
          <div>
            <SectionLabel as="h3" className="mb-1">Detectors short of this source's data</SectionLabel>
            <ul className="space-y-1 text-sm">
              {affected.map((p) => (
                <li key={p.id} className="flex flex-wrap items-center gap-2">
                  <CoverageStatusBadge value={p.status} /> <SafeText value={p.id} mono /> <span className="text-xs text-fg-muted">{p.kind}</span>
                </li>
              ))}
            </ul>
          </div>
        ) : null}
      </CardContent>
    </Card>
  );
}

function SourceTest({ id }: { id: string }) {
  const test = useMutation({
    mutationFn: () =>
      call(
        api.POST('/v1/sources/{id}/test', {
          params: { path: { id } },
          body: { max_events: 10, timeout_seconds: 10 },
        }),
        S.SourceTestResult,
      ),
  });
  const r = test.data;
  return (
    <Card>
      <CardHead
        title="Test connection"
        action={
          <Button variant="secondary" onClick={() => test.mutate()} disabled={test.isPending}>
            <FlaskConical aria-hidden="true" /> {test.isPending ? 'Testing… (up to 10 s)' : 'Test and preview'}
          </Button>
        }
      />
      <CardContent className="space-y-3">
        <p className="text-xs text-fg-muted">A bounded, read-only request for up to 10 sample events. Sensitive fields are redacted by the server.</p>
        {test.isError ? <ErrorPanel error={test.error} what="the test result" onRetry={() => test.mutate()} /> : null}
        {r ? (
          <div className="space-y-2" role="status">
            <Alert tone={r.ok ? 'ok' : 'danger'}>
              <FlaskConical aria-hidden="true" />
              <span>
                {r.ok ? 'Test passed.' : r.connected ? 'Connected, but the test failed.' : 'Could not connect.'} <SafeText value={r.message} max={500} /> ({r.duration_ms} ms)
              </span>
            </Alert>
            {r.redacted_fields.length ? <p className="text-xs text-fg-muted">Redacted fields: {r.redacted_fields.join(', ')}</p> : null}
            {Object.keys(r.schema).length ? (
              <details>
                <summary className="cursor-pointer text-sm">Observed fields ({Object.keys(r.schema).length})</summary>
                <ul className="mt-1 grid grid-cols-2 gap-x-4 text-xs">
                  {Object.entries(r.schema).map(([k, t]) => (
                    <li key={k}>
                      <SafeText value={k} mono /> <span className="text-fg-muted">{t}</span>
                    </li>
                  ))}
                </ul>
              </details>
            ) : null}
            {r.sample.length ? (
              <div>
                <p className="mb-1 text-xs font-medium text-fg-muted">Sample events (redacted, untrusted, shown as text)</p>
                <LongText value={r.sample} mono label="Sample events" />
              </div>
            ) : (
              <p className="text-sm text-fg-muted">No sample events were returned.</p>
            )}
          </div>
        ) : null}
        {test.isError ? <p className="sr-only">{describeError(test.error).message}</p> : null}
      </CardContent>
    </Card>
  );
}

function SourceToolLinks({ sourceId }: { sourceId: string }) {
  const [window] = React.useState(() => ({ from: new Date(Date.now() - 3_600_000).toISOString(), to: new Date().toISOString() }));
  return <ExternalLinks lead="This source in your tools (last hour):" context={{ source_id: sourceId, ...window }} />;
}

/** A source's watermark state from the health snapshot (administrators): idle sources no longer hold back processing. */
export function sourceWatermark(detail: unknown, sourceId: string): { idle: boolean; since: string | null; watermark: string | null } | null {
  const d = detail && typeof detail === 'object' && !Array.isArray(detail) ? (detail as Record<string, unknown>) : null;
  const list = d && Array.isArray(d.sources) ? (d.sources as unknown[]) : [];
  const src = list.find((x) => x && typeof x === 'object' && (x as Record<string, unknown>).id === sourceId) as Record<string, unknown> | undefined;
  const w = src && src.watermark && typeof src.watermark === 'object' ? (src.watermark as Record<string, unknown>) : null;
  if (!w) return null;
  return { idle: w.idle === true, since: typeof w.idle_deadline === 'string' ? w.idle_deadline : null, watermark: typeof w.watermark === 'string' ? w.watermark : null };
}

function IdleNote({ source, detail }: { source: { id: string; idle?: boolean | null; idle_since?: string | null }; detail: unknown }) {
  const w = source.idle !== undefined && source.idle !== null ? { idle: source.idle, since: source.idle_since ?? null } : sourceWatermark(detail, source.id);
  if (!w?.idle) return null;
  return (
    <span className="block text-xs text-fg-muted" data-testid="source-idle" title="An idle source no longer holds back event-time processing for the others">
      Treated as idle{w.since ? ` since ${formatAbsolute(w.since)}` : ''}: not holding back processing
    </span>
  );
}
