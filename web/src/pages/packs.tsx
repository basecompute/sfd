/** Packs and monitors: installed packs, coverage, enable/disable; monitors with their compiled plan (read-only). */
import { useQuery } from '@tanstack/react-query';
import { Link, useParams } from '@tanstack/react-router';
import { ArrowLeft, Blocks, Gauge, Power } from 'lucide-react';
import * as React from 'react';
import { api, call } from '@/api/client';
import { qk } from '@/api/keys';
import { coverage, monitor, monitors, pack, packs } from '@/api/queries';
import * as S from '@/api/schemas';
import { useAccess } from '@/app/auth';
import { useDocumentTitle } from '@/app/title';
import { DataRegion, EmptyState } from '@/components/data-region';
import { HealthBadge, Pill } from '@/components/indicators';
import { NotAvailable, PageHeader, Properties } from '@/components/page';
import { LongText, SafeText } from '@/components/safe-text';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Table, TBody, TD, TH, THead, TR } from '@/components/ui/table';
import { ConfigChangeDialog } from '@/features/config-change';
import { CoverageStatusBadge } from '@/features/coverage';
import { parseDisplay, SUPPORTED_CHART_TYPES } from '@/features/packs/display';
import { humanize } from '@/lib/text';
import { formatAbsolute } from '@/lib/time';
import { useConfigRevision } from '@/features/config-revision';

function MonitorStateBadge({ value }: { value: string }) {
  const map: Record<string, string> = { active: 'ok', paused: 'paused', invalid: 'failed', disabled: 'disabled' };
  return <HealthBadge value={map[value] ?? value} label={humanize(value)} />;
}

export function PacksPage() {
  useDocumentTitle('Packs and monitors');
  const access = useAccess();
  const p = useQuery({ ...packs(), enabled: access.can('read_packs') && access.has('packs') });
  const m = useQuery({ ...monitors(), enabled: access.can('read_packs') && access.has('monitors') });
  if (!access.can('read_packs')) {
    return (
      <>
        <PageHeader title="Packs and monitors" />
        <NotAvailable what="Pack and monitor configuration">You cannot view pack and monitor configuration on this server.</NotAvailable>
      </>
    );
  }
  return (
    <>
      <PageHeader title="Packs and monitors" description="Installed intelligence packs, whether they have the telemetry they need, and the monitors they run." />
      <div className="space-y-4">
        {access.has('packs') ? (
          <Card>
            <CardHeader>
              <CardTitle>Packs</CardTitle>
            </CardHeader>
            <CardContent>
              <DataRegion
                query={p}
                label="Packs"
                isEmpty={(d) => d.items.length === 0}
                empty={<EmptyState icon={Blocks} title="No packs are installed." />}
              >
                {(d) => (
                  <Table>
                    <caption className="sr-only">Installed packs</caption>
                    <THead>
                      <TR>
                        <TH>Pack</TH>
                        <TH>Version</TH>
                        <TH>State</TH>
                        <TH>Coverage</TH>
                        <TH>Requires</TH>
                        <TH className="text-right">Monitors</TH>
                      </TR>
                    </THead>
                    <TBody>
                      {d.items.map((x) => {
                        const disp = parseDisplay(x.display);
                        return (
                          <TR key={x.id}>
                            <TD>
                              <Link to="/packs/$packId" params={{ packId: x.id }}>
                                {disp.label || x.id}
                              </Link>
                              {disp.label ? <span className="block font-mono text-xs text-fg-subtle">{x.id}</span> : null}
                              {disp.summary ? (
                                <span className="block max-w-prose text-xs text-fg-muted" data-testid="pack-summary">
                                  <SafeText value={disp.summary} max={300} expandable={false} />
                                </span>
                              ) : null}
                            </TD>
                            <TD className="font-mono text-xs">{x.version}</TD>
                            <TD>
                              <HealthBadge value={x.enabled ? 'ok' : 'disabled'} label={x.enabled ? 'Enabled' : 'Disabled'} />
                            </TD>
                            <TD>
                              <CoverageStatusBadge value={x.coverage} />
                            </TD>
                            <TD className="text-xs">{x.required_kinds.join(', ') || '—'}</TD>
                            <TD className="text-right tabular-nums">{x.monitors.length}</TD>
                          </TR>
                        );
                      })}
                    </TBody>
                  </Table>
                )}
              </DataRegion>
            </CardContent>
          </Card>
        ) : null}
        {access.has('monitors') ? (
          <Card>
            <CardHeader>
              <CardTitle>Monitors</CardTitle>
              <span className="text-xs text-fg-muted">Read-only in this build</span>
            </CardHeader>
            <CardContent>
              <DataRegion query={m} label="Monitors" isEmpty={(d) => d.items.length === 0} empty={<EmptyState icon={Gauge} title="No monitors are defined." />}>
                {(d) => <MonitorTable items={d.items} />}
              </DataRegion>
            </CardContent>
          </Card>
        ) : null}
      </div>
    </>
  );
}

function MonitorTable({ items }: { items: S.MonitorView[] }) {
  return (
    <Table>
      <caption className="sr-only">Monitors</caption>
      <THead>
        <TR>
          <TH>Monitor</TH>
          <TH>Origin</TH>
          <TH>State</TH>
          <TH>Coverage</TH>
          <TH>Last evaluated</TH>
          <TH>Last error</TH>
        </TR>
      </THead>
      <TBody>
        {items.map((x) => (
          <TR key={x.id}>
            <TD>
              <Link to="/monitors/$monitorId" params={{ monitorId: x.id }}>
                <SafeText value={x.name} max={80} expandable={false} />
              </Link>
              <span className="block font-mono text-xs text-fg-subtle">
                {x.id} · v{x.version}
              </span>
            </TD>
            <TD>{x.origin === 'pack' ? `Pack ${x.pack_id ?? ''}` : humanize(x.origin)}</TD>
            <TD>
              <MonitorStateBadge value={x.state} />
            </TD>
            <TD>
              <CoverageStatusBadge value={x.coverage} />
            </TD>
            <TD>{x.last_evaluated_at ? formatAbsolute(x.last_evaluated_at) : 'Never'}</TD>
            <TD className="max-w-64 text-xs text-danger-fg">{x.last_error ? <SafeText value={x.last_error} max={160} /> : <span className="text-fg-subtle">—</span>}</TD>
          </TR>
        ))}
      </TBody>
    </Table>
  );
}

export function PackDetailPage() {
  const { packId } = useParams({ from: '/app/packs/$packId' });
  useDocumentTitle(`Pack ${packId}`);
  const access = useAccess();
  const q = useQuery({ ...pack(packId), enabled: access.can('read_packs') });
  const cov = useQuery({ ...coverage(), enabled: access.can('read_packs') });
  const m = useQuery({ ...monitors(), enabled: access.can('read_packs') && access.has('monitors') });
  const baseRevision = useConfigRevision();
  const [toggle, setToggle] = React.useState(false);
  return (
    <>
      <Link to="/packs" className="mb-2 inline-flex items-center gap-1 text-sm">
        <ArrowLeft aria-hidden="true" className="size-4" /> Packs and monitors
      </Link>
      <DataRegion query={q} label="Pack">
        {(p) => {
          const disp = parseDisplay(p.display);
          const plugins = (cov.data?.coverage?.plugins ?? []).filter((x) => x.pack_id === p.id);
          const gaps = (cov.data?.coverage?.install_gaps ?? []).filter((g) => g.pack_id === p.id);
          const packMonitors = (m.data?.items ?? []).filter((x) => x.pack_id === p.id || p.monitors.includes(x.id));
          return (
            <div className="space-y-4">
              <PageHeader
                title={disp.label || p.id}
                description={disp.summary ?? p.description ?? undefined}
                meta={
                  <>
                    <HealthBadge value={p.enabled ? 'ok' : 'disabled'} label={p.enabled ? 'Enabled' : 'Disabled'} />
                    <CoverageStatusBadge value={p.coverage} />
                    <span className="font-mono text-xs text-fg-muted">
                      {p.id} v{p.version}
                    </span>
                  </>
                }
                actions={
                  <Button variant="outline" onClick={() => setToggle(true)} disabled={baseRevision === undefined}>
                    <Power aria-hidden="true" /> {p.enabled ? 'Disable pack' : 'Enable pack'}
                  </Button>
                }
              />
              <div className="grid gap-4 xl:grid-cols-2">
                <Card>
                  <CardHeader>
                    <CardTitle>Requirements and coverage</CardTitle>
                  </CardHeader>
                  <CardContent className="space-y-3">
                    <Properties
                      items={[
                        ['Required event kinds', p.required_kinds.join(', ') || 'None'],
                        ['Optional event kinds', p.optional_kinds.join(', ') || 'None'],
                        ['Content hash', <SafeText key="h" value={p.content_hash} mono max={80} />],
                      ]}
                    />
                    {gaps.length ? (
                      <div>
                        <h3 className="mb-1 text-xs font-semibold text-fg-muted uppercase">Not provided by any configured source</h3>
                        <ul className="space-y-0.5 text-sm">
                          {gaps.map((g) => (
                            <li key={g.kind}>
                              <Pill tone={g.required ? 'danger' : 'warn'} icon={Blocks} label={g.required ? 'Required' : 'Optional'} /> <span className="font-mono text-xs">{g.kind}</span>
                            </li>
                          ))}
                        </ul>
                      </div>
                    ) : null}
                    {plugins.length ? (
                      <Table>
                        <caption className="sr-only">Detectors and correlators of this pack</caption>
                        <THead>
                          <TR>
                            <TH>Component</TH>
                            <TH>Coverage</TH>
                            <TH>Missing or stale</TH>
                          </TR>
                        </THead>
                        <TBody>
                          {plugins.map((x) => (
                            <TR key={x.id}>
                              <TD>
                                <SafeText value={x.id} mono />
                                <span className="block text-xs text-fg-subtle">{x.kind}</span>
                              </TD>
                              <TD>
                                <CoverageStatusBadge value={x.status} />
                              </TD>
                              <TD className="text-xs">
                                {[...x.missing_required.map((k) => `${k} (required, missing)`), ...x.stale_required.map((k) => `${k} (required, stale)`), ...x.missing_optional.map((k) => `${k} (optional, missing)`)].join(', ') ||
                                  '—'}
                              </TD>
                            </TR>
                          ))}
                        </TBody>
                      </Table>
                    ) : (
                      <p className="text-sm text-fg-muted">{cov.data?.coverage ? 'No per-component coverage reported.' : 'Coverage has not been computed yet.'}</p>
                    )}
                  </CardContent>
                </Card>
                <Card>
                  <CardHeader>
                    <CardTitle>Display metadata</CardTitle>
                    <span className="text-xs text-fg-muted">Declared by the pack; used as plain data</span>
                  </CardHeader>
                  <CardContent className="space-y-2 text-sm">
                    <Properties
                      items={[
                        ['Entity types', Object.entries(disp.entity_types ?? {}).map(([k, v]) => `${v} (${k})`).join(', ') || 'Generic'],
                        ['Filterable fields', (disp.filterable_fields ?? []).join(', ') || 'None'],
                        ['Summary metrics', (disp.summary_metrics ?? []).map((x) => x.label).join(', ') || 'None'],
                        [
                          'Charts',
                          (disp.charts ?? [])
                            .map((c) => `${c.title} (${(SUPPORTED_CHART_TYPES as readonly string[]).includes(c.type) ? humanize(c.type) : `${humanize(c.type)}: not drawn by this dashboard build`})`)
                            .join('; ') || 'None',
                        ],
                      ]}
                    />
                  </CardContent>
                </Card>
              </div>
              {p.config !== undefined && p.config !== null ? (
                <Card>
                  <CardHeader>
                    <CardTitle>Configuration</CardTitle>
                    <span className="text-xs text-fg-muted">Secrets as references only</span>
                  </CardHeader>
                  <CardContent>
                    <LongText value={p.config} mono label="Pack configuration" />
                  </CardContent>
                </Card>
              ) : null}
              <Card>
                <CardHeader>
                  <CardTitle>Monitors</CardTitle>
                </CardHeader>
                <CardContent>{packMonitors.length ? <MonitorTable items={packMonitors} /> : <p className="text-sm text-fg-muted">This pack defines no monitors.</p>}</CardContent>
              </Card>
              <ConfigChangeDialog
                open={toggle}
                onClose={() => setToggle(false)}
                title={p.enabled ? `Disable pack ${disp.label || p.id}?` : `Enable pack ${disp.label || p.id}?`}
                summary={p.enabled ? 'Its detectors, correlations and monitors stop running; no new findings will come from it.' : 'Its detectors, correlations and monitors start running.'}
                invalidate={[qk.packs.all, qk.monitors.all]}
                confirmLabel={p.enabled ? 'Disable pack' : 'Enable pack'}
                submit={(dry, comment, key, confirmWidening) =>
                  call(
                    api.PATCH('/v1/packs/{id}', {
                      params: { path: { id: p.id }, header: { 'Idempotency-Key': key } },
                      body: { base_revision: baseRevision ?? null, enabled: !p.enabled, dry_run: dry, ...(comment ? { comment } : {}), ...(confirmWidening ? { confirm_egress_widening: true } : {}) },
                    }),
                    S.ConfigWriteResult,
                  )
                }
              />
            </div>
          );
        }}
      </DataRegion>
    </>
  );
}

export function MonitorDetailPage() {
  const { monitorId } = useParams({ from: '/app/monitors/$monitorId' });
  useDocumentTitle(`Monitor ${monitorId}`);
  const access = useAccess();
  const q = useQuery({ ...monitor(monitorId), enabled: access.can('read_packs') });
  return (
    <>
      <Link to="/packs" className="mb-2 inline-flex items-center gap-1 text-sm">
        <ArrowLeft aria-hidden="true" className="size-4" /> Packs and monitors
      </Link>
      <DataRegion query={q} label="Monitor">
        {(x) => (
          <div className="space-y-4">
            <PageHeader
              title={<SafeText value={x.name} />}
              description={x.description ? <SafeText value={x.description} max={600} /> : undefined}
              meta={
                <>
                  <MonitorStateBadge value={x.state} />
                  <CoverageStatusBadge value={x.coverage} />
                  <span className="font-mono text-xs text-fg-muted">
                    {x.id} v{x.version}
                  </span>
                </>
              }
            />
            {x.last_error ? (
              <p className="text-sm text-danger-fg">
                Last error: <SafeText value={x.last_error} max={600} />
              </p>
            ) : null}
            <div className="grid gap-4 xl:grid-cols-2">
              <Card>
                <CardHeader>
                  <CardTitle>Compiled plan</CardTitle>
                  <span className="text-xs text-fg-muted">What the runtime actually executes</span>
                </CardHeader>
                <CardContent>
                  <LongText value={x.plan} mono label="Compiled plan" max={20000} />
                </CardContent>
              </Card>
              <Card>
                <CardHeader>
                  <CardTitle>Definition</CardTitle>
                  <span className="text-xs text-fg-muted">As authored (redacted)</span>
                </CardHeader>
                <CardContent>
                  <LongText value={x.definition} mono label="Monitor definition" max={20000} />
                </CardContent>
              </Card>
            </div>
            <p className="text-xs text-fg-subtle">Last evaluated: {x.last_evaluated_at ? formatAbsolute(x.last_evaluated_at) : 'never'}. Editing, validation runs and replay are not part of this build.</p>
          </div>
        )}
      </DataRegion>
    </>
  );
}
