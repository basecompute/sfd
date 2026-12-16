/** Runtime health: overall status, components, pipeline, queues, store, inference (when present). */
import { WorkersCard } from '@/features/workers';
import { HealthProblems, useHealthStreamUpdates } from '@/features/health-problems';
import { DemoInferenceNote } from '@/features/demo';
import { useQuery } from '@tanstack/react-query';
import { Link } from '@tanstack/react-router';
import { Activity, Boxes, Database, FileJson, Sparkles, Settings, TimerOff, Workflow } from 'lucide-react';
import { health } from '@/api/queries';
import { useAccess } from '@/app/auth';
import { useDocumentTitle } from '@/app/title';
import { DataRegion, FreshnessStamp } from '@/components/data-region';
import { HealthBadge } from '@/components/indicators';
import { PageHeader } from '@/components/page';
import { AccordionItem } from '@/components/ui/accordion';
import { LongText, SafeText } from '@/components/safe-text';
import { Alert } from '@/components/ui/alert';
import { buttonVariants } from '@/components/ui/button';
import { Card, CardContent, CardHead, MetricGrid } from '@/components/ui/card';
import { Table, TBody, TD, TH, THead, TR } from '@/components/ui/table';
import { humanize, txt } from '@/lib/text';
import { cn } from '@/lib/utils';
import { formatAbsolute, formatDuration } from '@/lib/time';

const stateTone: Record<string, string> = {
  running: 'ok',
  healthy: 'ok',
  completed: 'ok',
  starting: 'degraded',
  restarting: 'degraded',
  shutting_down: 'degraded',
  degraded: 'degraded',
  failed: 'failed',
  stopped: 'failed',
  disabled: 'disabled',
  unknown: 'unknown',
};

const DETECTOR_KINDS = ['plugin_worker', 'worker', 'plugin', 'detector', 'correlator', 'intel', 'companion'];

export function RuntimePage() {
  useDocumentTitle('Runtime');
  const access = useAccess();
  const isAdmin = access.role === 'administrator';
  const q = useQuery(health());
  const streamAt = useHealthStreamUpdates();
  return (
    <>
      <PageHeader
        title="Runtime"
        description="The health of this SFD runtime: its components, event pipeline, queues and store."
        actions={access.can('manage_users') || access.can('administer_configuration') || access.can('read_audit') || access.can('manage_tokens') ? <Link to="/settings" className={cn(buttonVariants({ variant: 'secondary' }), 'no-underline')}>
              <Settings aria-hidden="true" /> Settings
            </Link> : undefined}
      />
      <DataRegion query={q} label="Runtime health">
        {(d) => {
          const r = d.report;
          if (!r) {
            return (
              <Alert tone="neutral">
                <Activity aria-hidden="true" />
                <span>The server is {d.live ? 'up' : 'not live'}, but did not return a health report for this session.</span>
              </Alert>
            );
          }
          const uptime = (Date.parse(r.taken_at) - Date.parse(r.started_at)) / 1000;
          return (
            <div className="space-y-4">
              <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
                <HealthBadge value={stateTone[r.status] ?? r.status} label={`Runtime ${humanize(r.status).toLowerCase()}`} />
                <span className="text-xs text-fg-muted">
                  Up <span title={`Since ${formatAbsolute(r.started_at)}`}>{formatDuration(uptime)}</span>
                  {r.config_revision ? ` · configuration revision ${String(r.config_revision)}` : ''}
                </span>
                <FreshnessStamp at={r.taken_at} label="Snapshot" />
              </div>
              <HealthProblems problems={r.problems} details={r.problem_details} status={r.status} />
              {r.coverage_gaps?.length ? (
                <Card data-testid="coverage-gaps">
                  <CardHead icon={TimerOff} title="Not analysed: over the time budget" description="Events these processors skipped; findings they would have raised may be missing" />
                  <CardContent>
                    <Table>
                      <caption className="sr-only">Coverage gaps from processing time budgets</caption>
                      <THead>
                        <TR>
                          <TH>Processor</TH>
                          <TH>Unit</TH>
                          <TH className="text-right">Events skipped</TH>
                          <TH className="text-right">Skips</TH>
                          <TH>Event time</TH>
                          <TH>Latest reason</TH>
                        </TR>
                      </THead>
                      <TBody>
                        {r.coverage_gaps.map((g) => (
                          <TR key={`${g.processor}/${g.unit}`}>
                            <TD className="font-mono text-xs">
                              <SafeText value={g.processor} max={80} expandable={false} />
                            </TD>
                            <TD className="font-mono text-xs">{g.unit === '*' ? 'whole processor' : <SafeText value={g.unit} max={80} expandable={false} />}</TD>
                            <TD className="text-right tabular-nums">{g.events.toLocaleString()}</TD>
                            <TD className="text-right tabular-nums">{g.skips.toLocaleString()}</TD>
                            <TD className="text-xs">{g.first_event_time ? `${formatAbsolute(g.first_event_time)} to ${formatAbsolute(g.last_event_time ?? g.first_event_time)}` : '—'}</TD>
                            <TD className="max-w-80 text-xs">
                              <SafeText value={g.reason} max={300} />
                            </TD>
                          </TR>
                        ))}
                      </TBody>
                    </Table>
                  </CardContent>
                </Card>
              ) : null}
              {streamAt ? (
                <p className="text-xs text-fg-muted" data-testid="health-stream-at">
                  Problems updated from the live stream at {formatAbsolute(streamAt)}.
                </p>
              ) : null}
              <Card>
                <CardHead icon={Workflow} title="Pipeline" description="Events through ingest, detection and delivery since the runtime started" />
                <CardContent>
                  <MetricGrid
                    items={[
                      { label: 'Events processed', value: r.pipeline.events_processed.toLocaleString() },
                      { label: 'Consumer lag', value: r.pipeline.consumer_lag.toLocaleString(), tone: r.pipeline.consumer_lag > 10000 ? 'warn' : undefined, hint: 'Messages waiting' },
                      { label: 'Late events', value: r.pipeline.late_events.toLocaleString() },
                      { label: 'Dead-lettered', value: r.pipeline.dead_lettered.toLocaleString(), tone: r.pipeline.dead_lettered ? 'warn' : undefined },
                      { label: 'Open data gaps', value: r.pipeline.open_data_gaps, tone: r.pipeline.open_data_gaps ? 'warn' : undefined },
                      { label: 'Processing failures', value: r.pipeline.processing_failures.toLocaleString(), tone: r.pipeline.processing_failures ? 'danger' : undefined },
                    ]}
                  />
                </CardContent>
              </Card>
              {r.waiting_for_sources.length ? (
                <Alert tone="warn">
                  <Activity aria-hidden="true" />
                  <span>Waiting for the first event from: {r.waiting_for_sources.join(', ')}.</span>
                </Alert>
              ) : null}
              <Card>
                <CardHead
                  icon={Boxes}
                  title="Components"
                  description={`${String(r.components.filter((c) => (stateTone[c.state] ?? c.state) === 'ok').length)} of ${String(r.components.length)} running normally`}
                />
                <CardContent>
                  <Table>
                    <caption className="sr-only">Runtime components</caption>
                    <THead>
                      <TR>
                        <TH>Component</TH>
                        <TH>Kind</TH>
                        <TH>State</TH>
                        <TH className="text-right">Restarts</TH>
                        <TH>Message</TH>
                      </TR>
                    </THead>
                    <TBody>
                      {r.components.map((c) => (
                        <TR key={c.name}>
                          <TD className="font-mono text-xs">
                            <SafeText value={c.name} />
                          </TD>
                          <TD>{humanize(c.kind)}</TD>
                          <TD>
                            <HealthBadge value={stateTone[c.state] ?? c.state} label={humanize(c.state)} />
                          </TD>
                          <TD className="text-right tabular-nums">{c.restarts}</TD>
                          <TD className="max-w-96 text-xs">
                            {c.last_error ? (
                              <span className="text-danger-fg">
                                <SafeText value={c.last_error} max={300} />
                              </span>
                            ) : c.message ? (
                              <SafeText value={c.message} max={300} />
                            ) : !isAdmin && DETECTOR_KINDS.includes(c.kind) ? (
                              <span className="text-fg-muted" data-testid="component-details-admin-only">
                                Details are shown to administrators.
                              </span>
                            ) : (
                              <span className="text-fg-subtle">—</span>
                            )}
                          </TD>
                        </TR>
                      ))}
                    </TBody>
                  </Table>
                </CardContent>
              </Card>
              {r.inference ? (
                <Card>
                  <CardHead
                    icon={Sparkles}
                    title="Inference"
                    description={`${String(r.inference.queued)} queued`}
                    action={<HealthBadge value={stateTone[r.inference.state] ?? r.inference.state} label={humanize(r.inference.state)} />}
                  />
                  <CardContent className="pt-2">
                    <DemoInferenceNote />
                  </CardContent>
                </Card>
              ) : null}
              <StoreCard detail={r.detail} />
              <WorkersCard detail={r.detail} />
              {r.detail !== undefined && r.detail !== null ? (
                <Card>
                  <AccordionItem storageKey="sfd.runtime.snapshot" title="Full snapshot" icon={FileJson} summary="Administrators only; secret-free">
                    <LongText value={r.detail} mono label="Runtime snapshot" max={20000} />
                  </AccordionItem>
                </Card>
              ) : null}
            </div>
          );
        }}
      </DataRegion>
    </>
  );
}

function num(v: unknown): number | null {
  return typeof v === 'number' && Number.isFinite(v) ? v : null;
}

function StoreCard({ detail }: { detail: unknown }) {
  const d = detail && typeof detail === 'object' && !Array.isArray(detail) ? (detail as Record<string, unknown>) : null;
  const st = d && d.store && typeof d.store === 'object' && !Array.isArray(d.store) ? (d.store as Record<string, unknown>) : null;
  if (!st) return null;
  const writer = st.current_writer;
  const known = new Set(['current_writer', 'read_waiters', 'write_waiters', 'readers_in_use', 'wal_bytes', 'slow_logged', 'slow_suppressed']);
  const otherScalars = Object.entries(st).filter(([k, v]) => !known.has(k) && (typeof v === 'number' || typeof v === 'string' || typeof v === 'boolean'));
  const wal = num(st.wal_bytes);
  return (
    <Card data-testid="runtime-store">
      <CardHead icon={Database} title="Store" description="The embedded database: its writer, readers and write-ahead log" />
      <CardContent>
        <MetricGrid
          items={[
            { label: 'Writer', value: writer === null || writer === undefined ? 'Idle' : typeof writer === 'object' ? 'Held' : txt(writer), tone: writer ? 'warn' : undefined, hint: writer && typeof writer === 'object' ? JSON.stringify(writer).slice(0, 120) : undefined },
            { label: 'Write waiters', value: String(num(st.write_waiters) ?? '—'), tone: (num(st.write_waiters) ?? 0) > 0 ? 'warn' : undefined },
            { label: 'Read-pool waiters', value: String(num(st.read_waiters) ?? '—'), tone: (num(st.read_waiters) ?? 0) > 0 ? 'warn' : undefined },
            { label: 'Readers in use', value: String(num(st.readers_in_use) ?? '—') },
            { label: 'WAL size', value: wal === null ? '—' : wal >= 1048576 ? `${(wal / 1048576).toFixed(1)} MB` : `${(wal / 1024).toFixed(1)} kB` },
            { label: 'Slow operations logged', value: String(num(st.slow_logged) ?? '—'), tone: (num(st.slow_logged) ?? 0) > 0 ? 'warn' : undefined },
          ]}
        />
        {otherScalars.length ? (
          <ul className="mt-4 border-t border-divider pt-3 text-xs text-fg-muted">
            {otherScalars.map(([k, v]) => (
              <li key={k}>
                {humanize(k)}: <SafeText value={String(v)} max={120} />
              </li>
            ))}
          </ul>
        ) : null}
      </CardContent>
    </Card>
  );
}
