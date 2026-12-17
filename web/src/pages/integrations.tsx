/** Integrations: outputs (destinations), trust boundary, classification limits, delivery stats, test, dead letters. */
import { useMutation, useQuery, useQueryClient, type UseQueryResult } from '@tanstack/react-query';
import { Link, useNavigate, useSearch } from '@tanstack/react-router';
import { Cable, ChevronRight, Inbox, Pencil, Plus, RotateCcw, Send, ShieldAlert, ShieldCheck } from 'lucide-react';
import * as React from 'react';
import { api, call, newIdempotencyKey } from '@/api/client';
import { describeError } from '@/api/errors';
import { qk } from '@/api/keys';
import { deliveries, outputs } from '@/api/queries';
import * as S from '@/api/schemas';
import { useAccess } from '@/app/auth';
import { useDocumentTitle } from '@/app/title';
import { toast } from '@/app/toast';
import { DataRegion, EmptyState, RegionFreshness } from '@/components/data-region';
import { HealthBadge, Pill } from '@/components/indicators';
import { PageHeader, PageStatus, pageHeaderWithStatus } from '@/components/page';
import { BrandLogo, brandOf } from '@/components/logos';
import { LongText, SafeLink, SafeText } from '@/components/safe-text';
import { Alert } from '@/components/ui/alert';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHead, MetricGrid, nestedPanel } from '@/components/ui/card';
import { FilterSelect } from '@/components/ui/filter-select';
import { Table, TBody, TD, TH, THead, TR, rowLink } from '@/components/ui/table';
import { CreateResourceDialog } from '@/features/create-resource';
import { useConfigRevision } from '@/features/config-revision';
import { humanize } from '@/lib/text';
import { formatAbsolute, formatDuration } from '@/lib/time';
import { cn } from '@/lib/utils';

export function IntegrationsPage() {
  useDocumentTitle('Integrations');
  const access = useAccess();
  const search = useSearch({ from: '/app/integrations' });
  const navigate = useNavigate({ from: '/integrations' });
  const showOutputs = access.can('read_outputs') && access.has('outputs');
  const canConfigure = access.can('administer_configuration');
  const o = useQuery({ ...outputs(), enabled: showOutputs });
  const baseRevision = useConfigRevision();
  const [adding, setAdding] = React.useState(false);
  const showDeadLetters = access.has('deliveries');
  const dl = useQuery({ ...deliveries({ state: 'dead', ...(search.output ? { output: search.output } : {}) }), enabled: showDeadLetters });
  // One "Updated" for the page: the older of the two lists, so everything shown is at least that fresh.
  const loaded = [...(showOutputs ? [o] : []), ...(showDeadLetters ? [dl] : [])].filter((x) => x.data !== undefined);
  const freshness = {
    data: loaded.length ? true : undefined,
    isFetching: loaded.some((x) => x.isFetching),
    dataUpdatedAt: Math.min(...loaded.map((x) => x.dataUpdatedAt)),
  };
  return (
    <>
      <PageHeader
        title="Integrations"
        className={pageHeaderWithStatus}
        actions={
          showOutputs && canConfigure ? (
            <Button icon={Plus} onClick={() => setAdding(true)} disabled={baseRevision === undefined}>
              Add output
            </Button>
          ) : undefined
        }
      />
      <PageStatus>
        <RegionFreshness query={freshness} />
      </PageStatus>
      <div className="space-y-4">
        {showOutputs ? (
          <Card>
            <CardHead
              icon={Cable}
              title="Outputs"
              description={o.data ? `${String(o.data.items.length)} configured` : undefined}
            />
            <CardContent>
              <DataRegion
                query={o}
                label="Outputs"
                hideFreshness
                isEmpty={(d) => d.items.length === 0}
                empty={
                  <EmptyState inline icon={Cable} title="No outputs are configured.">
                    Findings stay in this dashboard and the API until an output (webhook, chat, incident tool) is configured.
                  </EmptyState>
                }
              >
                {(d) => (
                  <div className="space-y-3">
                    {d.items.map((x) => (
                      <OutputCard key={x.id} o={x} highlighted={search.output === x.id} baseRevision={baseRevision} />
                    ))}
                  </div>
                )}
              </DataRegion>
            </CardContent>
          </Card>
        ) : null}
        {showOutputs ? <CreateResourceDialog kind="outputs" open={adding} onClose={() => setAdding(false)} baseRevision={baseRevision} /> : null}
        {showDeadLetters ? (
          <DeadLetters q={dl} output={search.output} onOutput={(v) => void navigate({ search: { output: v } })} outputs={o.data?.items.map((x) => x.id) ?? []} />
        ) : null}
      </div>
    </>
  );
}

const TEST_NOTES: Record<string, string> = {
  webhook: 'Posts a test event, marked as a test, to the endpoint.',
  slack: 'Posts a test message to the channel.',
  otlp: 'Exports a test log record marked as a test.',
  pagerduty: 'Opens a test alert in PagerDuty and closes it immediately.',
  opsgenie: 'Opens a test alert in Opsgenie and closes it immediately.',
  splunk: 'Stores a test event marked test: true in the index.',
  elasticsearch: 'Stores a test document marked test: true in the index.',
  teams: 'Posts a test card to the Teams channel.',
  jira: 'Creates a real Jira issue marked as a test; it is not closed for you.',
  servicenow: 'Creates a real ServiceNow incident marked as a test; it is not closed for you.',
  syslog: 'Sends one syslog message flagged as a test.',
  email: 'Sends a real email prefixed [SFD TEST] to the recipients.',
};

const KIND_NAMES: Record<string, string> = {
  webhook: 'Webhook',
  slack: 'Slack',
  otlp: 'OTLP',
  pagerduty: 'PagerDuty',
  splunk: 'Splunk',
  teams: 'Microsoft Teams',
  opsgenie: 'Opsgenie',
  elasticsearch: 'Elasticsearch',
  jira: 'Jira',
  servicenow: 'ServiceNow',
  syslog: 'Syslog',
  email: 'Email',
};

function aboveCeiling(onExceed: string): string {
  switch (onExceed) {
    case 'omit':
    case 'omit_excerpts':
      return 'sent without their telemetry-derived content';
    case 'mark':
    case 'replace_with_marker':
    case 'redact':
      return 'sent with that content replaced by a [REDACTED] marker';
    case 'block':
    case 'drop':
      return 'not sent at all';
    default:
      return humanize(onExceed).toLowerCase();
  }
}

function ceilingText(max: string): string {
  const lower = humanize(max).toLowerCase();
  return max === 'public' ? 'Only public findings are sent in full.' : `Findings up to ${lower} are sent in full.`;
}

function OutputCard({ o, highlighted, baseRevision }: { o: S.OutputView; highlighted: boolean; baseRevision: number | null | undefined }) {
  const canConfigure = useAccess().can('administer_configuration');
  const d = o.description;
  const [editing, setEditing] = React.useState(false);
  const definition = React.useMemo(() => (o.config && typeof o.config === 'object' && !Array.isArray(o.config) ? (o.config as Record<string, unknown>) : { id: o.id }), [o.config, o.id]);
  const edit = React.useMemo(
    () => ({ id: o.id, definition, maxClassification: d.max_classification, leavesTrustBoundary: d.leaves_trust_boundary }),
    [o.id, definition, d.max_classification, d.leaves_trust_boundary],
  );
  const test = useMutation({
    mutationFn: () => call(api.POST('/v1/outputs/{id}/test', { params: { path: { id: o.id } } }), S.OutputTestResult),
    onSuccess: (r) =>
      toast(
        r.outcome === 'delivered'
          ? { tone: 'ok', title: `Test notification delivered to ${o.id}`, detail: r.external_id ? `External id ${r.external_id}.` : undefined }
          : { tone: 'danger', title: `Test notification ${r.outcome === 'timed_out' ? 'timed out' : 'failed'}`, detail: r.message ?? undefined },
      ),
    onError: (e) => toast({ tone: 'danger', title: 'Test could not be sent', detail: describeError(e).message }),
  });
  return (
    <section aria-label={`Output ${o.id}`} className={cn(nestedPanel, highlighted && 'ring-2 ring-focus')}>
      {/* The actions sit under the title below lg and at its right from lg, whatever the output is called. */}
      <div className="flex flex-col gap-3 lg:flex-row lg:items-start lg:justify-between">
        <div className="flex min-w-0 items-start gap-3 lg:flex-1">
          <BrandLogo brand={brandOf(d.kind)} />
          <div className="min-w-0">
            <h3 className="flex flex-wrap items-center gap-2 font-medium">
              <SafeText value={o.id} mono />
              <HealthBadge value={!o.enabled ? 'disabled' : o.state === 'running' ? 'ok' : o.state} label={!o.enabled ? 'Disabled' : humanize(o.state)} />
              {o.breaker !== 'closed' ? <Pill tone="danger" icon={ShieldAlert} label={`Circuit ${humanize(o.breaker).toLowerCase()}`} /> : null}
            </h3>
            <p className="mt-0.5 text-sm text-fg-muted">
              {KIND_NAMES[d.kind] ?? humanize(d.kind)} to <SafeText value={d.destination} mono /> ({d.address_class})
              {d.leaves_trust_boundary ? null : (
                <span className="ml-2 inline-flex items-center gap-1 text-xs whitespace-nowrap">
                  <ShieldCheck aria-hidden="true" className="size-3.5" /> Stays inside the trust boundary
                </span>
              )}
            </p>
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-2 lg:shrink-0">
          <Button variant="secondary" icon={Pencil} onClick={() => setEditing(true)} disabled={baseRevision === undefined || !canConfigure}>
            Edit
          </Button>
          <Button
            variant="secondary"
            icon={Send}
            onClick={() => test.mutate()}
            disabled={test.isPending || !o.enabled || !canConfigure}
            title={TEST_NOTES[d.kind] ?? 'Sends a test notification marked as a test.'}
            aria-describedby={`test-note-${o.id}`}
          >
            {test.isPending ? 'Sending…' : 'Send test notification'}
          </Button>
        </div>
      </div>
      {d.leaves_trust_boundary ? (
        <Alert tone="danger" className="mt-3" data-testid="leaves-trust-boundary">
          <ShieldAlert aria-hidden="true" />
          <div>
            <p className="font-semibold">This output sends findings outside the trust boundary.</p>
            <p>
              Findings up to <strong>{humanize(d.max_classification).toLowerCase()}</strong> are delivered in full to <SafeText value={d.destination} mono /> ({d.address_class} address); above that they are {aboveCeiling(d.on_exceed)}.
            </p>
          </div>
        </Alert>
      ) : null}
      <MetricGrid
        className="mt-4 xl:grid-cols-4"
        items={[
          { label: 'Delivered', value: o.delivered.toLocaleString() },
          { label: 'Pending', value: o.pending, hint: o.pending ? `Oldest ${formatDuration(o.oldest_pending_age_seconds)}` : undefined },
          { label: 'Failed (dead letters)', value: o.dead, tone: o.dead ? 'danger' : undefined },
          { label: 'Last success', value: <span className="text-sm font-medium">{o.last_success_at ? formatAbsolute(o.last_success_at) : 'Never'}</span> },
        ]}
      />
      {o.last_error ? (
        <p className="mt-3 text-sm text-danger-fg">
          Last error: <SafeText value={o.last_error} max={400} />
        </p>
      ) : null}
      <CreateResourceDialog kind="outputs" open={editing} onClose={() => setEditing(false)} baseRevision={baseRevision} edit={edit} />
      <details className="group/o mt-3 border-t border-divider pt-3">
        <summary className="inline-flex cursor-pointer list-none items-center gap-1.5 text-sm text-fg-muted select-none hover:text-fg [&::-webkit-details-marker]:hidden">
          <ChevronRight aria-hidden="true" className="size-4 transition-transform group-open/o:rotate-90" /> Delivery policy and configuration
        </summary>
        <div className="mt-3 space-y-3 pl-5.5">
          <p className="text-sm" data-testid="output-ceiling">
            <strong className="font-semibold">Classification ceiling: {humanize(d.max_classification)}.</strong> {ceilingText(d.max_classification)} Findings above it are {aboveCeiling(d.on_exceed)}.
          </p>
          <dl className="grid grid-cols-2 gap-x-6 gap-y-2 text-sm sm:grid-cols-4">
            <div>
              <dt className="text-xs text-fg-muted">Max classification</dt>
              <dd>{humanize(d.max_classification)}</dd>
            </div>
            <div>
              <dt className="text-xs text-fg-muted">Above it</dt>
              <dd>{humanize(d.on_exceed)}</dd>
            </div>
            <div>
              <dt className="text-xs text-fg-muted">Signed</dt>
              <dd>{d.signed ? 'Yes' : 'No'}</dd>
            </div>
            <div>
              <dt className="text-xs text-fg-muted">Oldest pending</dt>
              <dd>{formatDuration(o.oldest_pending_age_seconds)}</dd>
            </div>
          </dl>
          <p id={`test-note-${o.id}`} className="text-xs text-fg-muted" data-testid="output-test-note">
            Send test notification: {TEST_NOTES[d.kind] ?? 'sends a test notification marked as a test.'}
          </p>
          <div className="grid gap-3 xl:grid-cols-2">
            <div>
              <p className="mb-1 text-xs text-fg-muted">Routing</p>
              <LongText value={o.routing ?? 'Default routing'} mono />
            </div>
            <div>
              <p className="mb-1 text-xs text-fg-muted">Configuration (secrets as references)</p>
              <LongText value={o.config} mono />
            </div>
          </div>
        </div>
      </details>
    </section>
  );
}

function DeadLetters({
  q,
  output,
  onOutput,
  outputs: outputIds,
}: {
  q: UseQueryResult<S.DeliveryPage>;
  output: string | undefined;
  onOutput: (v: string | undefined) => void;
  outputs: string[];
}) {
  const access = useAccess();
  const client = useQueryClient();
  const retry = useMutation({
    mutationFn: (v: { id: string; key: string }) =>
      call(api.POST('/v1/deliveries/{id}/retry', { params: { path: { id: v.id }, header: { 'Idempotency-Key': v.key } } }), S.DeliveryRetryResult),
    onSuccess: (r) =>
      toast(
        r.result === 'requeued'
          ? { tone: 'ok', title: 'Delivery queued for retry' }
          : r.result === 'superseded'
            ? { tone: 'info', title: 'Not retried: superseded', detail: `A newer revision (${String(r.delivered_revision ?? '?')}) was already delivered to this output.` }
            : { tone: 'info', title: 'Not retried', detail: `The delivery is ${r.state ?? 'no longer failed'}.` },
      ),
    onError: (e) => toast({ tone: 'danger', title: 'Retry failed', detail: describeError(e).message }),
    onSettled: () => {
      void client.invalidateQueries({ queryKey: qk.deliveries.all });
      void client.invalidateQueries({ queryKey: qk.outputs.all });
    },
  });
  const ids = Array.from(new Set([...outputIds, ...(output ? [output] : [])]));
  return (
    <Card>
      <CardHead
        icon={Inbox}
        title="Dead-letter queue"
        action={<FilterSelect id="dl-output" label="Output" icon={Cable} value={output ?? ''} onChange={(v) => onOutput(v || undefined)} options={[{ value: '', label: 'All outputs' }, ...ids.map((id) => ({ value: id, label: id }))]} />}
      />
      <CardContent>
        {!access.can('retry_deliveries') ? <p className="mb-2 text-xs text-fg-muted">You cannot retry deliveries on this server.</p> : null}
        <DataRegion
          query={q}
          label="Dead-lettered deliveries"
          hideFreshness
          isEmpty={(d) => d.items.length === 0}
          empty={<EmptyState inline icon={Inbox} title="No dead-lettered deliveries." />}
        >
          {(d) => (
            <>
              {d.next_cursor ? (
                <Alert tone="neutral" className="mb-2">
                  <Inbox aria-hidden="true" />
                  <span>Showing the first {d.items.length}; filter by output to narrow down.</span>
                </Alert>
              ) : null}
              <Table>
                <caption className="sr-only">Deliveries that exhausted their retries</caption>
                <THead>
                  <TR>
                    <TH>Finding</TH>
                    <TH>Output</TH>
                    <TH>Event</TH>
                    <TH className="text-right">Attempts</TH>
                    <TH>Reason</TH>
                    <TH>Failed</TH>
                    <TH>
                      <span className="sr-only">Actions</span>
                    </TH>
                  </TR>
                </THead>
                <TBody>
                  {d.items.map((x) => (
                    <TR key={x.event_id}>
                      <TD>
                        <Link to="/findings/$findingId" params={{ findingId: x.finding_id }} className={rowLink}>
                          <SafeText value={x.finding_id} mono max={40} expandable={false} />
                        </Link>
                        <span className="block text-xs text-fg-subtle">revision {x.revision}</span>
                      </TD>
                      <TD>
                        <SafeText value={x.output_id} mono max={40} />
                      </TD>
                      <TD className="text-xs">{x.event_type}</TD>
                      <TD className="text-right tabular-nums">{x.attempts}</TD>
                      <TD className="max-w-72 text-xs text-danger-fg">
                        <SafeText value={x.dead_reason ?? x.last_error ?? 'Unknown'} max={200} />
                        {x.external_url ? <SafeLink href={x.external_url} className="mt-1 block" /> : null}
                      </TD>
                      <TD className="text-xs whitespace-nowrap">{formatAbsolute(x.updated_at)}</TD>
                      <TD>
                        {access.can('retry_deliveries') ? (
                          <Button variant="secondary" icon={RotateCcw} disabled={retry.isPending} onClick={() => retry.mutate({ id: x.event_id, key: newIdempotencyKey() })} aria-label={`Retry delivery of ${x.finding_id} to ${x.output_id}`}>
                            Retry
                          </Button>
                        ) : null}
                      </TD>
                    </TR>
                  ))}
                </TBody>
              </Table>
            </>
          )}
        </DataRegion>
      </CardContent>
    </Card>
  );
}
