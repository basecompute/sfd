/** Integrations: outputs (destinations), trust boundary, classification limits, delivery stats, test, dead letters. */
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Link, useNavigate, useSearch } from '@tanstack/react-router';
import { Cable, Inbox, Pencil, Plus, RotateCcw, Send, ShieldAlert, ShieldCheck } from 'lucide-react';
import * as React from 'react';
import { api, call, newIdempotencyKey } from '@/api/client';
import { describeError } from '@/api/errors';
import { qk } from '@/api/keys';
import { deliveries, outputs } from '@/api/queries';
import * as S from '@/api/schemas';
import { useAccess } from '@/app/auth';
import { useDocumentTitle } from '@/app/title';
import { toast } from '@/app/toast';
import { DataRegion, EmptyState } from '@/components/data-region';
import { HealthBadge, Pill } from '@/components/indicators';
import { PageHeader } from '@/components/page';
import { LongText, SafeLink, SafeText } from '@/components/safe-text';
import { Alert } from '@/components/ui/alert';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Label, Select } from '@/components/ui/input';
import { Table, TBody, TD, TH, THead, TR } from '@/components/ui/table';
import { CreateResourceDialog } from '@/features/create-resource';
import { useConfigRevision } from '@/features/config-revision';
import { humanize } from '@/lib/text';
import { formatAbsolute, formatDuration } from '@/lib/time';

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
  return (
    <>
      <PageHeader title="Integrations" description="Where findings are delivered, what may leave the deployment, and what failed to arrive." />
      <div className="space-y-4">
        {showOutputs ? (
          <Card>
            <CardHeader>
              <CardTitle>Outputs</CardTitle>
              {canConfigure ? (
                <Button size="sm" onClick={() => setAdding(true)} disabled={baseRevision === undefined}>
                  <Plus aria-hidden="true" /> Add output
                </Button>
              ) : null}
            </CardHeader>
            <CardContent>
              <DataRegion
                query={o}
                label="Outputs"
                isEmpty={(d) => d.items.length === 0}
                empty={
                  <EmptyState icon={Cable} title="No outputs are configured.">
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
        {access.has('deliveries') ? (
          <DeadLetters output={search.output} onOutput={(v) => void navigate({ search: { output: v } })} outputs={o.data?.items.map((x) => x.id) ?? []} />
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
    <section aria-label={`Output ${o.id}`} className={highlighted ? 'rounded-md border-2 border-focus p-3' : 'rounded-md border border-border p-3'}>
      {d.leaves_trust_boundary ? (
        <Alert tone="danger" className="mb-3 border-2" data-testid="leaves-trust-boundary">
          <ShieldAlert aria-hidden="true" />
          <div>
            <p className="font-semibold">This output sends findings outside the trust boundary.</p>
            <p>
              Findings up to <strong>{humanize(d.max_classification).toLowerCase()}</strong> are delivered in full to <SafeText value={d.destination} mono /> ({d.address_class} address); above that they are {aboveCeiling(d.on_exceed)}.
            </p>
          </div>
        </Alert>
      ) : null}
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="min-w-0">
          <h3 className="font-semibold">
            <SafeText value={o.id} mono />
          </h3>
          <p className="text-sm text-fg-muted">
            {KIND_NAMES[d.kind] ?? humanize(d.kind)} to <SafeText value={d.destination} mono /> ({d.address_class})
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-1.5">
          <HealthBadge value={!o.enabled ? 'disabled' : o.state === 'running' ? 'ok' : o.state} label={!o.enabled ? 'Disabled' : humanize(o.state)} />
          {o.breaker !== 'closed' ? <Pill tone="danger" icon={ShieldAlert} label={`Circuit ${humanize(o.breaker).toLowerCase()}`} /> : null}
          {d.leaves_trust_boundary ? (
            <Pill tone="warn" icon={ShieldAlert} label="Leaves the trust boundary" />
          ) : (
            <Pill tone="neutral" icon={ShieldCheck} label="Stays inside the trust boundary" />
          )}
          <Button size="sm" variant="outline" onClick={() => setEditing(true)} disabled={baseRevision === undefined || !canConfigure}>
            <Pencil aria-hidden="true" /> Edit
          </Button>
          <Button
            size="sm"
            variant="outline"
            onClick={() => test.mutate()}
            disabled={test.isPending || !o.enabled || !canConfigure}
            title={TEST_NOTES[d.kind] ?? 'Sends a test notification marked as a test.'}
            aria-describedby={`test-note-${o.id}`}
          >
            <Send aria-hidden="true" /> {test.isPending ? 'Sending…' : 'Send test notification'}
          </Button>
        </div>
      </div>
      <p className="mt-2 text-sm" data-testid="output-ceiling">
        <strong className="font-semibold">Classification ceiling: {humanize(d.max_classification)}.</strong> {ceilingText(d.max_classification)} Findings above it are {aboveCeiling(d.on_exceed)}.
      </p>
      <p id={`test-note-${o.id}`} className="text-xs text-fg-muted" data-testid="output-test-note">
        Send test notification: {TEST_NOTES[d.kind] ?? 'sends a test notification marked as a test.'}
      </p>
      <dl className="mt-2 grid grid-cols-2 gap-x-4 gap-y-1 text-sm sm:grid-cols-4 xl:grid-cols-8">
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
          <dt className="text-xs text-fg-muted">Delivered</dt>
          <dd className="tabular-nums">{o.delivered.toLocaleString()}</dd>
        </div>
        <div>
          <dt className="text-xs text-fg-muted">Pending</dt>
          <dd className="tabular-nums">{o.pending}</dd>
        </div>
        <div>
          <dt className="text-xs text-fg-muted">Failed (dead letters)</dt>
          <dd className={o.dead ? 'font-semibold text-danger-fg tabular-nums' : 'tabular-nums'}>{o.dead}</dd>
        </div>
        <div>
          <dt className="text-xs text-fg-muted">Oldest pending</dt>
          <dd>{formatDuration(o.oldest_pending_age_seconds)}</dd>
        </div>
        <div>
          <dt className="text-xs text-fg-muted">Last success</dt>
          <dd>{o.last_success_at ? formatAbsolute(o.last_success_at) : 'Never'}</dd>
        </div>
      </dl>
      {o.last_error ? (
        <p className="mt-2 text-sm text-danger-fg">
          Last error: <SafeText value={o.last_error} max={400} />
        </p>
      ) : null}
      <CreateResourceDialog kind="outputs" open={editing} onClose={() => setEditing(false)} baseRevision={baseRevision} edit={edit} />
      <details className="mt-2">
        <summary className="cursor-pointer text-sm">Routing and configuration</summary>
        <div className="mt-2 grid gap-3 xl:grid-cols-2">
          <div>
            <p className="mb-1 text-xs text-fg-muted">Routing</p>
            <LongText value={o.routing ?? 'Default routing'} mono />
          </div>
          <div>
            <p className="mb-1 text-xs text-fg-muted">Configuration (secrets as references)</p>
            <LongText value={o.config} mono />
          </div>
        </div>
      </details>
    </section>
  );
}

function DeadLetters({ output, onOutput, outputs: outputIds }: { output: string | undefined; onOutput: (v: string | undefined) => void; outputs: string[] }) {
  const access = useAccess();
  const client = useQueryClient();
  const q = useQuery(deliveries({ state: 'dead', ...(output ? { output } : {}) }));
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
      <CardHeader>
        <CardTitle>Dead-letter queue</CardTitle>
        <div className="flex items-center gap-2">
          <Label htmlFor="dl-output">Output</Label>
          <Select id="dl-output" value={output ?? ''} onChange={(e) => onOutput(e.target.value || undefined)}>
            <option value="">All outputs</option>
            {ids.map((id) => (
              <option key={id} value={id}>
                {id}
              </option>
            ))}
          </Select>
        </div>
      </CardHeader>
      <CardContent>
        {!access.can('retry_deliveries') ? <p className="mb-2 text-xs text-fg-muted">You cannot retry deliveries on this server.</p> : null}
        <DataRegion
          query={q}
          label="Dead-lettered deliveries"
          isEmpty={(d) => d.items.length === 0}
          empty={<EmptyState icon={Inbox} title="No dead-lettered deliveries." />}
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
                        <Link to="/findings/$findingId" params={{ findingId: x.finding_id }}>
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
                          <Button size="sm" variant="outline" disabled={retry.isPending} onClick={() => retry.mutate({ id: x.event_id, key: newIdempotencyKey() })} aria-label={`Retry delivery of ${x.finding_id} to ${x.output_id}`}>
                            <RotateCcw aria-hidden="true" /> Retry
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
