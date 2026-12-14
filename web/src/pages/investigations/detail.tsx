import { ApiError } from '@/api/errors';
import { NotFoundOrNoAccess } from '@/app/route-states';
import { costText } from '@/features/investigations/cost';
import { DemoInferenceNote } from '@/features/demo';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Link, useParams } from '@tanstack/react-router';
import { ArrowLeft, CircleAlert, Eye, Layers, ListOrdered, Octagon, Telescope } from 'lucide-react';
import * as React from 'react';
import { api, call, newIdempotencyKey } from '@/api/client';
import { describeError } from '@/api/errors';
import { qk } from '@/api/keys';
import { investigation } from '@/api/queries';
import * as S from '@/api/schemas';
import { useAccess } from '@/app/auth';
import { useDocumentTitle } from '@/app/title';
import { toast } from '@/app/toast';
import { DataRegion } from '@/components/data-region';
import { AnalysisBadge, analysisNeedsWarning, ClassificationBadge, Pill, severityLabel } from '@/components/indicators';
import { PageHeader, Properties } from '@/components/page';
import { SafeText } from '@/components/safe-text';
import { Alert } from '@/components/ui/alert';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Dialog } from '@/components/ui/dialog';
import { Table, TBody, TD, TH, THead, TR } from '@/components/ui/table';
import { EntityLink } from '@/features/findings/components';
import { HostContext } from '@/features/investigations/host-context';
import { SwarmCard } from '@/features/investigations/swarm';
import { codes, estimate, HostedFlag, incompleteReasonText, InvestigationStatusBadge, ModelText, TrustZoneBadge, waitingReasonText } from '@/features/investigations/shared';
import { formatAbsolute, formatDuration } from '@/lib/time';
import { humanize, txt } from '@/lib/text';

const FINISHED = new Set(['completed', 'failed', 'cancelled', 'budget_exhausted']);

export function InvestigationDetailPage() {
  const { investigationId } = useParams({ from: '/app/investigations/$investigationId' });
  useDocumentTitle(`Investigation ${investigationId}`);
  const q = useQuery(investigation(investigationId));
  return (
    <>
      <Link to="/investigations" className="mb-2 inline-flex items-center gap-1 text-sm">
        <ArrowLeft aria-hidden="true" className="size-4" /> Investigations
      </Link>
      {q.error instanceof ApiError && q.error.kind === 'not_found' ? (
        <NotFoundOrNoAccess />
      ) : (
        <DataRegion query={q} label="Investigation">
          {(d) => <InvestigationView d={d} />}
        </DataRegion>
      )}
    </>
  );
}

function OutcomeBanner({ d }: { d: S.InvestigationDetail }) {
  const inv = d.investigation;
  const state = d.outcome?.analysis_state ?? null;
  const reason = d.outcome?.incomplete_reason ?? inv.incomplete_reason ?? null;
  if (inv.status === 'waiting') {
    return (
      <Alert tone="warn" data-testid="investigation-outcome">
        <CircleAlert aria-hidden="true" />
        <span>
          This investigation is {waitingReasonText(inv.waiting_reason)}
          {inv.wait_deadline ? `; it gives up at ${formatAbsolute(inv.wait_deadline)} and the finding is then marked incomplete` : ''}. The finding has not been cleared.
        </span>
      </Alert>
    );
  }
  if (state && analysisNeedsWarning(state)) {
    return (
      <Alert tone={state === 'denied' ? 'danger' : 'warn'} data-testid="investigation-outcome">
        <CircleAlert aria-hidden="true" />
        <span>
          <strong className="font-semibold">Analysis {humanize(state).toLowerCase()}: </strong>
          {incompleteReasonText(reason)}. The finding has not been cleared or confirmed safe.
        </span>
      </Alert>
    );
  }
  if (inv.status === 'budget_exhausted' || inv.status === 'failed' || inv.status === 'cancelled') {
    return (
      <Alert tone="warn" data-testid="investigation-outcome">
        <CircleAlert aria-hidden="true" />
        <span>
          Ended {humanize(inv.status).toLowerCase()}: {incompleteReasonText(reason)}. The finding has not been cleared.
        </span>
      </Alert>
    );
  }
  return null;
}

function BudgetTable({ budget }: { budget: S.InvestigationDetail['investigation']['budget'] }) {
  const limits = budget.limits;
  const used = (budget.used ?? {});
  const rows: [string, string, string][] = [
    ['Wall clock', formatDuration(Number(used.wall_clock_seconds ?? 0)), formatDuration(Number(limits.max_wall_clock_seconds))],
    ['Model tokens', txt(used.model_tokens, '0'), txt(limits.max_model_tokens, '—')],
    ['Tool calls', txt(used.tool_calls, '0'), txt(limits.max_tool_calls, '—')],
    ['Result bytes', txt(used.result_bytes, '0'), txt(limits.max_result_bytes, '—')],
    ['Hosted cost', estimate(Number(used.hosted_cost_spent ?? 0)), limits.max_hosted_cost !== undefined ? estimate(Number(limits.max_hosted_cost)) : '—'],
  ];
  return (
    <Table>
      <caption className="sr-only">Budget: used against limits</caption>
      <THead>
        <TR>
          <TH>Budget</TH>
          <TH className="text-right">Used</TH>
          <TH className="text-right">Limit</TH>
        </TR>
      </THead>
      <TBody>
        {rows.map(([k, u, l]) => (
          <TR key={k}>
            <TD>{k}</TD>
            <TD className="text-right tabular-nums">{u}</TD>
            <TD className="text-right tabular-nums">{l}</TD>
          </TR>
        ))}
      </TBody>
    </Table>
  );
}

function InvestigationView({ d }: { d: S.InvestigationDetail }) {
  const inv = d.investigation;
  const access = useAccess();
  const client = useQueryClient();
  const [confirmCancel, setConfirmCancel] = React.useState(false);
  const [gate, setGate] = React.useState<S.EscalationRequestResult | null>(null);
  const cancel = useMutation({
    mutationFn: () => call(api.POST('/v1/investigations/{id}/cancel', { params: { path: { id: inv.investigation_id }, header: {} } }), S.CancelInvestigationResult),
    onSuccess: (r) => toast({ tone: 'info', title: r.result === 'requested' ? 'Cancellation requested' : r.result === 'already_requested' ? 'Cancellation was already requested' : 'The investigation had already finished' }),
    onError: (e) => toast({ tone: 'danger', title: 'Not cancelled', detail: describeError(e).message }),
    onSettled: () => void client.invalidateQueries({ queryKey: qk.investigations.all }),
  });
  const deeper = useMutation({
    mutationFn: () =>
      call(api.POST('/v1/investigations/{id}/escalations', { params: { path: { id: inv.investigation_id }, header: { 'Idempotency-Key': newIdempotencyKey() } } }), S.EscalationRequestResult),
    onSuccess: (r) => setGate(r),
    onError: (e) => toast({ tone: 'danger', title: 'Request not accepted', detail: describeError(e).message }),
    onSettled: () => void client.invalidateQueries({ queryKey: qk.investigations.all }),
  });
  const finished = FINISHED.has(inv.status);
  return (
    <div className="space-y-4">
      <PageHeader
        title={
          <span className="flex flex-wrap items-baseline gap-2">
            Investigation <SafeText value={inv.investigation_id} mono />
          </span>
        }
        meta={
          <>
            <InvestigationStatusBadge value={inv.status} />
            {d.outcome ? <AnalysisBadge value={d.outcome.analysis_state} /> : null}
            {d.mandatory ? <Pill tone="warn" icon={Octagon} label="Mandatory finding" title="Policy requires this finding to be reported" /> : null}
            {d.sampled_for_review ? <Pill tone="info" icon={Eye} label="Sampled for human review" /> : null}
            {inv.classification ? <ClassificationBadge value={inv.classification} /> : null}
          </>
        }
        actions={
          access.can('request_deeper_analysis') || access.can('start_investigations') ? (
            <>
              {!finished && access.can('request_deeper_analysis') ? (
                <Button variant="outline" onClick={() => deeper.mutate()} disabled={deeper.isPending}>
                  <Telescope aria-hidden="true" /> Request deeper analysis
                </Button>
              ) : null}
              {!finished && access.can('start_investigations') ? (
                <Button variant="destructive" onClick={() => setConfirmCancel(true)} disabled={cancel.isPending}>
                  Cancel investigation
                </Button>
              ) : null}
            </>
          ) : undefined
        }
      />
      <OutcomeBanner d={d} />
      <DemoInferenceNote />
      {gate ? (
        <Alert tone={gate.result === 'denied' || gate.result === 'refused' ? 'danger' : gate.result === 'approval_required' || gate.result === 'queued' ? 'warn' : 'ok'} role="status" data-testid="gate-result">
          <Layers aria-hidden="true" />
          <span>
            <strong className="font-semibold">Deeper analysis: {humanize(gate.result).toLowerCase()}.</strong> <SafeText value={gate.message} max={500} />
            {gate.reason_codes.length ? ` (${codes(gate.reason_codes)})` : ''}
            {gate.result === 'recorded' || gate.result === 'started' ? ' The decision arrives on the live stream.' : ''}
          </span>
        </Alert>
      ) : null}
      <div className="grid gap-4 xl:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle>What it covers</CardTitle>
          </CardHeader>
          <CardContent className="space-y-3">
            <Properties
              items={[
                [
                  'Finding',
                  d.finding_id ? (
                    <Link key="f" to="/findings/$findingId" params={{ findingId: d.finding_id }}>
                      <SafeText value={d.finding_id} mono />
                    </Link>
                  ) : (
                    'None'
                  ),
                ],
                ['Trigger', `${humanize(inv.trigger.kind)}${inv.trigger.requested_by ? ` by ${inv.trigger.requested_by}` : ''}`],
                ['Entities', inv.scope.entities.length ? <span key="e" className="flex flex-col gap-0.5">{inv.scope.entities.map((e) => <EntityLink key={`${e.type}:${e.id}`} entity={e} />)}</span> : 'None'],
                ['Time range', inv.scope.time_range ? `${formatAbsolute(inv.scope.time_range.start)} to ${formatAbsolute(inv.scope.time_range.end)}` : 'Not bounded by a range'],
                ['Stage', `${humanize(d.stage)} (${humanize(d.phase).toLowerCase()})`],
                ['Investigator', d.investigator ?? '—'],
                ['Policy', inv.policy_id],
                ['Configuration revision', inv.config_revision],
                ['Model calls', txt(d.model_calls)],
                ['Created', formatAbsolute(inv.created_at)],
                ['Finished', inv.completed_at ? formatAbsolute(inv.completed_at) : 'Not yet'],
              ]}
            />
          </CardContent>
        </Card>
        <Card>
          <CardHeader>
            <CardTitle>Budget and usage</CardTitle>
            <span className="text-xs text-fg-muted">Costs are estimates for control, not billing</span>
          </CardHeader>
          <CardContent>
            <BudgetTable budget={inv.budget} />
          </CardContent>
        </Card>
      </div>
      {d.assessments.length ? (
        <Card>
          <CardHeader>
            <CardTitle>Model assessments</CardTitle>
            <span className="text-xs text-fg-muted">Recorded, never applied as a resolution: a dismissal does not close or lower the finding</span>
          </CardHeader>
          <CardContent className="space-y-3">
            {d.assessments.map((a, i) => (
              <section key={i} aria-label={`Assessment ${txt(i + 1)}`} className="space-y-1.5" data-testid="assessment">
                <p className="flex flex-wrap items-center gap-2 text-sm">
                  <strong className="font-semibold">{assessmentKind(a.kind)}</strong>
                  <span className="text-xs text-fg-muted">
                    {humanize(a.stage)} stage, {formatAbsolute(a.at)} · {codes(a.reason_codes)}
                  </span>
                </p>
                <ModelText text={a.rationale} withheld={a.rationale_withheld} classification={a.rationale_classification} />
                <p className="text-xs text-fg-muted">What the runtime did with it: <SafeText value={a.applied} max={300} /></p>
              </section>
            ))}
          </CardContent>
        </Card>
      ) : null}
      {d.swarm ? <SwarmCard swarm={d.swarm} outcome={d.outcome} classification={inv.classification ?? 'unknown'} /> : null}
      <HostContext d={d} />
      <Contributions items={d.contributions} findingId={d.finding_id ?? null} />
      <StageHistory stages={d.stages} />
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-1.5">
            <ListOrdered aria-hidden="true" className="size-4" /> Steps
          </CardTitle>
          <span className="text-xs text-fg-muted">Auditable steps: tools, model calls and waits (no prompts or model reasoning are stored)</span>
        </CardHeader>
        <CardContent>
          {inv.step_records.length === 0 ? (
            <p className="text-sm text-fg-muted">No steps recorded yet.</p>
          ) : (
            <Table>
              <caption className="sr-only">Investigation steps in order</caption>
              <THead>
                <TR>
                  <TH className="w-12">#</TH>
                  <TH>Step</TH>
                  <TH>Outcome</TH>
                  <TH>Model or tool</TH>
                  <TH className="text-right">Tokens in/out</TH>
                  <TH>Started</TH>
                </TR>
              </THead>
              <TBody>
                {inv.step_records.map((s) => {
                  const m = s.model;
                  const u = s.usage;
                  return (
                    <TR key={s.seq}>
                      <TD className="tabular-nums">{s.seq}</TD>
                      <TD>
                        {humanize(s.kind)}
                        {s.detail ? (
                          <span className="block text-xs text-fg-muted">
                            <SafeText value={s.detail} max={300} />
                          </span>
                        ) : null}
                      </TD>
                      <TD>{humanize(s.outcome)}</TD>
                      <TD className="text-xs">{m ? `${txt(m.provider_id, '?')}/${txt(m.model, '?')}${m.revision ? ` (${txt(m.revision)})` : ''}` : (s.tool ?? '—')}</TD>
                      <TD className="text-right text-xs tabular-nums">{u ? `${txt(u.input_tokens, '0')} / ${txt(u.output_tokens, '0')}` : '—'}</TD>
                      <TD className="text-xs whitespace-nowrap">{formatAbsolute(s.started_at)}</TD>
                    </TR>
                  );
                })}
              </TBody>
            </Table>
          )}
          {d.notes.length ? (
            <ul className="mt-2 list-disc pl-5 text-xs text-fg-muted">
              {d.notes.map((n, i) => (
                <li key={i}>
                  <SafeText value={n} max={500} />
                </li>
              ))}
            </ul>
          ) : null}
        </CardContent>
      </Card>
      <Dialog
        open={confirmCancel}
        onClose={() => setConfirmCancel(false)}
        role="alertdialog"
        title="Cancel this investigation?"
        footer={
          <>
            <Button variant="outline" onClick={() => setConfirmCancel(false)} data-autofocus="">
              Keep it running
            </Button>
            <Button
              variant="destructive"
              onClick={() => {
                setConfirmCancel(false);
                cancel.mutate();
              }}
            >
              Cancel investigation
            </Button>
          </>
        }
      >
        <p className="text-sm">The finding stays as it is, with its analysis marked incomplete (cancelled). Nothing is cleared.</p>
      </Dialog>
    </div>
  );
}

export function assessmentKind(kind: string): string {
  switch (kind) {
    case 'dismissal':
      return 'Model dismissal (unconfirmed; the finding stays open)';
    case 'dismissal_of_mandatory_ignored':
      return 'Model dismissal ignored: this finding must be reported';
    case 'refutation':
      return 'Model refutation of a hypothesis (unconfirmed)';
    case 'abstention':
      return 'Model abstained';
    default:
      return humanize(kind);
  }
}

export function StageHistory({ stages }: { stages: S.StageView[] }) {
  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-1.5">
          <Layers aria-hidden="true" className="size-4" /> Stage history
        </CardTitle>
        <span className="text-xs text-fg-muted">Each request for deeper analysis, the decision and what it used</span>
      </CardHeader>
      <CardContent>
        {stages.length === 0 ? (
          <p className="text-sm text-fg-muted">No escalations: the analysis stayed at its first stage.</p>
        ) : (
          <ol className="space-y-3" data-testid="stage-history">
            {stages.map((s) => (
              <li key={s.escalation_id} className="rounded-md border border-border p-3">
                <div className="flex flex-wrap items-center gap-2 text-sm">
                  <strong className="font-semibold">
                    {humanize(s.from_stage)} → {s.selected_stage ? humanize(s.selected_stage) : 'next stage'}
                  </strong>
                  <span className="text-xs text-fg-muted">
                    requested {formatAbsolute(s.requested_at)} by {humanize(s.origin).toLowerCase()} · {humanize(s.requested_capability).toLowerCase()}
                  </span>
                  {s.decision ? (
                    <Pill tone={s.decision === 'approved' ? 'ok' : s.decision === 'denied' ? 'danger' : 'warn'} icon={Layers} label={`Decision: ${humanize(s.decision).toLowerCase()}`} />
                  ) : null}
                  {s.selected_route ? <TrustZoneBadge zone={s.selected_route.trust_zone} /> : null}
                  {s.selected_route && s.hosted_allowed ? <HostedFlag /> : null}
                </div>
                <p className="mt-1 text-xs">Why requested: {codes(s.request_reason_codes)}</p>
                <div className="mt-1.5">
                  <ModelText text={s.request_summary} withheld={s.request_summary_withheld} classification={s.request_summary_classification} origin={s.origin} label="Requester's rationale (model-written, unverified)" />
                </div>
                <dl className="mt-2 grid grid-cols-2 gap-x-4 gap-y-1 text-xs sm:grid-cols-4">
                  <div>
                    <dt className="text-fg-muted">Decision reasons</dt>
                    <dd>{codes(s.decision_reason_codes)}</dd>
                  </div>
                  <div>
                    <dt className="text-fg-muted">Decided by</dt>
                    <dd>{s.decided_by ? <SafeText value={s.decided_by} mono max={60} /> : 'Policy'}</dd>
                  </div>
                  <div>
                    <dt className="text-fg-muted">Model and provider</dt>
                    <dd>{s.selected_route ? `${s.selected_route.provider_id}/${s.selected_route.model}` : s.provider ? `${s.provider}/${s.model ?? '?'}` : '—'}</dd>
                  </div>
                  <div>
                    <dt className="text-fg-muted">Status</dt>
                    <dd>{s.status ? humanize(s.status) : '—'}</dd>
                  </div>
                  <div>
                    <dt className="text-fg-muted">Latency</dt>
                    <dd className="tabular-nums">{s.latency_ms} ms</dd>
                  </div>
                  <div>
                    <dt className="text-fg-muted">Tokens in / out</dt>
                    <dd className="tabular-nums">
                      {s.input_tokens} / {s.output_tokens}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-fg-muted">Cost</dt>
                    <dd data-testid="stage-cost">{costText({ cost: s.estimated_cost_usd_micros ?? null, priced: 0, unpriced: s.unpriced_calls, unpricedUnknown: false })}</dd>
                  </div>
                  <div>
                    <dt className="text-fg-muted">Data policy</dt>
                    <dd>{s.data_policy ? `${humanize(txt(s.data_policy.outcome, '?'))}, ${txt(s.data_policy.classification, '?')}` : '—'}</dd>
                  </div>
                </dl>
                {s.recheck_denied.length ? <p className="mt-1 text-xs text-danger-fg">Refused at dispatch: {codes(s.recheck_denied)}</p> : null}
              </li>
            ))}
          </ol>
        )}
      </CardContent>
    </Card>
  );
}

function ClaimList({ title, claims, c, kind, findingId }: { title: string; claims: S.ContributedClaim[]; c: S.StageContribution; kind: 'kept' | 'demoted' | 'added'; findingId: string | null }) {
  if (claims.length === 0) return null;
  return (
    <section aria-label={title} data-claims={kind}>
      <h4 className="text-xs font-semibold text-fg-muted">
        {title} ({claims.length})
      </h4>
      <ul className="mt-1 space-y-1.5">
        {claims.map((x, i) => (
          <li key={i} className="space-y-0.5">
            <ModelText text={x.claim} withheld={null} classification={c.classification} label={c.model_written ? 'Model-written, unverified' : 'Stated by the stage'} origin={c.model_written ? 'model' : 'stage'} />
            <p className="flex flex-wrap gap-x-2 text-xs text-fg-muted">
              {x.status ? <span>Status: {humanize(x.status).toLowerCase()}</span> : null}
              {x.reason ? (
                <span>
                  Why: <SafeText value={x.reason} max={300} />
                </span>
              ) : null}
              {x.evidence_refs.length ? (
                <span>
                  Evidence:{' '}
                  {x.evidence_refs.map((e, j) => (
                    <React.Fragment key={e}>
                      {j ? ', ' : ''}
                      <a href={`${findingId ? `/findings/${encodeURIComponent(findingId)}` : ''}#ev-${encodeURIComponent(e)}`} className="font-mono">
                        <SafeText value={e} max={60} expandable={false} />
                      </a>
                    </React.Fragment>
                  ))}
                </span>
              ) : kind === 'kept' ? (
                <span>No evidence reference</span>
              ) : null}
            </p>
          </li>
        ))}
      </ul>
    </section>
  );
}

function Contributions({ items, findingId }: { items: S.StageContribution[]; findingId: string | null }) {
  if (items.length === 0) return null;
  return (
    <Card data-testid="contributions">
      <CardHeader>
        <CardTitle>What each stage contributed</CardTitle>
        <span className="text-xs text-fg-muted">The applied draft of each stage, as the finding records it; model-written text is unverified</span>
      </CardHeader>
      <CardContent className="space-y-4">
        {items.map((c, i) => {
          const sevChanged = c.severity_proposed && c.severity_applied && c.severity_proposed !== c.severity_applied;
          return (
            <section key={i} aria-label={`${humanize(c.stage)} stage contribution`} className="space-y-2 rounded-md border border-border p-3" data-testid="contribution" data-withheld={c.withheld ? '' : undefined}>
              <p className="flex flex-wrap items-center gap-2 text-sm">
                <strong className="font-semibold">{humanize(c.stage)} stage</strong>
                <span className="text-xs text-fg-muted">
                  call {c.call}
                  {c.model ? <> · model <SafeText value={c.model} mono max={80} expandable={false} /></> : null} · {formatAbsolute(c.at)} · classified {humanize(c.classification).toLowerCase()}
                  {c.model_written ? ' · model-written' : ''}
                </span>
              </p>
              <p className="text-sm" data-testid="contribution-counts">
                {c.counts.facts_kept} fact{c.counts.facts_kept === 1 ? '' : 's'} kept · {c.counts.facts_demoted} demoted to hypotheses · {c.counts.hypotheses_added} hypothes
                {c.counts.hypotheses_added === 1 ? 'is' : 'es'} added
              </p>
              {c.severity_proposed || c.severity_applied ? (
                <p className="flex flex-wrap items-center gap-2 text-sm" data-testid="contribution-severity">
                  Severity:{' '}
                  {sevChanged ? (
                    <strong className="font-semibold">
                      proposed {severityLabel(c.severity_proposed!).toLowerCase()}, applied {severityLabel(c.severity_applied!).toLowerCase()}
                    </strong>
                  ) : c.severity_applied ? (
                    `applied ${severityLabel(c.severity_applied).toLowerCase()}${c.severity_proposed ? ' (as proposed)' : ''}`
                  ) : (
                    `proposed ${severityLabel(c.severity_proposed!).toLowerCase()}, not applied`
                  )}
                  {c.confidence_applied ? <span className="text-xs text-fg-muted">· confidence applied: {humanize(c.confidence_applied).toLowerCase()}</span> : null}
                  {c.summary_applied ? <span className="text-xs text-fg-muted">· summary applied</span> : null}
                </p>
              ) : null}
              {c.withheld ? (
                <ModelText text={null} withheld={c.withheld} classification={c.withheld.classification} label="Model-written, unverified" />
              ) : (
                <>
                  {c.uncertainty ? (
                    <div>
                      <h4 className="text-xs font-semibold text-fg-muted">Uncertainty stated</h4>
                      <ModelText text={c.uncertainty} withheld={null} classification={c.classification} label="Model-written, unverified" />
                    </div>
                  ) : null}
                  <ClaimList title="Facts kept" claims={c.facts_kept} c={c} kind="kept" findingId={findingId} />
                  <ClaimList title="Facts demoted to hypotheses" claims={c.facts_demoted} c={c} kind="demoted" findingId={findingId} />
                  <ClaimList title="Hypotheses added" claims={c.hypotheses_added} c={c} kind="added" findingId={findingId} />
                  {c.recommended_actions_kept.length ? (
                    <section aria-label="Recommended actions kept">
                      <h4 className="text-xs font-semibold text-fg-muted">Recommended actions kept ({c.recommended_actions_kept.length})</h4>
                      <ul className="mt-1 space-y-1">
                        {c.recommended_actions_kept.map((a, j) => (
                          <li key={j}>
                            <ModelText text={a} withheld={null} classification={c.classification} label="Model-written, unverified" />
                          </li>
                        ))}
                      </ul>
                    </section>
                  ) : null}
                </>
              )}
              {c.adjustments.length ? (
                <section aria-label="Adjusted by the host" data-testid="contribution-adjustments">
                  <h4 className="text-xs font-semibold text-fg-muted">Adjusted by the host ({c.adjustments.length})</h4>
                  <ul className="mt-1 list-disc pl-4 text-xs">
                    {c.adjustments.map((x, j) => (
                      <li key={j}>
                        <SafeText value={x} max={300} />
                      </li>
                    ))}
                  </ul>
                </section>
              ) : null}
              {c.dropped.length ? (
                <section aria-label="Dropped" data-testid="contribution-dropped">
                  <h4 className="text-xs font-semibold text-fg-muted">Dropped by the runtime ({c.dropped.length})</h4>
                  <ul className="mt-1 list-disc pl-4 text-xs">
                    {c.dropped.map((x, j) => (
                      <li key={j}>
                        <SafeText value={x} max={300} />
                      </li>
                    ))}
                  </ul>
                </section>
              ) : null}
            </section>
          );
        })}
      </CardContent>
    </Card>
  );
}
