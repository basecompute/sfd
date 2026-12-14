/** Approvals queue: escalations waiting for a human decision. */
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Link } from '@tanstack/react-router';
import { ArrowLeft, Check, Inbox, ShieldQuestion, X } from 'lucide-react';
import * as React from 'react';
import { api, call, newIdempotencyKey } from '@/api/client';
import { ApiError, describeError } from '@/api/errors';
import { qk } from '@/api/keys';
import { approvals } from '@/api/queries';
import * as S from '@/api/schemas';
import { canSeeApprovals, useAccess } from '@/app/auth';
import { useDocumentTitle } from '@/app/title';
import { toast } from '@/app/toast';
import { DataRegion, EmptyState } from '@/components/data-region';
import { ClassificationBadge, SeverityBadge } from '@/components/indicators';
import { NotAvailable, PageHeader } from '@/components/page';
import { SafeText } from '@/components/safe-text';
import { Alert } from '@/components/ui/alert';
import { Button } from '@/components/ui/button';
import { Dialog } from '@/components/ui/dialog';
import { Input, Label, Textarea } from '@/components/ui/input';
import { codes, estimate, HostedFlag, ModelText, TrustZoneBadge } from '@/features/investigations/shared';
import { formatAbsolute } from '@/lib/time';
import { humanize, txt } from '@/lib/text';

export function ApprovalsPage() {
  useDocumentTitle('Approvals');
  const access = useAccess();
  const q = useQuery({ ...approvals(), enabled: canSeeApprovals(access) && access.has('escalations') });
  const [refused, setRefused] = React.useState(false);
  const [deciding, setDeciding] = React.useState<{ item: S.ApprovalItem; approve: boolean } | null>(null);
  const [outcome, setOutcome] = React.useState<{ tone: 'ok' | 'warn' | 'danger'; text: string } | null>(null);
  if (!canSeeApprovals(access)) {
    return (
      <>
        <PageHeader title="Approvals" />
        <NotAvailable what="The approvals queue">You cannot see or decide approvals on this server.</NotAvailable>
      </>
    );
  }
  const canTry = !refused && access.can('approve_escalations');
  return (
    <>
      <Link to="/investigations" className="mb-2 inline-flex items-center gap-1 text-sm">
        <ArrowLeft aria-hidden="true" className="size-4" /> Investigations
      </Link>
      <PageHeader
        title="Approvals"
        description="Requests for deeper analysis that policy says a person must approve. Approving gives permission to try: the runtime re-checks policy, egress, provider status and budget when it dispatches."
      />
      {refused || !access.can('approve_escalations') ? (
        <Alert tone="neutral" className="mb-3" data-testid="cannot-decide">
          <ShieldQuestion aria-hidden="true" />
          <span>You can see the queue but not decide: on this server, deciding escalations needs a permission you do not have.</span>
        </Alert>
      ) : null}
      <div role="status" aria-live="polite">
        {outcome ? (
          <Alert tone={outcome.tone} className="mb-3" data-testid="decision-outcome">
            <ShieldQuestion aria-hidden="true" />
            <span>{outcome.text}</span>
          </Alert>
        ) : null}
      </div>
      <DataRegion query={q} label="Pending approvals" isEmpty={(d) => d.items.length === 0} empty={<EmptyState icon={Inbox} title="Nothing is waiting for approval." />}>
        {(d) => (
          <ul className="space-y-3" data-testid="approvals">
            {d.items.map((a) => (
              <li key={a.escalation_id} className="rounded-lg border border-border bg-surface p-3" aria-label={`Approval ${a.escalation_id}`}>
                <div className="flex flex-wrap items-start justify-between gap-2">
                  <div className="min-w-0 space-y-1">
                    <p className="flex flex-wrap items-center gap-2 text-sm">
                      <strong className="font-semibold">{humanize(a.requested_capability)}</strong>
                      <span className="text-xs text-fg-muted">from the {humanize(a.from_stage).toLowerCase()} stage, requested {formatAbsolute(a.requested_at)}</span>
                    </p>
                    <p className="flex flex-wrap items-center gap-1.5 text-xs">
                      {a.selected_route ? (
                        <>
                          <span>
                            Route <code>{a.selected_route.provider_id}/{a.selected_route.model}</code>
                          </span>
                          <TrustZoneBadge zone={a.selected_route.trust_zone} />
                        </>
                      ) : (
                        <span>No route selected yet</span>
                      )}
                      {a.hosted ? <HostedFlag /> : null}
                      {a.classification ? <ClassificationBadge value={a.classification} /> : null}
                      {a.severity_estimate ? <SeverityBadge value={a.severity_estimate} /> : null}
                    </p>
                    <p className="text-xs">
                      Investigation{' '}
                      <Link to="/investigations/$investigationId" params={{ investigationId: a.investigation_id }}>
                        <SafeText value={a.investigation_id} mono max={40} expandable={false} />
                      </Link>
                      {' · '}why: {codes(a.reason_codes)} · gate: {codes(a.decision_reason_codes)}
                      {a.reserved_budget ? ` · reserved ${estimate(Number(a.reserved_budget.estimated_cost ?? 0))}` : ''}
                    </p>
                  </div>
                  {canTry ? (
                    <div className="flex gap-2">
                      <Button size="sm" onClick={() => setDeciding({ item: a, approve: true })} aria-label={`Approve ${a.escalation_id}`}>
                        <Check aria-hidden="true" /> Approve
                      </Button>
                      <Button size="sm" variant="destructive" onClick={() => setDeciding({ item: a, approve: false })} aria-label={`Reject ${a.escalation_id}`}>
                        <X aria-hidden="true" /> Reject
                      </Button>
                    </div>
                  ) : null}
                </div>
                <div className="mt-2">
                  <ModelText text={a.reason_summary} withheld={a.reason_summary_withheld} classification={a.reason_summary_classification} origin={a.origin} label="Requester's rationale (model-written, unverified)" />
                </div>
              </li>
            ))}
          </ul>
        )}
      </DataRegion>
      <DecisionDialog
        pending={deciding}
        onClose={() => setDeciding(null)}
        onDone={(text, tone) => setOutcome({ text, tone })}
        onRefused={() => setRefused(true)}
      />
    </>
  );
}

function DecisionDialog({
  pending,
  onClose,
  onDone,
  onRefused,
}: {
  pending: { item: S.ApprovalItem; approve: boolean } | null;
  onClose: () => void;
  onDone: (text: string, tone: 'ok' | 'warn' | 'danger') => void;
  onRefused: () => void;
}) {
  const client = useQueryClient();
  const [comment, setComment] = React.useState('');
  const [reasons, setReasons] = React.useState('');
  const keyRef = React.useRef(newIdempotencyKey());
  React.useEffect(() => {
    if (pending) {
      setComment('');
      setReasons('');
      keyRef.current = newIdempotencyKey();
    }
  }, [pending]);
  const decide = useMutation({
    mutationFn: (v: { id: string; approve: boolean }) =>
      call(
        api.POST('/v1/escalations/{id}/decision', {
          params: { path: { id: v.id }, header: { 'Idempotency-Key': keyRef.current } },
          body: {
            approve: v.approve,
            ...(comment.trim() ? { comment: comment.trim() } : {}),
            ...(reasons.trim() ? { reason_codes: reasons.split(/[\s,]+/).filter(Boolean) } : {}),
          },
        }),
        S.DecisionResult,
      ),
    onSuccess: (r) => {
      onDone(
        `${r.decision === 'approved' ? 'Approved' : 'Rejected'}. ${r.message}${r.recheck_at_dispatch ? ' Policy, egress rules, provider status and budget are re-checked when it is dispatched, so an approval may still not run.' : ''}`,
        r.decision === 'approved' ? 'ok' : 'warn',
      );
      onClose();
    },
    onError: (e) => {
      if (e instanceof ApiError && e.status === 409) {
        const current = e.body && typeof e.body === 'object' && 'current_decision' in e.body ? txt((e.body).current_decision) : 'unknown';
        onDone(`This request was already decided (${humanize(current).toLowerCase()}) by someone else or by the runtime. Nothing was changed.`, 'warn');
        onClose();
      } else if (e instanceof ApiError && e.kind === 'forbidden') {
        onRefused();
        toast({ tone: 'danger', title: 'Not allowed', detail: 'The server refused: deciding escalations is not permitted for you (its configuration may have changed).' });
        onClose();
      } else {
        toast({ tone: 'danger', title: 'Decision not recorded', detail: describeError(e).message });
      }
    },
    onSettled: () => {
      void client.invalidateQueries({ queryKey: qk.approvals });
      void client.invalidateQueries({ queryKey: qk.investigations.all });
      void client.invalidateQueries({ queryKey: ['overview'] });
    },
  });
  const a = pending?.item;
  return (
    <Dialog
      open={pending !== null}
      onClose={onClose}
      role="alertdialog"
      title={pending?.approve ? 'Approve deeper analysis?' : 'Reject deeper analysis?'}
      description={a ? `${humanize(a.requested_capability)} for investigation ${a.investigation_id}` : undefined}
      footer={
        <>
          <Button variant="outline" onClick={onClose} data-autofocus="">
            Cancel
          </Button>
          <Button variant={pending?.approve ? 'default' : 'destructive'} disabled={decide.isPending || !a} onClick={() => a && pending && decide.mutate({ id: a.escalation_id, approve: pending.approve })}>
            {pending?.approve ? 'Approve' : 'Reject'}
          </Button>
        </>
      }
    >
      <div className="space-y-3 text-sm">
        {pending?.approve ? (
          <Alert tone={a?.hosted ? 'danger' : 'neutral'}>
            <ShieldQuestion aria-hidden="true" />
            <span>
              {a?.hosted ? 'The selected route is EXTERNAL HOSTED: the investigation packet would leave your trust boundary. ' : ''}
              Approval is permission to try, not a guarantee: the runtime re-checks policy, egress rules, provider status and budget at dispatch.
            </span>
          </Alert>
        ) : null}
        <div className="flex flex-col gap-1">
          <Label htmlFor="dec-reasons">Reason codes (optional)</Label>
          <Input id="dec-reasons" value={reasons} onChange={(e) => setReasons(e.target.value)} placeholder="e.g. not_worth_hosted_cost" />
        </div>
        <div className="flex flex-col gap-1">
          <Label htmlFor="dec-comment">Comment for the audit record (optional)</Label>
          <Textarea id="dec-comment" value={comment} onChange={(e) => setComment(e.target.value)} maxLength={1000} className="min-h-14" />
        </div>
      </div>
    </Dialog>
  );
}
