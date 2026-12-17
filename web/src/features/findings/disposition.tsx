/** The likely-benign and low-priority dispositions and the priority they set. */
import { useMutation, useQueryClient, type InfiniteData } from '@tanstack/react-query';
import { Link } from '@tanstack/react-router';
import { ArrowDown, Equal, ShieldCheck, ShieldOff, ShieldQuestion, type LucideIcon } from 'lucide-react';
import * as React from 'react';
import { api, call, revisionIfMatch } from '@/api/client';
import { ApiError, describeError } from '@/api/errors';
import { qk } from '@/api/keys';
import * as S from '@/api/schemas';
import { toast } from '@/app/toast';
import { Pill, type Tone } from '@/components/indicators';
import { SafeText } from '@/components/safe-text';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Dialog } from '@/components/ui/dialog';
import { humanize, neutralize } from '@/lib/text';
import { formatAbsolute } from '@/lib/time';

export const DISPOSITION_STATES = ['unconfirmed', 'confirmed', 'cleared'] as const;
export type DispositionState = (typeof DISPOSITION_STATES)[number];
export const DISPOSITION_FILTERS = ['unconfirmed', 'confirmed', 'cleared', 'none'] as const;
export const PRIORITIES = ['low', 'normal'] as const;

/** `active` on the wire is "unconfirmed" in words; an unknown state is treated as unconfirmed. */
export function dispositionState(d: Pick<S.Disposition, 'state'> | null | undefined): DispositionState | null {
  if (!d) return null;
  return d.state === 'confirmed' ? 'confirmed' : d.state === 'cleared' ? 'cleared' : 'unconfirmed';
}

export function priorityOf(f: Pick<S.Finding, 'priority'>): 'low' | 'normal' {
  return f.priority === 'low' ? 'low' : 'normal';
}

/** The list API's `disposition` value for a filter choice (`unconfirmed` is `active` on the wire). */
export function dispositionParam(filter: (typeof DISPOSITION_FILTERS)[number]): 'none' | 'active' | 'confirmed' | 'cleared' {
  return filter === 'unconfirmed' ? 'active' : filter;
}

function clock(minuteOfDay: number): string {
  const h = Math.floor(minuteOfDay / 60) % 24;
  const m = minuteOfDay % 60;
  return `${String(h).padStart(2, '0')}:${String(m).padStart(2, '0')} UTC`;
}

const plural = (n: number, one: string, many = `${one}s`) => `${String(n)} ${n === 1 ? one : many}`;
const clean = (v: string) => neutralize(v.length > 80 ? `${v.slice(0, 80)}…` : v, { singleLine: true });

/** A model stage lowered the priority on its own reading; not a benign mark, and never confirmable. */
export function isLowPriority(d: Pick<S.Disposition, 'kind'> | null | undefined): boolean {
  return d?.kind === 'low_priority';
}

/** The basis in one line, from the host's own numbers and ids. */
export function basisLine(b: S.DispositionBasis): string {
  if (b.kind === 'recurrence') {
    const parts = [`seen ${plural(b.prior_occurrences ?? 0, 'earlier time')} on ${plural(b.distinct_days ?? 0, 'day')}`];
    if (b.days_at_same_time_of_day != null) {
      parts.push(`${plural(b.days_at_same_time_of_day, 'day')} at this time of day${b.minute_of_day != null ? ` (${clock(b.minute_of_day)})` : ''}`);
    }
    if (b.peer) parts.push(`same destination ${clean(b.peer)}`);
    return `Recurrence: ${parts.join(', ')}`;
  }
  if (b.kind === 'change_record') {
    const window = b.starts_at && b.ends_at ? `, ${formatAbsolute(b.starts_at)} to ${formatAbsolute(b.ends_at)}` : '';
    return `Change record ${b.change_id ? clean(b.change_id) : '(no id)'}${b.change_kind ? ` (${clean(b.change_kind)})` : ''}${window}${b.source_id ? `, recorded by source ${clean(b.source_id)}` : ''}`;
  }
  if (b.kind === 'model_assessment') {
    const n = b.evidence_refs?.length ?? 0;
    return `Model assessment: recognised as ${b.activity_class ? humanize(clean(b.activity_class)).toLowerCase() : 'an ordinary class of activity'}, citing ${plural(n, 'evidence item')}`;
  }
  return `Basis: ${humanize(b.kind).toLowerCase()}`;
}

const CLEAR_REASONS: Record<string, string> = {
  operator: 'an operator cleared it',
  mandatory_observation: 'a later observation came from a rule that must always be reported',
  severity_critical: 'the finding became critical',
  ineligible_observation: 'a later observation came from a rule that can never be marked likely benign',
  different_peer: 'a later observation went to a different destination',
  magnitude_out_of_range: 'a later observation was outside the usual magnitude',
  time_of_day_out_of_range: 'a later observation happened at a different time of day',
  outside_change_window: 'activity continued outside the change window',
  reopened: 'the finding was reopened',
  concurrent_finding: 'another finding on the same entity joined its incident',
  severity_raised: 'the severity rose after the priority was lowered',
};

export function clearReasonText(reason: string): string {
  return CLEAR_REASONS[reason] ?? humanize(reason).toLowerCase();
}

function actorText(a: NonNullable<S.Disposition['cleared']>['by']): string {
  if (a.kind === 'operator') return a.id ? `operator ${a.id}` : 'an operator';
  if (a.kind === 'engine') return 'the engine';
  return humanize(a.kind).toLowerCase();
}

const META: Record<DispositionState, { label: string; short: string; icon: LucideIcon; tone: Tone; explain: string }> = {
  unconfirmed: {
    label: 'Likely benign: unconfirmed',
    short: 'Likely benign (unconfirmed)',
    icon: ShieldQuestion,
    tone: 'low',
    explain: 'Recommended by a model stage and accepted by host rules. Not confirmed by an operator: it only lowers priority.',
  },
  confirmed: {
    label: 'Likely benign: confirmed by an operator',
    short: 'Likely benign (confirmed)',
    icon: ShieldCheck,
    tone: 'neutral',
    explain: 'An operator confirmed the mark: outputs no longer receive this finding unless they opt in.',
  },
  cleared: {
    label: 'Likely-benign mark cleared',
    short: 'Likely benign cleared',
    icon: ShieldOff,
    tone: 'warn',
    explain: 'The mark no longer applies; priority is back to normal.',
  },
};

const LOW_META: Record<'unconfirmed' | 'cleared', { label: string; short: string; icon: LucideIcon; tone: Tone; explain: string }> = {
  unconfirmed: {
    label: 'Priority lowered by a model stage',
    short: 'Priority lowered by model',
    icon: ArrowDown,
    tone: 'low',
    explain: "A model stage recognised the activity as ordinary and the host's bounds held. The finding stays open at its severity and is still delivered. Not a benign mark.",
  },
  cleared: { label: 'Lowered priority cleared', short: 'Lowered priority cleared', icon: ShieldOff, tone: 'warn', explain: 'Priority is back to normal.' },
};

export function DispositionBadge({ disposition, compact }: { disposition: S.Disposition | null | undefined; compact?: boolean }) {
  const state = dispositionState(disposition);
  if (!state || !disposition) return null;
  const m = isLowPriority(disposition) ? LOW_META[state === 'cleared' ? 'cleared' : 'unconfirmed'] : META[state];
  const why = state === 'cleared' && disposition.cleared ? `Cleared: ${clearReasonText(disposition.cleared.reason)}` : basisLine(disposition.basis);
  return (
    <span data-testid="disposition-badge" data-state={state} className="inline-flex min-w-0 shrink-[4]">
      <Pill tone={m.tone} icon={m.icon} label={compact ? m.short : m.label} title={`${m.explain} ${why}.`} />
    </span>
  );
}

export function PriorityBadge({ priority, always }: { priority: string | null | undefined; always?: boolean }) {
  if (priority === 'low') {
    return (
      <span data-testid="priority-badge" data-priority="low" className="inline-flex min-w-0 shrink-[4]">
        <Pill tone="neutral" icon={ArrowDown} label="Low priority" title="Priority is separate from severity: low while a likely-benign mark or a model stage's lowered priority is in force" />
      </span>
    );
  }
  if (!always) return null;
  const known = !priority || priority === 'normal';
  return (
    <span data-testid="priority-badge" data-priority={priority ?? 'normal'} className="inline-flex min-w-0 shrink-[4]">
      <Pill tone="neutral" icon={Equal} label={known ? 'Normal priority' : `Priority: ${humanize(priority)}`} title="Priority is separate from severity" />
    </span>
  );
}

/** One line for list rows: state and basis (or why it was cleared). */
export function DispositionLine({ disposition }: { disposition: S.Disposition }) {
  const state = dispositionState(disposition);
  const text = state === 'cleared' && disposition.cleared ? `Cleared: ${clearReasonText(disposition.cleared.reason)}` : basisLine(disposition.basis);
  return <SafeText value={text} max={200} expandable={false} />;
}

type Action = 'confirm_disposition' | 'clear_disposition';
type ListData = InfiniteData<S.FindingPage, string | null>;

const CONSEQUENCE: Record<Action, { title: string; button: string; done: string; body: string }> = {
  confirm_disposition: {
    title: 'Confirm that this finding is likely benign?',
    button: 'Confirm likely benign',
    done: 'Disposition confirmed',
    body: 'Confirming stops delivery of this finding to outputs, except outputs that opt in (deliver_likely_benign). The finding stays open at its severity and stays visible here. The case memory records your confirmation as a benign verdict.',
  },
  clear_disposition: {
    title: 'Clear the likely-benign mark?',
    button: 'Clear the mark',
    done: 'Disposition cleared',
    body: 'Clearing removes the mark: priority returns to normal and the finding is delivered to outputs like any other. The finding and its severity do not change.',
  },
};

export function useDispositionAction(finding: Pick<S.Finding, 'finding_id' | 'revision'>) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: (action: Action) =>
      call(
        api.PATCH('/v1/findings/{id}', {
          params: { path: { id: finding.finding_id }, header: { 'If-Match': revisionIfMatch(finding.revision) } },
          body: { action },
        }),
        S.Finding,
      ),
    onSuccess: (updated, action) => {
      client.setQueryData<S.FindingDetail>(qk.findings.detail(updated.finding_id), (d) => (d ? { ...d, finding: updated } : d));
      client.setQueriesData<ListData>({ queryKey: qk.findings.lists }, (data) =>
        data ? { ...data, pages: data.pages.map((p) => ({ ...p, items: p.items.map((f) => (f.finding_id === updated.finding_id ? { ...updated, incident_id: f.incident_id } : f)) })) } : data,
      );
      toast({ tone: 'ok', title: CONSEQUENCE[action].done, detail: `Now at revision ${String(updated.revision)}.` });
    },
    onError: (err, action) => {
      const e = err instanceof ApiError ? err : null;
      const conflict = e && (e.kind === 'precondition_failed' || e.code === 'revision_conflict');
      const stale = e?.kind === 'conflict';
      toast({
        tone: 'danger',
        title: `${CONSEQUENCE[action].button}: not applied`,
        detail: conflict
          ? 'The finding changed since you opened it. It has been reloaded: review it and try again.'
          : stale
            ? 'The likely-benign mark is no longer in a state that allows this. The finding has been reloaded.'
            : describeError(err).message,
      });
    },
    onSettled: () => {
      void client.invalidateQueries({ queryKey: qk.findings.detail(finding.finding_id) });
      void client.invalidateQueries({ queryKey: qk.findings.lists, refetchType: 'none' });
      void client.invalidateQueries({ queryKey: qk.incidents.all });
      void client.invalidateQueries({ queryKey: qk.cases.all });
    },
  });
}

/** Finding detail: the mark, its basis, who recommended it, and the operator's Confirm and Clear. */
export function DispositionPanel({ finding, canOperate, showInvestigationLink }: { finding: S.Finding; canOperate: boolean; showInvestigationLink: boolean }) {
  const d = finding.disposition;
  const state = dispositionState(d);
  const [ask, setAsk] = React.useState<Action | null>(null);
  const mutation = useDispositionAction(finding);
  if (!d || !state) return null;
  const inv = d.recommended_by.investigation_id;
  const low = isLowPriority(d);
  return (
    <Card data-testid="disposition" data-state={state} aria-labelledby="disposition-h">
      <CardHeader>
        <CardTitle id="disposition-h" className="flex flex-wrap items-center gap-2">
          {low ? 'Lowered priority' : 'Likely-benign disposition'} <DispositionBadge disposition={d} />
        </CardTitle>
        <PriorityBadge priority={finding.priority} always />
      </CardHeader>
      <CardContent className="space-y-2 text-sm">
        <p data-testid="disposition-consequence">
          {low && state !== 'cleared' ? (
            <>
              <strong className="font-semibold">A model stage lowered the priority on its own reading of the evidence.</strong> The finding stays open at its severity and outputs still receive it. This is
              not a benign mark and cannot be confirmed; clear it to return the priority to normal.
            </>
          ) : state === 'unconfirmed' ? (
            <>
              <strong className="font-semibold">Unconfirmed: this mark only lowers priority.</strong> The finding stays open at its severity and outputs still receive it. If an operator confirms the
              mark, outputs stop receiving the finding unless an output opts in (deliver_likely_benign).
            </>
          ) : state === 'confirmed' ? (
            <>
              <strong className="font-semibold">Confirmed{d.confirmed ? <> by <SafeText value={d.confirmed.by} mono max={80} expandable={false} /> on {formatAbsolute(d.confirmed.at)}</> : null}.</strong>{' '}
              Outputs no longer receive this finding unless an output opts in (deliver_likely_benign). The finding stays open at its severity.
            </>
          ) : (
            <>
              <strong className="font-semibold">Cleared: the mark no longer applies.</strong> Priority is back to normal and outputs receive the finding like any other.
            </>
          )}
        </p>
        {state === 'cleared' && d.cleared ? (
          <p data-testid="disposition-cleared">
            Why it was cleared: {clearReasonText(d.cleared.reason)}
            {d.cleared.detail ? (
              <>
                {' '}
                (<SafeText value={d.cleared.detail} max={300} />)
              </>
            ) : null}
            . Cleared by <SafeText value={actorText(d.cleared.by)} max={80} expandable={false} /> on {formatAbsolute(d.cleared.at)}.
          </p>
        ) : null}
        <p data-testid="disposition-basis">
          <span className="text-fg-muted">{low ? `What it rests on (cited ${d.fact_ref}): ` : `Host fact it rests on (${d.fact_ref}): `}</span>
          <SafeText value={basisLine(d.basis)} max={400} />
        </p>
        <p className="text-xs text-fg-muted">
          Recommended by the {humanize(d.recommended_by.stage).toLowerCase()} stage
          {d.recommended_by.model ? (
            <>
              {' '}
              (model <SafeText value={d.recommended_by.model} mono max={80} expandable={false} />)
            </>
          ) : null}{' '}
          on {formatAbsolute(d.set_at)}; {low ? 'the host checked its bounds, not the reading.' : 'the host checked the fact itself before accepting it.'}
          {inv && showInvestigationLink ? (
            <>
              {' '}
              <Link to="/investigations/$investigationId" params={{ investigationId: inv }} className="underline">
                Open the investigation
              </Link>
            </>
          ) : null}
        </p>
        {state === 'cleared' ? null : canOperate ? (
          <div className="flex flex-wrap items-center gap-2 pt-1">
            {state === 'unconfirmed' && !low ? (
              <Button size="sm" onClick={() => setAsk('confirm_disposition')} disabled={mutation.isPending}>
                Confirm likely benign
              </Button>
            ) : null}
            <Button size="sm" variant="outline" onClick={() => setAsk('clear_disposition')} disabled={mutation.isPending}>
              Clear the mark
            </Button>
            {mutation.isPending ? (
              <span className="text-xs text-fg-muted" role="status">
                Saving…
              </span>
            ) : null}
          </div>
        ) : (
          <p className="text-xs text-fg-muted" data-testid="disposition-read-only">
            {low ? 'Operators can clear this; you can view it.' : 'Operators can confirm or clear this mark; you can view it.'}
          </p>
        )}
      </CardContent>
      <Dialog
        open={ask !== null}
        onClose={() => setAsk(null)}
        role="alertdialog"
        title={ask ? CONSEQUENCE[ask].title : ''}
        footer={
          ask ? (
            <>
              <Button variant="outline" onClick={() => setAsk(null)} data-autofocus="">
                Cancel
              </Button>
              <Button
                variant={ask === 'confirm_disposition' ? 'destructive' : 'default'}
                onClick={() => {
                  mutation.mutate(ask);
                  setAsk(null);
                }}
              >
                {CONSEQUENCE[ask].button}
              </Button>
            </>
          ) : null
        }
      >
        {ask ? (
          <div className="space-y-2 text-sm">
            <p>{CONSEQUENCE[ask].body}</p>
            <p className="text-fg-muted">
              <SafeText value={basisLine(d.basis)} max={400} />. Acts on revision {finding.revision}.
            </p>
          </div>
        ) : null}
      </Dialog>
    </Card>
  );
}
