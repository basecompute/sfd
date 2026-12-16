/** Finding lifecycle actions with optimistic UI and revision-checked writes. */
import { useMutation, useQueryClient, type InfiniteData, type QueryClient } from '@tanstack/react-query';
import { GitCompareArrows } from 'lucide-react';
import * as React from 'react';
import { api, call, revisionIfMatch } from '@/api/client';
import { ApiError, describeError } from '@/api/errors';
import { qk } from '@/api/keys';
import { findingDetail } from '@/api/queries';
import * as S from '@/api/schemas';
import { toast } from '@/app/toast';
import { Button } from '@/components/ui/button';
import { Dialog } from '@/components/ui/dialog';
import { statusLabel } from '@/components/indicators';
import { formatAbsolute } from '@/lib/time';
import { humanize } from '@/lib/text';

export type FindingAction = 'acknowledge' | 'investigate' | 'resolve' | 'suppress' | 'mark_false_positive' | 'reopen';

export const ACTIONS: Record<
  FindingAction,
  { label: string; to: string; from: readonly string[]; confirm?: string; key?: string; done: string }
> = {
  acknowledge: { label: 'Acknowledge', to: 'acknowledged', from: ['open', 'investigating'], key: 'a', done: 'Acknowledged' },
  investigate: { label: 'Mark investigating', to: 'investigating', from: ['open', 'acknowledged'], done: 'Marked investigating' },
  resolve: { label: 'Resolve', to: 'resolved', from: ['open', 'acknowledged', 'investigating'], key: 'r', done: 'Resolved' },
  suppress: {
    label: 'Suppress',
    to: 'suppressed',
    from: ['open', 'acknowledged', 'investigating'],
    key: 's',
    done: 'Suppressed',
    confirm:
      'Suppressing hides this finding from the active inbox. Recurrences are recorded but do not reopen it until someone reopens it.',
  },
  mark_false_positive: {
    label: 'Mark false positive',
    to: 'false_positive',
    from: ['open', 'acknowledged', 'investigating'],
    key: 'f',
    done: 'Marked false positive',
    confirm:
      'Marking this finding as a false positive closes it and records the verdict. Depending on policy, a recurrence may not reopen it.',
  },
  reopen: { label: 'Reopen', to: 'open', from: ['resolved', 'suppressed', 'false_positive'], key: 'u', done: 'Reopened' },
};

export function availableActions(status: string): FindingAction[] {
  return (Object.keys(ACTIONS) as FindingAction[]).filter((a) => ACTIONS[a].from.includes(status));
}

type FindingLike = Pick<S.Finding, 'finding_id' | 'revision' | 'status' | 'title'>;
type ListData = InfiniteData<S.FindingPage, string | null>;

function patchCaches(client: QueryClient, id: string, update: (f: S.Finding) => S.Finding): void {
  client.setQueriesData<ListData>({ queryKey: qk.findings.lists }, (data) => {
    if (!data) return data;
    return {
      ...data,
      pages: data.pages.map((p) => ({ ...p, items: p.items.map((f) => (f.finding_id === id ? update(f) : f)) })),
    };
  });
  client.setQueryData<S.FindingDetail>(qk.findings.detail(id), (d) => (d ? { ...d, finding: update(d.finding) } : d));
}

export type Conflict = {
  finding: FindingLike;
  action: FindingAction;
  error: ApiError;
  current: S.Finding | null;
};

/** Runs lifecycle actions for one or many findings. */
export function useFindingActions() {
  const client = useQueryClient();
  const [conflict, setConflict] = React.useState<Conflict | null>(null);
  const [pending, setPending] = React.useState<Set<string>>(() => new Set());

  const mutation = useMutation({
    mutationFn: async (v: { finding: FindingLike; action: FindingAction }) =>
      call(
        api.PATCH('/v1/findings/{id}', {
          params: { path: { id: v.finding.finding_id }, header: { 'If-Match': revisionIfMatch(v.finding.revision) } },
          body: { action: v.action },
        }),
        S.Finding,
      ),
    onMutate: async (v) => {
      setPending((s) => new Set(s).add(v.finding.finding_id));
      await client.cancelQueries({ queryKey: qk.findings.detail(v.finding.finding_id) });
      const lists = client.getQueriesData<ListData>({ queryKey: qk.findings.lists });
      const detail = client.getQueryData<S.FindingDetail>(qk.findings.detail(v.finding.finding_id));
      patchCaches(client, v.finding.finding_id, (f) => ({ ...f, status: ACTIONS[v.action].to }));
      return { lists, detail };
    },
    onError: (err, v, ctx) => {
      if (ctx) {
        for (const [key, data] of ctx.lists) client.setQueryData(key, data);
        client.setQueryData(qk.findings.detail(v.finding.finding_id), ctx.detail);
      }
      const e = err instanceof ApiError ? err : null;
      if (e && (e.kind === 'precondition_failed' || e.code === 'revision_conflict')) {
        setConflict({ finding: v.finding, action: v.action, error: e, current: null });
        void client
          .query({ ...findingDetail(v.finding.finding_id), staleTime: 0 })
          .then((d) => setConflict((c) => (c && c.finding.finding_id === v.finding.finding_id ? { ...c, current: d.finding } : c)))
          .catch(() => undefined);
        return;
      }
      const d = describeError(err);
      const what = e?.code === 'invalid_transition' ? 'The finding is no longer in a state that allows this.' : d.message;
      toast({ tone: 'danger', title: `${ACTIONS[v.action].label} failed`, detail: [what, d.detail].filter(Boolean).join(' ') });
      if (e?.code === 'invalid_transition') void client.invalidateQueries({ queryKey: qk.findings.detail(v.finding.finding_id) });
    },
    onSuccess: (finding, v) => {
      patchCaches(client, finding.finding_id, () => finding);
      toast({ tone: 'ok', title: ACTIONS[v.action].done, detail: `Now at revision ${String(finding.revision)}.` });
    },
    onSettled: (_d, _e, v) => {
      setPending((s) => {
        const n = new Set(s);
        n.delete(v.finding.finding_id);
        return n;
      });
      void client.invalidateQueries({ queryKey: qk.findings.lists, refetchType: 'none' });
      void client.invalidateQueries({ queryKey: [...qk.findings.detail(v.finding.finding_id)] });
      void client.invalidateQueries({ queryKey: ['overview'] });
    },
  });

  const run = React.useCallback(
    (finding: FindingLike, action: FindingAction) => {
      if (!ACTIONS[action].from.includes(finding.status)) {
        toast({ tone: 'info', title: `Cannot ${ACTIONS[action].label.toLowerCase()}`, detail: `The finding is ${statusLabel(finding.status).toLowerCase()}.` });
        return;
      }
      mutation.mutate({ finding, action });
    },
    [mutation],
  );

  const conflictDialog = (
    <ConflictDialog
      conflict={conflict}
      onClose={() => setConflict(null)}
      onRetry={(c) => {
        setConflict(null);
        if (c.current) run(c.current, c.action);
      }}
    />
  );

  return { run, pending, conflictDialog };
}

function actorText(actor: string | null | undefined): string {
  if (!actor) return 'unknown';
  return actor === 'engine' ? 'the engine' : actor === 'operator' ? 'an operator' : actor === 'sink_reconciliation' ? 'an external system' : actor === 'model_stage' ? 'an analysis stage' : humanize(actor);
}

/** "Updated by the engine since you opened it: 3 new evidence items." */
export function conflictSummary(changes: S.RevisionChangeSummary[]): string {
  const actors = Array.from(new Set(changes.map((c) => actorText(c.actor))));
  const evidence = changes.reduce((n, c) => n + (c.evidence_added ?? 0), 0);
  const statuses = changes.filter((c) => c.change === 'status_changed').length;
  const what: string[] = [];
  if (evidence) what.push(`${String(evidence)} new evidence ${evidence === 1 ? 'item' : 'items'}`);
  if (statuses) what.push(`${String(statuses)} status ${statuses === 1 ? 'change' : 'changes'}`);
  const rest = changes.length - (evidence ? changes.filter((c) => c.evidence_added).length : 0) - statuses;
  if (rest > 0 && what.length === 0) what.push(`${String(changes.length)} ${changes.length === 1 ? 'revision' : 'revisions'}`);
  const by = actors.join(' and ');
  const head = changes.some((c) => c.change === 'status_changed') && !changes.some((c) => c.change !== 'status_changed') ? 'Changed' : 'Updated';
  return `${head} by ${by} since you opened it${what.length ? `: ${what.join(', ')}` : ''}.`;
}

export function ConflictDialog({
  conflict,
  onClose,
  onRetry,
}: {
  conflict: Conflict | null;
  onClose: () => void;
  onRetry: (c: Conflict) => void;
}) {
  const changes = React.useMemo(() => {
    if (!conflict) return [];
    return conflict.error.changesSince
      .map((c) => S.RevisionChangeSummary.safeParse(c))
      .filter((r) => r.success)
      .map((r) => r.data);
  }, [conflict]);
  const current = conflict?.current ?? null;
  const stillAllowed = current && conflict ? ACTIONS[conflict.action].from.includes(current.status) : false;
  return (
    <Dialog
      open={conflict !== null}
      onClose={onClose}
      role="alertdialog"
      title={
        <span className="inline-flex items-center gap-2">
          <GitCompareArrows aria-hidden="true" className="size-4" /> This finding changed since you opened it
        </span>
      }
      description={
        conflict
          ? `You were looking at revision ${String(conflict.finding.revision)}; it is now at revision ${String(current?.revision ?? conflict.error.currentRevision ?? '?')}. Your action was not applied.`
          : undefined
      }
      footer={
        conflict ? (
          <>
            <Button variant="secondary" onClick={onClose} data-autofocus="">
              Keep the current state
            </Button>
            <Button onClick={() => onRetry(conflict)} disabled={!stillAllowed}>
              {ACTIONS[conflict.action].label} revision {current?.revision ?? '…'}
            </Button>
          </>
        ) : null
      }
    >
      {conflict ? (
        <div className="space-y-3 text-sm">
          {changes.length > 0 ? (
            <div>
              <p className="mb-1 font-medium" data-testid="conflict-summary">
                {conflictSummary(changes)}
              </p>
              <ul className="space-y-1">
                {changes.map((c) => (
                  <li key={c.revision} className="rounded-md border border-border bg-surface-2 px-2 py-1">
                    Revision {c.revision}: {humanize(c.change).toLowerCase()} by {actorText(c.actor)}
                    {c.fields.length ? ` (${c.fields.map((f) => humanize(f).toLowerCase()).join(', ')})` : ''}
                    {c.evidence_added ? `, ${String(c.evidence_added)} new evidence ${c.evidence_added === 1 ? 'item' : 'items'}` : ''}
                    <span className="block text-xs text-fg-subtle">{formatAbsolute(c.revised_at)}</span>
                  </li>
                ))}
              </ul>
            </div>
          ) : (
            <p>The server did not say what changed. Review the finding before acting again.</p>
          )}
          {current ? (
            <p>
              Current status: <strong>{statusLabel(current.status)}</strong>.{' '}
              {stillAllowed
                ? `You can still ${ACTIONS[conflict.action].label.toLowerCase()} it.`
                : `“${ACTIONS[conflict.action].label}” no longer applies to a finding that is ${statusLabel(current.status).toLowerCase()}.`}
            </p>
          ) : (
            <p className="text-fg-muted">Loading the current revision…</p>
          )}
        </div>
      ) : null}
    </Dialog>
  );
}
