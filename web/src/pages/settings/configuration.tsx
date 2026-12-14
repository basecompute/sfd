/** Configuration revisions: history, differences, and rollback with an exact statement of what changes. */
import { humanize } from '@/lib/text';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useNavigate, useSearch } from '@tanstack/react-router';
import { History, TriangleAlert } from 'lucide-react';
import * as React from 'react';
import { api, call, newIdempotencyKey } from '@/api/client';
import { ApiError, describeError } from '@/api/errors';
import { configRevision, configRevisions, currentConfig } from '@/api/queries';
import * as S from '@/api/schemas';
import { useDocumentTitle } from '@/app/title';
import { toast } from '@/app/toast';
import { DataRegion, ErrorPanel } from '@/components/data-region';
import { PageHeader, Properties } from '@/components/page';
import { LongText, SafeText } from '@/components/safe-text';
import { Alert } from '@/components/ui/alert';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Dialog } from '@/components/ui/dialog';
import { Label, Textarea, Checkbox } from '@/components/ui/input';
import { DiffList, ValidationSummary } from '@/features/config-change';
import { formatAbsolute } from '@/lib/time';
import { cn } from '@/lib/utils';

export function ConfigurationPage() {
  useDocumentTitle('Configuration revisions');
  const search = useSearch({ from: '/app/settings/configuration' });
  const navigate = useNavigate({ from: '/settings/configuration' });
  const list = useQuery(configRevisions());
  const current = useQuery(currentConfig());
  const currentRev = current.data?.revision?.revision ?? null;
  const selected = search.revision ?? currentRev ?? list.data?.items[0]?.revision ?? null;
  return (
    <>
      <PageHeader title="Configuration revisions" description="Every configuration change is a numbered revision with its author and comment. Rolling back creates a new revision." />
      {(() => {
        const fileOnly = [...new Set([...(current.data?.file_only_sections ?? []), ...(current.data?.file_only_settings ?? [])])];
        return fileOnly.length ? (
          <p className="mb-3 text-xs text-fg-muted" data-testid="file-only-sections">
            Read-only here: {fileOnly.join(', ')}. To change {fileOnly.length === 1 ? 'it' : 'them'}, edit the configuration file, then run{' '}
            <code>sfd config adopt-file</code>. A write or rollback through the dashboard that would change {fileOnly.length === 1 ? 'it' : 'one of them'} is
            refused.
          </p>
        ) : null;
      })()}
      <div className="grid gap-4 xl:grid-cols-[22rem_1fr]">
        <Card>
          <CardHeader>
            <CardTitle>History</CardTitle>
          </CardHeader>
          <CardContent className="p-0">
            <DataRegion query={list} label="Revision history" className="px-2 py-2" isEmpty={(d) => d.items.length === 0} empty={<p className="px-2 text-sm text-fg-muted">No configuration revisions yet.</p>}>
              {(d) => (
                <ol aria-label="Revisions, newest first" className="space-y-0.5">
                  {d.items.map((r) => (
                    <li key={r.revision}>
                      <button
                        type="button"
                        aria-current={r.revision === selected ? 'true' : undefined}
                        onClick={() => void navigate({ search: { revision: r.revision } })}
                        className={cn('w-full rounded-md px-2 py-1.5 text-left text-sm hover:bg-surface-2', r.revision === selected && 'bg-surface-3')}
                      >
                        <span className="font-medium">Revision {r.revision}</span>
                        {r.revision === currentRev ? <span className="ml-1.5 rounded bg-ok-bg px-1 text-xs text-ok-fg">current</span> : null}
                        {r.restored_from ? <span className="ml-1.5 text-xs text-fg-muted">restores {r.restored_from}</span> : null}
                        <span className="block text-xs text-fg-muted">
                          {formatAbsolute(r.created_at)} · <SafeText value={r.author} mono max={40} expandable={false} />
                        </span>
                        {r.comment ? (
                          <span className="block truncate text-xs text-fg-subtle">
                            <SafeText value={r.comment} max={100} expandable={false} />
                          </span>
                        ) : null}
                      </button>
                    </li>
                  ))}
                </ol>
              )}
            </DataRegion>
          </CardContent>
        </Card>
        {selected !== null ? <RevisionDetail revision={selected} currentRev={currentRev} /> : null}
      </div>
    </>
  );
}

function RevisionDetail({ revision, currentRev }: { revision: number; currentRev: number | null }) {
  const q = useQuery(configRevision(revision));
  const [rollback, setRollback] = React.useState(false);
  return (
    <Card>
      <CardHeader>
        <CardTitle>Revision {revision}</CardTitle>
        {revision !== currentRev && currentRev !== null ? (
          <Button size="sm" variant="outline" onClick={() => setRollback(true)} disabled={!q.data}>
            <History aria-hidden="true" /> Roll back to revision {revision}
          </Button>
        ) : null}
      </CardHeader>
      <CardContent>
        <DataRegion query={q} label={`Revision ${String(revision)}`}>
          {(d) => (
            <div className="space-y-3">
              <Properties
                items={[
                  ['Author', <SafeText key="a" value={d.summary.author} mono />],
                  ['Created', formatAbsolute(d.summary.created_at)],
                  ['Comment', d.summary.comment ? <SafeText key="c" value={d.summary.comment} max={500} /> : '—'],
                  ['Content hash', <SafeText key="h" value={d.summary.content_hash} mono max={80} />],
                  ['Based on', d.summary.based_on != null ? `Revision ${String(d.summary.based_on)}` : 'None (first revision)'],
                ]}
              />
              <div>
                <h3 className="mb-1 text-sm font-semibold">{d.diff_base != null ? `Changes from revision ${String(d.diff_base)}` : 'Initial configuration'}</h3>
                <DiffList changes={d.diff} />
              </div>
              <details>
                <summary className="cursor-pointer text-sm">Full document (secret-like values redacted)</summary>
                <LongText value={d.document} mono className="mt-2" label={`Configuration document of revision ${String(revision)}`} max={20000} />
              </details>
              {currentRev !== null ? (
                <RollbackDialog open={rollback} onClose={() => setRollback(false)} target={d} currentRev={currentRev} />
              ) : null}
            </div>
          )}
        </DataRegion>
      </CardContent>
    </Card>
  );
}

function RollbackDialog({
  open,
  onClose,
  target,
  currentRev,
}: {
  open: boolean;
  onClose: () => void;
  target: S.ConfigRevisionDetail;
  currentRev: number;
}) {
  const client = useQueryClient();
  const navigate = useNavigate({ from: '/settings/configuration' });
  const [comment, setComment] = React.useState('');
  const [confirmWiden, setConfirmWiden] = React.useState(false);
  const keyRef = React.useRef(newIdempotencyKey());
  const validation = useQuery({
    queryKey: ['config', 'validate-rollback', target.summary.revision, currentRev],
    queryFn: () =>
      call(
        api.POST('/v1/config/revisions/{revision}/validate-rollback', {
          params: { path: { revision: String(target.summary.revision) } },
          body: { base_revision: currentRev },
        }),
        S.RollbackValidation,
      ),
    enabled: open,
    staleTime: 0,
    gcTime: 0,
    retry: false,
  });
  const report = validation.data;
  const changes = report?.changes ?? [];
  const widening = report?.egress_widening ?? [];
  const mutation = useMutation({
    mutationFn: () =>
      call(
        api.POST('/v1/config/revisions/{revision}/rollback', {
          params: { path: { revision: String(target.summary.revision) }, header: { 'Idempotency-Key': keyRef.current } },
          body: { base_revision: currentRev, ...(comment.trim() ? { comment: comment.trim() } : {}), ...(widening.length ? { confirm_egress_widening: true } : {}) },
        }),
        S.ApplyOutcome,
      ),
    onSuccess: (r) => {
      toast({ tone: 'ok', title: `Rolled back: revision ${String(r.revision)} restores revision ${String(target.summary.revision)}`, detail: r.activation === 'restart_required' ? 'A restart is required for it to take effect.' : undefined });
      void client.invalidateQueries({ queryKey: ['config'] });
      void client.invalidateQueries({ queryKey: ['sources'] });
      void client.invalidateQueries({ queryKey: ['packs'] });
      void client.invalidateQueries({ queryKey: ['monitors'] });
      void client.invalidateQueries({ queryKey: ['outputs'] });
      keyRef.current = newIdempotencyKey();
      onClose();
      void navigate({ search: { revision: r.revision } });
    },
  });
  const conflict = mutation.error instanceof ApiError && mutation.error.code === 'config_conflict';
  return (
    <Dialog
      open={open}
      onClose={onClose}
      role="alertdialog"
      dismissible={!mutation.isPending}
      className="w-[min(46rem,calc(100vw-2rem))]"
      title={`Roll back to revision ${String(target.summary.revision)}?`}
      description={`This creates a new revision after ${String(currentRev)} whose content equals revision ${String(target.summary.revision)}. Nothing is deleted; you can roll forward the same way.`}
      footer={
        <>
          <Button variant="outline" onClick={onClose} disabled={mutation.isPending}>
            Cancel
          </Button>
          <Button variant="destructive" onClick={() => mutation.mutate()} disabled={mutation.isPending || !report || !report.valid || changes.length === 0 || (widening.length > 0 && !confirmWiden)}>
            {mutation.isPending ? 'Rolling back…' : `Apply ${String(changes.length)} change${changes.length === 1 ? '' : 's'}`}
          </Button>
        </>
      }
    >
      <div className="space-y-3">
        <p className="text-sm font-medium">Exactly what changes, from the current revision {currentRev} to the content of revision {target.summary.revision} (validated by the server):</p>
        {validation.isPending ? (
          <p role="status" className="text-sm text-fg-muted">
            Validating the rollback…
          </p>
        ) : validation.isError ? (
          <ErrorPanel error={validation.error} what="the rollback validation" onRetry={() => void validation.refetch()} />
        ) : report && report.changes.length === 0 && report.valid ? (
          <p className="text-sm text-fg-muted">The documents are identical; there is nothing to roll back.</p>
        ) : report ? (
          <ValidationSummary report={report} />
        ) : null}
        {widening.length ? (
          <div className="rounded-md border-2 border-danger-border bg-danger-bg p-3 text-danger-fg" data-testid="rollback-widening">
            <p className="font-semibold">Restoring this revision widens egress</p>
            <ul className="mt-1 list-disc pl-5 text-sm">
              {widening.map((w, i) => (
                <li key={i} data-kind={w.kind}>
                  {humanize(w.kind)}: <SafeText value={w.description} max={400} />
                </li>
              ))}
            </ul>
            <label className="mt-2 flex items-start gap-2 text-sm font-semibold">
              <Checkbox checked={confirmWiden} onChange={(e) => setConfirmWiden(e.target.checked)} className="mt-0.5" />I confirm this egress widening.
            </label>
          </div>
        ) : null}
        <div className="flex flex-col gap-1">
          <Label htmlFor="rb-comment">Reason (recorded on the new revision)</Label>
          <Textarea id="rb-comment" value={comment} onChange={(e) => setComment(e.target.value)} maxLength={500} className="min-h-14" />
        </div>
        {mutation.isError ? (
          <Alert tone={conflict ? 'warn' : 'danger'} role="alert">
            <TriangleAlert aria-hidden="true" />
            <span>
              {conflict
                ? `The configuration changed meanwhile (now revision ${String(mutation.error instanceof ApiError ? (mutation.error.currentRevision ?? '?') : '?')}). Close this dialog and review the new state first.`
                : mutation.error instanceof ApiError && mutation.error.status === 422 && /secret/i.test(mutation.error.message)
                  ? `This rollback would change which components may use which secrets. Secret grants live only in the configuration file, so they cannot be rolled back here: edit the file instead. (${mutation.error.message})`
                  : `${describeError(mutation.error).message} ${describeError(mutation.error).detail ?? ''}`}
            </span>
          </Alert>
        ) : null}
      </div>
    </Dialog>
  );
}
