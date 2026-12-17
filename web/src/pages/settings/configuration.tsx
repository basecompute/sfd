/** Configuration revisions: history, differences, and rollback with an exact statement of what changes. */
import { humanize } from '@/lib/text';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useNavigate, useSearch } from '@tanstack/react-router';
import { FileClock, FileText, History, Info, Lock, ShieldAlert, TriangleAlert } from 'lucide-react';
import * as React from 'react';
import { api, call, newIdempotencyKey } from '@/api/client';
import { ApiError, describeError } from '@/api/errors';
import { configRevision, configRevisions, currentConfig } from '@/api/queries';
import * as S from '@/api/schemas';
import { useDocumentTitle } from '@/app/title';
import { toast } from '@/app/toast';
import { DataRegion, ErrorPanel, RegionFreshness } from '@/components/data-region';
import { PageHeader, PageStatus, pageHeaderWithStatus, Properties, SectionLabel } from '@/components/page';
import { LongText, SafeText } from '@/components/safe-text';
import { Alert } from '@/components/ui/alert';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { AccordionItem } from '@/components/ui/accordion';
import { Card, CardHead } from '@/components/ui/card';
import { Dialog } from '@/components/ui/dialog';
import { Label, Textarea, Checkbox } from '@/components/ui/input';
import { alertStrong } from '@/components/ui/alert';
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
  const fileOnly = [...new Set([...(current.data?.file_only_sections ?? []), ...(current.data?.file_only_settings ?? [])])];
  return (
    <>
      <PageHeader title="Configuration revisions" className={pageHeaderWithStatus} />
      <PageStatus>
        <RegionFreshness query={list} />
      </PageStatus>
      {fileOnly.length ? (
        <Alert tone="neutral" className="mb-6" data-testid="file-only-sections">
          <Lock aria-hidden="true" />
          <div className="space-y-2">
            <p>
              <span className="font-medium text-fg">Some sections are read-only here.</span> To change {fileOnly.length === 1 ? 'it' : 'them'}, edit the configuration file, then run{' '}
              <code>sfd config adopt-file</code>. A write or rollback through the dashboard that would change {fileOnly.length === 1 ? 'it' : 'one of them'} is refused.
            </p>
            <ul aria-label="Read-only sections" className="flex flex-wrap gap-1.5">
              {fileOnly.map((x) => (
                <li key={x} className="rounded-md border border-border bg-surface px-2 py-0.5 font-mono text-xs text-fg">
                  {x}
                </li>
              ))}
            </ul>
          </div>
        </Alert>
      ) : null}
      {/* One card, history beside the revision it shows (a version history), rather than two boxes side by side. */}
      <Card className="overflow-hidden xl:grid xl:grid-cols-[17rem_1fr]">
        <div className="border-b border-divider xl:border-r xl:border-b-0">
          <CardHead
            as="h2"
            icon={History}
            title="History"
            className="pb-3"
            action={list.data ? <span className="text-xs text-fg-muted">{`${String(list.data.items.length)} revision${list.data.items.length === 1 ? '' : 's'}`}</span> : null}
          />
          <div className="px-3 pb-4">
            <DataRegion query={list} label="Revision history" hideFreshness isEmpty={(d) => d.items.length === 0} empty={<p className="px-2 text-sm text-fg-muted">No configuration revisions yet.</p>}>
              {(d) => (
                <ol aria-label="Revisions, newest first" className="relative">
                  {d.items.map((r, i) => (
                    <li key={r.revision} className="relative pl-6">
                      {/* The timeline: a dot per revision on a thin line. */}
                      {i < d.items.length - 1 ? <span aria-hidden="true" className="absolute top-6 bottom-0 left-[0.6875rem] w-px bg-divider" /> : null}
                      <span
                        aria-hidden="true"
                        className={cn('absolute top-4 left-2 size-2 rounded-full ring-4 ring-surface', r.revision === currentRev ? 'bg-ok-fg' : r.revision === selected ? 'bg-fg' : 'bg-fg-subtle')}
                      />
                      <button
                        type="button"
                        aria-current={r.revision === selected ? 'true' : undefined}
                        onClick={() => void navigate({ search: { revision: r.revision } })}
                        className={cn('w-full rounded-md px-3 py-2.5 text-left text-sm transition-colors hover:bg-surface-2', r.revision === selected && 'bg-surface-2')}
                      >
                        <span className="flex items-center gap-1.5">
                          <span className="font-medium">Revision {r.revision}</span>
                          {r.revision === currentRev ? <CurrentTag /> : null}
                        </span>
                        {r.comment ? (
                          <span className="mt-1 block truncate text-fg-muted">
                            <SafeText value={r.comment} max={100} expandable={false} />
                          </span>
                        ) : null}
                        <span className="mt-1 block text-xs text-fg-subtle">
                          {formatAbsolute(r.created_at)} · <SafeText value={r.author} mono max={40} expandable={false} />
                          {r.restored_from ? ` · restores ${String(r.restored_from)}` : ''}
                        </span>
                      </button>
                    </li>
                  ))}
                </ol>
              )}
            </DataRegion>
          </div>
        </div>
        {selected !== null ? <RevisionDetail revision={selected} currentRev={currentRev} /> : null}
      </Card>
    </>
  );
}

function CurrentTag() {
  return <Badge tone="ok">Current</Badge>;
}

function RevisionDetail({ revision, currentRev }: { revision: number; currentRev: number | null }) {
  const q = useQuery(configRevision(revision));
  const [rollback, setRollback] = React.useState(false);
  return (
    <section aria-labelledby="rev-title" className="min-w-0">
      <CardHead
        as="h2"
        id="rev-title"
        icon={FileClock}
        title={
          <>
            Revision {revision}
            {revision === currentRev ? <CurrentTag /> : null}
          </>
        }
        description={
          q.data ? (
            <>
              By <SafeText value={q.data.summary.author} mono max={60} expandable={false} /> · {formatAbsolute(q.data.summary.created_at)} ·{' '}
              {q.data.summary.based_on != null ? `based on revision ${String(q.data.summary.based_on)}` : 'first revision'}
            </>
          ) : null
        }
        action={
          revision !== currentRev && currentRev !== null ? (
            <Button variant="secondary" icon={History} onClick={() => setRollback(true)} disabled={!q.data}>
              Roll back to revision {revision}
            </Button>
          ) : null
        }
      />
      <DataRegion query={q} label={`Revision ${String(revision)}`} hideFreshness className="px-5 pt-4 pb-5 [&:has(>[data-slot=rev-body])]:p-0">
        {(d) => (
          <div data-slot="rev-body">
            <div className="space-y-6 px-5 pt-4 pb-5">
              <section aria-labelledby="rev-comment">
                <SectionLabel as="h3" id="rev-comment" className="mb-2">
                  Comment
                </SectionLabel>
                {d.summary.comment ? (
                  <blockquote className="border-l-2 border-border-strong pl-3 text-sm">
                    <SafeText value={d.summary.comment} max={500} />
                  </blockquote>
                ) : (
                  <p className="text-sm text-fg-subtle">No comment was recorded.</p>
                )}
              </section>
              <section aria-labelledby="rev-changes">
                <SectionLabel as="h3" id="rev-changes" className="mb-2">
                  {d.diff_base != null ? `Changes from revision ${String(d.diff_base)}` : 'Initial configuration'}
                </SectionLabel>
                <DiffList changes={d.diff} />
              </section>
            </div>
            <div className="divide-y divide-divider border-t border-divider">
              <AccordionItem storageKey="sfd.config.details" title="Details" icon={Info} summary="Author, hash and base">
                <Properties
                  items={[
                    ['Author', <SafeText key="a" value={d.summary.author} mono />],
                    ['Created', formatAbsolute(d.summary.created_at)],
                    ['Comment', d.summary.comment ? <SafeText key="c" value={d.summary.comment} max={500} /> : '—'],
                    ['Content hash', <SafeText key="h" value={d.summary.content_hash} mono max={80} />],
                    ['Based on', d.summary.based_on != null ? `Revision ${String(d.summary.based_on)}` : 'None (first revision)'],
                  ]}
                />
              </AccordionItem>
              <AccordionItem storageKey="sfd.config.document" title="Full document" icon={FileText} summary="Secret-like values redacted">
                <LongText value={d.document} mono label={`Configuration document of revision ${String(revision)}`} max={20000} />
              </AccordionItem>
            </div>
            {currentRev !== null ? <RollbackDialog open={rollback} onClose={() => setRollback(false)} target={d} currentRev={currentRev} /> : null}
          </div>
        )}
      </DataRegion>
    </section>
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
      size="lg"
      title={`Roll back to revision ${String(target.summary.revision)}?`}
      description={`This creates a new revision after ${String(currentRev)} whose content equals revision ${String(target.summary.revision)}. Nothing is deleted; you can roll forward the same way.`}
      footer={
        <>
          <Button variant="secondary" onClick={onClose} disabled={mutation.isPending} data-autofocus="">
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
          <div className={alertStrong} data-testid="rollback-widening">
            <p className="flex items-center gap-2 font-semibold">
              <ShieldAlert aria-hidden="true" className="size-5" /> Restoring this revision widens egress
            </p>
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
