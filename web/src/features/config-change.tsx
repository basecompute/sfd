/** Configuration writes (spec 15.1: "versioned, validated, auditable and reversible"). */
import { EgressWideningConfirm, wideningFromConflict } from './egress-widening';
import { useQueryClient } from '@tanstack/react-query';
import { CircleAlert, TriangleAlert } from 'lucide-react';
import * as React from 'react';
import { newIdempotencyKey } from '@/api/client';
import { ApiError, describeError } from '@/api/errors';
import type * as S from '@/api/schemas';
import { toast } from '@/app/toast';
import { LongText, SafeText } from '@/components/safe-text';
import { Alert } from '@/components/ui/alert';
import { Button } from '@/components/ui/button';
import { Dialog } from '@/components/ui/dialog';
import { Label, Textarea } from '@/components/ui/input';
import { humanize } from '@/lib/text';

export function DiffList({ changes }: { changes: S.ConfigDiffEntry[] }) {
  if (changes.length === 0) return <p className="text-sm text-fg-muted">No differences.</p>;
  return (
    <ul className="space-y-1.5 text-sm">
      {changes.map((c, i) => (
        <li key={i} className="rounded border border-border px-2 py-1.5">
          <div className="flex flex-wrap items-baseline gap-2">
            <span
              className={
                c.op === 'added' ? 'text-xs font-semibold text-ok-fg' : c.op === 'removed' ? 'text-xs font-semibold text-danger-fg' : 'text-xs font-semibold text-warn-fg'
              }
            >
              {c.op === 'added' ? '+ Added' : c.op === 'removed' ? '− Removed' : '~ Changed'}
            </span>
            <SafeText value={c.path} mono max={200} />
          </div>
          {c.op !== 'added' && c.before !== undefined ? (
            <div className="mt-1">
              <span className="text-xs text-fg-muted">Before</span>
              <LongText value={c.before} mono max={2000} />
            </div>
          ) : null}
          {c.op !== 'removed' && c.after !== undefined ? (
            <div className="mt-1">
              <span className="text-xs text-fg-muted">After</span>
              <LongText value={c.after} mono max={2000} />
            </div>
          ) : null}
        </li>
      ))}
    </ul>
  );
}

export function ValidationSummary({ report, showChanges = true }: { report: S.ValidationReport; showChanges?: boolean }) {
  const impact = report.coverage_impact;
  const errors = report.issues.filter((i) => i.level === 'error');
  const warnings = report.issues.filter((i) => i.level !== 'error');
  return (
    <div className="space-y-3">
      {errors.length ? (
        <Alert tone="danger" role="alert">
          <CircleAlert aria-hidden="true" />
          <div>
            <p className="font-semibold">This change is not valid and cannot be applied.</p>
            <ul className="mt-1 list-disc pl-4">
              {errors.map((e, i) => (
                <li key={i}>
                  <SafeText value={e.path} mono />: <SafeText value={e.message} />
                </li>
              ))}
            </ul>
          </div>
        </Alert>
      ) : null}
      {warnings.length ? (
        <Alert tone="warn">
          <TriangleAlert aria-hidden="true" />
          <ul className="list-disc pl-4">
            {warnings.map((e, i) => (
              <li key={i}>
                <SafeText value={e.path} mono />: <SafeText value={e.message} />
              </li>
            ))}
          </ul>
        </Alert>
      ) : null}
      {impact && (impact.newly_blind.length || impact.kinds_lost.length || impact.kinds_gained.length || impact.newly_covered.length) ? (
        <div className="text-sm">
          <p className="mb-1 font-medium">Coverage impact</p>
          <ul className="space-y-0.5">
            {impact.newly_blind.length ? <li className="text-danger-fg">Will stop being able to run: {impact.newly_blind.join(', ')}</li> : null}
            {impact.kinds_lost.length ? <li className="text-danger-fg">Event kinds no longer provided: {impact.kinds_lost.join(', ')}</li> : null}
            {impact.newly_covered.length ? <li className="text-ok-fg">Will be able to run: {impact.newly_covered.join(', ')}</li> : null}
            {impact.kinds_gained.length ? <li className="text-ok-fg">New event kinds: {impact.kinds_gained.join(', ')}</li> : null}
          </ul>
        </div>
      ) : (
        <p className="text-sm text-fg-muted">No change in detection coverage.</p>
      )}
      {report.restart_required ? (
        <Alert tone="warn">
          <TriangleAlert aria-hidden="true" />
          <span>The runtime must be restarted for this change to take effect.</span>
        </Alert>
      ) : null}
      {showChanges ? (
        <div>
          <p className="mb-1 text-sm font-medium">Changes to the configuration document</p>
          <DiffList changes={report.changes} />
        </div>
      ) : null}
    </div>
  );
}

/** Runs `submit(dryRun, comment)` as a dry run when opened, shows the report, then applies it on confirmation. */
export function ConfigChangeDialog({
  open,
  title,
  summary,
  submit,
  onClose,
  invalidate,
  confirmLabel = 'Apply change',
}: {
  open: boolean;
  title: string;
  summary: React.ReactNode;
  /** `confirmWidening` is true only after the operator confirmed the dry run's egress widening. */
  submit: (dryRun: boolean, comment: string, idempotencyKey: string, confirmWidening: boolean) => Promise<S.ConfigWriteResult>;
  onClose: () => void;
  invalidate: readonly (readonly unknown[])[];
  confirmLabel?: string;
}) {
  const client = useQueryClient();
  const [report, setReport] = React.useState<S.ValidationReport | null>(null);
  const [error, setError] = React.useState<unknown>(null);
  const [busy, setBusy] = React.useState(false);
  const [comment, setComment] = React.useState('');
  const [widening, setWidening] = React.useState<S.ConfigWriteResult['egress_widening']>([]);
  const [confirmWiden, setConfirmWiden] = React.useState(false);
  const submitRef = React.useRef(submit);
  const applyKey = React.useRef(newIdempotencyKey());
  submitRef.current = submit;

  React.useEffect(() => {
    if (!open) return;
    setReport(null);
    setError(null);
    setComment('');
    setWidening([]);
    setConfirmWiden(false);
    applyKey.current = newIdempotencyKey();
    let cancelled = false;
    setBusy(true);
    submitRef
      .current(true, '', newIdempotencyKey(), false)
      .then((r) => {
        if (cancelled) return;
        setReport(r.report);
        setWidening(r.egress_widening);
      })
      .catch((e: unknown) => {
        if (cancelled) return;
        if (e instanceof ApiError && e.body && typeof e.body === 'object' && 'validation' in e.body) {
          const v = (e.body as { validation?: S.ValidationReport }).validation;
          if (v) setReport(v);
        }
        setError(e);
      })
      .finally(() => !cancelled && setBusy(false));
    return () => {
      cancelled = true;
    };
  }, [open]);

  const apply = async () => {
    setBusy(true);
    setError(null);
    try {
      const r = await submit(false, comment.trim(), applyKey.current, widening.length > 0 && confirmWiden);
      toast(
        r.recovered
          ? { tone: 'info', title: 'Already applied', detail: `An earlier attempt of this change was already committed${r.applied ? ` as revision ${String(r.applied.revision)}` : ''}; nothing was applied again.` }
          : { tone: 'ok', title: 'Configuration changed', detail: r.applied ? `Revision ${String(r.applied.revision)} (${humanize(r.applied.activation).toLowerCase()}).` : undefined },
      );
      for (const key of invalidate) void client.invalidateQueries({ queryKey: key });
      void client.invalidateQueries({ queryKey: ['config'] });
      void client.invalidateQueries({ queryKey: ['overview'] });
      onClose();
    } catch (e) {
      const w = wideningFromConflict(e);
      if (w?.length) {
        setWidening(w);
        setConfirmWiden(false);
      }
      setError(e);
    } finally {
      setBusy(false);
    }
  };

  const conflict = error instanceof ApiError && error.code === 'config_conflict';
  const valid = report?.valid ?? false;
  return (
    <Dialog
      open={open}
      onClose={onClose}
      dismissible={!busy}
      title={title}
      description={summary}
      className="w-[min(44rem,calc(100vw-2rem))]"
      footer={
        <>
          <Button variant="outline" onClick={onClose} disabled={busy}>
            Cancel
          </Button>
          <Button onClick={() => void apply()} disabled={busy || !valid || conflict || (widening.length > 0 && !confirmWiden)}>
            {busy ? 'Working…' : confirmLabel}
          </Button>
        </>
      }
    >
      <div className="space-y-3">
        {busy && !report ? <p role="status" className="text-sm text-fg-muted">Validating the change…</p> : null}
        {conflict ? (
          <Alert tone="warn" role="alert">
            <TriangleAlert aria-hidden="true" />
            <span>The configuration changed since this page loaded (now revision {String(error.currentRevision ?? '?')}). Close this dialog; the page will refresh, then try again.</span>
          </Alert>
        ) : error ? (
          <Alert tone="danger" role="alert">
            <CircleAlert aria-hidden="true" />
            <span>
              {describeError(error).message} {describeError(error).detail}
            </span>
          </Alert>
        ) : null}
        {report ? <ValidationSummary report={report} /> : null}
        <EgressWideningConfirm items={widening} checked={confirmWiden} onChange={setConfirmWiden} />
        {report?.valid ? (
          <div className="flex flex-col gap-1">
            <Label htmlFor="cfg-comment">Change comment (recorded on the revision)</Label>
            <Textarea id="cfg-comment" value={comment} maxLength={500} onChange={(e) => setComment(e.target.value)} className="min-h-14" />
          </div>
        ) : null}
      </div>
    </Dialog>
  );
}
