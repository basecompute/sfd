/** Inference configuration changes (administrator only). */
import { useQueryClient } from '@tanstack/react-query';
import { CircleAlert, CloudAlert, TriangleAlert } from 'lucide-react';
import * as React from 'react';
import { DiffList } from './config-change';
import { newIdempotencyKey } from '@/api/client';
import { ApiError, describeError } from '@/api/errors';
import { qk } from '@/api/keys';
import type * as S from '@/api/schemas';
import { toast } from '@/app/toast';
import { LongText, SafeText } from '@/components/safe-text';
import { Alert } from '@/components/ui/alert';
import { Button } from '@/components/ui/button';
import { Checkbox, Label, Textarea } from '@/components/ui/input';
import { Dialog } from '@/components/ui/dialog';
import { humanize } from '@/lib/text';

export type InferenceSubmit = (opts: { dryRun: boolean; confirmEgress: boolean; idempotencyKey: string; comment: string }) => Promise<S.InferenceWriteResult>;

const WIDENING_TITLE: Record<string, string> = {
  hosted_provider_enabled: 'An external hosted provider is enabled',
  policy_allows_external: 'A policy allows external inference',
  policy_allows_hosted_provider: 'A policy allows a hosted provider',
  hosted_auto_escalation_enabled: 'Automatic escalation to hosted models is turned on',
};

export function wideningTitle(kind: string): string {
  return WIDENING_TITLE[kind] ?? humanize(kind);
}

function Report({ r }: { r: S.InferenceWriteResult }) {
  const rep = r.report;
  return (
    <div className="space-y-2 text-sm" data-testid="inference-report">
      {rep.errors.length ? (
        <Alert tone="danger" role="alert">
          <CircleAlert aria-hidden="true" />
          <div>
            <p className="font-semibold">The change is not valid and cannot be applied.</p>
            <ul className="mt-1 list-disc pl-4">
              {rep.errors.map((e, i) => (
                <li key={i}>
                  <code>{e.path}</code>: <SafeText value={e.message} />
                </li>
              ))}
            </ul>
          </div>
        </Alert>
      ) : (
        <p className="text-ok-fg">Valid.</p>
      )}
      {rep.warnings.length ? (
        <Alert tone="warn">
          <TriangleAlert aria-hidden="true" />
          <ul className="list-disc pl-4">
            {rep.warnings.map((e, i) => (
              <li key={i}>
                <code>{e.path}</code>: <SafeText value={e.message} />
              </li>
            ))}
          </ul>
        </Alert>
      ) : null}
      <section aria-label="What changes" data-testid="inference-diff">
        <h3 className="mb-1 text-sm font-semibold">What changes ({r.changes.length} path{r.changes.length === 1 ? '' : 's'} in the inference configuration)</h3>
        <DiffList changes={r.changes} />
      </section>
      {rep.coverage.length ? (
        <details>
          <summary className="cursor-pointer">Which routes could carry each data classification ({rep.coverage.length} roles)</summary>
          <LongText value={rep.coverage} mono max={6000} />
        </details>
      ) : null}
      {r.egress_widening.length ? (
        <p className="font-medium text-danger-fg">This change widens egress ({r.egress_widening.length} item{r.egress_widening.length === 1 ? '' : 's'}); you will be asked to confirm it separately.</p>
      ) : (
        <p className="text-fg-muted">No egress widening.</p>
      )}
    </div>
  );
}

export function InferenceChangeDialog({
  open,
  title,
  summary,
  submit,
  onClose,
  children,
  editToken,
}: {
  open: boolean;
  title: string;
  summary: React.ReactNode;
  submit: InferenceSubmit;
  onClose: () => void;
  children?: React.ReactNode;
  editToken?: string;
}) {
  const client = useQueryClient();
  const [result, setResult] = React.useState<S.InferenceWriteResult | null>(null);
  const [step, setStep] = React.useState<'review' | 'egress'>('review');
  const [confirmed, setConfirmed] = React.useState(false);
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);
  const [comment, setComment] = React.useState('');
  const key = React.useRef(newIdempotencyKey());

  React.useEffect(() => {
    if (!open) return;
    setResult(null);
    setStep('review');
    setConfirmed(false);
    setError(null);
    setComment('');
    key.current = newIdempotencyKey();
  }, [open]);

  const dryRun = async () => {
    setBusy(true);
    setError(null);
    setConfirmed(false);
    setStep('review');
    try {
      setResult(await submit({ dryRun: true, confirmEgress: false, idempotencyKey: newIdempotencyKey(), comment: '' }));
    } catch (e) {
      setError(`${describeError(e).message} ${describeError(e).detail ?? ''}`);
    } finally {
      setBusy(false);
    }
  };

  React.useEffect(() => {
    setResult(null);
    setStep('review');
    setConfirmed(false);
  }, [editToken]);

  React.useEffect(() => {
    if (open) void dryRun();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open]);

  const apply = async (confirmEgress: boolean) => {
    setBusy(true);
    setError(null);
    try {
      const r = await submit({ dryRun: false, confirmEgress, idempotencyKey: key.current, comment: comment.trim() });
      toast({ tone: 'ok', title: 'Inference configuration changed', detail: r.applied ? `Revision ${String(r.applied.revision)} (${humanize(r.applied.activation).toLowerCase()}).` : undefined });
      void client.invalidateQueries({ queryKey: qk.inference.all });
      void client.invalidateQueries({ queryKey: ['config'] });
      onClose();
    } catch (e) {
      if (e instanceof ApiError && e.code === 'egress_confirmation_required') {
        setStep('egress');
        setError('The server requires an explicit egress confirmation for this change.');
      } else {
        setError(`${describeError(e).message} ${describeError(e).detail ?? ''}`);
      }
    } finally {
      setBusy(false);
    }
  };

  const widening = result?.egress_widening ?? [];
  const valid = result?.report.valid ?? false;
  return (
    <Dialog
      open={open}
      onClose={onClose}
      dismissible={!busy}
      role="alertdialog"
      title={step === 'egress' ? 'Confirm egress widening' : title}
      description={step === 'egress' ? 'Read each item. Data may leave your trust boundary once this is applied.' : summary}
      className="w-[min(48rem,calc(100vw-2rem))]"
      footer={
        step === 'egress' ? (
          <>
            <Button variant="outline" onClick={() => setStep('review')} disabled={busy} data-autofocus="">
              Back
            </Button>
            <Button variant="destructive" onClick={() => void apply(true)} disabled={busy || !confirmed}>
              <CloudAlert aria-hidden="true" /> Confirm widening and apply
            </Button>
          </>
        ) : (
          <>
            <Button variant="outline" onClick={onClose} disabled={busy}>
              Cancel
            </Button>
            {children ? (
              <Button variant="outline" onClick={() => void dryRun()} disabled={busy}>
                Validate (dry run)
              </Button>
            ) : null}
            {widening.length ? (
              <Button onClick={() => setStep('egress')} disabled={busy || !valid}>
                Review egress widening
              </Button>
            ) : (
              <Button onClick={() => void apply(false)} disabled={busy || !valid || !result}>
                Apply change
              </Button>
            )}
          </>
        )
      }
    >
      {step === 'egress' ? (
        <div className="space-y-3" data-testid="egress-confirmation">
          <ul className="space-y-2">
            {widening.map((w, i) => (
              <li key={i} className="rounded-md border-2 border-danger-border bg-danger-bg p-2.5 text-danger-fg">
                <p className="font-semibold">
                  {wideningTitle(w.kind)}: <code>{w.id}</code>
                </p>
                <p className="text-sm">
                  <SafeText value={w.description} max={600} />
                </p>
              </li>
            ))}
            {widening.length === 0 ? <li className="text-sm">The server reported egress widening for this change; validate again to see the details.</li> : null}
          </ul>
          <label className="flex items-start gap-2 text-sm font-medium">
            <Checkbox checked={confirmed} onChange={(e) => setConfirmed(e.target.checked)} className="mt-0.5" />I understand that data may be sent outside the trust boundary as listed, and I confirm this change.
          </label>
          {error ? (
            <Alert tone="warn" role="alert">
              <TriangleAlert aria-hidden="true" />
              <span>{error}</span>
            </Alert>
          ) : null}
        </div>
      ) : (
        <div className="space-y-3">
          {children}
          {busy && !result ? (
            <p role="status" className="text-sm text-fg-muted">
              Validating (dry run)…
            </p>
          ) : null}
          {error ? (
            <Alert tone="danger" role="alert">
              <CircleAlert aria-hidden="true" />
              <span className="untrusted">{error}</span>
            </Alert>
          ) : null}
          {result ? <Report r={result} /> : null}
          {result?.report.valid ? (
            <div className="flex flex-col gap-1">
              <Label htmlFor="inf-comment">Change comment (optional)</Label>
              <Textarea id="inf-comment" value={comment} onChange={(e) => setComment(e.target.value)} maxLength={500} className="min-h-12" />
            </div>
          ) : null}
        </div>
      )}
    </Dialog>
  );
}
