/** Shared presentation for investigations, escalations and inference. */
import { Bot, CircleCheck, CircleDashed, CircleX, Cloud, Hourglass, Lock, Play, Server, ShieldAlert, Timer, Wallet, XCircle, type LucideIcon } from 'lucide-react';
import type * as S from '@/api/schemas';
import { Pill, type Tone } from '@/components/indicators';
import { SafeText } from '@/components/safe-text';
import { humanize } from '@/lib/text';
import { cn } from '@/lib/utils';

/** `external_hosted` (and anything unknown) is shown as the most exposed zone. */
export function TrustZoneBadge({ zone, className }: { zone: string; className?: string }) {
  const z = zone.replace(/-/g, '_');
  if (z === 'local') return <Pill tone="ok" icon={Server} label="Local" title="Runs on this deployment's own hardware" className={className} />;
  if (z === 'private_datacentre') return <Pill tone="low" icon={Server} label="Private datacentre" title="Your organisation's own datacentre" className={className} />;
  return (
    <Pill
      tone="danger"
      icon={Cloud}
      label={z === 'external_hosted' ? 'EXTERNAL HOSTED' : `Unknown zone (${humanize(zone)})`}
      title="Data sent here leaves your trust boundary"
      className={cn('font-bold tracking-wide', className)}
    />
  );
}

export function isExternal(zone: string): boolean {
  const z = zone.replace(/-/g, '_');
  return z !== 'local' && z !== 'private_datacentre';
}

const statusMeta: Record<string, { icon: LucideIcon; tone: Tone; label: string }> = {
  queued: { icon: Hourglass, tone: 'neutral', label: 'Queued' },
  running: { icon: Play, tone: 'low', label: 'Running' },
  waiting: { icon: Timer, tone: 'warn', label: 'Waiting' },
  completed: { icon: CircleCheck, tone: 'neutral', label: 'Completed' },
  failed: { icon: CircleX, tone: 'danger', label: 'Failed' },
  cancelled: { icon: XCircle, tone: 'neutral', label: 'Cancelled' },
  budget_exhausted: { icon: Wallet, tone: 'warn', label: 'Budget exhausted' },
};

export function InvestigationStatusBadge({ value }: { value: string }) {
  const m = statusMeta[value] ?? { icon: CircleDashed, tone: 'neutral' as Tone, label: humanize(value) };
  return <Pill tone={m.tone} icon={m.icon} label={m.label} />;
}

const INCOMPLETE: Record<string, string> = {
  wait_expired: 'it waited longer than allowed (for approval, a route or budget) and stopped',
  route_unavailable: 'no permitted model route was available',
  escalation_denied: 'deeper analysis was denied by policy',
  invalid_model_output: 'the model returned output that failed validation',
  evidence_unavailable: 'the evidence it needed could not be retrieved',
  model_abstained: 'the model abstained: it would not reach a conclusion',
  mandatory_dismissal_ignored: 'the model dismissed a finding that policy says must be reported; the dismissal was ignored',
  max_rounds_reached: 'it reached the maximum number of analysis rounds',
  ambiguous_model_call: 'a model call ended ambiguously (it may or may not have run)',
  route_wait_expired: 'it waited too long for a model route',
  model_call_budget_denied: 'the model call budget did not allow another call',
  model_call_policy_denied: 'policy did not allow the model call',
  operator_cancelled: 'an operator cancelled it',
  swarm_quorum_not_met: 'too few specialists returned a valid report, so no lead decision was made',
  admission_grouped: 'it was grouped with similar findings (storm grouping) and not analysed separately',
  admission_queue_full: 'the investigation queue was full',
  admission_not_eligible: "it was not analysed: its pack's investigator cannot be used because a role or scope it needs is not granted",
};

export function incompleteReasonText(reason: string | null | undefined): string {
  if (!reason) return 'no reason was recorded';
  return INCOMPLETE[reason] ?? humanize(reason).toLowerCase();
}

const WAITING: Record<string, string> = {
  approval_required: 'waiting for an approval',
  route_unavailable: 'waiting for a model route to become available',
  budget_window: 'waiting for budget in the current window',
  rate_limited: 'waiting because of a rate limit',
};
export function waitingReasonText(reason: string | null | undefined): string {
  return reason ? (WAITING[reason] ?? humanize(reason).toLowerCase()) : 'waiting';
}

/** Estimated costs are for control, not billing. */
export function estimate(usdMicros: number | null | undefined): string {
  if (usdMicros === null || usdMicros === undefined || !Number.isFinite(usdMicros)) return '—';
  const usd = usdMicros / 1_000_000;
  return `≈ $${usd < 0.01 && usd > 0 ? usd.toFixed(4) : usd.toFixed(2)} (estimate)`;
}

export function codes(list: string[]): string {
  return list.length ? list.map((c) => humanize(c).toLowerCase()).join(', ') : '—';
}

/** Model-written (or requester-written) text: untrusted plain text, visibly labelled as an unverified assessment and never styled like a fact. */
export function ModelText({
  text,
  withheld,
  classification,
  origin = 'model',
  label = "Model's unverified assessment",
}: {
  text: string | null | undefined;
  withheld: S.Withheld | null | undefined;
  classification: string;
  origin?: string;
  label?: string;
}) {
  const who = origin === 'model' ? label : origin === 'operator' ? 'Operator note' : `Stated by ${humanize(origin).toLowerCase()}`;
  return (
    <figure className="m-0 rounded-md border border-dashed border-border-strong bg-surface-2 px-2.5 py-2" data-model-text="">
      <figcaption className="mb-1 flex flex-wrap items-center gap-1.5 text-xs font-medium text-fg-muted">
        <Bot aria-hidden="true" className="size-3.5" />
        {who}
        <span className="font-normal">· not verified · classified {humanize(classification).toLowerCase()}</span>
      </figcaption>
      {withheld ? (
        <p className="flex items-start gap-1.5 text-sm text-fg-muted" data-withheld="">
          <Lock aria-hidden="true" className="mt-0.5 size-4 shrink-0" />
          <span>
            Withheld: classified {humanize(withheld.classification).toLowerCase()}, above your clearance ({humanize(withheld.clearance).toLowerCase()}).
            {/above your clearance/i.test(withheld.message) ? null : (
              <>
                {' '}
                <SafeText value={withheld.message} max={300} />
              </>
            )}
          </span>
        </p>
      ) : text ? (
        <blockquote className="m-0 text-sm text-fg italic">
          <SafeText value={text} max={2000} />
        </blockquote>
      ) : (
        <p className="text-sm text-fg-muted">No text was recorded.</p>
      )}
    </figure>
  );
}

export function HostedFlag() {
  return <Pill tone="danger" icon={ShieldAlert} label="Hosted route" title="The selected route leaves the trust boundary" />;
}
