/** External systems' status reports on a finding (e.g. the ticketing tool behind an output reporting "resolved"). */
import { CircleAlert, MessageSquareWarning, ShieldX } from 'lucide-react';
import type * as S from '@/api/schemas';
import { statusLabel } from '@/components/indicators';
import { SafeText } from '@/components/safe-text';
import { Badge } from '@/components/ui/badge';
import { Card, CardContent, CardHead, nestedPanel } from '@/components/ui/card';
import { Alert } from '@/components/ui/alert';
import { humanize } from '@/lib/text';
import { formatAbsolute } from '@/lib/time';

/** Inbox flag: an external system reports a status that awaits confirmation. */
/** compact: a short visible label for a crowded row; the full wording stays for screen readers. */
export function ExternalReportFlag({ count, compact }: { count: number | null | undefined; compact?: boolean }) {
  if (!count) return null;
  const full = `External system reports resolved: confirm${count > 1 ? ` (${String(count)})` : ''}`;
  return (
    <Badge
      tone="warn"
      data-testid="external-assertion-flag"
      title="An external system reported a status for this finding. It was not applied: an operator must confirm it."
    >
      <MessageSquareWarning aria-hidden="true" />
      {compact ? (
        <>
          <span aria-hidden="true">Report to confirm{count > 1 ? ` (${String(count)})` : ''}</span>
          <span className="sr-only">{full}</span>
        </>
      ) : (
        full
      )}
    </Badge>
  );
}

export type AssertionState = 'applied' | 'pending' | 'refused';

const REFUSED = /unsigned|no_status_signature|signature|replay|unauthenticated|source_does_not_accept|no_revision/i;

export function assertionState(a: S.ExternalAssertion): AssertionState {
  if (a.applied) return 'applied';
  return a.reason && REFUSED.test(a.reason) ? 'refused' : 'pending';
}

const REASON_WORDS: Record<string, string> = {
  no_status_signature_from_the_delivering_output: 'it carried no status signature from the output that delivered the finding',
  status_signature_invalid_or_stale: 'its status signature did not verify or was too old',
  status_signature_replayed: 'its status signature had already been used (a replay)',
  source_does_not_accept_external_status: 'this output is not configured to accept external status',
  no_revision_named: 'it did not name a delivered revision of the finding',
  needs_operator_confirmation: 'the finding is protected (high or critical severity, or mandatory): an operator must confirm it',
};

function reasonText(reason: string): string {
  return REASON_WORDS[reason] ?? reason;
}

export function ExternalAssertions({ finding, assertions, actions }: { finding: S.Finding; assertions: S.ExternalAssertion[]; actions: React.ReactNode }) {
  if (assertions.length === 0) return null;
  const settled = (a: S.ExternalAssertion) => finding.status === a.asserted_status;
  const pending = assertions.filter((a) => assertionState(a) === 'pending' && !settled(a));
  return (
    <Card data-testid="external-assertions">
      <CardHead
        as="h2"
        icon={MessageSquareWarning}
        title="Reports from external systems"
        description="Claims made by other tools, not verified facts"
      />
      <CardContent className="space-y-3">
        {pending.length ? (
          <Alert tone="warn" data-testid="external-assertion-pending">
            <CircleAlert aria-hidden="true" />
            <div>
              <p className="font-medium">
                {pending.length === 1 ? 'An external system says' : `${String(pending.length)} external reports say`} this finding is{' '}
                {pending.map((a) => statusLabel(a.asserted_status).toLowerCase()).filter((v, i, xs) => xs.indexOf(v) === i).join(' or ')}. That has not been applied.
              </p>
              <p className="mt-1">
                Check the finding yourself. If the report is right, change the status here; otherwise leave it. The finding is now{' '}
                <strong>{statusLabel(finding.status).toLowerCase()}</strong> at revision {finding.revision}.
              </p>
              {actions ? <div className="mt-2 flex flex-wrap gap-2">{actions}</div> : null}
            </div>
          </Alert>
        ) : null}
        <ol className="space-y-2 text-sm">
          {assertions.map((a, i) => {
            const state = assertionState(a);
            return (
              <li key={i} className={nestedPanel} data-assertion-state={state}>
                <p>
                  <span className="font-medium">
                    {formatAbsolute(a.at)}: <SafeText value={a.output || 'an output'} mono max={80} expandable={false} /> reported “
                    {statusLabel(a.asserted_status)}”
                  </span>{' '}
                  <span className="text-fg-muted">
                    via {humanize(a.channel)}, about revision {a.revision}
                    {a.revision !== finding.revision ? ` (the finding is now at revision ${String(finding.revision)})` : ''}
                  </span>
                </p>
                <p className="mt-0.5 flex items-start gap-1.5 text-xs">
                  {state === 'applied' ? (
                    <span className="text-ok-fg">Applied to the finding.</span>
                  ) : state === 'refused' ? (
                    <span className="flex items-start gap-1 text-danger-fg" data-testid="external-assertion-refused">
                      <ShieldX aria-hidden="true" className="size-3.5 shrink-0" />
                      Refused, not trusted: {reasonText(a.reason ?? '')}. Nothing to confirm.
                    </span>
                  ) : settled(a) ? (
                    <span className="text-fg-muted" data-testid="external-assertion-settled">
                      Not applied; the finding has since been set to {statusLabel(finding.status).toLowerCase()} here, so nothing is left to confirm.
                    </span>
                  ) : (
                    <span className="text-warn-fg">
                      Not applied, awaiting an operator: <SafeText value={a.reason ? reasonText(a.reason) : 'it needs confirmation'} max={300} expandable={false} />.
                    </span>
                  )}
                </p>
              </li>
            );
          })}
        </ol>
      </CardContent>
    </Card>
  );
}
