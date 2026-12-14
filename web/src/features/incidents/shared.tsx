/** Incidents: findings linked by a shared entity or indicator. */
import { Link } from '@tanstack/react-router';
import { Waypoints } from 'lucide-react';
import type * as S from '@/api/schemas';
import { SafeText } from '@/components/safe-text';
import { humanize } from '@/lib/text';
import { cn } from '@/lib/utils';

export function IncidentLink({ incidentId, className, label = 'Incident' }: { incidentId: string; className?: string; label?: string }) {
  return (
    <Link to="/incidents/$incidentId" params={{ incidentId }} className={cn('inline-flex shrink-0 items-center gap-1', className)} data-testid="incident-link" title="Findings linked by a shared entity or indicator">
      <Waypoints aria-hidden="true" className="size-3.5 shrink-0" />
      {label}
    </Link>
  );
}

/** Why a member is in its incident, in words (without the keys and the finding it links through). */
export function linkReasonText(kind: string): string {
  switch (kind) {
    case 'origin':
      return 'Founding member';
    case 'shared_entity':
      return 'Shares an entity';
    case 'shared_indicator':
      return 'Shares an indicator';
    default:
      return humanize(kind);
  }
}

export function LinkReason({ reason }: { reason: S.IncidentMember['reason'] }) {
  return (
    <span data-testid="link-reason" data-kind={reason.kind}>
      {linkReasonText(reason.kind)}
      {reason.keys.length ? (
        <>
          {': '}
          {reason.keys.map((k, i) => (
            <span key={k}>
              {i ? ', ' : ''}
              <SafeText value={k} mono max={80} expandable={false} />
            </span>
          ))}
        </>
      ) : null}
      {reason.with ? (
        <span className="block text-xs text-fg-muted">
          linked through{' '}
          <Link to="/findings/$findingId" params={{ findingId: reason.with }} className="underline">
            <SafeText value={reason.with} mono max={48} expandable={false} />
          </Link>
        </span>
      ) : reason.kind === 'origin' ? (
        <span className="block text-xs text-fg-muted">the incident started with this finding</span>
      ) : null}
    </span>
  );
}

/** "2 Dec 05:30 to 05:45" style span; the two ends are always both shown in full. */
export function spanMinutes(first: string, last: string): number | null {
  const a = Date.parse(first);
  const b = Date.parse(last);
  return Number.isFinite(a) && Number.isFinite(b) && b >= a ? Math.round((b - a) / 60_000) : null;
}
