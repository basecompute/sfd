/** Reusable finding presentation: compact list rows and entity links. */
import { ExternalReportFlag } from './external-assertions';
import { Link } from '@tanstack/react-router';
import { Box } from 'lucide-react';
import type * as S from '@/api/schemas';
import { AnalysisBadge, analysisNeedsWarning, SeverityBadge, StatusBadge } from '@/components/indicators';
import { SafeText } from '@/components/safe-text';
import { useDisplay } from '@/features/packs/display';
import { DispositionBadge, PriorityBadge } from './disposition';
import { isSynthetic, TestBadge } from './synthetic';
import { formatAbsolute, formatRelative } from '@/lib/time';
import { useNow } from '@/lib/use-now';
import { cn } from '@/lib/utils';

/** A navigable entity reference, labelled with the pack's entity-type name when declared. */
export function EntityLink({ entity, className }: { entity: S.EntityRef; className?: string }) {
  const display = useDisplay();
  return (
    <Link
      to="/entities/$entityType/$entityId"
      params={{ entityType: entity.type, entityId: entity.id }}
      className={cn('inline-flex max-w-full min-w-0 items-baseline gap-1 text-sm', className)}
    >
      <Box aria-hidden="true" className="size-3 shrink-0 self-center text-fg-subtle" />
      <span className="text-fg-muted">{display.entityTypeLabel(entity.type)}</span>
      <SafeText value={entity.id} mono max={80} expandable={false} className="min-w-0 truncate" />
    </Link>
  );
}

/** Compact list of findings (overview "recent findings", entity profile). */
export function FindingList({ findings, emptyText }: { findings: S.Finding[]; emptyText: string }) {
  const now = useNow();
  const display = useDisplay();
  if (findings.length === 0) return <p className="text-sm text-fg-muted">{emptyText}</p>;
  return (
    <ul className="divide-y divide-border">
      {findings.map((f) => (
        <li key={f.finding_id} className="flex flex-col gap-1 py-2 first:pt-0 last:pb-0">
          <div className="flex min-w-0 items-start gap-2">
            {isSynthetic(f) ? <TestBadge /> : null}
            <ExternalReportFlag count={f.external_assertions_pending} />
            <SeverityBadge value={f.severity} />
            <Link to="/findings/$findingId" params={{ findingId: f.finding_id }} className="min-w-0 font-medium">
              <SafeText value={f.title} max={160} expandable={false} />
            </Link>
          </div>
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1 pl-0.5 text-xs text-fg-muted">
            <StatusBadge value={f.status} quiet />
            {analysisNeedsWarning(f.analysis_state) ? <AnalysisBadge value={f.analysis_state} quiet /> : null}
            <DispositionBadge disposition={f.disposition} compact />
            <PriorityBadge priority={f.priority} />
            <span>{display.findingTypeLabel(f.type)}</span>
            <time dateTime={f.created_at} title={formatAbsolute(f.created_at)}>
              {formatRelative(f.updated_at ?? f.created_at, now)}
            </time>
          </div>
        </li>
      ))}
    </ul>
  );
}
