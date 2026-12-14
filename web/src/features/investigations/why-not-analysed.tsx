import { useQuery } from '@tanstack/react-query';
import { investigation } from '@/api/queries';
import type * as S from '@/api/schemas';
import { SafeText } from '@/components/safe-text';
import { incompleteReasonText } from './shared';

/** The configuration line a message tells the operator to add (the backquoted text after "add"). */
export function lineToAdd(message: string): string | null {
  const m = /\badd\b[^`]*`([^`]+)`/i.exec(message) ?? /`([^`]+)`(?![\s\S]*`)/.exec(message);
  return m?.[1] ?? null;
}

export function pickInvestigation(detail: S.FindingDetail): string | null {
  const fromExplanation = detail.analysis_explanation?.investigation_id;
  if (fromExplanation) return fromExplanation;
  const ended = detail.investigations.filter((i) => ['cancelled', 'incomplete', 'failed'].includes(i.status));
  return ended.at(-1)?.investigation_id ?? null;
}

export function WhyNotAnalysed({ investigationId }: { investigationId: string }) {
  const q = useQuery(investigation(investigationId));
  const inv = q.data?.investigation;
  if (!inv?.incomplete_reason) return null;
  const step = [...inv.step_records].reverse().find((s) => s.detail);
  const line = step?.detail ? lineToAdd(step.detail) : null;
  return (
    <span className="mt-1 block" data-testid="why-not-analysed" data-reason={inv.incomplete_reason}>
      <strong className="font-semibold">Why:</strong> {incompleteReasonText(inv.incomplete_reason)}.
      {step?.detail ? (
        <span className="mt-0.5 block">
          <SafeText value={step.detail} max={1000} />
        </span>
      ) : null}
      {line && inv.incomplete_reason === 'admission_not_eligible' ? (
        <span className="mt-1 block">
          Add this to the configuration, then re-apply it:
          <code className="mt-0.5 block rounded bg-surface-2 px-2 py-1 font-mono text-xs text-fg" data-testid="line-to-add">
            <SafeText value={line} max={400} expandable={false} />
          </code>
        </span>
      ) : null}
    </span>
  );
}
