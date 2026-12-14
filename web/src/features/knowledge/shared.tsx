/** Knowledge sources, environment facts and case memory: words and small shared pieces. */
import { Link } from '@tanstack/react-router';
import { Bot, UserCheck } from 'lucide-react';
import type * as S from '@/api/schemas';
import { Pill } from '@/components/indicators';
import { SafeText } from '@/components/safe-text';
import { humanize } from '@/lib/text';
import { cn } from '@/lib/utils';

const KINDS: Record<string, string> = {
  mitre_attack: 'MITRE ATT&CK',
  cisa_kev: 'CISA known exploited vulnerabilities',
  cve: 'CVE records',
  indicator_feed: 'Indicator feed',
  http_lookup: 'Lookup API',
  asset_inventory: 'Asset inventory',
  environment_facts: 'Environment facts',
  runbooks: 'Runbooks',
};
export function kindLabel(kind: string): string {
  return KINDS[kind] ?? humanize(kind);
}

export type ModeInfo = { label: string; explain: string; sends: boolean };
/** `local`, `live` or `local_then_live`, with what leaves the machine. */
export function modeInfo(mode: string | null | undefined): ModeInfo {
  switch (mode) {
    case 'local':
      return { label: 'Local', explain: 'Answered from a dataset in this deployment; a lookup sends nothing.', sends: false };
    case 'live':
      return { label: 'Live', explain: 'Each lookup asks the provider: the indicator is sent to it.', sends: true };
    case 'local_then_live':
      return { label: 'Local, then live', explain: 'The local dataset first; the provider is asked only on a local miss.', sends: true };
    default:
      return { label: mode ? humanize(mode) : 'Not configured', explain: mode ? 'Unrecognised mode.' : 'A dataset left in the store by a source that is no longer configured.', sends: false };
  }
}

export type SourceProblem = { kind: 'stale' | 'unreachable' | 'load_failed' | 'disabled' | 'not_configured' | 'never_loaded'; text: string };

const subjectIs = (p: S.HealthProblem, id: string) => p.subject === id || p.subject === `knowledge:${id}` || p.subject === `knowledge/source/${id}`;

/** Everything wrong or notable about a source, from its own fields and the health problems that name it. */
export function sourceProblems(s: S.KnowledgeSource, health: S.HealthProblem[] = []): SourceProblem[] {
  const out: SourceProblem[] = [];
  if (!s.configured) out.push({ kind: 'not_configured', text: 'No longer configured: its dataset is still in the store' });
  if (s.configured && s.enabled === false) out.push({ kind: 'disabled', text: 'Disabled' });
  if (s.reachable === false) {
    const detail = health.find((p) => p.kind === 'knowledge.source_unreachable' && subjectIs(p, s.source_id));
    const breaker = s.breaker === 'open' ? 'its circuit breaker is open' : s.breaker === 'half_open' ? 'its circuit breaker is half open' : 'refused by the egress policy';
    out.push({ kind: 'unreachable', text: `Unreachable: ${detail?.message ?? breaker}` });
  }
  if (s.last_error) out.push({ kind: 'load_failed', text: `Last load failed: ${s.last_error}` });
  if (s.stale) out.push({ kind: 'stale', text: s.loaded_at ? 'Stale: older than three refresh intervals' : 'Stale: the dataset was never loaded' });
  else if (s.configured && !s.loaded_at && modeInfo(s.mode).label !== 'Live' && s.kind !== 'environment_facts') out.push({ kind: 'never_loaded', text: 'Never loaded' });
  return out;
}

export function canRefresh(s: S.KnowledgeSource): boolean {
  return s.refreshable;
}

export function refreshText(r: S.KnowledgeRefresh): string {
  if (!r.refreshed) return 'Nothing to refresh: this source has no file or URL to load from.';
  const n = r.records != null ? `, ${String(r.records)} ${r.records === 1 ? 'record' : 'records'}` : '';
  return `Refreshed${r.outcome ? `: ${humanize(r.outcome).toLowerCase()}` : ''}${n}.`;
}

export function scopeText(scope: S.EnvironmentFact['scope']): string {
  return scope.match_kind === 'prefix' ? `every ${humanize(scope.entity_type).toLowerCase()} whose id starts with` : humanize(scope.entity_type).toLowerCase();
}

export function FactScope({ scope }: { scope: S.EnvironmentFact['scope'] }) {
  return (
    <span data-testid="fact-scope">
      {scopeText(scope)} <SafeText value={scope.value} mono max={120} expandable={false} />
    </span>
  );
}

export const EXPIRY_CHOICES = [
  { value: 'never', label: 'Never expires', days: null },
  { value: '30d', label: 'Expires in 30 days', days: 30 },
  { value: '90d', label: 'Expires in 90 days', days: 90 },
  { value: '365d', label: 'Expires in 1 year', days: 365 },
] as const;
export type ExpiryChoice = (typeof EXPIRY_CHOICES)[number]['value'];

export function expiryFrom(choice: string, now: number = Date.now()): string | null {
  const days = EXPIRY_CHOICES.find((c) => c.value === choice)?.days ?? null;
  return days === null ? null : new Date(now + days * 86_400_000).toISOString();
}

const VERDICTS: Record<string, string> = { true_positive: 'true positive', benign: 'benign', false_positive: 'false positive' };

export type CaseReview = { reviewed: boolean; label: string };
/** A case weighs by the operator's verdict only; a model's conclusion is unreviewed. */
export function caseReview(c: Pick<S.Case, 'verdict' | 'model_conclusion'>): CaseReview {
  if (c.verdict) return { reviewed: true, label: `Operator verdict: ${VERDICTS[c.verdict] ?? humanize(c.verdict).toLowerCase()}` };
  if (c.model_conclusion) return { reviewed: false, label: 'Model conclusion, unreviewed' };
  return { reviewed: false, label: 'No verdict yet' };
}

export function CaseReviewBadge({ c }: { c: Pick<S.Case, 'verdict' | 'model_conclusion'> }) {
  const r = caseReview(c);
  return (
    <span data-testid="case-review" data-reviewed={r.reviewed ? 'true' : 'false'} className="inline-flex">
      <Pill tone={r.reviewed ? 'ok' : 'neutral'} icon={r.reviewed ? UserCheck : Bot} label={r.label} title={r.reviewed ? 'An operator reviewed this case' : 'No operator has reviewed this case: it is not a fact and carries no weight as a verdict'} />
    </span>
  );
}

export function KnowledgeTabs({ current }: { current: 'sources' | 'cases' }) {
  const cls = (on: boolean) => cn('rounded-md px-2.5 py-1 text-sm no-underline', on ? 'bg-surface-3 font-semibold text-fg' : 'text-fg-muted hover:bg-surface-2');
  return (
    <nav aria-label="Knowledge sections" className="mb-3 flex flex-wrap gap-1">
      <Link to="/knowledge" className={cls(current === 'sources')} aria-current={current === 'sources' ? 'page' : undefined}>
        Sources and facts
      </Link>
      <Link to="/knowledge/cases" className={cls(current === 'cases')} aria-current={current === 'cases' ? 'page' : undefined}>
        Case memory
      </Link>
    </nav>
  );
}
