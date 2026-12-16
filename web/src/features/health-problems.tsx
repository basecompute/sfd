/** Health problems. */
import { SectionLabel } from '@/components/page';
import { cardSurface } from '@/components/ui/card';
import { Link } from '@tanstack/react-router';
import { Activity, Info, OctagonAlert, TriangleAlert, type LucideIcon } from 'lucide-react';
import { useQueryClient } from '@tanstack/react-query';
import * as React from 'react';
import { z } from 'zod';
import { qk } from '@/api/keys';
import * as S from '@/api/schemas';
import { useLive } from '@/live/live-provider';
import { SafeText } from '@/components/safe-text';
import { formatAbsolute, formatRelative } from '@/lib/time';
import { useNow } from '@/lib/use-now';
import { cn } from '@/lib/utils';
import { lineToAdd } from '@/features/investigations/why-not-analysed';

export const KIND_GROUPS: { prefix: string; label: string }[] = [
  { prefix: 'store', label: 'Store' },
  { prefix: 'config', label: 'Configuration' },
  { prefix: 'source', label: 'Sources' },
  { prefix: 'pipeline', label: 'Pipeline' },
  { prefix: 'stream', label: 'Stream' },
  { prefix: 'pack', label: 'Packs and coverage' },
  { prefix: 'output', label: 'Outputs' },
  { prefix: 'delivery', label: 'Delivery' },
  { prefix: 'inference', label: 'Inference' },
  { prefix: 'investigation', label: 'Investigations' },
  { prefix: 'plugin', label: 'Plugins' },
  { prefix: 'rules', label: 'Rules' },
];

/** A readable title for every documented kind; unknown kinds show their message only. */
export const KIND_TITLES: Record<string, string> = {
  'store.writer_held': 'Store writer held too long',
  'store.read_waiters': 'Readers waiting on the store',
  'store.wal_size': 'Store write-ahead log is large',
  'store.stuck_reader': 'A store reader is stuck',
  'store.integrity': 'Store or audit integrity check failed',
  'store.quota': 'Storage quota reached',
  'store.retention': 'Retention is not keeping up',
  'store.backup': 'Backups are failing or overdue',
  'store.disk_space': 'Disk space is low',
  'source.reduced_coverage': 'Source coverage is reduced',
  'source.capture_drops': 'Source is dropping events',
  'source.not_approved': 'Source blocked by the egress policy',
  'source.future_events': 'Source sends events from the future',
  'source.push_refused': 'Pushed events refused',
  'output.not_approved': 'Output blocked by the egress policy',
  'pack.coverage': 'Pack coverage gap',
  'inference.provider': 'Inference provider problem',
  'inference.evaluation_mode': 'Inference in evaluation mode',
  'investigation.backlog': 'Investigation backlog',
  'investigation.unresolved': 'Findings are not being analysed',
  'delivery.dead_letter': 'Deliveries dead-lettered',
  'delivery.breaker_open': 'Delivery circuit breaker open',
  'pipeline.held': 'Pipeline is holding events',
  'pipeline.budget_exceeded': 'Pipeline budget exceeded',
  'pipeline.sink_rejected': 'A sink rejected events',
  'pipeline.dedupe_reset': 'Deduplication state was reset',
  'pipeline.coverage_gap': 'Events skipped: a processor ran over its time budget',
  'pipeline.processor_stuck': 'A processor is stuck',
  'rules.cost_budget': 'Rules over their cost budget',
  'stream.in_order_recovery': 'Stream recovering order',
  'plugin.worker': 'Worker detector problem',
  'config.warning': 'Configuration warning',
  'config.file_differs': 'Configuration file differs from the active revision',
  'config.removed_output': 'An output in use was removed',
  'config.restart_required': 'Restart required to apply a change',
  'config.unbound_ingest_token': 'Ingest token not bound to sources',
};

function UnresolvedNote({ subject, message }: { subject: string | null | undefined; message: string }) {
  const line = lineToAdd(message);
  return (
    <span className="block w-full text-sm" data-testid="investigation-unresolved">
      <strong className="font-semibold">
        {subject ? (
          <>
            Findings of <SafeText value={subject.split('/')[0] ?? subject} mono max={80} expandable={false} /> are not being analysed.
          </>
        ) : (
          'Some findings are not being analysed.'
        )}
      </strong>{' '}
      Their investigations are cancelled before they start, so no model ever looks at them.
      {line ? (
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

function KindAction({ kind }: { kind: string }) {
  switch (kind) {
    case 'config.unbound_ingest_token':
      return (
        <Link to="/settings/tokens" className="text-xs font-medium">
          Bind the token to its sources
        </Link>
      );
    case 'config.restart_required':
      return <span className="text-xs text-fg-muted">Applies after the daemon restarts.</span>;
    case 'store.quota':
    case 'store.retention':
    case 'store.backup':
      return (
        <Link to="/settings/configuration" className="text-xs font-medium">
          Review storage settings
        </Link>
      );
    default:
      return null;
  }
}

export type ProblemGroup<T> = { id: string; label: string; items: T[] };

export function groupDetails(problems: S.HealthProblem[]): ProblemGroup<S.HealthProblem>[] {
  const order = [...KIND_GROUPS.map((g) => g.prefix), 'other'];
  const groups = new Map<string, ProblemGroup<S.HealthProblem>>();
  for (const p of problems) {
    const prefix = p.kind.split('.')[0] ?? '';
    const known = KIND_GROUPS.find((g) => g.prefix === prefix);
    const id = known ? known.prefix : 'other';
    const g = groups.get(id) ?? { id, label: known?.label ?? 'Other', items: [] };
    g.items.push(p);
    groups.set(id, g);
  }
  const rank = (s: string) => (s === 'critical' ? 0 : s === 'warning' ? 1 : s === 'info' ? 3 : 2);
  for (const g of groups.values()) g.items.sort((a, b) => rank(a.severity) - rank(b.severity));
  return [...groups.values()].sort((a, b) => order.indexOf(a.id) - order.indexOf(b.id));
}

const WORD_GROUPS: { id: string; label: string; test: RegExp }[] = [
  { id: 'store', label: 'Store', test: /\b(store|writer|reader|read[- ]pool|wal|checkpoint|database)\b/i },
  { id: 'pack', label: 'Packs and coverage', test: /\b(pack|coverage|required event kind|monitor|detector)\b/i },
  { id: 'source', label: 'Sources', test: /\b(source|capture|data gap|idle|dropped|stream(ing)?)\b/i },
  { id: 'inference', label: 'Analysis and inference', test: /\b(investigat\w*|inference|model|provider|escalation)\b/i },
  { id: 'delivery', label: 'Delivery', test: /\b(output|deliver\w*|sink|webhook)\b/i },
];

export function groupProblems(problems: string[]): ProblemGroup<string>[] {
  const groups = new Map<string, ProblemGroup<string>>();
  for (const p of problems) {
    const g = WORD_GROUPS.find((x) => x.test.test(p)) ?? { id: 'other', label: 'Other' };
    const entry = groups.get(g.id) ?? { id: g.id, label: g.label, items: [] };
    entry.items.push(p);
    groups.set(g.id, entry);
  }
  const order = [...WORD_GROUPS.map((x) => x.id), 'other'];
  return [...groups.values()].sort((a, b) => order.indexOf(a.id) - order.indexOf(b.id));
}

const severityMeta: Record<string, { icon: LucideIcon; className: string; label: string }> = {
  critical: { icon: OctagonAlert, className: 'text-danger-fg', label: 'Critical' },
  warning: { icon: TriangleAlert, className: 'text-warn-fg', label: 'Warning' },
  info: { icon: Info, className: 'text-fg-subtle', label: 'Info' },
};

function SubjectLink({ kind, subject }: { kind: string; subject: string }) {
  const prefix = kind.split('.')[0];
  const label = <SafeText value={subject} mono max={80} expandable={false} />;
  if (prefix === 'source') return <Link to="/sources/$sourceId" params={{ sourceId: subject }}>{label}</Link>;
  if (prefix === 'output' || prefix === 'delivery') return <Link to="/integrations" search={{ output: subject }}>{label}</Link>;
  if (prefix === 'pack') return <Link to="/packs/$packId" params={{ packId: subject }}>{label}</Link>;
  if (prefix === 'inference') return <Link to="/inference">{label}</Link>;
  if (prefix === 'investigation' && subject.startsWith('inv_')) return <Link to="/investigations/$investigationId" params={{ investigationId: subject }}>{label}</Link>;
  return label;
}

function countBySeverity(details: S.HealthProblem[]): string {
  const n = (s: string) => details.filter((d) => d.severity === s).length;
  const parts = [
    n('critical') ? `${String(n('critical'))} critical` : '',
    n('warning') ? `${String(n('warning'))} ${n('warning') === 1 ? 'warning' : 'warnings'}` : '',
    n('info') ? `${String(n('info'))} info` : '',
  ].filter(Boolean);
  const other = details.length - n('critical') - n('warning') - n('info');
  if (other) parts.push(`${String(other)} other`);
  return parts.join(' · ');
}

/**
 * Runtime problems as a quiet, grouped list: a header
 * with the count and a per-severity tally, then one row per problem with a severity icon, its
 * title, the message in muted text and its subject and age on the right. Long messages fold
 * behind "Show more"; the problem's kind code stays at the end of the row.
 */
export function HealthProblems({ problems, details, status, compact }: { problems: string[]; details: S.HealthProblem[]; status: string; compact?: boolean }) {
  const now = useNow();
  if (problems.length === 0 && details.length === 0) return null;
  const typed = details.length > 0;
  const count = typed ? details.length : problems.length;
  const failed = status === 'failed';
  return (
    <section
      aria-label="Runtime problems"
      data-testid="runtime-problems"
      data-typed={typed ? 'true' : 'false'}
      className={cn(!compact && cardSurface, 'text-sm')}
    >
      <header className={cn('flex items-center gap-3', compact ? 'pb-2' : 'px-5 pt-4 pb-3')}>
        <span className={cn('flex size-8 shrink-0 items-center justify-center rounded-lg', failed ? 'bg-danger-bg text-danger-fg' : 'bg-warn-bg text-warn-fg')}>
          <Activity aria-hidden="true" className="size-4" />
        </span>
        <div className="min-w-0">
          <p className="font-semibold">
            {count} problem{count === 1 ? '' : 's'} reported by the runtime
          </p>
          {typed ? <p className="text-xs text-fg-muted">{countBySeverity(details)}</p> : null}
        </div>
      </header>
      <div className={cn('space-y-3', compact ? '' : 'px-2 pb-3')}>
        {typed
          ? groupDetails(details).map((g) => (
              <section key={g.id} aria-label={g.label} data-problem-group={g.id}>
                <SectionLabel as="h3" className="px-3 pb-1">
                  {g.label} <span className="tabular-nums">· {g.items.length}</span>
                </SectionLabel>
                <ul className="divide-y divide-divider">
                  {g.items.map((p, i) => {
                    const sev = severityMeta[p.severity] ?? severityMeta.info!;
                    return (
                      <li key={i} className="flex gap-3 rounded-md px-3 py-2.5 hover:bg-surface-2" data-kind={p.kind}>
                        <sev.icon aria-hidden="true" className={cn('mt-0.5 size-4 shrink-0', sev.className)} />
                        <div className="min-w-0 flex-1 space-y-0.5">
                          <div className="flex flex-wrap items-baseline justify-between gap-x-3 gap-y-0.5">
                            <p className="min-w-0">
                              <span className="sr-only">{p.severity}: </span>
                              {KIND_TITLES[p.kind] ? (
                                <strong className="font-medium" data-testid="problem-title">
                                  {KIND_TITLES[p.kind]}
                                </strong>
                              ) : (
                                <strong className="font-medium">{sev.label}</strong>
                              )}
                            </p>
                            <p className="flex shrink-0 flex-wrap items-baseline gap-x-1.5 text-xs text-fg-muted">
                              {p.subject ? <SubjectLink kind={p.kind} subject={p.subject} /> : null}
                              {p.subject && p.since ? <span aria-hidden="true">·</span> : null}
                              {p.since ? (
                                <time dateTime={p.since} title={formatAbsolute(p.since)}>
                                  since {formatRelative(p.since, now)}
                                </time>
                              ) : null}
                            </p>
                          </div>
                          {p.kind === 'investigation.unresolved' ? <UnresolvedNote subject={p.subject} message={p.message} /> : null}
                          <p className="text-fg-muted">
                            <SafeText value={p.message} max={220} />
                            <span className="ml-2 font-mono text-2xs whitespace-nowrap text-fg-subtle">{p.kind}</span>
                          </p>
                          <KindAction kind={p.kind} />
                        </div>
                      </li>
                    );
                  })}
                </ul>
              </section>
            ))
          : groupProblems(problems).map((g) => (
              <section key={g.id} aria-label={g.label} data-problem-group={g.id}>
                <SectionLabel as="h3" className="px-3 pb-1">
                  {g.label} <span className="tabular-nums">· {g.items.length}</span>
                </SectionLabel>
                <ul className="divide-y divide-divider">
                  {g.items.map((p, i) => (
                    <li key={i} className="flex gap-3 rounded-md px-3 py-2.5">
                      <TriangleAlert aria-hidden="true" className="mt-0.5 size-4 shrink-0 text-warn-fg" />
                      <SafeText value={p} max={600} />
                    </li>
                  ))}
                </ul>
              </section>
            ))}
      </div>
    </section>
  );
}

const HealthChange = z.object({ at: z.string(), status: z.string(), problems: z.array(z.string()).optional(), problem_details: z.array(S.HealthProblem).optional() });

/** Applies `health` stream events (HealthChange) to the cached health report at once, so typed problems update without waiting for a refetch. */
export function useHealthStreamUpdates(): string | null {
  const { subscribe } = useLive();
  const client = useQueryClient();
  const [at, setAt] = React.useState<string | null>(null);
  React.useEffect(
    () =>
      subscribe((e) => {
        if (e.type !== 'health') return;
        const parsed = HealthChange.safeParse(e.data);
        if (!parsed.success) return;
        const h = parsed.data;
        client.setQueryData<S.HealthResponse>(qk.health, (old) =>
          old?.report
            ? {
                ...old,
                report: {
                  ...old.report,
                  status: h.status,
                  ...(h.problems ? { problems: h.problems } : {}),
                  ...(h.problem_details ? { problem_details: h.problem_details } : {}),
                },
              }
            : old,
        );
        setAt(h.at);
      }),
    [subscribe, client],
  );
  return at;
}
