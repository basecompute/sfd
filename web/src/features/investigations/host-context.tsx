import { Link } from '@tanstack/react-router';
import { BookOpen, CircleCheck, CircleMinus, CircleX } from 'lucide-react';
import type * as S from '@/api/schemas';
import { Pill } from '@/components/indicators';
import { SafeText } from '@/components/safe-text';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Table, TBody, TD, TH, THead, TR } from '@/components/ui/table';
import { humanize } from '@/lib/text';
import { formatAbsolute } from '@/lib/time';

const KNOWLEDGE_TOOLS: Record<string, string> = {
  knowledge_lookup: 'Knowledge lookup',
  technique_lookup: 'Technique lookup',
  vulnerability_lookup: 'Vulnerability lookup',
  asset_lookup: 'Asset inventory lookup',
  similar_cases: 'Similar cases',
  runbook_for: 'Runbook',
  changes_for_entity: 'Change records for the entity',
};

export function knowledgeSteps(steps: S.StepRecord[]): S.StepRecord[] {
  return steps.filter((s) => s.tool != null && s.tool in KNOWLEDGE_TOOLS);
}

/** `k1` is the recurrence fact, `g1..` are change records (host-authored packet parts). */
export function hostFactLabel(ref: string): string {
  if (/^k\d+$/.test(ref)) return `Recurrence fact (${ref})`;
  if (/^g\d+$/.test(ref)) return `Change record (${ref})`;
  return ref;
}

export function dispositionOutcomeText(o: Pick<S.DispositionOutcome, 'recommended' | 'honoured' | 'reason'>): string {
  if (!o.recommended) return 'The stage made no likely-benign recommendation';
  if (o.honoured) return 'Recommended likely benign: accepted by the host';
  return `Recommended likely benign: refused by the host (${humanize(o.reason).toLowerCase()})`;
}

export function HostContext({ d }: { d: S.InvestigationDetail }) {
  const steps = knowledgeSteps(d.investigation.step_records);
  if (d.dispositions.length === 0 && steps.length === 0) return null;
  return (
    <Card data-testid="host-context">
      <CardHeader>
        <CardTitle className="flex items-center gap-1.5">
          <BookOpen aria-hidden="true" className="size-4" /> Host facts and knowledge
        </CardTitle>
        <span className="text-xs text-fg-muted">What the host recorded; the packet a model was sent is never returned by the API</span>
      </CardHeader>
      <CardContent className="space-y-4">
        {d.dispositions.length ? (
          <section aria-label="Likely-benign recommendations" className="space-y-2">
            <h3 className="text-xs font-semibold text-fg-muted">Likely-benign recommendations ({d.dispositions.length})</h3>
            <ul className="space-y-2">
              {d.dispositions.map((o, i) => (
                <li key={i} className="rounded-md border border-border p-3 text-sm" data-testid="disposition-outcome" data-honoured={o.honoured ? 'true' : 'false'}>
                  <p className="flex flex-wrap items-center gap-2">
                    <Pill tone={o.honoured ? 'ok' : o.recommended ? 'warn' : 'neutral'} icon={o.honoured ? CircleCheck : o.recommended ? CircleX : CircleMinus} label={dispositionOutcomeText(o)} />
                    <span className="text-xs text-fg-muted">
                      {humanize(o.stage)} stage, call {o.call}
                      {o.model ? (
                        <>
                          {' '}
                          · model <SafeText value={o.model} mono max={80} expandable={false} />
                        </>
                      ) : null}{' '}
                      · {formatAbsolute(o.at)}
                    </span>
                  </p>
                  {o.basis || o.detail ? (
                    <p className="mt-1 text-xs">
                      {o.basis ? <>Basis: <SafeText value={o.basis} max={200} /></> : null}
                      {o.basis && o.detail ? ' · ' : null}
                      {o.detail ? <SafeText value={o.detail} max={400} /> : null}
                    </p>
                  ) : null}
                  {o.fact_refs.length ? <p className="mt-1 text-xs text-fg-muted">Host facts the stage named: {o.fact_refs.join(', ')}</p> : null}
                  {o.host_facts.length ? (
                    <Table className="mt-1.5">
                      <caption className="sr-only">What the host's rules said about each host fact of the packet</caption>
                      <THead>
                        <TR>
                          <TH>Host fact in the packet</TH>
                          <TH>What the host's rules said</TH>
                        </TR>
                      </THead>
                      <TBody>
                        {o.host_facts.map((row, j) => (
                          <TR key={j}>
                            <TD className="text-xs">{hostFactLabel(row[0] ?? '?')}</TD>
                            <TD className="text-xs">{row[1] === 'supports' ? 'Supports a likely-benign mark' : <SafeText value={humanize(row[1] ?? 'unknown')} max={200} />}</TD>
                          </TR>
                        ))}
                      </TBody>
                    </Table>
                  ) : null}
                </li>
              ))}
            </ul>
          </section>
        ) : null}
        {steps.length ? (
          <section aria-label="Knowledge lookups" className="space-y-1.5" data-testid="knowledge-steps">
            <h3 className="text-xs font-semibold text-fg-muted">Knowledge lookups ({steps.length})</h3>
            <ul className="space-y-1 text-sm">
              {steps.map((s) => (
                <li key={s.seq}>
                  <strong className="font-medium">{KNOWLEDGE_TOOLS[s.tool ?? ''] ?? s.tool}</strong> <span className="text-xs text-fg-muted">step {s.seq} · {humanize(s.outcome).toLowerCase()}</span>
                  {s.detail ? (
                    <span className="block text-xs text-fg-muted">
                      <SafeText value={s.detail} max={300} />
                    </span>
                  ) : null}
                </li>
              ))}
            </ul>
          </section>
        ) : null}
        {d.finding_id ? (
          <p className="text-xs text-fg-muted">
            Knowledge sources, environment facts and similar cases are listed under <Link to="/knowledge" className="underline">Knowledge</Link>.
          </p>
        ) : null}
      </CardContent>
    </Card>
  );
}
