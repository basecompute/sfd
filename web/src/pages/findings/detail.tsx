/** Finding detail (stable deep link `/findings/<finding_id>`). */
import { NotFoundOrNoAccess } from '@/app/route-states';
import { pickInvestigation, WhyNotAnalysed } from '@/features/investigations/why-not-analysed';
import { ExternalAssertions } from '@/features/findings/external-assertions';
import { ExternalLinks as ToolLinks } from '@/features/external-links';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Link, useCanGoBack, useNavigate, useParams, useRouter } from '@tanstack/react-router';
import {
  Archive,
  Boxes,
  CircleAlert,
  ClipboardCheck,
  Cpu,
  ExternalLink,
  FileSearch,
  FileText,
  Gauge,
  History,
  Lightbulb,
  ListChecks,
  MessageSquare,
  RotateCcw,
  ScrollText,
  Send,
  SlidersHorizontal,
  Telescope,
} from 'lucide-react';
import * as React from 'react';
import { api, call, newIdempotencyKey } from '@/api/client';
import { ApiError, describeError } from '@/api/errors';
import { qk } from '@/api/keys';
import {
  findingDeliveries,
  findingDetail,
  findingEntities,
  findingEvidence,
  findingFeedback,
  findingObservations,
  findingRevisions,
  caseRecord,
} from '@/api/queries';
import * as S from '@/api/schemas';
import { useAccess } from '@/app/auth';
import { useKeys } from '@/app/shortcuts';
import { useDocumentTitle } from '@/app/title';
import { toast } from '@/app/toast';
import { BackLink } from '@/components/back-link';
import { DataRegion, ErrorPanel, FreshnessStamp } from '@/components/data-region';
import {
  AnalysisBadge,
  analysisExplanation,
  analysisNeedsWarning,
  ClassificationBadge,
  ConfidenceBadge,
  HealthBadge,
  Pill,
  SeverityBadge,
  severityLabel,
  StatusBadge,
  statusLabel,
} from '@/components/indicators';
import { LongText, SafeLink, SafeText } from '@/components/safe-text';
import { Alert } from '@/components/ui/alert';
import { Button } from '@/components/ui/button';
import { AccordionItem } from '@/components/ui/accordion';
import { Card, CardContent, CardHead, cardSurface } from '@/components/ui/card';
import { Kbd } from '@/components/ui/toolbar';
import { Properties, SectionLabel } from '@/components/page';
import { Label, Textarea } from '@/components/ui/input';
import { Skeleton } from '@/components/ui/skeleton';
import { Table, TBody, TD, TH, THead, TR } from '@/components/ui/table';
import { ACTIONS, availableActions, useFindingActions, type FindingAction } from '@/features/findings/actions';
import { EntityLink } from '@/features/findings/components';
import { DispositionBadge, DispositionPanel, PriorityBadge } from '@/features/findings/disposition';
import { IncidentLink } from '@/features/incidents/shared';
import { CaseReviewBadge } from '@/features/knowledge/shared';
import { EvidenceItem } from '@/features/findings/evidence';
import { isSynthetic, TestBadge } from '@/features/findings/synthetic';
import { useDisplay } from '@/features/packs/display';
import { humanize, neutralize } from '@/lib/text';
import { formatAbsolute, formatRelative } from '@/lib/time';
import { useNow } from '@/lib/use-now';
import { cn } from '@/lib/utils';
import { ConfirmActionDialog } from './inbox';
import { CheckCircle2, CircleDot, FlaskConical, HelpCircle, XCircle } from 'lucide-react';

export function FindingDetailPage() {
  const { findingId } = useParams({ from: '/app/findings/$findingId' });
  const q = useQuery(findingDetail(findingId));
  useDocumentTitle(q.data ? neutralize(q.data.finding.title, { singleLine: true }) : 'Finding');
  const router = useRouter();
  const canGoBack = useCanGoBack();
  const navigate = useNavigate();

  useKeys((key) => {
    if (key === 'Escape') {
      if (canGoBack) router.history.back();
      else void navigate({ to: '/findings' });
      return true;
    }
    return false;
  });

  if (q.isPending) {
    return (
      <div role="status" className="space-y-3">
        <span className="sr-only">Loading finding…</span>
        <Skeleton className="h-6 w-2/3" />
        <Skeleton className="h-4 w-1/2" />
        <Skeleton className="h-40" />
      </div>
    );
  }
  if (!q.data) {
    const notFound = q.error instanceof ApiError && q.error.kind === 'not_found';
    return (
      <div className="max-w-2xl space-y-3">
        <BackLink to="/findings">Findings</BackLink>
        {notFound ? (
          <NotFoundOrNoAccess />
        ) : (
          <ErrorPanel error={q.error} what="this finding" onRetry={() => void q.refetch()} />
        )}
      </div>
    );
  }
  return <FindingView detail={q.data} query={q} />;
}

function FindingView({ detail, query }: { detail: S.FindingDetail; query: Parameters<typeof DataRegion<S.FindingDetail>>[0]['query'] }) {
  const f = detail.finding;
  const synthetic = detail.synthetic || isSynthetic(f);
  const access = useAccess();
  const display = useDisplay();
  const { run, pending, conflictDialog } = useFindingActions();
  const [confirm, setConfirm] = React.useState<{ finding: S.Finding; action: FindingAction } | null>(null);
  const act = React.useCallback(
    (action: FindingAction) => {
      if (ACTIONS[action].confirm) setConfirm({ finding: f, action });
      else run(f, action);
    },
    [f, run],
  );
  useKeys((key) => {
    if (!access.can('triage_findings')) return false;
    const action = (DETAIL_KEYS as readonly FindingAction[]).find((a) => ACTIONS[a].key === key);
    if (!action || !ACTIONS[action].from.includes(f.status)) return false;
    act(action);
    return true;
  });
  const busy = pending.has(f.finding_id);
  const now = useNow();

  const actions = availableActions(f.status);
  // One primary (Lime) action: acknowledge while it is offered, otherwise resolve.
  const primary = actions.includes('acknowledge') ? 'acknowledge' : 'resolve';

  return (
    <article aria-labelledby="finding-title" className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <BackLink to="/findings">Findings</BackLink>
        <span className="flex flex-wrap items-center gap-3">
          <FreshnessStamp at={query.dataUpdatedAt} />
          <span className="text-xs text-fg-subtle" data-testid="finding-revision">Revision {f.revision}</span>
        </span>
      </div>
      <DataRegion query={query} label="Finding record" hideFreshness>
        {() => null}
      </DataRegion>

      {/* The title block: the two values triage turns on, the title and one line of context. Every other property is in the side panel. */}
      <header className="space-y-3">
        <div className="flex flex-wrap items-center gap-1.5">
          {synthetic ? <TestBadge /> : null}
          <SeverityBadge value={f.severity} />
          <StatusBadge value={f.status} />
          <DispositionBadge disposition={f.disposition} />
        </div>
        <h1 id="finding-title" className="text-2xl leading-tight font-semibold tracking-tight">
          <SafeText value={f.title} max={400} />
        </h1>
        <p className="flex flex-wrap items-center gap-x-2 gap-y-1 text-sm text-fg-muted">
          <span>{display.findingTypeLabel(f.type)}</span>
          <span aria-hidden="true">·</span>
          <span>{display.packLabel(f.pack_id)}</span>
          <span aria-hidden="true">·</span>
          <span>Last observed {formatRelative(f.last_observed_at, now)}</span>
          {detail.incident_id ? (
            <>
              <span aria-hidden="true">·</span>
              <IncidentLink incidentId={detail.incident_id} label="Part of an incident: open it" />
            </>
          ) : null}
        </p>
      </header>

      {synthetic ? (
        <Alert tone="info" data-testid="synthetic-banner">
          <FlaskConical aria-hidden="true" />
          <div>
            <strong className="font-semibold">Synthetic test finding.</strong> Produced by the end-to-end check, not by a real detection. Deliveries of
            it are marked as a test; the runtime resolves it once the check completes.
          </div>
        </Alert>
      ) : null}
      {analysisNeedsWarning(f.analysis_state) ? (
        <Alert tone={f.analysis_state === 'denied' ? 'danger' : 'warn'} data-testid="analysis-warning">
          <CircleAlert aria-hidden="true" />
          <div>
            <strong className="font-semibold">Not cleared.</strong> {analysisExplanation(f.analysis_state)}
            {detail.analysis_explanation?.message ? (
              <span className="mt-0.5 block" data-testid="analysis-explanation">
                <SafeText value={detail.analysis_explanation.message} max={1000} />
              </span>
            ) : null}
            {f.analysis_state === 'incomplete' && access.has('investigations') && pickInvestigation(detail) ? (
              <WhyNotAnalysed investigationId={pickInvestigation(detail)!} />
            ) : null}
          </div>
        </Alert>
      ) : null}

      {access.can('triage_findings') ? (
        <section aria-label="Status controls" className={cn(cardSurface, 'flex flex-wrap items-center gap-2 px-5 py-3')}>
          <span className="mr-2 text-sm text-fg-muted">
            Status <strong className="font-medium text-fg">{statusLabel(f.status)}</strong>
            <span className="text-fg-subtle"> · acts on revision {f.revision}</span>
          </span>
          {/* Each keyed action shows its key, and those come first; closing actions sit apart, on the right. */}
          {actions
            .filter((a) => !ACTIONS[a].confirm)
            .sort((a, b) => Number(!detailKey(a)) - Number(!detailKey(b)))
            .map((a) => (
              <ActionButton key={a} action={a} variant={a === primary ? 'default' : 'secondary'} disabled={busy} onClick={() => act(a)} />
            ))}
          <span className="flex flex-wrap items-center gap-2 sm:ml-auto">
            {busy ? (
              <span className="text-xs text-fg-muted" role="status">
                Saving…
              </span>
            ) : null}
            {actions
              .filter((a) => ACTIONS[a].confirm)
              .map((a) => (
                <ActionButton key={a} action={a} variant="ghost" disabled={busy} onClick={() => act(a)} />
              ))}
          </span>
        </section>
      ) : (
        <p className="text-xs text-fg-muted">You can view this finding but not change its status.</p>
      )}

      <DispositionPanel finding={f} canOperate={access.can('triage_findings')} showInvestigationLink={access.has('investigations')} />

      <ExternalAssertions
        finding={f}
        assertions={detail.external_assertions}
        actions={
          access.can('triage_findings')
            ? actions
                .filter((a) => a === 'resolve' || a === 'acknowledge')
                .map((a) => (
                  <Button key={a} variant="secondary" disabled={busy} onClick={() => act(a)} data-testid={`external-confirm-${a}`}>
                    {a === 'resolve' ? 'Resolve (confirm the report)' : 'Acknowledge (keep it open)'}
                  </Button>
                ))
            : null
        }
      />

      <div className="grid items-start gap-6 xl:grid-cols-3">
        {/* The finding itself: what it says, what backs it, what to do. History is folded away below. */}
        <div className="min-w-0 space-y-4 xl:col-span-2">
          <Card>
            <CardHead icon={FileText} title="Summary" />
            <CardContent className="pt-2">
              <LongText value={f.summary} label="Summary" />
            </CardContent>
          </Card>
          <FactsAndHypotheses finding={f} />
          <Recommended finding={f} />
          <EvidenceSection finding={f} />
          <Card className="divide-y divide-divider overflow-hidden" aria-label="History">
            <Timeline finding={f} />
            <Revisions finding={f} />
            <EngineNotes notes={detail.notes} />
          </Card>
        </div>
        {/* The side panel: every property in one list, then the finding's context, each part folded to a one-line summary. */}
        <aside aria-label="Details" className="min-w-0 space-y-4">
          <Card className="overflow-hidden">
            <CardHead icon={SlidersHorizontal} title="Properties" />
            <CardContent className="pt-2">
              <Properties
                className="grid-cols-[minmax(6.5rem,auto)_1fr] gap-y-2.5"
                items={[
                  ['Status', <StatusBadge key="s" value={f.status} />],
                  ['Severity', <SeverityBadge key="s" value={f.severity} />],
                  ['Confidence', <ConfidenceBadge key="c" level={f.confidence.level} calibrated={f.confidence.calibrated} />],
                  ['Analysis', <AnalysisBadge key="a" value={f.analysis_state} />],
                  ['Classification', <ClassificationBadge key="c" value={f.classification} />],
                  ['Priority', <PriorityBadge key="p" priority={f.priority} always />],
                  ['Likely benign', f.disposition ? <DispositionBadge key="d" disposition={f.disposition} /> : <span key="d" className="text-fg-muted">Not marked</span>],
                  [
                    'Type',
                    <span key="t">
                      {display.findingTypeLabel(f.type)}
                      <span className="block font-mono text-xs break-all text-fg-muted">{f.type}</span>
                    </span>,
                  ],
                  ['Pack', display.packLabel(f.pack_id)],
                  ['First observed', formatAbsolute(f.first_observed_at)],
                  ['Last observed', formatAbsolute(f.last_observed_at)],
                  ['Finding ID', <SafeText key="i" value={f.finding_id} mono max={80} />],
                ]}
              />
            </CardContent>
            <div className="border-t border-divider">
              <SeverityConfidence finding={f} origin={detail.origin} />
            </div>
          </Card>
          <Card className="divide-y divide-divider overflow-hidden">
            {access.has('investigations') ? <FindingInvestigations detail={detail} /> : null}
            <CaseMemory finding={f} />
            <RelatedEntities finding={f} />
            <ExternalIncidents finding={f} />
            <Deliveries finding={f} />
            <FeedbackSection finding={f} />
          </Card>
        </aside>
      </div>
      {conflictDialog}
      <ConfirmActionDialog
        pending={confirm}
        onCancel={() => setConfirm(null)}
        onConfirm={() => {
          if (confirm) run(confirm.finding, confirm.action);
          setConfirm(null);
        }}
      />
    </article>
  );
}

/** Actions with a key on this page; false positive and suppress are keyed in the inbox only. */
const DETAIL_KEYS = ['acknowledge', 'resolve', 'reopen'] as const;

/** The key an action answers to on this page, if any. */
function detailKey(action: FindingAction): string | undefined {
  return (DETAIL_KEYS as readonly FindingAction[]).includes(action) ? ACTIONS[action].key : undefined;
}

/** A status action with its key cap ("Acknowledge  A"); the key is also announced as a shortcut. */
function ActionButton({ action, variant, disabled, onClick }: { action: FindingAction; variant: 'default' | 'secondary' | 'ghost'; disabled: boolean; onClick: () => void }) {
  const a = ACTIONS[action];
  const key = detailKey(action);
  return (
    <Button variant={variant} disabled={disabled} onClick={onClick} aria-keyshortcuts={key} className={cn(variant === 'ghost' && 'text-fg-muted')}>
      {a.label}
      {key ? <Kbd aria-hidden="true" className={cn('uppercase', variant === 'default' && 'border-cta-fg/20 bg-cta-fg/10 text-cta-fg')}>{key}</Kbd> : null}
    </Button>
  );
}

function EvidenceRefs({ refs }: { refs: string[] }) {
  if (refs.length === 0) return <span className="text-xs text-warn-fg">No evidence cited</span>;
  return (
    <span className="flex flex-wrap gap-1.5 text-xs">
      <span className="text-fg-muted">Evidence:</span>
      {refs.map((r) => (
        <a key={r} href={`#ev-${encodeURIComponent(r)}`} className="font-mono">
          <SafeText value={r} max={60} expandable={false} />
        </a>
      ))}
    </span>
  );
}

const hypothesisMeta: Record<string, { label: string; tone: 'neutral' | 'warn' | 'ok' | 'danger' | 'low'; icon: typeof CircleDot }> = {
  unconfirmed: { label: 'Unconfirmed', tone: 'neutral', icon: HelpCircle },
  supported: { label: 'Supported', tone: 'low', icon: CircleDot },
  confirmed: { label: 'Confirmed', tone: 'warn', icon: CheckCircle2 },
  refuted: { label: 'Refuted', tone: 'ok', icon: XCircle },
};

function FactsAndHypotheses({ finding: f }: { finding: S.Finding }) {
  return (
    <div className="grid gap-4 lg:grid-cols-2">
      <Card aria-labelledby="facts-h">
        <CardHead as="h2" id="facts-h" icon={ClipboardCheck} title="Facts" description="Observed, each backed by evidence" />
        <CardContent>
          {f.facts.length === 0 ? (
            <p className="text-sm text-fg-muted">No facts recorded.</p>
          ) : (
            <ol className="space-y-2.5">
              {f.facts.map((fact, i) => (
                <li key={i} className="border-l-2 border-ok-border pl-2.5">
                  <p className="text-sm">
                    <SafeText value={fact.claim} max={2000} />
                  </p>
                  <EvidenceRefs refs={fact.evidence_refs} />
                </li>
              ))}
            </ol>
          )}
        </CardContent>
      </Card>
      <Card aria-labelledby="hyp-h" className="border-dashed border-border-strong">
        <CardHead as="h2" id="hyp-h" icon={Lightbulb} title="Hypotheses" description="Possible explanations, not established facts" />
        <CardContent>
          {f.hypotheses.length === 0 ? (
            <p className="text-sm text-fg-muted">No hypotheses recorded.</p>
          ) : (
            <ol className="space-y-2.5">
              {f.hypotheses.map((h, i) => {
                const m = hypothesisMeta[h.status] ?? { label: humanize(h.status), tone: 'neutral' as const, icon: HelpCircle };
                return (
                  <li key={i} className="border-l-2 border-dashed border-border-strong pl-2.5">
                    <div className="mb-0.5">
                      <Pill tone={m.tone} icon={m.icon} label={`Hypothesis ${m.label.toLowerCase()}`} />
                    </div>
                    <p className="text-sm italic">
                      <SafeText value={h.claim} max={2000} />
                    </p>
                    <EvidenceRefs refs={h.evidence_refs} />
                  </li>
                );
              })}
            </ol>
          )}
        </CardContent>
      </Card>
    </div>
  );
}

function Recommended({ finding: f }: { finding: S.Finding }) {
  if (f.recommended_actions.length === 0) return null;
  return (
    <Card>
      <CardHead icon={ListChecks} title="Recommended actions" description="Suggestions only; nothing is executed automatically" />
      <CardContent>
        <ul className="list-disc space-y-1 pl-5 text-sm">
          {f.recommended_actions.map((a, i) => (
            <li key={i}>
              <SafeText value={a} max={1000} />
            </li>
          ))}
        </ul>
      </CardContent>
    </Card>
  );
}

function EvidenceSection({ finding: f }: { finding: S.Finding }) {
  const q = useQuery(findingEvidence(f.finding_id));
  const citedBy = React.useMemo(() => {
    const m = new Map<string, string[]>();
    f.facts.forEach((x, i) => x.evidence_refs.forEach((r) => m.set(r, [...(m.get(r) ?? []), `fact ${String(i + 1)}`])));
    f.hypotheses.forEach((x, i) => x.evidence_refs.forEach((r) => m.set(r, [...(m.get(r) ?? []), `hypothesis ${String(i + 1)}`])));
    return m;
  }, [f]);
  return (
    <Card>
      <CardHead icon={FileSearch} title="Evidence" description={<>{f.evidence_refs.length} referenced</>} />
      <CardContent>
        <DataRegion
          query={q}
          label="Evidence"
          isEmpty={(d) => d.items.length === 0 && d.missing.length === 0}
          empty={<p className="text-sm text-fg-muted">This finding references no evidence.</p>}
          partial={(d) => {
            const gone = new Set(d.expired.map((t) => t.evidence_id));
            const never = d.missing.filter((id) => !gone.has(id));
            return never.length ? [`${String(never.length)} referenced evidence record${never.length === 1 ? ' was' : 's were'} never stored: ${never.join(', ')}`] : null;
          }}
        >
          {(d) => (
            <div className="space-y-3">
              {d.expired.map((t) => (
                <article key={t.evidence_id} id={`ev-${t.evidence_id}`} className="rounded-md border border-dashed border-border-strong p-3 text-sm" data-testid="evidence-tombstone">
                  <p className="font-mono text-xs font-semibold">
                    <SafeText value={t.evidence_id} max={80} />
                  </p>
                  <p className="text-fg-muted">
                    <strong className="font-medium text-fg">
                      Expired on {formatAbsolute(t.expired_at ?? t.deleted_at)} under retention policy <SafeText value={t.policy} mono max={80} />
                    </strong>
                    : <SafeText value={t.reason} max={300} />. Deleted {formatAbsolute(t.deleted_at)}; it was retrieved {formatAbsolute(t.retrieved_at)} from{' '}
                    <SafeText value={t.source_id} mono max={80} />.
                    {t.content_hash ? (
                      <>
                        {' '}
                        Content hash <SafeText value={t.content_hash} mono max={100} /> (still identifies what was seen).
                      </>
                    ) : null}
                  </p>
                </article>
              ))}
              {d.items.map((ev) => (
                <EvidenceItem key={ev.evidence_id} ev={ev} citedBy={citedBy.get(ev.evidence_id) ?? []} entity={f.entities[0] ?? null} range={{ start: f.first_observed_at, end: f.last_observed_at }} />
              ))}
            </div>
          )}
        </DataRegion>
      </CardContent>
    </Card>
  );
}

function levelText(v: unknown): string {
  if (typeof v === 'string') return v;
  if (v && typeof v === 'object' && 'level' in v) {
    const o = v as { level: unknown; calibrated?: unknown };
    return `${String(o.level)}${o.calibrated === true ? ' (calibrated)' : ''}`;
  }
  return 'unknown';
}

function ChangeList({ changes, kind }: { changes: S.RationaleChange[]; kind: 'severity' | 'confidence' }) {
  if (changes.length === 0) return <p className="text-xs text-fg-muted">No later change.</p>;
  return (
    <ol className="space-y-1 text-xs">
      {changes.map((c) => (
        <li key={c.revision} className="rounded-md border border-border px-2 py-1">
          <span className="font-medium">
            {kind === 'severity' ? `${severityLabel(levelText(c.from))} → ${severityLabel(levelText(c.to))}` : `${humanize(levelText(c.from))} → ${humanize(levelText(c.to))}`}
          </span>{' '}
          <span className="text-fg-muted">
            revision {c.revision}, {formatAbsolute(c.revised_at)}, by <SafeText value={actorLabel(c.actor)} max={80} />
          </span>
          <span className="block">{c.reason ? <SafeText value={c.reason} max={600} /> : <span className="text-fg-muted">No reason recorded.</span>}</span>
        </li>
      ))}
    </ol>
  );
}

function SeverityConfidence({ finding: f, origin }: { finding: S.Finding; origin: S.FindingOrigin | null | undefined }) {
  return (
    <AccordionItem
      storageKey="sfd.finding.origin"
      title="How severity and confidence were set"
      icon={Gauge}
      data-testid="origin"
    >
      <div className="space-y-3 text-sm">
        <p className="text-xs text-fg-muted">Independent values: severity is impact or urgency; confidence is how strongly the evidence supports the finding.</p>
        <section aria-label="Severity">
          <div className="flex items-center gap-2">
            <span className="w-20 text-fg-muted">Severity</span>
            <SeverityBadge value={f.severity} />
          </div>
          {origin ? (
            <div className="mt-1 space-y-1 pl-22">
              <p className="text-xs text-fg-muted">
                Initially {origin.initial_severity ? severityLabel(origin.initial_severity) : 'not recorded'}, set by <SafeText value={actorLabel(origin.created_by)} max={80} /> at {formatAbsolute(origin.created_at)}
                {origin.last_rule ? (
                  <>
                    ; last updated by rule <SafeText value={origin.last_rule} mono max={120} />
                  </>
                ) : null}
                .
              </p>
              <ChangeList changes={origin.severity_changes} kind="severity" />
            </div>
          ) : (
            <p className="mt-1 pl-22 text-xs text-fg-muted">This server does not report how the severity was set.</p>
          )}
        </section>
        <section aria-label="Confidence">
          <div className="flex items-center gap-2">
            <span className="w-20 text-fg-muted">Confidence</span>
            <ConfidenceBadge level={f.confidence.level} calibrated={f.confidence.calibrated} />
          </div>
          <div className="mt-1 space-y-1 pl-22">
            {origin ? (
              <>
                <p className="text-xs text-fg-muted">Initially {origin.initial_confidence ? levelText(origin.initial_confidence) : 'not recorded'}.</p>
                <ChangeList changes={origin.confidence_changes} kind="confidence" />
              </>
            ) : null}
            <p className="text-xs text-fg-muted">
              {f.confidence.calibrated ? 'Calibrated against labelled outcomes.' : 'Not calibrated: a relative indication, not a probability.'}
            </p>
          </div>
        </section>
        {origin && origin.limitations.length ? (
          <section aria-label="Limitations of this rationale" className="rounded-md border border-dashed border-border-strong px-2.5 py-2">
            <SectionLabel as="h3">What cannot be reconstructed</SectionLabel>
            <ul className="mt-1 list-disc space-y-0.5 pl-4 text-xs">
              {origin.limitations.map((l, i) => (
                <li key={i}>
                  <SafeText value={l} max={600} />
                </li>
              ))}
            </ul>
          </section>
        ) : null}
      </div>
    </AccordionItem>
  );
}

function EngineNotes({ notes }: { notes: S.FindingDetail['notes'] }) {
  if (!notes) return null;
  const pending = notes.pending_observations;
  if (notes.messages.length === 0 && !pending) return null;
  return (
    <AccordionItem
      storageKey="sfd.finding.engine-notes"
      title="Engine notes"
      icon={Cpu}
      summary={`${String(notes.messages.length + (pending ? 1 : 0))} note${notes.messages.length + (pending ? 1 : 0) === 1 ? '' : 's'}`}
      data-testid="engine-notes"
    >
      <p className="mb-2 text-xs text-fg-muted">What the engine coalesced, capped or held for this finding.</p>
      <ul className="list-disc space-y-0.5 pl-5 text-sm">
        {notes.messages.map((m, i) => (
          <li key={i}>
            <SafeText value={m} max={1000} />
          </li>
        ))}
        {pending && !notes.messages.some((m) => /held|pending/i.test(m)) ? (
          <li>{pending} observation{pending === 1 ? ' is' : 's are'} held for the current 5-minute bucket and not yet applied.</li>
        ) : null}
      </ul>
    </AccordionItem>
  );
}

function RelatedEntities({ finding: f }: { finding: S.Finding }) {
  const display = useDisplay();
  const q = useQuery(findingEntities(f.finding_id));
  return (
    <AccordionItem storageKey="sfd.finding.entities" title="Related entities" icon={Boxes} summary={String(f.entities.length)}>
      <div className="space-y-3">
        <DataRegion
          query={q}
          label="Related entities"
          hideFreshness
          isEmpty={(d) => d.items.length === 0}
          empty={<p className="text-sm text-fg-muted">No entities are attached.</p>}
        >
          {(d) => (
            <ul className="space-y-1.5">
              {d.items.map((e, i) => {
                // Never show an entity id for a withheld finding, however it was obtained.
                const hidden = !e.ref.id || Boolean(e.profile?.withheld);
                return (
                  <li key={`${e.ref.type}:${hidden ? '' : e.ref.id}:${String(i)}`} className="min-w-0">
                    {hidden ? (
                      <span className="text-sm" data-testid="entity-withheld">
                        Withheld entity ({display.entityTypeLabel(e.ref.type)})
                        {e.profile?.withheld ? (
                          <span className="text-fg-muted">
                            : classified {e.profile.withheld.classification}, above your clearance ({e.profile.withheld.clearance})
                          </span>
                        ) : null}
                      </span>
                    ) : (
                      <EntityLink entity={e.ref} />
                    )}
                    <span className="block pl-4 text-xs text-fg-subtle">
                      {e.profile ? `Seen ${formatAbsolute(e.profile.first_seen)} to ${formatAbsolute(e.profile.last_seen)}` : 'No stored profile'}
                    </span>
                  </li>
                );
              })}
            </ul>
          )}
        </DataRegion>
        {/* Look-ups in the operator's other tools, for the first entities over the observed range. */}
        {f.entities.slice(0, 3).map((e) => (
          <ToolLinks
            key={`${e.type}:${e.id}`}
            lead={`${display.entityTypeLabel(e.type)} ${neutralize(e.id.length > 60 ? `${e.id.slice(0, 60)}…` : e.id, { singleLine: true })}, observed range:`}
            context={{ entity_type: e.type, entity_id: e.id, from: f.first_observed_at, to: f.last_observed_at }}
          />
        ))}
      </div>
    </AccordionItem>
  );
}

function ExternalIncidents({ finding: f }: { finding: S.Finding }) {
  if (f.external_refs.length === 0) return null;
  return (
    <AccordionItem storageKey="sfd.finding.external" title="External incidents" icon={ExternalLink} summary={String(f.external_refs.length)}>
        <ul className="space-y-2 text-sm">
          {f.external_refs.map((r) => (
            <li key={`${r.sink_id}:${r.external_id}`} className="min-w-0">
              <div>
                <SafeText value={r.external_id} mono /> <span className="text-xs text-fg-muted">via <SafeText value={r.sink_id} mono /></span>
              </div>
              {r.url ? <SafeLink href={r.url} className="text-xs" /> : null}
              <div className="text-xs text-fg-subtle">
                Revision {r.delivered_revision} delivered{r.delivered_at ? ` ${formatAbsolute(r.delivered_at)}` : ''}
                {r.delivered_revision < f.revision ? ' · older than the current revision' : ''}
              </div>
            </li>
          ))}
        </ul>
    </AccordionItem>
  );
}

function deliveryTone(state: string): string {
  return state === 'delivered' ? 'ok' : state === 'dead' ? 'failed' : state === 'pending' || state === 'leased' ? 'degraded' : state;
}

function Deliveries({ finding: f }: { finding: S.Finding }) {
  const q = useQuery(findingDeliveries(f.finding_id));
  const access = useAccess();
  const client = useQueryClient();
  const retry = useMutation({
    mutationFn: (v: { id: string; key: string }) =>
      call(api.POST('/v1/deliveries/{id}/retry', { params: { path: { id: v.id }, header: { 'Idempotency-Key': v.key } } }), S.DeliveryRetryResult),
    onSuccess: (r) => {
      toast(
        r.result === 'requeued'
          ? { tone: 'ok', title: 'Delivery queued for retry' }
          : r.result === 'superseded'
            ? { tone: 'info', title: 'Not retried: superseded', detail: `Revision ${String(r.delivered_revision ?? '?')} was already delivered to this output.` }
            : { tone: 'info', title: 'Not retried', detail: `The delivery is ${r.state ?? 'no longer failed'}.` },
      );
    },
    onError: (e) => toast({ tone: 'danger', title: 'Retry failed', detail: describeError(e).message }),
    onSettled: () => void client.invalidateQueries({ queryKey: qk.findings.detail(f.finding_id) }),
  });
  const items = q.data?.items ?? [];
  const failed = items.filter((x) => x.state === 'dead').length;
  return (
    // Opens by itself when a delivery has failed, so the retry is in view.
    <AccordionItem
      storageKey="sfd.finding.deliveries"
      title="Deliveries"
      icon={Send}
      defaultOpen={failed > 0}
      summary={q.data ? (failed ? <HealthBadge value="failed" label={`${String(failed)} failed`} /> : String(items.length)) : null}
    >
        <DataRegion
          query={q}
          label="Delivery history"
          hideFreshness
          isEmpty={(d) => d.items.length === 0}
          empty={<p className="text-sm text-fg-muted">Not routed to any output.</p>}
        >
          {(d) => {
            const byOutput = new Map<string, S.Delivery[]>();
            for (const x of d.items) byOutput.set(x.output_id, [...(byOutput.get(x.output_id) ?? []), x]);
            return (
              <div className="space-y-3">
                {[...byOutput.entries()].map(([out, list]) => (
                  <section key={out} aria-label={`Output ${out}`}>
                    <h3 className="mb-1 text-xs font-semibold">
                      <SafeText value={out} mono />
                    </h3>
                    <ul className="space-y-1.5">
                      {list.map((x) => (
                        <li key={x.event_id} className="rounded-md border border-border px-2 py-1.5 text-xs">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <HealthBadge value={deliveryTone(x.state)} label={humanize(x.state)} />
                            <span>
                              {x.event_type} · rev {x.revision} · {x.attempts} attempt{x.attempts === 1 ? '' : 's'}
                            </span>
                          </div>
                          {x.last_error || x.dead_reason ? (
                            <p className="mt-1 text-danger-fg">
                              <SafeText value={x.dead_reason ?? x.last_error} max={300} />
                            </p>
                          ) : null}
                          {x.external_url ? <SafeLink href={x.external_url} label={x.external_id ?? undefined} className="mt-1" /> : null}
                          <p className="mt-0.5 text-fg-subtle">
                            {x.delivered_at ? `Delivered ${formatAbsolute(x.delivered_at)}` : `Next attempt ${formatAbsolute(x.next_attempt_at)}`}
                          </p>
                          {x.state === 'dead' && access.can('retry_deliveries') ? (
                            <Button
                              variant="secondary"
                              className="mt-1"
                              disabled={retry.isPending}
                              onClick={() => retry.mutate({ id: x.event_id, key: newIdempotencyKey() })}
                            >
                              <RotateCcw aria-hidden="true" /> Retry delivery
                            </Button>
                          ) : null}
                        </li>
                      ))}
                    </ul>
                  </section>
                ))}
              </div>
            );
          }}
        </DataRegion>
    </AccordionItem>
  );
}

const VERDICTS = [
  { value: 'true_positive', label: 'True positive', hint: 'Real and worth having been told' },
  { value: 'false_positive', label: 'False positive', hint: 'Wrong: nothing happened' },
  { value: 'benign_true_positive', label: 'Benign', hint: 'Real activity, but authorised or harmless' },
  { value: 'unsure', label: 'Unsure', hint: 'Cannot tell yet' },
] as const;

function FeedbackSection({ finding: f }: { finding: S.Finding }) {
  const access = useAccess();
  const q = useQuery(findingFeedback(f.finding_id));
  const client = useQueryClient();
  const [verdict, setVerdict] = React.useState<string>('');
  const [note, setNote] = React.useState('');
  const keyRef = React.useRef(newIdempotencyKey());
  const submit = useMutation({
    mutationFn: () =>
      call(
        api.POST('/v1/findings/{id}/feedback', {
          params: { path: { id: f.finding_id }, header: { 'Idempotency-Key': keyRef.current } },
          body: { verdict: verdict as 'true_positive', note: note.trim() || null, revision: f.revision },
        }),
        S.Feedback,
      ),
    onSuccess: () => {
      toast({ tone: 'ok', title: 'Feedback recorded', detail: `For revision ${String(f.revision)}.` });
      setVerdict('');
      setNote('');
      keyRef.current = newIdempotencyKey();
      void client.invalidateQueries({ queryKey: [...qk.findings.detail(f.finding_id), 'feedback'] });
      void client.invalidateQueries({ queryKey: qk.cases.all });
    },
    onError: (e) => toast({ tone: 'danger', title: 'Feedback not recorded', detail: describeError(e).message }),
  });
  const noteBytes = new TextEncoder().encode(note).length;
  return (
    <AccordionItem storageKey="sfd.finding.feedback" title="Feedback" icon={MessageSquare} summary={q.data ? String(q.data.items.length) : null}>
      <div className="space-y-3">
        {access.can('triage_findings') ? (
          <form
            onSubmit={(e) => {
              e.preventDefault();
              if (verdict) submit.mutate();
            }}
            className="space-y-2"
          >
            <fieldset>
              <legend className="mb-1 text-xs font-medium text-fg-muted">Verdict</legend>
              <div className="grid grid-cols-2 gap-1.5">
                {VERDICTS.map((v) => (
                  <label key={v.value} className="flex cursor-pointer items-start gap-1.5 rounded-md border border-border px-2 py-1.5 text-sm has-[:checked]:border-primary has-[:checked]:bg-selection">
                    <input type="radio" name="verdict" value={v.value} checked={verdict === v.value} onChange={() => setVerdict(v.value)} className="mt-0.5 accent-[var(--primary)]" />
                    <span>
                      {v.label}
                      <span className="block text-xs text-fg-muted">{v.hint}</span>
                    </span>
                  </label>
                ))}
              </div>
            </fieldset>
            <div className="flex flex-col gap-1">
              <Label htmlFor="fb-note">Note (optional)</Label>
              <Textarea id="fb-note" value={note} onChange={(e) => setNote(e.target.value)} aria-describedby="fb-note-hint" aria-invalid={noteBytes > 4000} />
              <span id="fb-note-hint" className={noteBytes > 4000 ? 'text-xs text-danger-fg' : 'text-xs text-fg-subtle'}>
                {noteBytes}/4000 bytes. Stored as plain text.
              </span>
            </div>
            <Button type="submit" disabled={!verdict || submit.isPending || noteBytes > 4000}>
              {submit.isPending ? 'Recording…' : `Record feedback on revision ${String(f.revision)}`}
            </Button>
          </form>
        ) : null}
        <DataRegion query={q} label="Feedback history" hideFreshness isEmpty={(d) => d.items.length === 0} empty={<p className="text-sm text-fg-muted">No feedback yet.</p>}>
          {(d) => (
            <ul className="space-y-1.5 text-sm">
              {d.items.map((fb) => (
                <li key={fb.feedback_id} className="rounded-md border border-border px-2 py-1.5">
                  <span className="font-medium">{VERDICTS.find((v) => v.value === fb.verdict)?.label ?? humanize(fb.verdict)}</span>{' '}
                  <span className="text-xs text-fg-muted">
                    by <SafeText value={fb.actor} mono max={60} /> on revision {fb.revision}, {formatAbsolute(fb.recorded_at)}
                  </span>
                  {fb.note ? <LongText value={fb.note} className="mt-1" label="Feedback note" /> : null}
                </li>
              ))}
            </ul>
          )}
        </DataRegion>
      </div>
    </AccordionItem>
  );
}

export function actorLabel(actor: S.RevisionActor | null | undefined): string {
  if (!actor) return 'Not recorded';
  switch (actor.kind) {
    case 'engine':
      return actor.component ? `Engine (${actor.component})` : 'Engine';
    case 'operator':
      return `Operator ${actor.id ?? ''}`.trim();
    case 'sink_reconciliation':
      return `External system via ${actor.sink_id ?? 'an output'}`;
    case 'model_stage':
      return `Analysis stage ${actor.stage ?? ''}${actor.model ? ` (${actor.model})` : ''}`.trim();
    default:
      return humanize(actor.kind);
  }
}

export function changeLabel(c: S.FindingRevision['change']): string {
  const v = (x: unknown) => (typeof x === 'string' ? x : '');
  switch (c.kind) {
    case 'created':
      return 'Created';
    case 'status_changed':
      return `Status ${statusLabel(v(c.from))} → ${statusLabel(v(c.to))}`;
    case 'recurrence':
      return `Recurrence (${humanize(c.action ?? 'recorded').toLowerCase()})`;
    case 'analysis_state_changed':
      return `Analysis ${humanize(v(c.from)).toLowerCase()} → ${humanize(v(c.to)).toLowerCase()}`;
    case 'severity_changed':
      return `Severity ${severityLabel(v(c.from))} → ${severityLabel(v(c.to))}`;
    case 'content_updated':
      return 'Content updated';
    case 'updated':
      return `Updated: ${(c.fields ?? []).map((x) => humanize(x).toLowerCase()).join(', ') || 'content'}`;
    default:
      return humanize(c.kind);
  }
}

function Revisions({ finding: f }: { finding: S.Finding }) {
  const q = useQuery(findingRevisions(f.finding_id));
  return (
    <AccordionItem storageKey="sfd.finding.revisions" title="Revision history" icon={History} summary={q.data ? `${String(q.data.items.length)} revision${q.data.items.length === 1 ? '' : 's'}` : null}>
        <DataRegion query={q} label="Revision history" hideFreshness isEmpty={(d) => d.items.length === 0} empty={<p className="text-sm text-fg-muted">No revisions recorded.</p>}>
          {(d) => (
            <Table>
              <caption className="sr-only">Revisions of this finding, oldest first</caption>
              <THead>
                <TR>
                  <TH className="w-20">Revision</TH>
                  <TH>When</TH>
                  <TH>Change</TH>
                  <TH>By</TH>
                </TR>
              </THead>
              <TBody>
                {d.items.map((r) => (
                  <TR key={r.revision} aria-current={r.revision === f.revision ? 'true' : undefined}>
                    <TD className="tabular-nums">
                      {r.revision}
                      {r.revision === f.revision ? <span className="ml-1 text-xs text-fg-muted">(current)</span> : null}
                    </TD>
                    <TD className="whitespace-nowrap">{formatAbsolute(r.revised_at)}</TD>
                    <TD>{changeLabel(r.change)}</TD>
                    <TD>
                      <SafeText value={actorLabel(r.actor)} max={120} />
                    </TD>
                  </TR>
                ))}
              </TBody>
            </Table>
          )}
        </DataRegion>
    </AccordionItem>
  );
}

type TimelineItem = { at: string; kind: string; text: React.ReactNode; key: string };

function Timeline({ finding: f }: { finding: S.Finding }) {
  const obs = useQuery(findingObservations(f.finding_id));
  const revs = useQuery(findingRevisions(f.finding_id));
  const now = useNow();
  const items = React.useMemo<TimelineItem[]>(() => {
    const out: TimelineItem[] = [
      { at: f.first_observed_at, kind: 'Observed', text: 'First observed', key: 'first' },
      { at: f.last_observed_at, kind: 'Observed', text: 'Last observed', key: 'last' },
    ];
    for (const o of obs.data?.items ?? []) {
      out.push({
        at: o.window.start,
        kind: 'Observation',
        key: `o-${o.observation_id}`,
        text: (
          <>
            <SafeText value={o.signal_type} mono max={80} /> from <SafeText value={o.detector_id} mono max={60} /> · score {Number.isFinite(o.score) ? o.score.toFixed(2) : '?'}
            {o.score_calibrated ? ' (calibrated)' : ''}
          </>
        ),
      });
    }
    for (const r of revs.data?.items ?? []) {
      out.push({ at: r.revised_at, kind: `Revision ${String(r.revision)}`, key: `r-${String(r.revision)}`, text: `${changeLabel(r.change)} · ${actorLabel(r.actor)}` });
    }
    return out.sort((a, b) => Date.parse(a.at) - Date.parse(b.at));
  }, [f, obs.data, revs.data]);
  return (
    <AccordionItem storageKey="sfd.finding.timeline" title="Timeline" icon={ScrollText} summary={`${String(items.length)} events, oldest first`}>
        {obs.isError ? <p className="mb-2 text-xs text-warn-fg">Observations could not be loaded; the timeline is partial.</p> : null}
        <ol className="relative space-y-2 border-l border-border pl-4">
          {items.map((it) => (
            <li key={it.key} className="relative text-sm">
              <span aria-hidden="true" className="absolute top-1.5 -left-[1.3rem] size-2 rounded-full bg-border-strong" />
              <time dateTime={it.at} className="mr-2 text-xs whitespace-nowrap text-fg-muted" title={formatRelative(it.at, now)}>
                {formatAbsolute(it.at)}
              </time>
              <span className="mr-1.5 text-xs font-medium text-fg-muted">{it.kind}</span>
              <span>{it.text}</span>
            </li>
          ))}
        </ol>
    </AccordionItem>
  );
}

function FindingInvestigations({ detail }: { detail: S.FindingDetail }) {
  const access = useAccess();
  const client = useQueryClient();
  const navigate = useNavigate();
  const start = useMutation({
    mutationFn: () =>
      call(
        api.POST('/v1/investigations', {
          params: { header: { 'Idempotency-Key': newIdempotencyKey() } },
          body: { finding_id: detail.finding.finding_id },
        }),
        S.StartInvestigationResult,
      ),
    onSuccess: (r) => {
      if (r.result === 'refused') toast({ tone: 'danger', title: 'Investigation not started', detail: r.reason ?? undefined });
      else {
        toast({ tone: 'ok', title: r.result === 'existing' ? 'An investigation is already running' : 'Investigation started' });
        if (r.investigation_id) void navigate({ to: '/investigations/$investigationId', params: { investigationId: r.investigation_id } });
      }
    },
    onError: (e) => toast({ tone: 'danger', title: 'Investigation not started', detail: describeError(e).message }),
    onSettled: () => void client.invalidateQueries({ queryKey: qk.findings.detail(detail.finding.finding_id) }),
  });
  return (
    <AccordionItem
      storageKey="sfd.finding.investigations"
      title="Investigations"
      icon={Telescope}
      defaultOpen
      summary={String(detail.investigations.length)}
      data-testid="finding-investigations"
    >
      <div className="space-y-2">
        {detail.analysis_explanation ? (
          <p className="text-sm">
            <SafeText value={detail.analysis_explanation.message} max={1000} />
          </p>
        ) : null}
        {detail.investigations.length === 0 ? (
          <p className="text-sm text-fg-muted">No investigations for this finding.</p>
        ) : (
          <ul className="space-y-1.5 text-sm">
            {detail.investigations.map((i) => (
              <li key={i.investigation_id} className="flex flex-wrap items-center gap-2">
                <Link to="/investigations/$investigationId" params={{ investigationId: i.investigation_id }}>
                  <SafeText value={i.investigation_id} mono max={40} expandable={false} />
                </Link>
                <span className="text-xs text-fg-muted">
                  {humanize(i.status)} · {humanize(i.stage)} · {formatAbsolute(i.updated_at)}
                </span>
              </li>
            ))}
          </ul>
        )}
        {access.can('start_investigations') ? (
          <Button variant="secondary" onClick={() => start.mutate()} disabled={start.isPending}>
            Start an investigation
          </Button>
        ) : null}
      </div>
    </AccordionItem>
  );
}

function CaseMemory({ finding: f }: { finding: S.Finding }) {
  const q = useQuery({ ...caseRecord(f.finding_id), retry: false });
  const missing = q.error instanceof ApiError && q.error.kind === 'not_found';
  return (
    <AccordionItem storageKey="sfd.finding.case" title="Case memory" icon={Archive} defaultOpen data-testid="finding-case">
      <div className="space-y-1.5 text-sm">
        <p className="text-xs text-fg-muted">What later investigations of similar findings are shown.</p>
        {q.isPending ? (
          <Skeleton className="h-4 w-2/3" />
        ) : q.data ? (
          <>
            <CaseReviewBadge c={q.data} />
            {q.data.model_conclusion ? (
              <p className="text-xs text-fg-muted">
                {q.data.verdict ? 'Model conclusion (unreviewed)' : 'The model\u2019s decision'}: {humanize(q.data.model_conclusion.decision).toLowerCase()}
              </p>
            ) : null}
            <Link to="/knowledge/cases/$caseId" params={{ caseId: q.data.case_id }}>
              Open the case
            </Link>
          </>
        ) : missing ? (
          <p className="text-fg-muted">No case is recorded for this finding yet. One is written when an investigation finishes, or when the finding is closed or given feedback.</p>
        ) : (
          <ErrorPanel error={q.error} what="the case" onRetry={() => void q.refetch()} />
        )}
      </div>
    </AccordionItem>
  );
}
