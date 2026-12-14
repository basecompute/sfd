/** The swarm of an escalated stage: the specialists the host selected, what each reported, the quorum, the disagreements and what the lead decided. */
import { CircleAlert, CircleCheck, CircleDashed, CircleHelp, CircleX, Hourglass, Scale, ShieldQuestion, TriangleAlert, Users, type LucideIcon } from 'lucide-react';
import type * as S from '@/api/schemas';
import { Pill, severityLabel, type Tone } from '@/components/indicators';
import { SafeText } from '@/components/safe-text';
import { Alert } from '@/components/ui/alert';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { humanize } from '@/lib/text';
import { formatAbsolute } from '@/lib/time';
import { ModelText } from './shared';

const ROLES: Record<string, string> = {
  network: 'Network',
  identity_endpoint: 'Identity and endpoint',
  cloud: 'Cloud',
  ai_operations: 'AI operations',
  threat_intel: 'Threat intelligence',
  historian: 'Historian',
};
export function roleLabel(role: string): string {
  return ROLES[role] ?? humanize(role);
}

const STATUS: Record<string, { label: string; tone: Tone; icon: LucideIcon }> = {
  pending: { label: 'Pending', tone: 'neutral', icon: Hourglass },
  needs_round: { label: 'Waiting for its second round', tone: 'neutral', icon: Hourglass },
  valid: { label: 'Valid report', tone: 'ok', icon: CircleCheck },
  invalid_output: { label: 'Invalid output', tone: 'danger', icon: CircleX },
  failed: { label: 'Failed', tone: 'danger', icon: CircleX },
  timed_out: { label: 'Timed out', tone: 'warn', icon: Hourglass },
  skipped: { label: 'Skipped', tone: 'neutral', icon: CircleDashed },
};

const LEANING: Record<string, { label: string; tone: Tone; icon: LucideIcon }> = {
  harmful: { label: 'Leans harmful', tone: 'high', icon: TriangleAlert },
  benign: { label: 'Leans benign', tone: 'low', icon: ShieldQuestion },
  inconclusive: { label: 'Inconclusive', tone: 'neutral', icon: CircleHelp },
};

export function validReports(swarm: S.Swarm): number {
  return swarm.specialists.filter((s) => s.status === 'valid').length;
}

/** Quorum in words: "2 of 3 reports valid; quorum 2: met". */
export function quorumText(swarm: S.Swarm): string {
  const valid = validReports(swarm);
  const n = swarm.specialists.length;
  const settled = swarm.reports_complete || swarm.outcome != null;
  const verdict = swarm.outcome === 'quorum_not_met' ? 'not met' : valid >= swarm.quorum ? 'met' : settled ? 'not met' : 'not reached yet';
  return `${String(valid)} of ${String(n)} ${n === 1 ? 'report' : 'reports'} valid; quorum ${String(swarm.quorum)}: ${verdict}`;
}

export function durationText(ms: number): string {
  if (ms < 1000) return `${String(Math.round(ms))} ms`;
  const s = ms / 1000;
  return s < 60 ? `${s.toFixed(1)} s` : `${String(Math.floor(s / 60))} min ${String(Math.round(s % 60))} s`;
}

function Claims({ title, claims, classification }: { title: string; claims: S.ContributedClaim[]; classification: string }) {
  if (claims.length === 0) return null;
  return (
    <section aria-label={title}>
      <h5 className="text-xs font-semibold text-fg-muted">
        {title} ({claims.length})
      </h5>
      <ul className="mt-1 space-y-1.5">
        {claims.map((c, i) => (
          <li key={i} className="space-y-0.5">
            <ModelText text={c.claim} withheld={null} classification={classification} label="Specialist report (model-written, unverified)" />
            {c.status || c.reason || c.evidence_refs.length ? (
              <p className="flex flex-wrap gap-x-2 text-xs text-fg-muted">
                {c.status ? <span>Status: {humanize(c.status).toLowerCase()}</span> : null}
                {c.reason ? (
                  <span>
                    Why: <SafeText value={c.reason} max={300} />
                  </span>
                ) : null}
                {c.evidence_refs.length ? (
                  <span>
                    Evidence: <SafeText value={c.evidence_refs.join(', ')} mono max={300} />
                  </span>
                ) : null}
              </p>
            ) : null}
          </li>
        ))}
      </ul>
    </section>
  );
}

function Report({ report }: { report: S.SwarmReport }) {
  if (report.withheld) {
    return <ModelText text={null} withheld={report.withheld} classification={report.withheld.classification} label="Specialist report (model-written, unverified)" />;
  }
  const empty = report.facts.length + report.hypotheses.length + report.undetermined.length === 0;
  return (
    <div className="space-y-2" data-testid="specialist-report">
      {empty ? <p className="text-xs text-fg-muted">The report states no facts, hypotheses or open questions.</p> : null}
      <Claims title="Facts (citations resolved to evidence)" claims={report.facts} classification={report.classification} />
      <Claims title="Hypotheses" claims={report.hypotheses} classification={report.classification} />
      {report.undetermined.length ? (
        <section aria-label="Could not determine">
          <h5 className="text-xs font-semibold text-fg-muted">Could not determine ({report.undetermined.length})</h5>
          <ul className="mt-1 space-y-1.5">
            {report.undetermined.map((u, i) => (
              <li key={i}>
                <ModelText text={u} withheld={null} classification={report.classification} label="Specialist report (model-written, unverified)" />
              </li>
            ))}
          </ul>
        </section>
      ) : null}
    </div>
  );
}

function Specialist({ s }: { s: S.SwarmSpecialist }) {
  const st = STATUS[s.status] ?? { label: humanize(s.status), tone: 'neutral' as Tone, icon: CircleHelp };
  const r = s.report ?? null;
  const lean = r ? (LEANING[r.leaning_applied] ?? { label: `Leaning: ${humanize(r.leaning_applied).toLowerCase()}`, tone: 'neutral' as Tone, icon: CircleHelp }) : null;
  const adjustments = [...(r?.adjustments ?? []), ...s.notes];
  return (
    <li className="space-y-2 rounded-md border border-border p-3" data-testid="specialist" data-role={s.role} data-status={s.status}>
      <div className="flex flex-wrap items-center gap-2 text-sm">
        <strong className="font-semibold">
          <SafeText value={roleLabel(s.role)} max={80} expandable={false} />
        </strong>
        {s.pack ? (
          <span className="text-xs text-fg-muted">
            role declared by pack <SafeText value={s.pack} mono max={60} expandable={false} />
          </span>
        ) : null}
        <Pill tone={st.tone} icon={st.icon} label={st.label} />
        {lean ? <Pill tone={lean.tone} icon={lean.icon} label={lean.label} title="The leaning as the host counts it" /> : null}
        {r?.severity_estimate ? <span className="text-xs text-fg-muted">severity estimate: {severityLabel(r.severity_estimate).toLowerCase()}</span> : null}
      </div>
      <p className="text-xs">
        <span className="text-fg-muted">Why selected: </span>
        <SafeText value={s.selected_for} max={300} />
      </p>
      {s.status !== 'valid' && s.reason ? (
        <p className="text-xs text-danger-fg" data-testid="specialist-reason">
          Reason: {humanize(s.reason).toLowerCase()}. This specialist's work does not count towards the quorum.
        </p>
      ) : null}
      {r && r.leaning !== r.leaning_applied ? (
        <p className="text-xs" data-testid="leaning-adjusted">
          Stated leaning: {humanize(r.leaning).toLowerCase()}; the host counts it as {humanize(r.leaning_applied).toLowerCase()} (no supporting references, or the finding must always be reported).
        </p>
      ) : null}
      <dl className="grid grid-cols-2 gap-x-4 gap-y-1 text-xs sm:grid-cols-4">
        <div>
          <dt className="text-fg-muted">Model</dt>
          <dd>{s.model ? <SafeText value={s.model} mono max={80} expandable={false} /> : '—'}</dd>
        </div>
        <div>
          <dt className="text-fg-muted">Tokens in / out</dt>
          <dd className="tabular-nums" data-testid="specialist-tokens">
            {s.input_tokens} / {s.output_tokens}
          </dd>
        </div>
        <div>
          <dt className="text-fg-muted">Duration</dt>
          <dd className="tabular-nums">{durationText(s.duration_ms)}</dd>
        </div>
        <div>
          <dt className="text-fg-muted">Model calls · lookups</dt>
          <dd className="tabular-nums">
            {s.model_calls} · {s.tool_calls}
          </dd>
        </div>
        <div className="col-span-2 sm:col-span-4">
          <dt className="text-fg-muted">Its share of the budget</dt>
          <dd className="tabular-nums">
            {s.share.tokens} tokens, {s.share.model_calls} model {s.share.model_calls === 1 ? 'call' : 'calls'}, {s.share.tool_calls} {s.share.tool_calls === 1 ? 'lookup' : 'lookups'}, {s.share.wall_seconds} s
          </dd>
        </div>
      </dl>
      {r ? <Report report={r} /> : <p className="text-xs text-fg-muted">No validated report.</p>}
      {adjustments.length ? (
        <section aria-label="Adjusted by the host" data-testid="specialist-adjustments">
          <h5 className="text-xs font-semibold text-fg-muted">Adjusted or noted by the host ({adjustments.length})</h5>
          <ul className="mt-1 list-disc pl-4 text-xs">
            {adjustments.map((a, i) => (
              <li key={i}>
                <SafeText value={a} max={300} />
              </li>
            ))}
          </ul>
        </section>
      ) : null}
    </li>
  );
}

export function SwarmCard({ swarm, outcome, classification }: { swarm: S.Swarm; outcome: S.InvestigationDetail['outcome']; classification: string }) {
  const decided = swarm.outcome === 'decided';
  return (
    <Card data-testid="swarm" data-outcome={swarm.outcome ?? 'running'}>
      <CardHeader>
        <CardTitle className="flex items-center gap-1.5">
          <Users aria-hidden="true" className="size-4" /> Specialist team
        </CardTitle>
        <span className="text-xs text-fg-muted">
          {humanize(swarm.stage)} stage, started {formatAbsolute(swarm.started_at)} · the host chose the team; reports are model-written and unverified
        </span>
      </CardHeader>
      <CardContent className="space-y-3">
        {!swarm.engaged ? (
          <Alert tone="neutral" data-testid="swarm-not-engaged">
            <CircleDashed aria-hidden="true" />
            <span>
              The team was not used{swarm.not_engaged_reason ? <>: <SafeText value={humanize(swarm.not_engaged_reason).toLowerCase()} max={200} /></> : null}. The single investigator ran this stage
              instead.
            </span>
          </Alert>
        ) : (
          <>
            <Alert tone={swarm.outcome === 'quorum_not_met' ? 'warn' : decided ? 'ok' : 'neutral'} data-testid="swarm-outcome">
              <Scale aria-hidden="true" />
              <span>
                <strong className="font-semibold">{quorumText(swarm)}.</strong>{' '}
                {swarm.outcome === 'quorum_not_met'
                  ? 'No lead call was made. The investigation is incomplete and the finding is left exactly as the deterministic stages wrote it.'
                  : decided
                    ? `The lead reconciled the reports and decided${outcome ? `: ${humanize(outcome.reason).toLowerCase()}` : ''}. The host applies a lead decision like any model stage's: it never closes a finding or lowers its severity.`
                    : `Still running: ${String(swarm.rounds)} ${swarm.rounds === 1 ? 'round' : 'rounds'} completed${swarm.reports_complete ? ', reports settled' : ''}.`}
              </span>
            </Alert>
            {swarm.disagreement ? (
              <Alert tone="warn" data-testid="swarm-disagreement">
                <CircleAlert aria-hidden="true" />
                <span>
                  <strong className="font-semibold">The specialists disagree:</strong> valid reports lean both harmful and benign. The host refuses a likely-benign mark for this investigation.
                </span>
              </Alert>
            ) : null}
            {swarm.disagreements.length ? (
              <section aria-label="Disagreements the host found" data-testid="swarm-host-disagreements">
                <h4 className="text-xs font-semibold text-fg-muted">Disagreements the host found ({swarm.disagreements.length})</h4>
                <ul className="mt-1 list-disc pl-4 text-sm">
                  {swarm.disagreements.map((x, i) => (
                    <li key={i}>
                      <SafeText value={x} max={400} />
                    </li>
                  ))}
                </ul>
              </section>
            ) : null}
            {swarm.lead_disagreements.length ? (
              <section aria-label="Disagreements the lead listed" data-testid="swarm-lead-disagreements" className="space-y-1.5">
                <h4 className="text-xs font-semibold text-fg-muted">Disagreements the lead listed ({swarm.lead_disagreements.length})</h4>
                {swarm.lead_disagreements.map((x, i) => (
                  <ModelText key={i} text={x} withheld={null} classification={classification} label="Lead (model-written, unverified)" />
                ))}
              </section>
            ) : swarm.lead_disagreements_withheld ? (
              <p className="text-xs text-fg-muted" data-testid="swarm-lead-withheld">
                What the lead listed about disagreements is withheld: a specialist report is above your clearance.
              </p>
            ) : decided && swarm.disagreement ? (
              <p className="text-xs text-fg-muted">The lead listed no disagreement where the host found one.</p>
            ) : null}
            <section aria-label="Specialists">
              <h4 className="mb-1.5 text-xs font-semibold text-fg-muted">Specialists ({swarm.specialists.length})</h4>
              <ul className="space-y-3">
                {swarm.specialists.map((s) => (
                  <Specialist key={s.role} s={s} />
                ))}
              </ul>
            </section>
            <p className="text-xs text-fg-muted" data-testid="swarm-lead-share">
              Set aside for the lead: {swarm.lead_share.tokens} tokens, {swarm.lead_share.model_calls} model {swarm.lead_share.model_calls === 1 ? 'call' : 'calls'}, {swarm.lead_share.wall_seconds} s. The team shares
              the investigation's one budget.
            </p>
          </>
        )}
      </CardContent>
    </Card>
  );
}
