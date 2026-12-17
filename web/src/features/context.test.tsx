import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { qk } from '@/api/keys';
import * as S from '@/api/schemas';
import { basisLine, clearReasonText, DispositionBadge, DispositionPanel, dispositionParam, dispositionState, PriorityBadge } from './findings/disposition';
import { linkReasonText, spanMinutes } from './incidents/shared';
import { dispositionOutcomeText, hostFactLabel, knowledgeSteps } from './investigations/host-context';
import { durationText, quorumText, roleLabel, SwarmCard, validReports } from './investigations/swarm';
import { canRefresh, caseReview, expiryFrom, kindLabel, modeInfo, refreshText, scopeText, sourceProblems } from './knowledge/shared';
import { invalidationsFor } from '@/live/invalidation';

const T = '2026-12-12T06:00:00Z';
const HOSTILE = '<img src=x onerror="window.__pwned=1">‮gnp.exe';

const recurrence: S.DispositionBasis = { kind: 'recurrence', prior_occurrences: 9, distinct_days: 7, days_at_same_time_of_day: 6, minute_of_day: 135, peer: '198.51.100.77' };

function disposition(over: Partial<S.Disposition> = {}): S.Disposition {
  return { kind: 'likely_benign', state: 'active', basis: recurrence, fact_ref: 'k1', set_at: T, recommended_by: { stage: 'triage', model: 'local/small', investigation_id: 'inv_1' }, ...over };
}

function finding(over: Partial<S.Finding> = {}): S.Finding {
  return S.Finding.parse({
    schema_version: '1.0',
    finding_id: 'fnd_1',
    revision: 4,
    tenant_id: 't',
    pack_id: 'network-security',
    type: 'security.x',
    title: 'Unusual outbound volume',
    summary: 's',
    severity: 'high',
    confidence: { level: 'low' },
    status: 'open',
    entities: [],
    first_observed_at: T,
    last_observed_at: T,
    analysis_state: 'complete',
    dedupe_key: 'd',
    created_at: T,
    disposition: disposition(),
    priority: 'low',
    ...over,
  });
}

describe('likely-benign disposition', () => {
  it('names the three states; an unknown state reads as unconfirmed, never as confirmed', () => {
    expect(dispositionState(null)).toBeNull();
    expect(dispositionState({ state: 'active' })).toBe('unconfirmed');
    expect(dispositionState({ state: 'confirmed' })).toBe('confirmed');
    expect(dispositionState({ state: 'cleared' })).toBe('cleared');
    expect(dispositionState({ state: 'something_new' })).toBe('unconfirmed');
  });

  it('states the basis in one line for recurrence and change records', () => {
    expect(basisLine(recurrence)).toBe('Recurrence: seen 9 earlier times on 7 days, 6 days at this time of day (02:15 UTC), same destination 198.51.100.77');
    expect(basisLine({ kind: 'recurrence', prior_occurrences: 1, distinct_days: 1 })).toBe('Recurrence: seen 1 earlier time on 1 day');
    const change = basisLine({ kind: 'change_record', change_id: 'CHG-2210', change_kind: 'deployment', source_id: 'ci', starts_at: T, ends_at: T });
    expect(change).toMatch(/^Change record CHG-2210 \(deployment\), .* to .*, recorded by source ci$/);
    expect(basisLine({ kind: 'future_basis' })).toBe('Basis: future basis');
    // Untrusted peer text is neutralised and bounded.
    const hostile = basisLine({ ...recurrence, peer: `${HOSTILE}${'x'.repeat(500)}` });
    expect(hostile).not.toContain('‮');
    expect(hostile.length).toBeLessThan(260);
  });

  it('explains every documented clear reason and passes unknown ones through', () => {
    for (const r of ['operator', 'mandatory_observation', 'severity_critical', 'ineligible_observation', 'different_peer', 'magnitude_out_of_range', 'time_of_day_out_of_range', 'outside_change_window', 'reopened', 'concurrent_finding']) {
      expect(clearReasonText(r)).not.toBe(r.replace(/_/g, ' '));
    }
    expect(clearReasonText('new_reason_code')).toBe('new reason code');
  });

  it('maps filter choices to the list API values', () => {
    expect(dispositionParam('unconfirmed')).toBe('active');
    expect(dispositionParam('confirmed')).toBe('confirmed');
    expect(dispositionParam('cleared')).toBe('cleared');
    expect(dispositionParam('none')).toBe('none');
  });

  it('a priority lowered by a model stage is not shown as a likely-benign mark', () => {
    const low = disposition({ kind: 'low_priority', fact_ref: 'e1', basis: { kind: 'model_assessment', activity_class: 'peer_to_peer', evidence_refs: ['ev_1'], severity: 'medium' } });
    render(<DispositionBadge disposition={low} />);
    expect(screen.getByText('Priority lowered by a model stage')).toBeInTheDocument();
    expect(screen.queryByText(/Likely benign/)).toBeNull();
    expect(basisLine(low.basis)).toBe('Model assessment: recognised as peer to peer, citing 1 evidence item');
  });

  it('badges distinguish unconfirmed, confirmed and cleared; priority shows only when low unless asked', () => {
    const { rerender, container } = render(<DispositionBadge disposition={disposition()} />);
    expect(screen.getByTestId('disposition-badge')).toHaveAttribute('data-state', 'unconfirmed');
    expect(screen.getByText('Likely benign: unconfirmed')).toBeInTheDocument();
    rerender(<DispositionBadge disposition={disposition({ state: 'confirmed' })} />);
    expect(screen.getByText('Likely benign: confirmed by an operator')).toBeInTheDocument();
    rerender(<DispositionBadge disposition={disposition({ state: 'cleared', cleared: { at: T, by: { kind: 'engine' }, reason: 'different_peer' } })} compact />);
    expect(screen.getByText('Likely benign cleared')).toBeInTheDocument();
    expect(container.querySelector('[title*="a later observation went to a different destination"]')).not.toBeNull();
    rerender(<DispositionBadge disposition={null} />);
    expect(screen.queryByTestId('disposition-badge')).toBeNull();
    rerender(<PriorityBadge priority={null} />);
    expect(screen.queryByTestId('priority-badge')).toBeNull();
    rerender(<PriorityBadge priority="low" />);
    expect(screen.getByText('Low priority')).toBeInTheDocument();
    rerender(<PriorityBadge priority={undefined} always />);
    expect(screen.getByText('Normal priority')).toBeInTheDocument();
  });
});

describe('disposition panel', () => {
  const fetchMock = vi.fn<(req: Request) => Promise<Response>>();
  const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
  beforeEach(() => {
    fetchMock.mockReset();
    vi.stubGlobal('fetch', fetchMock);
  });
  afterEach(() => vi.unstubAllGlobals());

  function mount(f: S.Finding, canOperate = true) {
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    client.setQueryData(qk.findings.detail(f.finding_id), { finding: f, synthetic: false, investigations: [], external_assertions: [] });
    render(
      <QueryClientProvider client={client}>
        <DispositionPanel finding={f} canOperate={canOperate} showInvestigationLink={false} />
      </QueryClientProvider>,
    );
    return client;
  }

  it('says an unconfirmed mark only lowers priority, and what confirming does, before anything is sent', async () => {
    const f = finding();
    const client = mount(f);
    expect(screen.getByTestId('disposition-consequence')).toHaveTextContent('this mark only lowers priority');
    expect(screen.getByTestId('disposition-consequence')).toHaveTextContent('outputs stop receiving the finding unless an output opts in');
    await userEvent.click(screen.getByRole('button', { name: 'Confirm likely benign' }));
    const dialog = screen.getByRole('alertdialog');
    expect(dialog).toHaveTextContent('Confirming stops delivery of this finding to outputs, except outputs that opt in');
    expect(fetchMock).not.toHaveBeenCalled();
    fetchMock.mockResolvedValueOnce(json(200, { ...f, revision: 5, disposition: disposition({ state: 'confirmed', confirmed: { at: T, by: 'user:u1' } }) }));
    await userEvent.click(within(dialog).getByRole('button', { name: 'Confirm likely benign' }));
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(1));
    const req = fetchMock.mock.calls[0]![0];
    expect(req.method).toBe('PATCH');
    expect(new URL(req.url).pathname).toBe('/v1/findings/fnd_1');
    expect(req.headers.get('If-Match')).toBe('"4"');
    expect(await req.json()).toEqual({ action: 'confirm_disposition' });
    await waitFor(() => expect(client.getQueryData<S.FindingDetail>(qk.findings.detail('fnd_1'))?.finding.disposition?.state).toBe('confirmed'));
  });

  it('offers only Clear once confirmed, nothing once cleared, and shows why it was cleared', () => {
    mount(finding({ disposition: disposition({ state: 'confirmed', confirmed: { at: T, by: 'user:u1' } }) }));
    expect(screen.queryByRole('button', { name: 'Confirm likely benign' })).toBeNull();
    expect(screen.getByRole('button', { name: 'Clear the mark' })).toBeInTheDocument();
    expect(screen.getByTestId('disposition-consequence')).toHaveTextContent('Outputs no longer receive this finding unless an output opts in');
  });

  it('cleared: reason and host detail as text; no actions', () => {
    mount(finding({ priority: 'normal', disposition: disposition({ state: 'cleared', cleared: { at: T, by: { kind: 'engine' }, reason: 'concurrent_finding', detail: HOSTILE } }) }));
    expect(screen.getByTestId('disposition-cleared')).toHaveTextContent('another finding on the same entity joined its incident');
    expect(screen.getByTestId('disposition-cleared')).toHaveTextContent('<img src=x onerror=');
    expect(document.querySelector('img')).toBeNull();
    expect(screen.queryAllByRole('button')).toHaveLength(0);
  });

  it('non-operators get no buttons', () => {
    mount(finding(), false);
    expect(screen.queryAllByRole('button')).toHaveLength(0);
    expect(screen.getByTestId('disposition-read-only')).toBeInTheDocument();
  });

  it('a revision conflict is reported and the cached finding is left as it was', async () => {
    const f = finding();
    const client = mount(f);
    fetchMock.mockImplementation((req) => Promise.resolve(req.method === 'PATCH' ? json(412, { code: 'revision_conflict', message: 'changed', request_id: 'r', current_revision: 5 }) : json(200, { finding: f, synthetic: false, external_assertions: [], investigations: [] })));
    await userEvent.click(screen.getByRole('button', { name: 'Clear the mark' }));
    await userEvent.click(within(screen.getByRole('alertdialog')).getByRole('button', { name: 'Clear the mark' }));
    await waitFor(() => expect(fetchMock).toHaveBeenCalled());
    expect(client.getQueryData<S.FindingDetail>(qk.findings.detail('fnd_1'))?.finding.disposition?.state).toBe('active');
  });
});

const share = { model_calls: 2, tokens: 100, tool_calls: 1, wall_seconds: 30 };
function swarm(over: Partial<S.Swarm> = {}): S.Swarm {
  return S.Swarm.parse({
    stage: 'deep',
    started_at: T,
    engaged: true,
    quorum: 2,
    rounds: 1,
    reports_complete: true,
    lead_share: share,
    disagreement: false,
    outcome: 'decided',
    specialists: [
      { role: 'network', selected_for: 'own signal', status: 'valid', model_calls: 1, tool_calls: 0, input_tokens: 10, output_tokens: 5, duration_ms: 1500, share, report: { classification: 'internal', leaning: 'harmful', leaning_applied: 'harmful', facts: [{ claim: HOSTILE, evidence_refs: ['ev1'] }] } },
      { role: 'historian', selected_for: 'host fact', status: 'valid', model_calls: 1, tool_calls: 0, input_tokens: 10, output_tokens: 5, duration_ms: 90, share, report: { classification: 'internal', leaning: 'benign', leaning_applied: 'inconclusive' } },
      { role: 'pack-role', pack: 'p', selected_for: 'pack', status: 'failed', reason: 'provider_error', model_calls: 1, tool_calls: 0, input_tokens: 0, output_tokens: 0, duration_ms: 61_000, share },
    ],
    ...over,
  });
}

describe('swarm', () => {
  it('counts valid reports and words the quorum', () => {
    expect(validReports(swarm())).toBe(2);
    expect(quorumText(swarm())).toBe('2 of 3 reports valid; quorum 2: met');
    expect(quorumText(swarm({ outcome: 'quorum_not_met', quorum: 3 }))).toBe('2 of 3 reports valid; quorum 3: not met');
    expect(quorumText(swarm({ outcome: null, reports_complete: false, quorum: 3 }))).toBe('2 of 3 reports valid; quorum 3: not reached yet');
    expect(durationText(90)).toBe('90 ms');
    expect(durationText(1500)).toBe('1.5 s');
    expect(durationText(61_000)).toBe('1 min 1 s');
    expect(roleLabel('identity_endpoint')).toBe('Identity and endpoint');
    expect(roleLabel('backup-jobs')).toBe('Backup jobs');
  });

  it('renders specialists with status, leaning as applied, and report text inertly', () => {
    render(<SwarmCard swarm={swarm({ disagreement: true, disagreements: ['network harmful; historian benign'] })} outcome={{ status: 'completed', analysis_state: 'complete', reason: 'dismissed', at: T }} classification="internal" />);
    expect(screen.getByTestId('swarm-outcome')).toHaveTextContent('The lead reconciled the reports and decided: dismissed');
    expect(screen.getByTestId('swarm-disagreement')).toHaveTextContent('The host refuses a likely-benign mark');
    const rows = screen.getAllByTestId('specialist');
    expect(rows).toHaveLength(3);
    expect(rows[0]).toHaveTextContent('Leans harmful');
    expect(rows[0]).toHaveTextContent('<img src=x onerror=');
    expect(rows[1]).toHaveTextContent('Stated leaning: benign; the host counts it as inconclusive');
    expect(rows[2]).toHaveTextContent('Failed');
    expect(rows[2]).toHaveTextContent('provider error');
    expect(rows[2]).toHaveTextContent('No validated report.');
    expect(document.querySelector('img')).toBeNull();
  });

  it('a withheld report shows the notice and no text; the lead list is said to be withheld', () => {
    const s = swarm({ disagreement: true, lead_disagreements_withheld: true });
    s.specialists[0]!.report = S.SwarmReport.parse({ classification: 'restricted', leaning: 'harmful', leaning_applied: 'harmful', withheld: { reason: 'above_clearance', message: 'above your clearance', classification: 'restricted', clearance: 'internal' } });
    render(<SwarmCard swarm={s} outcome={null} classification="restricted" />);
    expect(screen.getAllByTestId('specialist')[0]).toHaveTextContent('Withheld: classified restricted, above your clearance (internal)');
    expect(screen.getByTestId('swarm-lead-withheld')).toBeInTheDocument();
  });

  it('quorum not met and not engaged are said plainly', () => {
    const { unmount } = render(<SwarmCard swarm={swarm({ outcome: 'quorum_not_met', quorum: 3 })} outcome={null} classification="internal" />);
    expect(screen.getByTestId('swarm-outcome')).toHaveTextContent('No lead call was made');
    unmount();
    render(<SwarmCard swarm={swarm({ engaged: false, not_engaged_reason: 'too_few_roles', specialists: [], outcome: null })} outcome={null} classification="internal" />);
    expect(screen.getByTestId('swarm-not-engaged')).toHaveTextContent('The team was not used: too few roles');
    expect(screen.queryByTestId('swarm-outcome')).toBeNull();
  });
});

describe('host context, incidents, knowledge and cases', () => {
  it('words the host answer to a likely-benign recommendation', () => {
    expect(dispositionOutcomeText({ recommended: false, honoured: false, reason: 'not_recommended' })).toBe('The stage made no likely-benign recommendation');
    expect(dispositionOutcomeText({ recommended: true, honoured: true, reason: 'honoured' })).toBe('Recommended likely benign: accepted by the host');
    expect(dispositionOutcomeText({ recommended: true, honoured: false, reason: 'no_history' })).toBe('Recommended likely benign: refused by the host (no history)');
    expect(hostFactLabel('k1')).toBe('Recurrence fact (k1)');
    expect(hostFactLabel('g2')).toBe('Change record (g2)');
    expect(hostFactLabel('zz')).toBe('zz');
    const step = (seq: number, tool: string | null) => S.StepRecord.parse({ seq, kind: 'tool_call', started_at: T, outcome: 'succeeded', tool });
    expect(knowledgeSteps([step(1, null), step(2, 'similar_cases'), step(3, 'entity_history'), step(4, 'knowledge_lookup')]).map((s) => s.seq)).toEqual([2, 4]);
  });

  it('incident link reasons and spans', () => {
    expect(linkReasonText('origin')).toBe('Founding member');
    expect(linkReasonText('shared_entity')).toBe('Shares an entity');
    expect(linkReasonText('shared_indicator')).toBe('Shares an indicator');
    expect(linkReasonText('new_kind')).toBe('New kind');
    expect(spanMinutes('2026-12-01T05:30:00Z', '2026-12-01T05:45:00Z')).toBe(15);
    expect(spanMinutes('2026-12-01T05:45:00Z', '2026-12-01T05:30:00Z')).toBeNull();
    expect(spanMinutes('nonsense', T)).toBeNull();
  });

  const source = (over: Partial<S.KnowledgeSource> = {}): S.KnowledgeSource => S.KnowledgeSource.parse({ source_id: 'kev', kind: 'cisa_kev', configured: true, enabled: true, mode: 'local', max_classification: 'public', stale: false, records: 3, loaded_at: T, ...over });

  it('knowledge source modes, problems and refreshability', () => {
    expect(modeInfo('local').sends).toBe(false);
    expect(modeInfo('live').sends).toBe(true);
    expect(modeInfo('local_then_live').label).toBe('Local, then live');
    expect(modeInfo(null).label).toBe('Not configured');
    expect(kindLabel('mitre_attack')).toBe('MITRE ATT&CK');
    expect(kindLabel('new_kind')).toBe('New kind');
    expect(sourceProblems(source())).toEqual([]);
    expect(sourceProblems(source({ stale: true, last_error: 'boom' })).map((p) => p.kind)).toEqual(['load_failed', 'stale']);
    expect(sourceProblems(source({ loaded_at: null })).map((p) => p.kind)).toEqual(['never_loaded']);
    expect(sourceProblems(source({ mode: 'live', loaded_at: null }))).toEqual([]);
    expect(sourceProblems(source({ configured: false, enabled: null, mode: null })).map((p) => p.kind)).toEqual(['not_configured']);
    expect(sourceProblems(source({ enabled: false })).map((p) => p.kind)).toEqual(['disabled']);
    const health = [
      { kind: 'knowledge.source_unreachable', severity: 'warning', subject: 'knowledge:kev', message: 'breaker open' },
      { kind: 'knowledge.source_unreachable', severity: 'warning', subject: 'knowledge:other', message: 'x' },
    ];
    expect(sourceProblems(source(), health)).toEqual([]);
    expect(sourceProblems(source({ reachable: false, breaker: 'open' }), health)).toEqual([{ kind: 'unreachable', text: 'Unreachable: breaker open' }]);
    expect(sourceProblems(source({ reachable: false, breaker: 'open' }))).toEqual([{ kind: 'unreachable', text: 'Unreachable: its circuit breaker is open' }]);
    expect(sourceProblems(source({ reachable: false }))).toEqual([{ kind: 'unreachable', text: 'Unreachable: refused by the egress policy' }]);
    expect(canRefresh(source({ refreshable: true }))).toBe(true);
    expect(canRefresh(source())).toBe(false);
    expect(refreshText({ source_id: 'kev', refreshed: true, outcome: 'loaded', records: 1 })).toBe('Refreshed: loaded, 1 record.');
    expect(refreshText({ source_id: 'kev', refreshed: false })).toMatch(/^Nothing to refresh/);
  });

  it('fact scope, expiry choices and case review labels', () => {
    expect(scopeText({ entity_type: 'host', match_kind: 'exact', value: 'a' })).toBe('host');
    expect(scopeText({ entity_type: 'inference_node', match_kind: 'prefix', value: 'node-' })).toBe('every inference node whose id starts with');
    expect(expiryFrom('never')).toBeNull();
    expect(expiryFrom('nonsense')).toBeNull();
    expect(expiryFrom('30d', Date.parse(T))).toBe('2027-01-11T06:00:00.000Z');
    expect(caseReview({ verdict: 'benign', model_conclusion: { at: T, decision: 'dismissed' } })).toEqual({ reviewed: true, label: 'Operator verdict: benign' });
    expect(caseReview({ verdict: 'true_positive', model_conclusion: null }).label).toBe('Operator verdict: true positive');
    expect(caseReview({ verdict: null, model_conclusion: { at: T, decision: 'dismissed' } })).toEqual({ reviewed: false, label: 'Model conclusion, unreviewed' });
    expect(caseReview({ verdict: null, model_conclusion: null })).toEqual({ reviewed: false, label: 'No verdict yet' });
  });

  it('live changes refresh incidents, cases and knowledge', () => {
    const keys = (kind: string, subject_type: string) => invalidationsFor({ type: 'change', id: '1', data: { kind, subject_type, subject_id: 'x' } } as never).map((k) => JSON.stringify(k));
    expect(keys('finding.updated', 'finding')).toEqual(expect.arrayContaining([JSON.stringify(qk.incidents.all), JSON.stringify(qk.cases.all)]));
    expect(keys('investigation.completed', 'investigation')).toContain(JSON.stringify(qk.cases.all));
    expect(keys('incident.updated', 'incident')).toContain(JSON.stringify(qk.incidents.all));
    expect(keys('knowledge.updated', 'knowledge')).toContain(JSON.stringify(qk.knowledge.all));
  });

  it('the wire schemas accept minimal records and default the optional lists', () => {
    const inc = S.IncidentDetail.parse({ incident: { incident_id: 'i', severity: 'high', classification: 'internal', member_count: 1, packs: [], first_activity: T, last_activity: T, created_at: T, updated_at: T }, members: [{ finding_id: 'f', finding_type: 't', pack_id: 'p', severity: 'low', status: 'open', classification: 'internal', likely_benign: false, first_activity: T, last_activity: T, joined_at: T, reason: { kind: 'origin' } }] });
    expect(inc.members[0]!.reason.keys).toEqual([]);
    expect(S.Case.parse({ case_id: 'c', finding_id: 'f', finding_type: 't', finding_status: 'open', pack_id: 'p', severity: 'low', classification: 'internal', created_at: T, updated_at: T }).indicators).toEqual([]);
    expect(S.EnvironmentFact.safeParse({ fact_id: 'x', status: 'proposed' }).success).toBe(false);
    expect(S.InvestigationDetail.shape.swarm.safeParse(undefined).success).toBe(true);
  });
});
