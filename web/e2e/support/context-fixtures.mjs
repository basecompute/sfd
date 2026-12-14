import { iso, seedInvestigations } from './fixtures.mjs';

const MIN = 60_000;
const DAY = 24 * 60 * MIN;
export const HOSTILE = '<img src=x onerror="window.__pwned=1">‮gnp.exe [click](javascript:alert(1))';

const recurrence = {
  kind: 'recurrence',
  signal_type: 'network-security.outbound-volume',
  prior_occurrences: 9,
  distinct_days: 7,
  days_at_same_time_of_day: 6,
  minute_of_day: 135,
  time_of_day_tolerance_minutes: 60,
  peer: '198.51.100.77',
  magnitude_median_milli: 598000,
  magnitude_factor_milli: 2000,
  first_prior_at: iso(9 * DAY),
  last_prior_at: iso(1 * DAY),
};

const changeRecord = {
  kind: 'change_record',
  change_id: 'CHG-2210',
  change_kind: 'deployment',
  starts_at: iso(120 * MIN),
  ends_at: iso(20 * MIN),
  source_id: 'ci',
};

function disposition(state, basis, factRef, extra = {}) {
  return {
    kind: 'likely_benign',
    state,
    basis,
    fact_ref: factRef,
    set_at: iso(25 * MIN),
    recommended_by: { stage: 'triage', model: 'local/small', investigation_id: 'inv_swarm_1' },
    ...extra,
  };
}

/** Marks seeded findings: one unconfirmed, one confirmed, one cleared. */
export function applyDispositions(findings) {
  const set = (id, patch) => {
    const f = findings.find((x) => x.finding_id === id);
    if (f) Object.assign(f, patch);
  };
  set('fnd_vol_1013', { disposition: disposition('active', recurrence, 'k1'), priority: 'low' });
  set('fnd_tput_n1', {
    disposition: disposition('confirmed', changeRecord, 'g1', { confirmed: { at: iso(10 * MIN), by: 'user:usr_operator' } }),
    priority: 'low',
  });
  set('fnd_newdest_77', {
    disposition: disposition('cleared', recurrence, 'k1', {
      cleared: { at: iso(5 * MIN), by: { kind: 'engine', component: 'incident-linker' }, reason: 'concurrent_finding', detail: 'fnd_exfil_1013 joined inc_ctx_office on host:10.0.0.13' },
    }),
    priority: 'normal',
  });
}

function member(f, reason, likelyBenign = false) {
  return {
    finding_id: f.finding_id,
    title: f.title,
    finding_type: f.type,
    pack_id: f.pack_id,
    severity: f.severity,
    status: f.status,
    classification: f.classification ?? 'unknown',
    likely_benign: likelyBenign,
    first_activity: f.first_observed_at,
    last_activity: f.last_observed_at,
    joined_at: f.created_at,
    reason,
  };
}

export function seedIncidents(findings) {
  const by = (id) => findings.find((f) => f.finding_id === id);
  const office = [
    member(by('fnd_newdest_77'), { kind: 'origin', keys: [] }),
    member(by('fnd_vol_1013'), { kind: 'shared_entity', keys: ['host:10.0.0.13'], with: 'fnd_newdest_77' }, true),
    member(by('fnd_exfil_1013'), { kind: 'shared_indicator', keys: ['ipv4:198.51.100.77', HOSTILE], with: 'fnd_newdest_77' }),
  ];
  const node = [
    member(by('fnd_thermal_n1'), { kind: 'origin', keys: [] }),
    member(by('fnd_tput_n1'), { kind: 'shared_entity', keys: ['inference_node:node-1'], with: 'fnd_thermal_n1' }, true),
  ];
  const secret = [member(by('fnd_restricted_gpu'), { kind: 'origin', keys: [] })];
  const incident = (id, members, classification, severity) => ({
    incident: {
      incident_id: id,
      severity,
      classification,
      member_count: members.length,
      packs: [...new Set(members.map((m) => m.pack_id))],
      first_activity: members.map((m) => m.first_activity).sort()[0],
      last_activity: members.map((m) => m.last_activity).sort().at(-1),
      created_at: iso(29 * MIN),
      updated_at: iso(5 * MIN),
    },
    members,
  });
  return [incident('inc_ctx_office', office, 'internal', 'high'), incident('inc_ctx_node', node, 'internal', 'high'), incident('inc_ctx_secret', secret, 'restricted', 'critical')];
}

const share = { model_calls: 2, tokens: 12000, tool_calls: 2, wall_seconds: 45 };

function specialist(role, over = {}) {
  return {
    role,
    selected_for: "the finding's own signal network-security",
    status: 'valid',
    model: 'local/reasoning',
    model_calls: 1,
    tool_calls: 0,
    input_tokens: 1800,
    output_tokens: 220,
    duration_ms: 4200,
    share,
    ...over,
  };
}

/** A decided swarm with a disagreement and a restricted report, and one that missed its quorum. */
export function seedSwarmInvestigations() {
  const base = seedInvestigations()[0];
  const t = iso(18 * MIN);
  const make = (id, findingId, swarm, extra = {}) => {
    const detail = structuredClone(base.detail);
    detail.investigation = { ...detail.investigation, investigation_id: id, incomplete_reason: null, result_refs: [findingId], created_at: t, updated_at: t, completed_at: t, ...(extra.investigation ?? {}) };
    Object.assign(detail, { finding_id: findingId, stage: 'deep-local', mandatory: false, sampled_for_review: false, notes: [], assessments: [], contributions: [], stages: [], swarm, ...(extra.detail ?? {}) });
    const analysis = detail.outcome.analysis_state;
    return { summary: { ...base.summary, investigation_id: id, finding_id: findingId, stage: 'deep-local', analysis_state: analysis, sampled_for_review: false, created_at: t, updated_at: t }, detail, approvals: [] };
  };
  const decided = {
    stage: 'deep-local',
    started_at: t,
    engaged: true,
    quorum: 2,
    rounds: 2,
    reports_complete: true,
    lead_share: { model_calls: 1, tokens: 8000, tool_calls: 0, wall_seconds: 30 },
    disagreement: true,
    disagreements: ['network leans harmful; historian leans benign'],
    lead_disagreements: [HOSTILE, 'The network specialist reads the new destination as staging; the historian reads it as the nightly backup.'],
    outcome: 'decided',
    specialists: [
      specialist('network', {
        tool_calls: 1,
        input_tokens: 3600,
        output_tokens: 410,
        model_calls: 2,
        notes: ['second round ran: 1 evidence request answered'],
        report: {
          classification: 'internal',
          facts: [{ claim: '612 MB left host:10.0.0.13 for 198.51.100.77 in 15 minutes.', evidence_refs: ['ev_vol_1013'] }],
          hypotheses: [{ claim: HOSTILE, status: 'unconfirmed', evidence_refs: [], reason: 'the citation did not resolve to evidence' }],
          undetermined: ['Which process opened the connections.'],
          leaning: 'harmful',
          leaning_applied: 'harmful',
          leaning_evidence: ['ev_vol_1013'],
          severity_estimate: 'high',
          adjustments: ['fact 2 demoted to a hypothesis: no usable evidence cited'],
        },
      }),
      specialist('historian', {
        selected_for: 'a host recurrence fact or change record',
        duration_ms: 950,
        report: {
          classification: 'internal',
          facts: [],
          hypotheses: [{ claim: 'The transfer matches the nightly backup seen on seven earlier days.', status: 'supported', evidence_refs: [] }],
          undetermined: [],
          leaning: 'benign',
          leaning_applied: 'benign',
          leaning_host_facts: ['k1'],
          severity_estimate: null,
        },
      }),
      specialist('threat_intel', {
        selected_for: 'the incident holds indicators and a knowledge lookup is offered',
        tool_calls: 2,
        report: {
          classification: 'restricted',
          facts: [{ claim: 'RESTRICTED-MARKER the destination is on a partner watch list.', evidence_refs: ['ev_restricted'] }],
          hypotheses: [],
          undetermined: [],
          leaning: 'benign',
          leaning_applied: 'inconclusive',
          severity_estimate: null,
        },
      }),
      specialist('backup-jobs', { pack: 'network-security', selected_for: 'a pack-declared role matched signal network-security.outbound', status: 'timed_out', reason: 'call_timeout', model: null, input_tokens: 0, output_tokens: 0, duration_ms: 45000 }),
    ],
  };
  const dispositions = [
    {
      at: t,
      stage: 'deep-local',
      call: 4,
      model: 'local/reasoning',
      recommended: true,
      honoured: false,
      reason: 'specialists_disagree',
      detail: 'valid reports lean both harmful and benign',
      fact_refs: ['k1'],
      host_facts: [
        ['k1', 'supports'],
        ['g1', 'outside_change_window'],
      ],
    },
  ];
  const steps = [
    { seq: 1, kind: 'triage', started_at: t, finished_at: t, outcome: 'succeeded', detail: 'decision request_escalation', model: { provider_id: 'local', model: 'small' }, usage: { input_tokens: 900, output_tokens: 60 } },
    { seq: 2, kind: 'tool_call', started_at: t, finished_at: t, outcome: 'succeeded', tool: 'knowledge_lookup', detail: 'source reputation: withheld (above_ceiling)' },
    { seq: 3, kind: 'tool_call', started_at: t, finished_at: t, outcome: 'succeeded', tool: 'similar_cases', detail: '2 cases: 1 operator_verdict, 1 unreviewed' },
  ];
  const notMet = {
    stage: 'deep-local',
    started_at: t,
    engaged: true,
    quorum: 2,
    rounds: 1,
    reports_complete: true,
    lead_share: { model_calls: 1, tokens: 8000, tool_calls: 0, wall_seconds: 30 },
    disagreement: false,
    outcome: 'quorum_not_met',
    specialists: [
      specialist('ai_operations', { report: { classification: 'internal', facts: [], hypotheses: [], undetermined: ['Whether the throttle was commanded.'], leaning: 'inconclusive', leaning_applied: 'inconclusive', severity_estimate: null } }),
      specialist('historian', { selected_for: 'a host recurrence fact or change record', status: 'invalid_output', reason: 'invalid_output', model: null }),
    ],
  };
  const complete = { status: 'completed', analysis_state: 'complete', incomplete_reason: null, reason: 'finding_emitted', at: t };
  const incomplete = { status: 'completed', analysis_state: 'incomplete', incomplete_reason: 'invalid_model_output', reason: 'swarm_quorum_not_met', at: t };
  return [
    make('inv_swarm_1', 'fnd_vol_1013', decided, { investigation: { step_records: steps }, detail: { dispositions, outcome: complete } }),
    make('inv_swarm_2', 'fnd_thermal_n1', notMet, { investigation: { incomplete_reason: 'invalid_model_output' }, detail: { outcome: incomplete, notes: ['swarm quorum not met: no lead decision'] } }),
    make('inv_single_3', 'fnd_tput_n1', { ...notMet, engaged: false, not_engaged_reason: 'too_few_roles', specialists: [], outcome: null }, { detail: { outcome: complete } }),
  ];
}

export function seedKnowledgeSources() {
  const src = (source_id, kind, over = {}) => ({ source_id, kind, configured: true, enabled: true, mode: 'local', max_classification: 'public', stale: false, records: 0, loaded_at: null, last_attempt_at: null, last_error: null, origin: null, content_hash: null, reachable: null, breaker: null, refreshable: false, ...over });
  return [
    src('attack', 'mitre_attack', { records: 823, loaded_at: iso(3 * 60 * MIN), last_attempt_at: iso(3 * 60 * MIN), origin: 'file', content_hash: 'sha256:aa11', refreshable: true }),
    src('kev', 'cisa_kev', { mode: 'local_then_live', records: 1204, loaded_at: iso(9 * DAY), last_attempt_at: iso(2 * 60 * MIN), stale: true, last_error: 'download failed: connection refused', origin: 'url', reachable: true, breaker: 'closed', refreshable: true }),
    src('reputation', 'http_lookup', { mode: 'live', max_classification: 'internal', reachable: false, breaker: 'open' }),
    src('assets', 'asset_inventory', { records: 212, loaded_at: iso(40 * MIN), last_attempt_at: iso(40 * MIN), origin: 'file', refreshable: true }),
    src('facts', 'environment_facts'),
    src('old-feed', 'indicator_feed', { configured: false, enabled: null, mode: null, max_classification: null, stale: null, records: 40, loaded_at: iso(60 * DAY), origin: 'import' }),
  ];
}

export function seedFacts() {
  const fact = (fact_id, status, statement, over = {}) => ({
    fact_id,
    status,
    scope: { entity_type: 'host', match_kind: 'exact', value: '10.0.0.13' },
    statement,
    author: status === 'confirmed' ? 'user:usr_operator' : 'model-stage',
    classification: 'internal',
    created_at: iso(3 * 60 * MIN),
    ...over,
  });
  const provenance = { investigation_id: 'inv_swarm_1', stage: 'deep-local', model: 'local/reasoning', finding_id: 'fnd_vol_1013' };
  return [
    fact('fct_backup', 'confirmed', 'host 10.0.0.13 is the office backup server; it uploads nightly at 02:15 UTC.', { expires_at: iso(-90 * DAY) }),
    fact('fct_gpu_prefix', 'confirmed', 'Nodes named node-* are the inference fleet in DC1.', { scope: { entity_type: 'inference_node', match_kind: 'prefix', value: 'node-' }, author: 'cli:ops' }),
    fact('fct_secret', 'confirmed', 'RESTRICTED-MARKER payroll host.', { classification: 'restricted' }),
    fact('fct_prop_1', 'proposed', 'host 10.0.0.13 sends its backups to 198.51.100.77.', { provenance, expires_at: iso(-30 * DAY), created_at: iso(17 * MIN) }),
    fact('fct_prop_hostile', 'proposed', HOSTILE, { provenance: { ...provenance, model: null, finding_id: null }, expires_at: iso(-29 * DAY), created_at: iso(16 * MIN) }),
    fact('fct_rejected', 'rejected', 'host 10.0.0.13 is a domain controller.', { provenance, decided_at: iso(60 * MIN), decided_by: 'user:usr_operator' }),
  ];
}

export function seedCases(findings) {
  const by = (id) => findings.find((f) => f.finding_id === id);
  const make = (findingId, over = {}) => {
    const f = by(findingId);
    return {
      case_id: findingId.replace(/^fnd_/, 'case_'),
      finding_id: findingId,
      finding_type: f.type,
      finding_status: f.status,
      pack_id: f.pack_id,
      severity: f.severity,
      classification: f.classification ?? 'unknown',
      signal_types: ['network-security.outbound-volume'],
      entities: f.entities,
      indicators: ['ip:198.51.100.77'],
      created_at: iso(20 * MIN),
      updated_at: iso(10 * MIN),
      ...over,
    };
  };
  return [
    make('fnd_tput_n1', {
      signal_types: ['compute-infrastructure.throughput'],
      indicators: [],
      investigation_id: 'inv_single_3',
      verdict: 'benign',
      verdict_at: iso(10 * MIN),
      verdict_by: 'user:usr_operator',
      model_conclusion: { at: iso(18 * MIN), decision: 'finding_emitted', stage: 'deep-local', model: 'local/reasoning', summary: 'Throughput dropped during the rolling update.' },
      disposition: (({ basis: _b, ...d }) => d)(disposition('confirmed', changeRecord, 'g1', { confirmed: { at: iso(10 * MIN), by: 'user:usr_operator' } })),
    }),
    make('fnd_vol_1013', {
      investigation_id: 'inv_swarm_1',
      model_conclusion: { at: iso(18 * MIN), decision: 'dismissed', stage: 'deep-local', model: 'local/reasoning', summary: HOSTILE },
      disposition: (({ basis: _b, ...d }) => d)(disposition('active', recurrence, 'k1')),
      updated_at: iso(12 * MIN),
    }),
    make('fnd_restricted_gpu', { signal_types: [], indicators: [], updated_at: iso(14 * MIN) }),
  ];
}

export const KNOWLEDGE_PROBLEMS = [
  { kind: 'knowledge.source_unreachable', severity: 'warning', subject: 'knowledge:reputation', message: 'live lookups are failing (timeout); breaker open; investigations get `unavailable`', since: iso(12 * MIN) },
  { kind: 'knowledge.source_stale', severity: 'warning', subject: 'knowledge:kev', message: 'the dataset was last loaded 9 days ago (last error: download failed: connection refused)', since: iso(6 * DAY) },
];
