/** Zod schemas for every API response the dashboard renders: validation at the boundary. */
import { z } from 'zod';

const ts = z.string();
const optTs = ts.nullish();
const optStr = z.string().nullish();
const count = z.number();
const json = z.unknown();

export const EntityRef = z.object({ type: z.string(), id: z.string() });
export type EntityRef = z.infer<typeof EntityRef>;

export const TimeRange = z.object({ start: ts, end: ts });

export const Confidence = z.object({ level: z.string(), calibrated: z.boolean().optional().default(false) });

export function page<T extends z.ZodType>(item: T) {
  return z.object({ items: z.array(item), next_cursor: optStr });
}

/** One structured health problem (`HealthProblem`). */
export const HealthProblem = z.object({ kind: z.string(), severity: z.string(), subject: optStr, message: z.string(), since: optTs });
export type HealthProblem = z.infer<typeof HealthProblem>;

export const Fact = z.object({ claim: z.string(), evidence_refs: z.array(z.string()).default([]) });
export const Hypothesis = z.object({
  claim: z.string(),
  status: z.string(),
  evidence_refs: z.array(z.string()).default([]),
});
export const ExternalRef = z.object({
  sink_id: z.string(),
  external_id: z.string(),
  url: optStr,
  delivered_revision: count,
  delivered_at: optTs,
});

/** The host-computed fact a likely-benign disposition rests on (`recurrence` or `change_record`). */
export const DispositionBasis = z.object({
  kind: z.string(),
  signal_type: optStr,
  prior_occurrences: count.nullish(),
  distinct_days: count.nullish(),
  days_at_same_time_of_day: count.nullish(),
  minute_of_day: count.nullish(),
  time_of_day_tolerance_minutes: count.nullish(),
  peer: optStr,
  magnitude_median_milli: count.nullish(),
  magnitude_factor_milli: count.nullish(),
  first_prior_at: optTs,
  last_prior_at: optTs,
  change_id: optStr,
  change_kind: optStr,
  starts_at: optTs,
  ends_at: optTs,
  source_id: optStr,
  activity_class: optStr,
  evidence_refs: z.array(z.string()).nullish(),
  severity: optStr,
});
export type DispositionBasis = z.infer<typeof DispositionBasis>;

const ActorRef = z.object({ kind: z.string(), component: optStr, id: optStr, sink_id: optStr, stage: optStr, model: optStr }).loose();

export const Disposition = z.object({
  kind: z.string(),
  state: z.string(),
  basis: DispositionBasis,
  fact_ref: z.string(),
  set_at: ts,
  recommended_by: z.object({ stage: z.string(), model: optStr, investigation_id: optStr }),
  confirmed: z.object({ at: ts, by: z.string() }).nullish(),
  cleared: z.object({ at: ts, by: ActorRef, reason: z.string(), detail: optStr }).nullish(),
});
export type Disposition = z.infer<typeof Disposition>;

/** Set on records above the caller's clearance: only metadata remains (texts and entities emptied). */
export const RecordWithheld = z.object({ reason: z.string(), message: z.string(), classification: z.string(), clearance: z.string() });
export type RecordWithheld = z.infer<typeof RecordWithheld>;

export const Finding = z.object({
  schema_version: z.string(),
  finding_id: z.string(),
  revision: count,
  tenant_id: z.string(),
  pack_id: z.string(),
  type: z.string(),
  title: z.string(),
  summary: z.string(),
  severity: z.string(),
  confidence: Confidence,
  status: z.string(),
  entities: z.array(EntityRef),
  first_observed_at: ts,
  last_observed_at: ts,
  facts: z.array(Fact).default([]),
  hypotheses: z.array(Hypothesis).default([]),
  recommended_actions: z.array(z.string()).default([]),
  evidence_refs: z.array(z.string()).default([]),
  investigation_id: optStr,
  analysis_state: z.string(),
  dedupe_key: z.string(),
  external_refs: z.array(ExternalRef).default([]),
  classification: optStr,
  created_at: ts,
  updated_at: optTs,
  closed_at: optTs,
  synthetic: z.boolean().nullish(),
  withheld: RecordWithheld.nullish(),
  entity_types: z.array(z.string()).nullish(),
  external_assertions_pending: z.number().int().nonnegative().nullish(),
  disposition: Disposition.nullish(),
  priority: optStr,
  incident_id: optStr,
});
export type Finding = z.infer<typeof Finding>;

export const FindingPage = page(Finding);
export type FindingPage = z.infer<typeof FindingPage>;

export const FindingNotes = z.object({
  observations: count,
  evidence_omitted: count,
  facts_omitted: count,
  entities_omitted: count,
  hypotheses_omitted: count,
  recurrences_recorded: count,
  stale_ignored: count,
  mandatory_observations: count,
  mandatory_capped: count,
  mandatory_while_suppressed: count,
  mandatory_while_false_positive: count,
  mandatory_stale: count,
  pending_observations: count,
  messages: z.array(z.string()).default([]),
});

export const RationaleChange = z.object({
  revision: count,
  revised_at: ts,
  from: json,
  to: json,
  reason: optStr,
  actor: z.lazy(() => RevisionActor).nullish(),
});
export type RationaleChange = z.infer<typeof RationaleChange>;

export const FindingOrigin = z.object({
  created_at: ts,
  created_by: z.lazy(() => RevisionActor).nullish(),
  initial_severity: optStr,
  initial_confidence: Confidence.nullish(),
  last_rule: optStr,
  severity_changes: z.array(RationaleChange).default([]),
  confidence_changes: z.array(RationaleChange).default([]),
  limitations: z.array(z.string()).default([]),
});
export type FindingOrigin = z.infer<typeof FindingOrigin>;

export const AnalysisExplanation = z.object({
  state: z.string(),
  message: z.string(),
  reason: optStr,
  investigation_id: optStr,
  incomplete_reason: json.optional(),
});

/** An external system's status report on a finding: a claim, applied only when allowed. */
export const ExternalAssertion = z.object({
  at: ts,
  channel: z.string(),
  output: z.string(),
  asserted_status: z.string(),
  revision: z.number().int().nonnegative(),
  applied: z.boolean(),
  reason: optStr,
});
export type ExternalAssertion = z.infer<typeof ExternalAssertion>;

export const FindingDetail = z.object({
  finding: Finding,
  synthetic: z.boolean(),
  notes: FindingNotes.nullish(),
  origin: FindingOrigin.nullish(),
  analysis_explanation: AnalysisExplanation.nullish(),
  investigations: z.array(z.object({ investigation_id: z.string(), status: z.string(), stage: z.string(), phase: z.string(), updated_at: ts }).loose()).default([]),
  external_assertions: z.array(ExternalAssertion).default([]),
  incident_id: optStr,
});
export type FindingDetail = z.infer<typeof FindingDetail>;

export const RevisionActor = z
  .object({
    kind: z.string(),
    component: optStr,
    id: optStr,
    sink_id: optStr,
    stage: optStr,
    model: optStr,
  })
  .loose();
export type RevisionActor = z.infer<typeof RevisionActor>;

export const RevisionChange = z
  .object({
    kind: z.string(),
    from: json.optional(),
    to: json.optional(),
    action: optStr,
    fields: z.array(z.string()).nullish(),
    severity: json.optional(),
    confidence: json.optional(),
  })
  .loose();

export const FindingRevision = z.object({
  finding_id: z.string(),
  revision: count,
  revised_at: ts,
  change: RevisionChange,
  actor: RevisionActor.nullish(),
});
export type FindingRevision = z.infer<typeof FindingRevision>;
export const FindingRevisionPage = page(FindingRevision);

export const RevisionChangeSummary = z.object({
  revision: count,
  revised_at: ts,
  change: z.string(),
  actor: optStr,
  fields: z.array(z.string()).default([]),
  evidence_added: count.nullish(),
});
export type RevisionChangeSummary = z.infer<typeof RevisionChangeSummary>;

export const Feedback = z.object({
  feedback_id: z.string(),
  finding_id: z.string(),
  revision: count,
  verdict: z.string(),
  note: optStr,
  actor: z.string(),
  recorded_at: ts,
});
export const FeedbackList = z.object({ items: z.array(Feedback) });
export type Feedback = z.infer<typeof Feedback>;

export const EvidenceReference = z
  .object({
    kind: z.string(),
    event_id: optStr,
    observation_id: optStr,
    capability: optStr,
    query: optStr,
    uri: optStr,
  })
  .loose();

export const Excerpt = z.object({ content: json, truncated: z.boolean().optional().default(false) });

export const ExcerptWithheld = z.object({
  reason: z.string(),
  message: z.string(),
  classification: z.string(),
  clearance: z.string(),
});

export const Evidence = z.object({
  evidence_id: z.string(),
  source_id: z.string(),
  reference: EvidenceReference,
  time_range: TimeRange.nullish(),
  retrieved_at: ts,
  content_hash: optStr,
  classification: z.string(),
  availability: z.string(),
  availability_note: optStr,
  source_expires_at: optTs,
  expired: z.boolean(),
  excerpt: Excerpt.nullish(),
  excerpt_withheld: ExcerptWithheld.nullish(),
});
export type Evidence = z.infer<typeof Evidence>;

/** What remains of an evidence record deleted by retention. */
export const EvidenceTombstone = z.object({
  evidence_id: z.string(),
  source_id: z.string(),
  retrieved_at: ts,
  deleted_at: ts,
  expired_at: optTs,
  policy: z.string(),
  reason: z.string(),
  content_hash: optStr,
});
export type EvidenceTombstone = z.infer<typeof EvidenceTombstone>;
export const EvidenceList = z.object({ items: z.array(Evidence), missing: z.array(z.string()).default([]), expired: z.array(EvidenceTombstone).default([]) });
export type EvidenceList = z.infer<typeof EvidenceList>;

export const EntitySummary = z.object({
  type: z.string(),
  id: z.string(),
  first_seen: ts,
  last_seen: ts,
  classification: z.string(),
  alias_count: count,
  relationship_count: count,
  baseline_count: count,
  withheld: ExcerptWithheld.nullish(),
});
export type EntitySummary = z.infer<typeof EntitySummary>;
export const EntityPage = page(EntitySummary);

export const EntityRelationship = z.object({
  kind: z.string(),
  target: EntityRef,
  confidence: z.number().nullish(),
  source_id: optStr,
  first_seen: ts,
  last_seen: ts,
});

export const Entity = z.object({
  type: z.string(),
  id: z.string(),
  aliases: z
    .array(z.object({ type: z.string(), value: z.string(), source_id: z.string(), first_seen: ts, last_seen: ts }))
    .default([]),
  attributes: json.optional(),
  relationships: z.array(EntityRelationship).default([]),
  provenance: z.array(z.object({ source_id: z.string(), first_seen: ts, last_seen: ts })).default([]),
  observation_refs: z.array(z.string()).default([]),
  baselines: z
    .array(
      z.object({
        name: z.string(),
        state_version: count,
        coverage: z.string(),
        trained_from: optTs,
        trained_to: optTs,
      }),
    )
    .default([]),
  classification: optStr,
  first_seen: ts,
  last_seen: ts,
  withheld: RecordWithheld.nullish(),
});
export type Entity = z.infer<typeof Entity>;

export const Observation = z.object({
  observation_id: z.string(),
  detector_id: z.string(),
  detector_version: z.string(),
  window: TimeRange,
  entities: z.array(EntityRef),
  signal_type: z.string(),
  score: z.number(),
  score_calibrated: z.boolean().optional().default(false),
  evidence_refs: z.array(z.string()).default([]),
  created_at: ts,
  expected_value: json.optional(),
  observed_value: json.optional(),
  threshold: json.optional(),
  severity: optStr,
  pack_id: optStr,
  withheld: RecordWithheld.nullish(),
  entity_types: z.array(z.string()).nullish(),
});
export type Observation = z.infer<typeof Observation>;
export const ObservationPage = page(Observation);

export const EntityDetail = z.object({
  entity: Entity,
  incoming_relationships: z.array(z.object({ from: EntityRef, relationship: EntityRelationship })).default([]),
  findings: z.array(Finding),
  findings_next_cursor: optStr,
  recent_observations: z.array(Observation),
  observations_next_cursor: optStr,
});
export type EntityDetail = z.infer<typeof EntityDetail>;

export const RelatedEntities = z.object({
  items: z.array(z.object({ ref: EntityRef, profile: EntitySummary.nullish() })),
});

export const ComponentHealth = z.object({
  name: z.string(),
  kind: z.string(),
  state: z.string(),
  message: optStr,
  last_error: optStr,
  restarts: count.optional().default(0),
});

export const PipelineStatus = z.object({
  events_processed: count,
  late_events: count,
  dead_lettered: count,
  consumer_lag: count,
  open_data_gaps: count,
  processing_failures: count,
});

export const InferenceHealth = z.object({
  state: z.string(),
  providers: z.array(ComponentHealth).default([]),
  queued: count.optional().default(0),
});

export const HealthReport = z.object({
  status: z.string(),
  problems: z.array(z.string()).default([]),
  /** The same problems, structured: group on `kind`, never on words in the text. */
  problem_details: z.array(z.lazy(() => HealthProblem)).default([]),
  coverage_gaps: z
    .array(z.object({ processor: z.string(), unit: z.string(), events: count, skips: count, reason: z.string(), first_event_time: optTs, last_event_time: optTs }))
    .nullish(),
  config_revision: count.nullish(),
  started_at: ts,
  taken_at: ts,
  components: z.array(ComponentHealth).default([]),
  pipeline: PipelineStatus,
  waiting_for_sources: z.array(z.string()).default([]),
  inference: InferenceHealth.nullish(),
  detail: json.optional(),
});
export type HealthReport = z.infer<typeof HealthReport>;

export const HealthResponse = z.object({
  live: z.boolean(),
  setup_complete: z.boolean(),
  report: HealthReport.nullish(),
});
export type HealthResponse = z.infer<typeof HealthResponse>;

export const KindCoverage = z.object({
  kind: z.string(),
  state: z.string(),
  last_event_time: optTs,
  events: count,
  sources: z.array(z.string()).default([]),
});
export const PluginCoverage = z.object({
  id: z.string(),
  required_kinds: z.array(z.string()).default([]),
  optional_kinds: z.array(z.string()).default([]),
  kind: z.string(),
  pack_id: optStr,
  status: z.string(),
  missing_required: z.array(z.string()).default([]),
  stale_required: z.array(z.string()).default([]),
  missing_optional: z.array(z.string()).default([]),
});
export const CoverageView = z.object({
  as_of: ts,
  stale_after_seconds: count,
  kinds: z.array(KindCoverage),
  plugins: z.array(PluginCoverage),
  install_gaps: z.array(z.object({ pack_id: z.string(), kind: z.string(), required: z.boolean() })).default([]),
});
export type CoverageView = z.infer<typeof CoverageView>;
export const CoverageResponse = z.object({ coverage: CoverageView.nullish() });

export const PACK_CHART_TYPES = ['time_series', 'counter', 'table', 'timeline', 'entity_graph', 'histogram', 'bar'] as const;
export const PackDisplayMeta = z.object({
  label: z.string(),
  summary: optStr,
  entity_types: z.record(z.string(), z.string()).default({}),
  filterable_fields: z.array(z.string()).default([]),
  summary_metrics: z.array(z.object({ id: z.string(), label: z.string(), finding_type: optStr, signal: optStr })).default([]),
  charts: z.array(z.object({ type: z.enum(PACK_CHART_TYPES), title: z.string(), signal: optStr, entity_type: optStr })).default([]),
});
export type PackDisplayMeta = z.infer<typeof PackDisplayMeta>;

export const PackView = z.object({
  id: z.string(),
  version: z.string(),
  content_hash: z.string(),
  enabled: z.boolean(),
  description: optStr,
  required_kinds: z.array(z.string()).default([]),
  optional_kinds: z.array(z.string()).default([]),
  coverage: z.string(),
  monitors: z.array(z.string()).default([]),
  config: json.optional(),
  display: PackDisplayMeta.nullish(),
});
export type PackView = z.infer<typeof PackView>;
export const PackList = z.object({ items: z.array(PackView) });

export const MonitorView = z.object({
  id: z.string(),
  name: z.string(),
  description: optStr,
  pack_id: optStr,
  origin: z.string(),
  version: z.string(),
  state: z.string(),
  coverage: z.string(),
  plan: json,
  definition: json,
  last_evaluated_at: optTs,
  last_error: optStr,
});
export type MonitorView = z.infer<typeof MonitorView>;
export const MonitorList = z.object({ items: z.array(MonitorView) });

export const SourceView = z.object({
  id: z.string(),
  type: z.string(),
  mode: z.string(),
  idle: z.boolean().nullish(),
  idle_since: optTs,
  enabled: z.boolean(),
  state: z.string(),
  last_event_at: optTs,
  events_per_second: z.number().nullish(),
  lag_seconds: z.number().nullish(),
  events_accepted: count,
  records_rejected: count,
  restarts: count,
  failing: z.boolean(),
  last_error: optStr,
  kinds: z.array(z.string()).default([]),
  classification: z.string(),
  config: json,
});
export type SourceView = z.infer<typeof SourceView>;
export const SourceList = z.object({ items: z.array(SourceView) });

export const SourceTestResult = z.object({
  ok: z.boolean(),
  connected: z.boolean(),
  message: z.string(),
  duration_ms: count,
  sample: z.array(json).default([]),
  redacted_fields: z.array(z.string()).default([]),
  schema: z.record(z.string(), z.string()).default({}),
});
export type SourceTestResult = z.infer<typeof SourceTestResult>;

export const OutputDescription = z.object({
  kind: z.string(),
  destination: z.string(),
  address_class: z.string(),
  leaves_trust_boundary: z.boolean(),
  max_classification: z.string(),
  on_exceed: z.string(),
  signed: z.boolean(),
});
export const OutputView = z.object({
  id: z.string(),
  enabled: z.boolean(),
  description: OutputDescription,
  state: z.string(),
  breaker: z.string(),
  pending: count,
  dead: count,
  delivered: count,
  oldest_pending_age_seconds: count.nullish(),
  last_success_at: optTs,
  last_error: optStr,
  routing: json.optional(),
  config: json,
});
export type OutputView = z.infer<typeof OutputView>;
export const OutputList = z.object({ items: z.array(OutputView) });

export const OutputTestResult = z.object({
  outcome: z.string(),
  retryable: z.boolean().nullish(),
  message: optStr,
  external_id: optStr,
  external_url: optStr,
});
export type OutputTestResult = z.infer<typeof OutputTestResult>;

export const Delivery = z.object({
  event_id: z.string(),
  seq: count.nullish(),
  output_id: z.string(),
  finding_id: z.string(),
  revision: count,
  event_type: z.string(),
  state: z.string(),
  attempts: count,
  next_attempt_at: ts,
  leased_until: optTs,
  last_error: optStr,
  dead_reason: optStr,
  external_id: optStr,
  external_url: optStr,
  receipt_detail: optStr,
  created_at: ts,
  updated_at: ts,
  delivered_at: optTs,
});
export type Delivery = z.infer<typeof Delivery>;
export const DeliveryPage = page(Delivery);
export type DeliveryPage = z.infer<typeof DeliveryPage>;

export const DeliveryRetryResult = z.object({
  result: z.string(),
  delivered_revision: count.nullish(),
  state: optStr,
});

export const SeverityCounts = z.object({ info: count, low: count, medium: count, high: count, critical: count });
export type SeverityCounts = z.infer<typeof SeverityCounts>;

export const Overview = z.object({
  from: ts,
  to: ts,
  bucket_seconds: count,
  pack: optStr,
  generated_at: ts,
  open_by_severity: SeverityCounts,
  status_counts: z.array(z.object({ severity: z.string(), status: z.string(), count })),
  counts_truncated: z.boolean().optional().default(false),
  findings_over_time: z.array(z.object({ start: ts, end: ts, counts: SeverityCounts })),
  findings_over_time_truncated: z.boolean().nullish(),
  recent_findings: z.array(Finding),
  sources: z.array(
    z.object({
      id: z.string(),
      type: z.string(),
      mode: z.string().optional(),
      state: z.string(),
      last_event_at: optTs,
      lag_seconds: z.number().nullish(),
      events_per_second: z.number().nullish(),
      stale: z.boolean(),
      failing: z.boolean(),
      idle: z.boolean().default(false),
      idle_since: optTs,
    }),
  ),
  coverage_gaps: z.array(
    z.object({ kind: z.string(), id: z.string(), pack_id: optStr, status: z.string(), kinds: z.array(z.string()) }),
  ),
  coverage_as_of: optTs,
  packs: z.array(z.object({ id: z.string(), enabled: z.boolean(), coverage: z.string() })),
  delivery: z.object({
    dead_total: count,
    pending_total: count,
    oldest_pending_age_seconds: count.nullish(),
    outputs: z.array(
      z.object({
        output_id: z.string(),
        pending: count,
        leased: count,
        dead: count,
        delivered: count,
        oldest_pending_age_seconds: count.nullish(),
      }),
    ),
  }),
  runtime: z.object({ status: z.string(), problems: z.array(z.string()).default([]), problem_details: z.array(z.lazy(() => HealthProblem)).default([]), config_revision: count.nullish(), taken_at: ts }),
  inference: InferenceHealth.nullish(),
  investigations: z.lazy(() => InvestigationOverview).nullish(),
  inference_runtime: z.object({ providers: z.record(z.string(), json), scheduler: z.record(z.string(), json) }).nullish(),
});
export type Overview = z.infer<typeof Overview>;

export const SetupStatus = z.object({
  setup_complete: z.boolean(),
  setup_token_required: z.boolean(),
  password_policy: z.object({ min_length: count, max_length: count }),
});
export type SetupStatus = z.infer<typeof SetupStatus>;

export const Features = z.record(z.string(), z.boolean());
export const PERMISSIONS = [
  'administer_inference',
  'list_approval_queue',
  'manage_monitors',
  'request_deeper_analysis',
  'retry_deliveries',
  'run_synthetic_check',
  'open_event_tail',
  'approve_escalations',
  'triage_findings',
  'administer_configuration',
  'start_investigations',
  'read_sources',
  'read_outputs',
  'read_packs',
  'read_inference_configuration',
  'manage_users',
  'manage_tokens',
  'read_audit',
  'write_knowledge',
] as const;
export type Permission = (typeof PERMISSIONS)[number];
/** What this caller may do, computed by the server from the table it enforces. */
export const Permissions = z.record(z.string(), z.boolean());
export const Capabilities = z.object({ api_version: count, server_version: z.string(), features: Features, permissions: Permissions });
export type Capabilities = z.infer<typeof Capabilities>;

export const Session = z.object({
  user: z.object({ user_id: z.string(), username: z.string(), role: z.string() }),
  tenant_id: z.string(),
  csrf_token: z.string(),
  csrf_header: z.string().default('X-CSRF-Token'),
  expires_at: ts,
  idle_expires_at: optTs,
  capabilities: Capabilities,
});
export type Session = z.infer<typeof Session>;

export const User = z.object({
  user_id: z.string(),
  username: z.string(),
  role: z.string(),
  disabled: z.boolean(),
  version: count,
  created_at: ts,
  updated_at: ts,
  password_changed_at: ts,
  last_login_at: optTs,
  failed_logins: count,
  locked_until: optTs,
});
export type User = z.infer<typeof User>;
export const UserPage = page(User);

export const ServiceToken = z.object({
  token_id: z.string(),
  name: z.string(),
  scopes: z.array(z.string()),
  created_by: z.string(),
  created_at: ts,
  expires_at: optTs,
  revoked_at: optTs,
  last_used_at: optTs,
  active: z.boolean(),
  revoked_reason: optStr,
  ingest_sources: z.array(z.string()).nullish(),
  ingest_unbound: z.boolean().default(false),
});
export type ServiceToken = z.infer<typeof ServiceToken>;
export const ServiceTokenPage = page(ServiceToken);
export const CreatedToken = z.object({ token: ServiceToken, secret: z.string() });

export const ConfigDiffEntry = z.object({ path: z.string(), op: z.string(), before: json.optional(), after: json.optional() });
export type ConfigDiffEntry = z.infer<typeof ConfigDiffEntry>;

export const ValidationReport = z.object({
  valid: z.boolean(),
  base_revision: count.nullish(),
  issues: z.array(z.object({ level: z.string(), path: z.string(), message: z.string() })).default([]),
  changes: z.array(ConfigDiffEntry).default([]),
  coverage_impact: z
    .object({
      kinds_lost: z.array(z.string()).default([]),
      kinds_gained: z.array(z.string()).default([]),
      newly_blind: z.array(z.string()).default([]),
      newly_covered: z.array(z.string()).default([]),
    })
    .optional(),
  restart_required: z.boolean(),
});
export type ValidationReport = z.infer<typeof ValidationReport>;
/** `validate-rollback`: the report plus what restoring the revision would widen. */
export const RollbackValidation = ValidationReport.extend({ egress_widening: z.array(z.object({ kind: z.string(), id: z.string(), description: z.string() })).default([]) });

export type OutputDescription = z.infer<typeof OutputDescription>;
export const ProposedOutput = z.object({ id: z.string(), description: OutputDescription });
export type ProposedOutput = z.infer<typeof ProposedOutput>;

export const ConfigWriteResult = z.object({
  dry_run: z.boolean(),
  outputs: z.array(ProposedOutput).default([]),
  egress_widening: z.array(z.object({ kind: z.string(), id: z.string(), description: z.string() })).default([]),
  recovered: z.boolean().optional().default(false),
  report: ValidationReport,
  applied: z
    .object({ revision: count, activation: z.string(), message: optStr, report: ValidationReport.optional() })
    .nullish(),
});
export type ConfigWriteResult = z.infer<typeof ConfigWriteResult>;

export const ConfigRevisionSummary = z.object({
  revision: count,
  based_on: count.nullish(),
  restored_from: count.nullish(),
  content_hash: z.string(),
  author: z.string(),
  comment: z.string(),
  created_at: ts,
});
export type ConfigRevisionSummary = z.infer<typeof ConfigRevisionSummary>;
export const ConfigRevisionPage = page(ConfigRevisionSummary);
export const ConfigRevisionDetail = z.object({
  summary: ConfigRevisionSummary,
  document: json,
  diff_base: count.nullish(),
  diff: z.array(ConfigDiffEntry),
});
export type ConfigRevisionDetail = z.infer<typeof ConfigRevisionDetail>;
export const EgressPolicy = z.object({ revision: count.nullish(), network_mode: z.string(), allow: z.array(z.record(z.string(), json)) });
export type EgressPolicy = z.infer<typeof EgressPolicy>;
export const CurrentConfig = z.object({
  revision: ConfigRevisionSummary.nullish(),
  document: json,
  egress: EgressPolicy.nullish(),
  /** Sections left out of `document` because only the configuration file can change them. */
  file_only_sections: z.array(z.string()).default([]),
  file_only_settings: z.array(z.string()).default([]),
});

export const AuditRecord = z.object({
  seq: count,
  recorded_at: ts,
  actor: z.string(),
  action: z.string(),
  target: z.string(),
  detail: json,
  prev_hash: z.string(),
  hash: z.string(),
});
export type AuditRecord = z.infer<typeof AuditRecord>;
export const AuditPage = z.object({ items: z.array(AuditRecord), next_cursor: optStr, head_seq: count });
export const AuditVerification = z.object({
  intact: z.boolean(),
  records: count.nullish(),
  head_seq: count.nullish(),
  head_hash: optStr,
  broken_at: count.nullish(),
  reason: optStr,
  verified_at: ts,
});
export type AuditVerification = z.infer<typeof AuditVerification>;
export type CreatedTokenT = z.infer<typeof CreatedToken>;

export const ApplyOutcome = z.object({
  revision: count,
  activation: z.string(),
  message: optStr,
  report: ValidationReport.optional(),
});
export type ApplyOutcome = z.infer<typeof ApplyOutcome>;

export const PackDisplayList = z.object({
  items: z.array(z.object({ id: z.string(), version: z.string(), enabled: z.boolean(), display: PackDisplayMeta.nullish() })),
});

export const LINK_PURPOSES = ['logs', 'traces', 'metrics'] as const;
export const ExternalLink = z.object({ purpose: z.string(), label: z.string(), url_template: z.string() });
export type ExternalLink = z.infer<typeof ExternalLink>;
export const ExternalLinks = z.object({ items: z.array(ExternalLink), placeholders: z.array(json).default([]) });

export const ConfigType = z.object({
  type: z.string(),
  title: z.string(),
  description: optStr,
  schema: json,
  secret_fields: z.array(z.string()).default([]),
});
export type ConfigType = z.infer<typeof ConfigType>;
export const ConfigTypeList = z.object({ items: z.array(ConfigType) });

export const SyntheticCheckResult = z.object({
  run_id: z.string(),
  source_id: z.string(),
  dedupe_key: z.string(),
  event_id: optStr,
  finding_id: optStr,
  message: optStr,
  outputs: z.array(z.string()).default([]),
});
export type SyntheticCheckResult = z.infer<typeof SyntheticCheckResult>;

export const Withheld = z.object({ reason: z.string(), message: z.string(), classification: z.string(), clearance: z.string() });
export type Withheld = z.infer<typeof Withheld>;

export const InvestigationSummary = z.object({
  investigation_id: z.string(),
  finding_id: optStr,
  status: z.string(),
  phase: z.string(),
  stage: z.string(),
  priority: z.string(),
  analysis_state: optStr,
  waiting_reason: optStr,
  sampled_for_review: z.boolean(),
  created_at: ts,
  updated_at: ts,
});
export type InvestigationSummary = z.infer<typeof InvestigationSummary>;
export const InvestigationPage = page(InvestigationSummary);

export const SelectedRoute = z.object({ provider_id: z.string(), model: z.string(), trust_zone: z.string(), stage: optStr });
export type SelectedRoute = z.infer<typeof SelectedRoute>;

const loose = z.record(z.string(), json);

export const StepRecord = z.object({
  seq: count,
  kind: z.string(),
  started_at: ts,
  finished_at: optTs,
  outcome: z.string(),
  model: loose.nullish(),
  tool: optStr,
  usage: loose.nullish(),
  detail: optStr,
  escalation_id: optStr,
  input_refs: z.array(z.string()).default([]),
  output_refs: z.array(z.string()).default([]),
});
export type StepRecord = z.infer<typeof StepRecord>;

export const StageView = z.object({
  escalation_id: z.string(),
  requested_at: ts,
  from_stage: z.string(),
  selected_stage: optStr,
  requested_capability: z.string(),
  origin: z.string(),
  origin_id: optStr,
  request_reason_codes: z.array(z.string()).default([]),
  request_summary: optStr,
  request_summary_classification: z.string(),
  request_summary_withheld: Withheld.nullish(),
  request_classification: z.string(),
  decision: optStr,
  decision_reason_codes: z.array(z.string()).default([]),
  decided_by: optStr,
  selected_route: SelectedRoute.nullish(),
  provider: optStr,
  model: optStr,
  status: optStr,
  hosted_allowed: z.boolean(),
  recheck_denied: z.array(z.string()).default([]),
  latency_ms: count,
  input_tokens: count,
  output_tokens: count,
  estimated_cost_usd_micros: count.nullish(),
  unpriced_calls: count.default(0),
  reserved_budget: loose.nullish(),
  data_policy: loose.nullish(),
  attempts: z.array(loose).default([]),
});
export type StageView = z.infer<typeof StageView>;
export const StageList = z.object({ items: z.array(StageView) });

export const Assessment = z.object({
  at: ts,
  stage: z.string(),
  kind: z.string(),
  reason_codes: z.array(z.string()).default([]),
  rationale: optStr,
  rationale_classification: z.string(),
  rationale_withheld: Withheld.nullish(),
  applied: z.string(),
  classification: z.string(),
  evidence_refs: z.array(z.string()).default([]),
});
export type Assessment = z.infer<typeof Assessment>;

export const ContributedClaim = z.object({ claim: z.string(), status: optStr, evidence_refs: z.array(z.string()).default([]), reason: optStr });
export type ContributedClaim = z.infer<typeof ContributedClaim>;
/** What one stage's applied draft contributed (texts emptied above the caller's clearance). */
export const StageContribution = z.object({
  at: ts,
  stage: z.string(),
  call: count,
  model: optStr,
  classification: z.string(),
  model_written: z.boolean(),
  facts_kept: z.array(ContributedClaim).default([]),
  facts_demoted: z.array(ContributedClaim).default([]),
  hypotheses_added: z.array(ContributedClaim).default([]),
  severity_proposed: optStr,
  severity_applied: optStr,
  uncertainty: optStr,
  confidence_applied: optStr,
  summary_applied: z.boolean(),
  recommended_actions_kept: z.array(z.string()).default([]),
  dropped: z.array(z.string()).default([]),
  adjustments: z.array(z.string()).default([]),
  counts: z.object({ facts_kept: count, facts_demoted: count, hypotheses_added: count }),
  withheld: Withheld.nullish(),
});
export type StageContribution = z.infer<typeof StageContribution>;

export const DispositionOutcome = z.object({
  at: ts,
  stage: z.string(),
  call: count,
  model: optStr,
  recommended: z.boolean(),
  honoured: z.boolean(),
  reason: z.string(),
  basis: optStr,
  detail: optStr,
  fact_refs: z.array(z.string()).default([]),
  host_facts: z.array(z.array(z.string())).default([]),
});
export type DispositionOutcome = z.infer<typeof DispositionOutcome>;

export const SwarmShare = z.object({ model_calls: count, tokens: count, tool_calls: count, wall_seconds: count });
/** A specialist's validated report: model-written, unverified; emptied above the caller's clearance. */
export const SwarmReport = z.object({
  classification: z.string(),
  facts: z.array(ContributedClaim).default([]),
  hypotheses: z.array(ContributedClaim).default([]),
  undetermined: z.array(z.string()).default([]),
  leaning: z.string(),
  leaning_applied: z.string(),
  leaning_evidence: z.array(z.string()).default([]),
  leaning_host_facts: z.array(z.string()).default([]),
  severity_estimate: optStr,
  adjustments: z.array(z.string()).default([]),
  withheld: Withheld.nullish(),
});
export type SwarmReport = z.infer<typeof SwarmReport>;
export const SwarmSpecialist = z.object({
  role: z.string(),
  pack: optStr,
  selected_for: z.string(),
  status: z.string(),
  reason: optStr,
  model: optStr,
  model_calls: count,
  tool_calls: count,
  input_tokens: count,
  output_tokens: count,
  duration_ms: count,
  share: SwarmShare,
  notes: z.array(z.string()).default([]),
  report: SwarmReport.nullish(),
});
export type SwarmSpecialist = z.infer<typeof SwarmSpecialist>;
export const Swarm = z.object({
  stage: z.string(),
  started_at: ts,
  engaged: z.boolean(),
  not_engaged_reason: optStr,
  quorum: count,
  rounds: count,
  reports_complete: z.boolean(),
  specialists: z.array(SwarmSpecialist).default([]),
  lead_share: SwarmShare,
  disagreement: z.boolean(),
  disagreements: z.array(z.string()).default([]),
  lead_disagreements: z.array(z.string()).default([]),
  lead_disagreements_withheld: z.boolean().default(false),
  outcome: optStr,
});
export type Swarm = z.infer<typeof Swarm>;

export const InvestigationDetail = z.object({
  investigation: z.object({
    investigation_id: z.string(),
    status: z.string(),
    trigger: z.object({ kind: z.string(), observation_id: optStr, external_id: optStr, monitor_id: optStr, requested_by: optStr, source_id: optStr }),
    scope: z.object({ entities: z.array(EntityRef).default([]), pack_id: optStr, time_range: TimeRange.nullish() }),
    policy_id: z.string(),
    config_revision: z.string(),
    classification: optStr,
    budget: z.object({ limits: loose, used: loose.nullish() }),
    step_records: z.array(StepRecord).default([]),
    evidence_refs: z.array(z.string()).default([]),
    result_refs: z.array(z.string()).default([]),
    observation_refs: z.array(z.string()).default([]),
    incomplete_reason: optStr,
    waiting_reason: optStr,
    waiting_since: optTs,
    wait_deadline: optTs,
    created_at: ts,
    updated_at: ts,
    completed_at: optTs,
  }),
  finding_id: optStr,
  phase: z.string(),
  stage: z.string(),
  priority: z.string(),
  group: z.string(),
  investigator: optStr,
  mandatory: z.boolean(),
  sampled_for_review: z.boolean(),
  model_calls: count,
  notes: z.array(z.string()).default([]),
  assessments: z.array(Assessment).default([]),
  outcome: z.object({ status: z.string(), analysis_state: z.string(), incomplete_reason: optStr, reason: z.string(), at: ts }).nullish(),
  stages: z.array(StageView).default([]),
  contributions: z.array(StageContribution).default([]),
  dispositions: z.array(DispositionOutcome).default([]),
  swarm: Swarm.nullish(),
  queue: json.optional(),
});
export type InvestigationDetail = z.infer<typeof InvestigationDetail>;

export const ApprovalItem = z.object({
  escalation_id: z.string(),
  investigation_id: z.string(),
  requested_at: ts,
  from_stage: z.string(),
  requested_capability: z.string(),
  reason_codes: z.array(z.string()).default([]),
  reason_summary: optStr,
  reason_summary_classification: z.string(),
  reason_summary_withheld: Withheld.nullish(),
  origin: z.string(),
  pack_id: optStr,
  severity_estimate: optStr,
  classification: optStr,
  selected_route: SelectedRoute.nullish(),
  reserved_budget: loose.nullish(),
  decision_reason_codes: z.array(z.string()).default([]),
  hosted: z.boolean(),
});
export type ApprovalItem = z.infer<typeof ApprovalItem>;
export const ApprovalPage = page(ApprovalItem);

export const DecisionResult = z.object({ decision: z.string(), recheck_at_dispatch: z.boolean(), message: z.string() });
export const EscalationRequestResult = z.object({
  result: z.string(),
  escalation_id: optStr,
  investigation_id: optStr,
  reason: optStr,
  reason_codes: z.array(z.string()).default([]),
  message: z.string(),
});
export type EscalationRequestResult = z.infer<typeof EscalationRequestResult>;
export const StartInvestigationResult = z.object({ result: z.string(), investigation_id: optStr, reason: optStr });
export const CancelInvestigationResult = z.object({ result: z.string() });

export const InvestigationOverview = z.object({
  by_status: z.record(z.string(), count),
  waiting_by_reason: z.record(z.string(), count),
  queue: json,
  hosted_spend_today_usd_micros: count.nullish(),
  hosted_limit_today_usd_micros: count.nullish(),
  pending_approvals: count.nullish(),
  truncated: z.boolean().nullish(),
});
export type InvestigationOverview = z.infer<typeof InvestigationOverview>;

export const ProviderView = z.object({
  id: z.string(),
  kind: z.string(),
  endpoint: z.string(),
  trust_zone: z.string(),
  enabled: z.boolean(),
  revoked: z.boolean(),
  credential_ref: optStr,
  priced_models: z.array(z.string()).default([]),
  streaming: z.boolean(),
  models: z.record(z.string(), json).default({}),
  health: z.object({ consecutive_failures: count, last_error: optStr, unhealthy_until: optTs, backoff_until: optTs }),
  /** `honoured` once seen enforcing idempotency keys; otherwise `correlation-only`. */
  idempotency: z.string(),
  priority_note: optStr,
  egress_denied: optStr,
});
export type ProviderView = z.infer<typeof ProviderView>;
export const ProviderList = z.object({ items: z.array(ProviderView) });

export const RoleView = z.object({
  name: z.string(),
  primary: loose,
  fallback: z.array(loose).default([]),
  requires: z.array(z.string()).default([]),
  retries_per_route: count,
  max_output_tokens: count.nullish(),
  routes: z.array(loose).default([]),
  coverage: loose,
});
export type RoleView = z.infer<typeof RoleView>;
export const RoleList = z.object({ items: z.array(RoleView) });

export const NamedDefinitionList = z.object({ items: z.array(z.object({ id: z.string(), definition: loose })) });
export type NamedDefinition = z.infer<typeof NamedDefinitionList>['items'][number];

export const InferenceConfigState = z.object({ revision: z.string(), document: loose, limits: loose, network_mode: z.string() });
export type InferenceConfigState = z.infer<typeof InferenceConfigState>;

export const InferenceIssue = z.object({ path: z.string(), message: z.string() });
export const BlockedDestination = z.object({ component: z.string(), id: z.string(), destination: z.string(), transport: z.string(), reason: z.string() });
export type BlockedDestination = z.infer<typeof BlockedDestination>;
export const EgressWriteResult = z.object({
  dry_run: z.boolean(),
  report: ValidationReport,
  changes: z.array(ConfigDiffEntry).default([]),
  egress_widening: z.array(z.object({ kind: z.string(), id: z.string(), description: z.string() })).default([]),
  no_longer_allowed: z.array(BlockedDestination).default([]),
  applied: z.object({ revision: count, activation: z.string(), message: optStr }).loose().nullish(),
});
export type EgressWriteResult = z.infer<typeof EgressWriteResult>;

export const InferenceWriteResult = z.object({
  dry_run: z.boolean(),
  changes: z.array(ConfigDiffEntry).default([]),
  report: z.object({
    valid: z.boolean(),
    errors: z.array(InferenceIssue).default([]),
    warnings: z.array(InferenceIssue).default([]),
    routes: z.array(loose).default([]),
    coverage: z.array(loose).default([]),
  }),
  egress_widening: z.array(z.object({ kind: z.string(), id: z.string(), description: z.string() })).default([]),
  applied: z.object({ revision: count, activation: z.string(), message: optStr, warnings: z.array(z.string()).default([]) }).nullish(),
});
export type InferenceWriteResult = z.infer<typeof InferenceWriteResult>;

export const UsageBucket = z.object({
  bucket_start: ts,
  bucket_end: ts,
  key: z.string(),
  attempts: count,
  outcomes: z.record(z.string(), count),
  input_tokens: count,
  output_tokens: count,
  estimated_cost: count.nullish(),
  priced_calls: count.default(0),
  unpriced_calls: count.nullish(),
  latency: z.object({ count, p50_ms: count, p95_ms: count, p99_ms: count, mean_ms: count, min_ms: count, max_ms: count }).loose().nullish(),
});
export type UsageBucket = z.infer<typeof UsageBucket>;
export const InferenceUsage = z.object({
  from: ts,
  to: ts,
  bucket_seconds: count,
  group_by: z.string(),
  usage: z.object({ buckets: z.array(UsageBucket), truncated: z.boolean() }),
  budget: z.object({ spent_today: count, limit_today: count, utilisation: z.number() }).nullish(),
});
export type InferenceUsage = z.infer<typeof InferenceUsage>;

export const InferenceHealthResponse = z.object({ runtime: z.object({ providers: loose, scheduler: loose }), providers: loose });
export type InferenceHealthResponse = z.infer<typeof InferenceHealthResponse>;

export const CheckResult = z.object({ ok: z.boolean(), message: z.string() });
/** What a provider test did with the stored credential. */
export const CredentialUse = z.object({ use: z.string(), reason: optStr });
export type CredentialUse = z.infer<typeof CredentialUse>;
export const ProviderTestResult = z.object({ provider: z.string(), egress: CheckResult, health: CheckResult, generation: CheckResult.nullish(), models: json, credential: CredentialUse });
export type ProviderTestResult = z.infer<typeof ProviderTestResult>;

export const Incident = z.object({
  incident_id: z.string(),
  severity: z.string(),
  classification: z.string(),
  member_count: count,
  packs: z.array(z.string()).default([]),
  first_activity: ts,
  last_activity: ts,
  created_at: ts,
  updated_at: ts,
});
export type Incident = z.infer<typeof Incident>;
export const IncidentPage = page(Incident);
export const IncidentMember = z.object({
  finding_id: z.string(),
  finding_type: z.string(),
  pack_id: z.string(),
  severity: z.string(),
  status: z.string(),
  classification: z.string(),
  likely_benign: z.boolean(),
  /** The finding's title (untrusted); empty when withheld or not recorded. */
  title: z.string().default(''),
  first_activity: ts,
  last_activity: ts,
  joined_at: ts,
  reason: z.object({ kind: z.string(), keys: z.array(z.string()).default([]), with: optStr }),
});
export type IncidentMember = z.infer<typeof IncidentMember>;
export const IncidentDetail = z.object({ incident: Incident, members: z.array(IncidentMember) });
export type IncidentDetail = z.infer<typeof IncidentDetail>;

export const KnowledgeSource = z.object({
  source_id: z.string(),
  kind: z.string(),
  configured: z.boolean(),
  enabled: z.boolean().nullish(),
  mode: optStr,
  max_classification: optStr,
  stale: z.boolean().nullish(),
  records: count,
  loaded_at: optTs,
  last_attempt_at: optTs,
  last_error: optStr,
  origin: optStr,
  content_hash: optStr,
  reachable: z.boolean().nullish(),
  breaker: optStr,
  refreshable: z.boolean().default(false),
});
export type KnowledgeSource = z.infer<typeof KnowledgeSource>;
export const KnowledgeSourceList = z.object({ items: z.array(KnowledgeSource) });
export const KnowledgeRefresh = z.object({ source_id: z.string(), refreshed: z.boolean(), outcome: optStr, records: count.nullish() });
export type KnowledgeRefresh = z.infer<typeof KnowledgeRefresh>;

export const EnvironmentFact = z.object({
  fact_id: z.string(),
  status: z.string(),
  scope: z.object({ entity_type: z.string(), match_kind: z.string(), value: z.string() }),
  statement: z.string(),
  author: z.string(),
  classification: z.string(),
  created_at: ts,
  expires_at: optTs,
  decided_at: optTs,
  decided_by: optStr,
  provenance: z.object({ investigation_id: z.string(), stage: z.string(), model: optStr, finding_id: optStr }).nullish(),
});
export type EnvironmentFact = z.infer<typeof EnvironmentFact>;
export const EnvironmentFactPage = page(EnvironmentFact);

export const Case = z.object({
  case_id: z.string(),
  finding_id: z.string(),
  finding_type: z.string(),
  finding_status: z.string(),
  pack_id: z.string(),
  severity: z.string(),
  classification: z.string(),
  signal_types: z.array(z.string()).default([]),
  entities: z.array(EntityRef).default([]),
  indicators: z.array(z.string()).default([]),
  investigation_id: optStr,
  model_conclusion: z.object({ at: ts, decision: z.string(), stage: optStr, model: optStr, summary: optStr }).nullish(),
  verdict: optStr,
  verdict_at: optTs,
  verdict_by: optStr,
  closed_by: optStr,
  disposition: z.record(z.string(), json).nullish(),
  created_at: ts,
  updated_at: ts,
});
export type Case = z.infer<typeof Case>;
export const CasePage = page(Case);
