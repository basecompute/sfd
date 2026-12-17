#![allow(dead_code)]

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::Serialize;
use utoipa::ToSchema;

use crate::schema::{AnalysisState, Classification, EntityRef, TimeRange};

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum InvestigationStatus {
    Queued,
    Running,
    Waiting,
    Completed,
    Failed,
    Cancelled,
    BudgetExhausted,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum WaitingReason {
    ApprovalRequired,
    RouteUnavailable,
    BudgetWindow,
    RateLimited,
}

/// Why an analysis is incomplete. New values may be added.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum IncompleteReason {
    WaitExpired,
    RouteUnavailable,
    EscalationDenied,
    InvalidModelOutput,
    EvidenceUnavailable,
    ModelAbstained,
    MandatoryDismissalIgnored,
    MaxRoundsReached,
    AmbiguousModelCall,
    RouteWaitExpired,
    ModelCallBudgetDenied,
    ModelCallPolicyDenied,
    OperatorCancelled,
    AdmissionGrouped,
    AdmissionQueueFull,
    AdmissionNotEligible,
    SwarmQuorumNotMet,
}

/// One row of the investigations list.
#[derive(Serialize, ToSchema)]
pub struct InvestigationSummary {
    pub investigation_id: String,
    pub status: InvestigationStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub waiting_reason: Option<WaitingReason>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finding_id: Option<String>,
    /// Orchestrator phase, e.g. `triage`, `await_approval`, `done`.
    pub phase: String,
    /// Current stage, e.g. `triage`, `deep-local`.
    pub stage: String,
    /// `urgent` or `routine`.
    pub priority: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub analysis_state: Option<AnalysisState>,
    pub sampled_for_review: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// What started an investigation. `kind` is `observation`, `external_alert`, `schedule` or
/// `manual`; the other field depends on it.
#[derive(Serialize, ToSchema)]
pub struct Trigger {
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observation_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub monitor_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_by: Option<String>,
}

#[derive(Serialize, ToSchema)]
pub struct InvestigationScope {
    #[serde(default)]
    pub entities: Vec<EntityRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time_range: Option<TimeRange>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pack_id: Option<String>,
}

#[derive(Serialize, ToSchema)]
pub struct BudgetLimits {
    pub max_wall_clock_seconds: u64,
    pub max_model_tokens: u64,
    pub max_tool_calls: u32,
    pub max_query_lookback_seconds: u64,
    pub max_result_bytes: u64,
    pub max_concurrency: u32,
    /// USD micros.
    #[serde(default)]
    pub max_hosted_cost: u64,
}

#[derive(Serialize, ToSchema)]
pub struct BudgetUsage {
    #[serde(default)]
    pub wall_clock_seconds: u64,
    #[serde(default)]
    pub model_tokens: u64,
    #[serde(default)]
    pub tool_calls: u32,
    #[serde(default)]
    pub result_bytes: u64,
    /// USD micros.
    #[serde(default)]
    pub hosted_cost_reserved: u64,
    #[serde(default)]
    pub hosted_cost_spent: u64,
}

#[derive(Serialize, ToSchema)]
pub struct InvestigationBudget {
    pub limits: BudgetLimits,
    #[serde(default)]
    pub used: BudgetUsage,
}

/// One auditable step. Never contains prompts, completions or reasoning.
#[derive(Serialize, ToSchema)]
pub struct StepRecord {
    pub seq: u32,
    /// `triage`, `model_call`, `evidence_query`, `tool_call`, `escalation`, `validation`,
    /// `wait`.
    pub kind: String,
    pub started_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<DateTime<Utc>>,
    /// `in_progress`, `succeeded`, `failed`, `timed_out`, `denied`, `invalid_output`,
    /// `abstained`, `cancelled`, `ambiguous`.
    pub outcome: String,
    /// `{provider_id, model, revision?}`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<Object>)]
    pub model: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool: Option<String>,
    #[serde(default)]
    pub input_refs: Vec<String>,
    #[serde(default)]
    pub output_refs: Vec<String>,
    /// `{input_tokens, output_tokens, estimated_cost?}`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<Object>)]
    pub usage: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub escalation_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempt_id: Option<String>,
    /// Host-written detail (untrusted text).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// The investigation contract record.
#[derive(Serialize, ToSchema)]
pub struct Investigation {
    pub schema_version: String,
    pub investigation_id: String,
    pub tenant_id: String,
    pub trigger: Trigger,
    pub observation_refs: Vec<String>,
    pub scope: InvestigationScope,
    pub policy_id: String,
    pub config_revision: String,
    pub status: InvestigationStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub waiting_reason: Option<WaitingReason>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub waiting_since: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait_deadline: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub incomplete_reason: Option<IncompleteReason>,
    pub step_records: Vec<StepRecord>,
    pub budget: InvestigationBudget,
    pub evidence_refs: Vec<String>,
    pub result_refs: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub classification: Option<Classification>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completed_at: Option<DateTime<Utc>>,
}

/// The final outcome as applied to the finding.
#[derive(Serialize, ToSchema)]
pub struct OutcomeRecord {
    pub status: InvestigationStatus,
    pub analysis_state: AnalysisState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub incomplete_reason: Option<IncompleteReason>,
    /// Host reason code, e.g. `finding_emitted`, `dismissed`, `escalation_denied`.
    pub reason: String,
    pub at: DateTime<Utc>,
}

/// A model's assessment the host recorded but never applied as a resolution.
#[derive(Serialize, ToSchema)]
pub struct Assessment {
    pub at: DateTime<Utc>,
    pub stage: String,
    /// `dismissal`, `dismissal_of_mandatory_ignored`, `refutation`, `abstention`.
    pub kind: String,
    pub reason_codes: Vec<String>,
    /// The model's short rationale (untrusted, unconfirmed); `null` when withheld.
    pub rationale: Option<String>,
    /// Classification of `rationale` (model output inherits its packet's; `unknown` is
    /// handled as `restricted`).
    pub rationale_classification: Classification,
    /// Set when `rationale` is above the caller's clearance.
    pub rationale_withheld: Option<crate::dto::ExcerptWithheld>,
    #[serde(default)]
    pub evidence_refs: Vec<String>,
    /// What the host did with it.
    pub applied: String,
    /// Classification of the packet that produced it.
    pub classification: Classification,
}

/// The selected model route of an escalation.
#[derive(Serialize, ToSchema)]
pub struct SelectedRoute {
    pub provider_id: String,
    pub model: String,
    /// `local`, `private_datacentre`, `external_hosted`.
    pub trust_zone: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage: Option<String>,
}

/// One stage of an investigation's history: an escalation and what came of it.
#[derive(Serialize, ToSchema)]
pub struct StageView {
    pub escalation_id: String,
    pub requested_at: DateTime<Utc>,
    /// `model`, `detector`, `monitor_rule`, `operator` or `host_policy`.
    pub origin: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin_id: Option<String>,
    pub from_stage: String,
    pub requested_capability: String,
    /// Why escalation was requested.
    pub request_reason_codes: Vec<String>,
    /// The requester's short rationale (model-written when `origin` is `model`: untrusted);
    /// `null` when withheld.
    pub request_summary: Option<String>,
    pub request_summary_classification: Classification,
    /// Set when `request_summary` is above the caller's clearance.
    pub request_summary_withheld: Option<crate::dto::ExcerptWithheld>,
    /// Classification of the packet the request was made from (as the orchestrator reports
    /// it; `request_summary_classification` is what the API applied).
    pub request_classification: Classification,
    /// `approved`, `denied`, `queued`, `approval_required`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision: Option<String>,
    pub decision_reason_codes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected_stage: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected_route: Option<SelectedRoute>,
    pub hosted_allowed: bool,
    /// `pending`, `dispatched`, `completed`, `failed`, `cancelled`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decided_by: Option<String>,
    /// `{outcome, classification, redaction_profile?}`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<Object>)]
    pub data_policy: Option<serde_json::Value>,
    /// `{max_input_tokens, max_output_tokens, estimated_cost}`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<Object>)]
    pub reserved_budget: Option<serde_json::Value>,
    #[serde(default)]
    pub recheck_denied: Vec<String>,
    /// Dispatch attempts (route, times, outcome, usage, error text).
    #[schema(value_type = Vec<Object>)]
    pub attempts: Vec<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    pub latency_ms: u64,
    pub input_tokens: u64,
    pub output_tokens: u64,
    /// Estimated cost of the stage's **priced** calls, USD micros. `null`: no call of the
    /// stage was priced (not "free"); `0`: priced calls that cost nothing. With
    /// `unpriced_calls` above 0 alongside a number, the total covers only the priced calls.
    pub estimated_cost_usd_micros: Option<u64>,
    /// Dispatched calls of the stage without a price (not in the total).
    #[schema(minimum = 0)]
    pub unpriced_calls: u32,
}

/// `GET /v1/investigations/{id}`.
#[derive(Serialize, ToSchema)]
pub struct InvestigationDetail {
    /// The contract record with its auditable steps, scope, budget and usage.
    pub investigation: Investigation,
    /// Queue bookkeeping (`version`, `priority`, `enqueued_at`, ...).
    #[schema(value_type = Object)]
    pub queue: serde_json::Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finding_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub investigator: Option<String>,
    pub phase: String,
    pub stage: String,
    pub priority: String,
    pub group: String,
    pub mandatory: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome: Option<OutcomeRecord>,
    pub assessments: Vec<Assessment>,
    pub sampled_for_review: bool,
    pub model_calls: u32,
    /// Host notes (untrusted text).
    pub notes: Vec<String>,
    pub stages: Vec<StageView>,
    /// What each stage's applied draft contributed to the finding (newest last, at most 8).
    pub contributions: Vec<StageContribution>,
    /// What the host did with each disposition recommendation of a model stage (newest
    /// last, at most 8; omitted when there was none).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dispositions: Vec<DispositionOutcome>,
    /// The swarm that worked the escalated stage (omitted when none was planned).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub swarm: Option<Swarm>,
}

/// A swarm investigation: several specialists worked the escalated stage and a lead
/// reconciled their validated reports. Roles are picked by the host from the finding.
#[derive(Serialize, ToSchema)]
pub struct Swarm {
    /// The escalation stage it ran in.
    pub stage: String,
    pub started_at: DateTime<Utc>,
    /// `false`: too few roles or too little budget; the single investigator ran instead.
    pub engaged: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_engaged_reason: Option<String>,
    pub specialists: Vec<SwarmSpecialist>,
    /// Valid reports needed for a lead decision.
    pub quorum: u32,
    pub lead_share: SwarmShare,
    /// Specialist rounds completed (1 or 2).
    pub rounds: u32,
    pub reports_complete: bool,
    /// Valid reports lean both harmful and benign: the host refuses a likely-benign
    /// disposition (`specialists_disagree`).
    pub disagreement: bool,
    /// The disagreements the host found (host-written).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub disagreements: Vec<String>,
    /// The disagreements the lead listed (model-written, untrusted: render as text).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lead_disagreements: Vec<String>,
    /// `true`: a specialist report is above the caller's clearance, so `lead_disagreements`
    /// is withheld (empty whether or not the lead listed any).
    pub lead_disagreements_withheld: bool,
    /// `decided` (the lead decided) or `quorum_not_met` (no lead call; the investigation is
    /// incomplete and the finding is left as it was); absent while running.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome: Option<String>,
}

/// A share of the investigation's budget.
#[derive(Serialize, ToSchema)]
pub struct SwarmShare {
    pub tokens: u64,
    pub model_calls: u32,
    /// Evidence queries (live lookups included).
    pub tool_calls: u32,
    pub wall_seconds: u64,
}

/// One specialist's row.
#[derive(Serialize, ToSchema)]
pub struct SwarmSpecialist {
    /// `network`, `identity_endpoint`, `cloud`, `ai_operations`, `threat_intel`,
    /// `historian`, or a pack-declared role.
    pub role: String,
    /// The pack that declared the role (absent for a built-in role).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pack: Option<String>,
    /// Why the host selected the role (host-written).
    pub selected_for: String,
    pub share: SwarmShare,
    /// `pending`, `needs_round`, `valid`, `invalid_output`, `failed`, `timed_out` or
    /// `skipped`.
    pub status: String,
    /// Reason code of a status other than `valid`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// `provider/model` of its last answered call.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    pub model_calls: u32,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub tool_calls: u32,
    pub duration_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report: Option<SwarmReport>,
    /// Host notes (refused requests, a second round that did not run).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

/// A specialist's validated report. Every text is **model-written and unverified**
/// (citations checked, bounded, untrusted: render as plain text). Above the caller's
/// clearance the lists are empty and `withheld` says why.
#[derive(Serialize, ToSchema)]
pub struct SwarmReport {
    /// Claims whose citations resolved to usable evidence, with the evidence ids.
    pub facts: Vec<ContributedClaim>,
    /// Hypotheses (and facts the host demoted), `status` as the host applied it.
    pub hypotheses: Vec<ContributedClaim>,
    pub undetermined: Vec<String>,
    /// `harmful`, `benign` or `inconclusive`, as the specialist stated it.
    pub leaning: String,
    /// As the host counts it: a leaning without supporting references, or a benign leaning
    /// on a mandatory-rule finding, counts as `inconclusive`.
    pub leaning_applied: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub leaning_host_facts: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub leaning_evidence: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity_estimate: Option<crate::schema::Severity>,
    /// What the host changed or dropped.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub adjustments: Vec<String>,
    pub classification: Classification,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub withheld: Option<crate::dto::ExcerptWithheld>,
}

/// The host's answer to one disposition recommendation of a model stage. Host-written:
/// reason codes, packet references and counts only (no model text).
#[derive(Serialize, ToSchema)]
pub struct DispositionOutcome {
    pub at: DateTime<Utc>,
    pub stage: String,
    /// 1-based model call number within the investigation.
    #[schema(minimum = 0)]
    pub call: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    /// `false`: the host offered the recommendation and the stage made none.
    pub recommended: bool,
    /// `low_priority` when that was recommended; omitted for `likely_benign`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    /// `low_priority`: the class of activity the stage named.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub activity_class: Option<String>,
    /// `low_priority`: every bound that did not hold (`reason` is the first).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub checks_failed: Vec<String>,
    /// The packet references the stage named.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fact_refs: Vec<String>,
    pub honoured: bool,
    /// `honoured`, `not_recommended`, or the reason code of the refusal (for example
    /// `no_history`, `different_destination`, `mandatory_rule`, `no_host_fact_cited`).
    pub reason: String,
    /// The basis honoured and its reference, e.g. `recurrence (k1)`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub basis: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// What the host's rules said about each host fact of the packet: `[ref, "supports" or
    /// the reason it does not]`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schema(value_type = Vec<Vec<String>>)]
    pub host_facts: Vec<(String, String)>,
}

/// What one applied model draft contributed to the finding. Every text here is
/// **model-written and unverified** (citations checked, bounded, untrusted: render as plain
/// text). No prompt and no reasoning is ever included. Above the caller's clearance the texts
/// are withheld: the claim lists and `recommended_actions_kept` are empty, `uncertainty` is
/// `null`, and `withheld` says why; the severities, confidence and counts stay.
#[derive(Serialize, ToSchema)]
pub struct StageContribution {
    pub at: DateTime<Utc>,
    /// `triage` (the first stage) or the escalation stage id.
    pub stage: String,
    /// 1-based model call number within the investigation.
    pub call: u32,
    /// `provider/model` that wrote it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    /// Classification of the packet the draft was produced from.
    pub classification: Classification,
    /// Always `true`.
    pub model_written: bool,
    /// Facts kept, each with the evidence ids its citations resolved to (at most 16).
    pub facts_kept: Vec<ContributedClaim>,
    /// Facts demoted to unconfirmed hypotheses (citation did not resolve), with `reason`.
    pub facts_demoted: Vec<ContributedClaim>,
    /// Hypotheses added (`status` as applied; `confirmed` is capped at `supported`).
    pub hypotheses_added: Vec<ContributedClaim>,
    /// Counts before withholding: `{facts_kept, facts_demoted, hypotheses_added}`.
    pub counts: ContributionCounts,
    /// The severity the model proposed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity_proposed: Option<crate::schema::Severity>,
    /// The severity the policy applied (absent: unchanged).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity_applied: Option<crate::schema::Severity>,
    /// The model's stated uncertainty (at most 500 characters); `null` when withheld.
    pub uncertainty: Option<String>,
    /// The confidence level applied (absent: unchanged).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence_applied: Option<crate::schema::ConfidenceLevel>,
    /// Whether the draft's summary replaced the finding's.
    pub summary_applied: bool,
    /// Recommended actions added to the finding (at most 16).
    pub recommended_actions_kept: Vec<String>,
    /// Entries dropped as not operator-facing text: `field (reason)`.
    pub dropped: Vec<String>,
    /// What the host changed in the draft before applying it, e.g. "hypothesis status
    /// `confirmed` capped at `supported` (model output is unverified)" (at most 16, bounded;
    /// empty when nothing was adjusted). Show as "adjusted by the host".
    #[serde(default)]
    pub adjustments: Vec<String>,
    /// Set when the texts are above the caller's clearance.
    pub withheld: Option<crate::dto::ExcerptWithheld>,
}

/// Claim counts of a contribution (unaffected by withholding).
#[derive(Serialize, ToSchema)]
pub struct ContributionCounts {
    pub facts_kept: u32,
    pub facts_demoted: u32,
    pub hypotheses_added: u32,
}

/// One model-written claim (untrusted text, at most 500 characters).
#[derive(Serialize, ToSchema)]
pub struct ContributedClaim {
    pub claim: String,
    /// `unconfirmed`, `supported` or `refuted` for hypotheses; absent for kept facts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    /// Evidence ids the claim's citations resolved to.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence_refs: Vec<String>,
    /// Why a fact was demoted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Provider health.
#[derive(Serialize, ToSchema)]
pub struct ProviderHealth {
    pub consecutive_failures: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unhealthy_until: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backoff_until: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

/// Observed idempotency-key enforcement of a provider.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "kebab-case")]
pub enum ProviderIdempotency {
    Honoured,
    CorrelationOnly,
}

/// An inference provider, secret-free.
#[derive(Serialize, ToSchema)]
pub struct ProviderView {
    pub id: String,
    /// `superfluid`, `openai-compatible`, `anthropic`, `mock`.
    pub kind: String,
    pub endpoint: String,
    /// `local`, `private_datacentre`, `external_hosted`.
    pub trust_zone: String,
    pub enabled: bool,
    pub revoked: bool,
    /// The credential's reference name only, never a value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_ref: Option<String>,
    pub priced_models: Vec<String>,
    pub health: ProviderHealth,
    pub streaming: bool,
    /// `honoured` once the provider has been seen enforcing idempotency keys; otherwise
    /// `correlation-only` (the key is sent but deduplication is not relied on).
    pub idempotency: ProviderIdempotency,
    /// What the provider's priority marking does, as far as documented and observed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority_note: Option<String>,
    /// Model -> `{capabilities?, unverified?}`.
    #[schema(value_type = Object)]
    pub models: BTreeMap<String, serde_json::Value>,
}

/// A role mapping.
#[derive(Serialize, ToSchema)]
pub struct RoleView {
    pub name: String,
    /// `{provider, model}`.
    #[schema(value_type = Object)]
    pub primary: serde_json::Value,
    #[schema(value_type = Vec<Object>)]
    pub fallback: Vec<serde_json::Value>,
    pub requires: Vec<String>,
    pub retries_per_route: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_output_tokens: Option<u32>,
    /// Discovered status of every route.
    #[schema(value_type = Vec<Object>)]
    pub routes: Vec<serde_json::Value>,
    /// `{role, pack?, eligible: {classification: [provider/model]}}`.
    #[schema(value_type = Object)]
    pub coverage: serde_json::Value,
}

/// A configuration issue.
#[derive(Serialize, ToSchema)]
pub struct InferenceConfigIssue {
    /// e.g. `inference.roles[investigator].fallback[0]`.
    pub path: String,
    pub message: String,
}

/// The inference crate's validation report.
#[derive(Serialize, ToSchema)]
pub struct InferenceValidationReport {
    pub valid: bool,
    pub errors: Vec<InferenceConfigIssue>,
    pub warnings: Vec<InferenceConfigIssue>,
    /// Discovered capability status of every route.
    #[schema(value_type = Vec<Object>)]
    pub routes: Vec<serde_json::Value>,
    /// Per role: which routes could carry each classification.
    #[schema(value_type = Vec<Object>)]
    pub coverage: Vec<serde_json::Value>,
}

/// Latency summary.
#[derive(Serialize, ToSchema)]
pub struct LatencyStats {
    pub count: u64,
    pub min_ms: u64,
    pub max_ms: u64,
    pub mean_ms: u64,
    pub histogram: Vec<u64>,
    pub p50_ms: u64,
    pub p95_ms: u64,
    pub p99_ms: u64,
}

/// One usage group in one time bucket.
#[derive(Serialize, ToSchema)]
pub struct UsageBucket {
    pub bucket_start: DateTime<Utc>,
    pub bucket_end: DateTime<Utc>,
    /// Provider id, role or model.
    pub key: String,
    pub attempts: u64,
    /// Outcome -> count.
    pub outcomes: BTreeMap<String, u64>,
    pub input_tokens: u64,
    pub output_tokens: u64,
    /// Estimated cost of the bucket's **priced** calls, in USD micros. `null`: no call in the
    /// bucket was priced (not "free"); `0`: priced calls that cost nothing. When
    /// `unpriced_calls` is above 0 alongside a number, the total covers only the priced calls.
    pub estimated_cost: Option<u64>,
    /// Calls with an estimated cost (counted in `estimated_cost`).
    pub priced_calls: u64,
    /// Calls without a price (no price configured for the model): not in `estimated_cost`.
    /// Always counted; never `null` (kept nullable in the type for compatibility).
    pub unpriced_calls: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency: Option<LatencyStats>,
}

#[derive(Serialize, ToSchema)]
pub struct UsageSummary {
    pub buckets: Vec<UsageBucket>,
    /// Too many groups matched; the rest were dropped.
    pub truncated: bool,
    /// Deprecated: always `true` (priced and unpriced calls are always counted). Kept so
    /// clients that read it keep working; ignore it.
    #[schema(deprecated)]
    pub pricing_counted: bool,
}

/// What a provider test did with the stored credential (`sfd_inference::gateway::CredentialUse`).
#[derive(Serialize, ToSchema)]
pub struct CredentialUse {
    /// `not_configured`, `active_binding` (the saved endpoint it is bound to), `confirmed`
    /// (the caller confirmed sending it to a proposed endpoint that passed the egress check)
    /// or `withheld` (not resolved and not sent; see `reason`).
    #[serde(rename = "use")]
    pub use_: String,
    /// With `withheld`: why.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}
