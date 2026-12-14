//! Request and response types of the investigation, escalation and inference routes.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use utoipa::{IntoParams, ToSchema};

use crate::analysis::{EgressWidening, InferenceApplyOutcome, InferenceRuntime};
use crate::schema::{self, AnalysisState};
use crate::schema_analysis as sa;

/// `GET /v1/investigations` filters. List parameters accept repeated keys or comma-separated
/// values.
#[derive(Debug, Clone, Default, IntoParams)]
#[into_params(parameter_in = Query)]
#[allow(dead_code)]
pub struct InvestigationListParams {
    #[param(value_type = Option<Vec<sa::InvestigationStatus>>)]
    pub status: Option<Vec<String>>,
    #[param(value_type = Option<Vec<sa::WaitingReason>>)]
    pub waiting_reason: Option<Vec<String>>,
    /// Trigger kinds: `observation`, `external_alert`, `schedule`, `manual`.
    pub trigger: Option<Vec<String>>,
    pub pack: Option<Vec<String>>,
    pub finding: Option<String>,
    /// With `entity_id`: investigations of this entity.
    pub entity_type: Option<String>,
    pub entity_id: Option<String>,
    /// Created at or after.
    pub from: Option<DateTime<Utc>>,
    /// Created before.
    pub to: Option<DateTime<Utc>>,
    /// Only investigations whose dismissal was sampled for false-negative review. Filtered
    /// while scanning: a page may be short with `next_cursor` set.
    pub sampled: Option<bool>,
}

/// Newest first.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct InvestigationPage {
    #[schema(value_type = Vec<sa::InvestigationSummary>)]
    pub items: Vec<Value>,
    pub next_cursor: Option<String>,
}

/// `POST /v1/investigations`: a bounded investigation of a finding, or of entities over a
/// time range (at most 16 entities and 30 days).
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct StartInvestigationRequest {
    #[serde(default)]
    pub finding_id: Option<String>,
    #[serde(default)]
    #[schema(value_type = Vec<schema::EntityRef>)]
    pub entities: Vec<sfd_contracts::EntityRef>,
    #[serde(default)]
    #[schema(value_type = Option<schema::TimeRange>)]
    pub time_range: Option<sfd_contracts::common::TimeRange>,
    #[serde(default)]
    pub pack_id: Option<String>,
    /// Ask for deeper analysis at once (it still passes the escalation gate).
    #[serde(default)]
    pub deeper: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum StartResult {
    Started,
    /// The finding already has an active investigation (or this request was made before).
    Existing,
    Refused,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct StartInvestigationResult {
    pub result: StartResult,
    pub investigation_id: Option<String>,
    /// Why it was refused (plain text).
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum CancelResult {
    Requested,
    AlreadyRequested,
    /// Already finished; nothing to cancel.
    AlreadyFinished,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct CancelInvestigationResult {
    pub result: CancelResult,
}

/// The gate's answer to a request for deeper analysis.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum EscalationGateResult {
    /// Recorded for the running investigation; the gate decides at its next step boundary
    /// (watch the stage history or the live stream).
    Recorded,
    /// A follow-up investigation was started (the gate decides when it reaches that step).
    Started,
    /// The gate approved it.
    Approved,
    /// The gate denied it (see `reason_codes`).
    Denied,
    /// Waiting for a budget window or a route.
    Queued,
    /// It needs an authorised approval (`POST /v1/escalations/{id}/decision`).
    ApprovalRequired,
    /// Not accepted (see `reason`).
    Refused,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct EscalationRequestResult {
    pub result: EscalationGateResult,
    pub investigation_id: Option<String>,
    pub escalation_id: Option<String>,
    pub reason_codes: Vec<String>,
    pub reason: Option<String>,
    /// Plain text.
    pub message: String,
}

/// `GET /v1/investigations/{id}/escalations`: the stage history.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct StageList {
    #[schema(value_type = Vec<sa::StageView>)]
    pub items: Vec<Value>,
}

/// `POST /v1/escalations/{id}/decision`.
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DecisionRequest {
    pub approve: bool,
    /// Reason codes (`[a-z0-9_.-]`, at most 16); a rejection without one is recorded as
    /// `operator_rejected`.
    #[serde(default)]
    pub reason_codes: Vec<String>,
    /// Note for the audit record (at most 1000 characters; plain text).
    #[serde(default)]
    pub comment: Option<String>,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct DecisionResult {
    /// `approved` or `denied` (rejected).
    pub decision: String,
    /// Always true: an approval never bypasses the dispatch-time recheck of the current
    /// policy, egress rules, provider revocations and budgets.
    pub recheck_at_dispatch: bool,
    /// Plain text.
    pub message: String,
}

/// One escalation awaiting approval.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct ApprovalItem {
    pub escalation_id: String,
    pub investigation_id: String,
    pub requested_at: DateTime<Utc>,
    pub from_stage: String,
    pub requested_capability: String,
    pub reason_codes: Vec<String>,
    /// The requester's rationale: model-written when `origin` is `model` (untrusted text),
    /// `null` when withheld (see `reason_summary_withheld`).
    pub reason_summary: Option<String>,
    /// Classification of `reason_summary` (model output inherits its packet's).
    #[schema(value_type = schema::Classification)]
    pub reason_summary_classification: sfd_contracts::Classification,
    /// Set when `reason_summary` is above the caller's clearance.
    pub reason_summary_withheld: Option<crate::dto::ExcerptWithheld>,
    /// `model`, `detector`, `monitor_rule`, `operator`, `host_policy`.
    pub origin: String,
    pub pack_id: Option<String>,
    #[schema(value_type = Option<schema::Severity>)]
    pub severity_estimate: Option<Value>,
    #[schema(value_type = Option<schema::Classification>)]
    pub classification: Option<Value>,
    /// The route the gate selected, if any.
    #[schema(value_type = Option<sa::SelectedRoute>)]
    pub selected_route: Option<Value>,
    /// `{max_input_tokens, max_output_tokens, estimated_cost}` (USD micros).
    #[schema(value_type = Option<Object>)]
    pub reserved_budget: Option<Value>,
    pub decision_reason_codes: Vec<String>,
    /// Whether the selected route is external-hosted.
    pub hosted: bool,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct ApprovalPage {
    pub items: Vec<ApprovalItem>,
    pub next_cursor: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct ApprovalListParams {
    /// Only `pending` is supported (the approvals queue).
    pub state: Option<String>,
    pub pack: Option<String>,
}

/// Why the finding's analysis is where it is, in plain words.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct AnalysisExplanation {
    #[schema(value_type = AnalysisState)]
    pub state: sfd_contracts::AnalysisState,
    pub investigation_id: Option<String>,
    /// The orchestrator's reason code, e.g. `escalation_denied`.
    pub reason: Option<String>,
    #[schema(value_type = Option<sa::IncompleteReason>)]
    pub incomplete_reason: Option<Value>,
    /// Plain text.
    pub message: String,
}

/// Investigation figures for the overview.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct InvestigationOverview {
    /// Investigations by status. Below full (restricted) clearance, only investigations the
    /// caller may read are counted: one whose classification, or one of whose findings', is
    /// above the caller's clearance is not counted (nor in `running`, `waiting_by_reason` or
    /// `queue`).
    pub by_status: BTreeMap<String, u64>,
    pub running: u64,
    pub waiting_by_reason: BTreeMap<String, u64>,
    /// Queue class (`urgent`, `routine`) -> `{depth, oldest_age_seconds?}`.
    #[schema(value_type = Object)]
    pub queue: Value,
    /// The cleared counts stopped at the runtime's scan bound and cover only the first
    /// records.
    pub truncated: bool,
    /// Escalations awaiting approval (operators and above; `null` for viewers). Below full
    /// clearance: the investigations waiting for approval that the caller may read.
    pub pending_approvals: Option<u64>,
    /// Tenant-day hosted spend against its limit (USD micros). Global inference metrics:
    /// operators and administrators only (`null` for viewers).
    pub hosted_spend_today_usd_micros: Option<u64>,
    pub hosted_limit_today_usd_micros: Option<u64>,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct ProviderList {
    #[schema(value_type = Vec<sa::ProviderView>)]
    pub items: Vec<Value>,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct RoleList {
    #[schema(value_type = Vec<sa::RoleView>)]
    pub items: Vec<Value>,
}

/// A named configuration entry (policy or escalation policy), credentials as references.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct NamedDefinition {
    pub id: String,
    #[schema(value_type = Object)]
    pub definition: Value,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct NamedDefinitionList {
    pub items: Vec<NamedDefinition>,
}

/// `PUT /v1/inference/roles|policies|escalation-policies/{id}`.
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct InferencePutRequest {
    /// The configuration revision you read.
    pub base_revision: Option<u64>,
    #[schema(value_type = Object)]
    pub definition: Value,
    #[serde(default)]
    pub comment: Option<String>,
    /// Validate only.
    #[serde(default)]
    pub dry_run: bool,
    /// Required (true) when the validation reports `egress_widening`.
    #[serde(default)]
    pub confirm_egress_widening: bool,
}

/// `POST /v1/inference/providers`.
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ProviderCreateRequest {
    pub base_revision: Option<u64>,
    /// Provider id, e.g. `local`.
    pub id: String,
    /// `inference.providers.<id>`: `{type, endpoint, trust_zone, credential_ref?, enabled,
    /// pricing, models}`.
    #[schema(value_type = Object)]
    pub definition: Value,
    #[serde(default)]
    pub comment: Option<String>,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub confirm_egress_widening: bool,
}

/// `PATCH /v1/inference/providers/{id}`.
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ProviderPatchRequest {
    pub base_revision: Option<u64>,
    /// Only the fields present change: `enabled`, `endpoint`, `trust_zone`,
    /// `credential_ref`, `clear_credential`, `pricing`, `models`, `stream`,
    /// `max_concurrency`.
    #[schema(value_type = Object)]
    pub patch: Value,
    #[serde(default)]
    pub comment: Option<String>,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub confirm_egress_widening: bool,
}

/// Result of an inference write or validation.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct InferenceWriteResult {
    pub dry_run: bool,
    /// The inference crate's report (errors with paths, warnings, route capability status,
    /// per-role coverage by classification).
    #[schema(value_type = sa::InferenceValidationReport)]
    pub report: Value,
    /// Changes that widen egress (hosted providers, external policies, automatic hosted
    /// escalation). A write with any of these needs `confirm_egress_widening: true`.
    pub egress_widening: Vec<EgressWidening>,
    /// What the change does to the `inference` block, redacted: one entry per changed path
    /// (JSON pointers within the block, e.g. `/providers/local/endpoint`), with the value
    /// before and after. Credentials appear only as `secret://` references or redaction
    /// markers, never as values. At most 500 entries.
    pub changes: Vec<crate::control::ConfigDiffEntry>,
    pub applied: Option<InferenceApplyOutcome>,
}

/// One check of a provider test.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct CheckResult {
    pub ok: bool,
    /// Plain text (untrusted).
    pub message: String,
}

/// `POST /v1/inference/providers/{id}/test` (synthetic input only).
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct ProviderTestResult {
    pub provider: String,
    pub egress: CheckResult,
    pub health: CheckResult,
    /// Model -> capability discovery result (`ok`, `message`, `capabilities`).
    #[schema(value_type = Object)]
    pub models: BTreeMap<String, Value>,
    /// The synthetic generation. Absent, or failed with the reason, when the policy gate
    /// excludes the provider (disabled, or not allowed by policy): health and discovery still
    /// run.
    pub generation: Option<CheckResult>,
    /// What the test did with the provider's stored credential (`use`: `not_configured`,
    /// `active_binding`, `confirmed`, or `withheld` with a `reason`, e.g. tested without the
    /// stored credential because the endpoint differs from the saved one).
    #[schema(value_type = sa::CredentialUse)]
    pub credential: Value,
}

/// `POST /v1/inference/providers/{id}/test` body.
#[derive(Debug, Clone, Default, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ProviderTestRequest {
    /// A proposed provider definition to test instead of the active one.
    #[serde(default)]
    #[schema(value_type = Option<Object>)]
    pub definition: Option<Value>,
    /// With `definition`: send the stored credential to the proposed endpoint (used only if
    /// the destination passes the full egress check). Without it the credential is used only
    /// when the saved configuration binds it to the same endpoint. Administrators only;
    /// audited with the destination origin.
    #[serde(default)]
    pub confirm_send_credential: bool,
}

/// Grouping of usage figures.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum UsageGroup {
    #[default]
    Provider,
    Role,
    Model,
}

#[derive(Debug, Clone, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct UsageParams {
    /// Default: 24 hours before `to`.
    pub from: Option<DateTime<Utc>>,
    /// Default: now. At most 90 days after `from`.
    pub to: Option<DateTime<Utc>>,
    /// 60-86400; default range / 48 rounded up to a minute; at most 500 buckets.
    pub bucket_seconds: Option<u32>,
    pub group_by: Option<UsageGroup>,
    pub provider: Option<String>,
    pub role: Option<String>,
    pub model: Option<String>,
}

/// Tenant-day hosted spend against the limit.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct HostedBudget {
    /// USD micros, committed plus held.
    pub spent_today: u64,
    pub limit_today: u64,
    /// 0-1 (more when over).
    pub utilisation: f64,
}

/// `GET /v1/inference/usage` (aggregates only).
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct InferenceUsageResponse {
    pub from: DateTime<Utc>,
    pub to: DateTime<Utc>,
    pub bucket_seconds: u32,
    pub group_by: UsageGroup,
    #[schema(value_type = sa::UsageSummary)]
    pub usage: Value,
    /// Present when investigations run.
    pub budget: Option<HostedBudget>,
}

/// `GET /v1/inference/health`.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct InferenceHealthResponse {
    pub runtime: InferenceRuntime,
    /// Provider id -> trust zone and enabled state (no configuration).
    #[schema(value_type = Object)]
    pub providers: Value,
}
