//! OpenAPI schemas for the `sfd-contracts` types the API returns unchanged.

#![allow(dead_code)]

use chrono::{DateTime, Utc};
use serde::Serialize;
use utoipa::ToSchema;

/// `info < low < medium < high < critical`.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

/// Operator lifecycle status.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum FindingStatus {
    Open,
    Acknowledged,
    Investigating,
    Resolved,
    Suppressed,
    FalsePositive,
}

/// How far model-assisted analysis has gone for the current revision. `pending`,
/// `incomplete` and `denied` must never be presented as cleared or safe.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AnalysisState {
    NotRequested,
    Pending,
    Complete,
    Incomplete,
    Denied,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ConfidenceLevel {
    Low,
    Medium,
    High,
}

#[derive(Serialize, ToSchema)]
pub struct Confidence {
    pub level: ConfidenceLevel,
    #[serde(default)]
    pub calibrated: bool,
}

/// `public < internal < confidential < restricted`; `unknown` is handled as `restricted`.
/// Omitted on records means `unknown`.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum Classification {
    Public,
    Internal,
    Confidential,
    Restricted,
    Unknown,
}

#[derive(Serialize, ToSchema)]
pub struct EntityRef {
    /// Entity type, e.g. `host`.
    #[serde(rename = "type")]
    pub entity_type: String,
    pub id: String,
}

/// Half-open `[start, end)`; `start == end` is the instant `start`.
#[derive(Serialize, ToSchema)]
pub struct TimeRange {
    pub start: DateTime<Utc>,
    pub end: DateTime<Utc>,
}

#[derive(Serialize, ToSchema)]
pub struct Fact {
    /// Untrusted text: render as text.
    pub claim: String,
    pub evidence_refs: Vec<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum HypothesisStatus {
    Unconfirmed,
    Supported,
    Confirmed,
    Refuted,
}

#[derive(Serialize, ToSchema)]
pub struct Hypothesis {
    /// Untrusted text: render as text.
    pub claim: String,
    pub status: HypothesisStatus,
    #[serde(default)]
    pub evidence_refs: Vec<String>,
}

#[derive(Serialize, ToSchema)]
pub struct ExternalRef {
    pub sink_id: String,
    pub external_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    pub delivered_revision: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivered_at: Option<DateTime<Utc>>,
}

/// How soon an operator should look, separate from severity: `low` while a disposition is in
/// force. Omitted on a finding means `normal`.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum FindingPriority {
    Low,
    Normal,
}

/// Disposition state as a list filter; `none` matches findings without a disposition.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum DispositionFilter {
    None,
    Active,
    Confirmed,
    Cleared,
}

/// What a disposition rests on. `kind` is `recurrence` (the same signal on the same entity on
/// earlier days at the same time of day), `change_record` (a planned change recorded by a
/// source trusted for context) or, for a `low_priority` disposition only, `model_assessment`
/// (a model stage's own reading of the evidence it cited; the host checked its bounds, not
/// the reading). The other fields depend on it.
#[derive(Serialize, ToSchema)]
pub struct DispositionBasis {
    pub kind: String,
    /// `recurrence`: the signal type.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signal_type: Option<String>,
    /// `recurrence`: earlier observations in the lookback.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prior_occurrences: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub distinct_days: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub days_at_same_time_of_day: Option<u32>,
    /// `recurrence`: minute of the UTC day at which the occurrence started.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minute_of_day: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time_of_day_tolerance_minutes: Option<u32>,
    /// `recurrence`: the recurring destination or peer, when observations carry one
    /// (untrusted text: an entity id or attribute value from telemetry).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer: Option<String>,
    /// `recurrence`: median magnitude of the earlier occurrences, in thousandths.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub magnitude_median_milli: Option<i64>,
    /// `recurrence`: the accepted factor around the median, in thousandths (2000 = 2x).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub magnitude_factor_milli: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_prior_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_prior_at: Option<DateTime<Utc>>,
    /// `change_record`: the record's id, kind, window and the source that recorded it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub starts_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ends_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_id: Option<String>,
    /// `model_assessment`: the class of ordinary activity the stage named (`peer_to_peer`,
    /// `content_delivery_or_update`, `security_testing`, `connectivity_check`,
    /// `other_recognised`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub activity_class: Option<String>,
    /// `model_assessment`: the stored evidence the stage cited for it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_refs: Option<Vec<String>>,
    /// `model_assessment`: the finding's severity when the priority was lowered. A later
    /// rise clears the disposition.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity: Option<Severity>,
}

/// The model stage that recommended a disposition (the host decided to honour it).
#[derive(Serialize, ToSchema)]
pub struct DispositionSource {
    pub stage: String,
    /// `provider/model`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub investigation_id: Option<String>,
}

#[derive(Serialize, ToSchema)]
pub struct DispositionConfirmation {
    pub at: DateTime<Utc>,
    /// The operator: `user:<user_id>` or `token:<token_id>`.
    pub by: String,
}

/// How a disposition ended. `reason` is one of `operator`, `mandatory_observation`,
/// `severity_critical`, `ineligible_observation`, `different_peer`, `magnitude_out_of_range`,
/// `time_of_day_out_of_range`, `outside_change_window`, `reopened`, `concurrent_finding`; new reasons may be added.
#[derive(Serialize, ToSchema)]
pub struct DispositionCleared {
    pub at: DateTime<Utc>,
    pub by: RevisionActor,
    pub reason: String,
    /// Host-written detail (ids and numbers).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// A typed, audited note the host recorded on a model stage's recommendation, after checking
/// it against its own rules. It never changes the finding's status or severity. While `state`
/// is `active` or `confirmed` the finding's `priority` is `low`. A `likely_benign` disposition
/// rests on a host-computed fact; once an operator confirms it, outputs do not receive the
/// finding unless they set `deliver_likely_benign`. A `low_priority` disposition rests on the
/// model stage's own assessment: it cannot be confirmed and never withholds delivery.
/// `cleared` keeps the record with the reason.
#[derive(Serialize, ToSchema)]
pub struct Disposition {
    /// `likely_benign` or `low_priority`.
    pub kind: String,
    /// `active`, `confirmed` (by an operator) or `cleared`.
    pub state: String,
    pub basis: DispositionBasis,
    pub recommended_by: DispositionSource,
    /// The packet reference the model named: a host fact (`k1`, `g1`, ...) for
    /// `likely_benign`, the first cited evidence part (`e1`, ...) for `low_priority`.
    pub fact_ref: String,
    pub set_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmed: Option<DispositionConfirmation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cleared: Option<DispositionCleared>,
}

/// A finding's disposition as a case keeps it: the disposition without its `basis`.
#[derive(Serialize, ToSchema)]
pub struct CaseDisposition {
    /// `likely_benign` or `low_priority`.
    pub kind: String,
    /// `active`, `confirmed` (by an operator) or `cleared`.
    pub state: String,
    pub recommended_by: DispositionSource,
    pub fact_ref: String,
    pub set_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmed: Option<DispositionConfirmation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cleared: Option<DispositionCleared>,
}

/// A finding, exactly as `sfd_contracts::Finding` serialises. All text fields
/// (title, summary, claims, recommended actions) are untrusted: render as text, never HTML.
#[derive(Serialize, ToSchema)]
#[schema(example = json!({
  "schema_version": "1.0", "finding_id": "fnd_001", "revision": 3, "tenant_id": "tenant_a",
  "pack_id": "network-security", "type": "security.suspected_data_exfiltration",
  "title": "Unusual outbound data transfer",
  "summary": "Outbound volume materially exceeds the host's baseline.",
  "severity": "high", "confidence": {"level": "medium", "calibrated": false},
  "status": "acknowledged", "entities": [{"type": "host", "id": "host_042"}],
  "first_observed_at": "2026-12-12T06:00:00Z", "last_observed_at": "2026-12-12T06:15:00Z",
  "facts": [{"claim": "Outbound volume exceeded the configured baseline.", "evidence_refs": ["ev_001"]}],
  "hypotheses": [{"claim": "Possible unauthorised data transfer", "status": "unconfirmed", "evidence_refs": ["ev_001"]}],
  "recommended_actions": ["Review destination ownership and authorised backup activity."],
  "evidence_refs": ["ev_001"], "analysis_state": "not_requested",
  "dedupe_key": "network-security:host_042:outbound-volume", "external_refs": [],
  "classification": "internal", "created_at": "2026-12-12T06:16:00Z",
  "updated_at": "2026-12-12T06:30:00Z"
}))]
pub struct Finding {
    /// `"<major>.<minor>"`, e.g. `1.0`.
    pub schema_version: String,
    pub finding_id: String,
    /// Starts at 1; increases with every material change. Also the `ETag` of the finding.
    pub revision: u32,
    pub tenant_id: String,
    pub pack_id: String,
    #[serde(rename = "type")]
    pub finding_type: String,
    pub title: String,
    pub summary: String,
    pub severity: Severity,
    pub confidence: Confidence,
    pub status: FindingStatus,
    pub entities: Vec<EntityRef>,
    pub first_observed_at: DateTime<Utc>,
    pub last_observed_at: DateTime<Utc>,
    #[serde(default)]
    pub facts: Vec<Fact>,
    #[serde(default)]
    pub hypotheses: Vec<Hypothesis>,
    #[serde(default)]
    pub recommended_actions: Vec<String>,
    pub evidence_refs: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub investigation_id: Option<String>,
    pub analysis_state: AnalysisState,
    pub dedupe_key: String,
    #[serde(default)]
    pub external_refs: Vec<ExternalRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub classification: Option<Classification>,
    pub created_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub closed_at: Option<DateTime<Utc>>,
    /// The host-recorded disposition, if any (in force, or cleared and kept for the record).
    /// Withheld with the rest of the content above the caller's clearance.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disposition: Option<Disposition>,
    /// `low` while a disposition is in force; omitted means `normal`. Kept as metadata when
    /// the finding is withheld.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<FindingPriority>,
    /// Set by the API on list and overview responses: a synthetic test finding (pack
    /// `sfd-test`, type `sfd.synthetic_test`), not real activity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub synthetic: Option<bool>,
    /// Set by the API on list responses when external systems reported a status that awaits
    /// operator confirmation (e.g. "external system reports resolved: confirm"); absent: 0.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_assertions_pending: Option<u32>,
    /// Set by the API on list responses: the incident the finding is linked into, when it is
    /// in one the caller may see.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub incident_id: Option<String>,
    /// Set when the record is above the caller's clearance: only metadata is shown (see
    /// `crate::clearance`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub withheld: Option<crate::dto::ExcerptWithheld>,
    /// With `withheld`: the entity types of the withheld `entities`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entity_types: Option<Vec<String>>,
}

/// Who made a finding revision.
#[derive(Serialize, ToSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RevisionActor {
    /// The SFD engine (detection, correlation, the finding pipeline).
    Engine {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        component: Option<String>,
    },
    /// An operator: `user:<user_id>` for a dashboard user, `token:<token_id>` for a service
    /// token.
    Operator { id: String },
    /// Reconciliation with an external system through an output.
    SinkReconciliation { sink_id: String },
    /// A model stage of an investigation.
    ModelStage {
        stage: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        model: Option<String>,
    },
}

/// What a revision changed. `kind` is one of `created`, `status_changed`, `recurrence`,
/// `analysis_state_changed`, `severity_changed`, `content_updated`, `updated`; the other
/// fields depend on it. New kinds may be added.
#[derive(Serialize, ToSchema)]
pub struct RevisionChange {
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to: Option<String>,
    /// For `recurrence`: `update_in_place`, `reopen`, `record_only`, `new_finding`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    /// For `updated`: the changed fields.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fields: Option<Vec<String>>,
    /// For `updated`: a justified severity change `{from, to, reason, evidence_refs}`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<Object>)]
    pub severity: Option<serde_json::Value>,
    /// For `updated`: a justified confidence change `{from, to, reason, evidence_refs}`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<Object>)]
    pub confidence: Option<serde_json::Value>,
}

/// One finding revision with its actor.
#[derive(Serialize, ToSchema)]
pub struct FindingRevision {
    pub finding_id: String,
    pub revision: u32,
    pub revised_at: DateTime<Utc>,
    pub change: RevisionChange,
    /// Absent for revisions written before attribution existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<RevisionActor>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceAvailability {
    Available,
    Partial,
    Stale,
    Unavailable,
    Expired,
}

/// What the evidence points at. `kind` is `event`, `observation`, `query` or `external`.
#[derive(Serialize, ToSchema)]
pub struct EvidenceReference {
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observation_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capability: Option<String>,
    /// For `query`: the query text. Untrusted text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub query: Option<String>,
    /// For `external`. Untrusted: never navigate to it automatically.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uri: Option<String>,
}

/// A minimal excerpt. `content` is untrusted telemetry: render as text.
#[derive(Serialize, ToSchema)]
pub struct Excerpt {
    pub content: serde_json::Value,
    #[serde(default)]
    pub truncated: bool,
}

#[derive(Serialize, ToSchema)]
pub struct EntityAlias {
    #[serde(rename = "type")]
    pub alias_type: String,
    pub value: String,
    pub source_id: String,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
}

#[derive(Serialize, ToSchema)]
pub struct EntityRelationship {
    pub kind: String,
    pub target: EntityRef,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_id: Option<String>,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
}

#[derive(Serialize, ToSchema)]
pub struct EntityProvenance {
    pub source_id: String,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum BaselineCoverage {
    WarmingUp,
    Sufficient,
}

#[derive(Serialize, ToSchema)]
pub struct BaselineRef {
    pub name: String,
    pub state_version: u64,
    pub coverage: BaselineCoverage,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trained_from: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trained_to: Option<DateTime<Utc>>,
}

/// An entity profile, as `sfd_contracts::Entity` serialises.
#[derive(Serialize, ToSchema)]
pub struct Entity {
    pub schema_version: String,
    pub tenant_id: String,
    #[serde(rename = "type")]
    pub entity_type: String,
    pub id: String,
    #[serde(default)]
    pub aliases: Vec<EntityAlias>,
    /// Free-form attributes. Untrusted data.
    #[serde(default)]
    #[schema(value_type = Object)]
    pub attributes: serde_json::Value,
    #[serde(default)]
    pub relationships: Vec<EntityRelationship>,
    #[serde(default)]
    pub provenance: Vec<EntityProvenance>,
    #[serde(default)]
    pub observation_refs: Vec<String>,
    #[serde(default)]
    pub baselines: Vec<BaselineRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub classification: Option<Classification>,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    /// Set when the record is above the caller's clearance: only metadata is shown (see
    /// `crate::clearance`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub withheld: Option<crate::dto::ExcerptWithheld>,
}

/// An observation, as `sfd_contracts::Observation` serialises. Read-only.
#[derive(Serialize, ToSchema)]
pub struct Observation {
    pub schema_version: String,
    pub observation_id: String,
    pub tenant_id: String,
    pub detector_id: String,
    pub detector_version: String,
    pub window: TimeRange,
    pub entities: Vec<EntityRef>,
    pub signal_type: String,
    pub score: f64,
    #[serde(default)]
    pub score_calibrated: bool,
    pub evidence_refs: Vec<String>,
    pub dedupe_key: String,
    pub created_at: DateTime<Utc>,
    #[serde(default)]
    pub observation_refs: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub join_confidence: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_value: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_value: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub threshold: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity: Option<Severity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pack_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub classification: Option<Classification>,
    #[serde(default)]
    #[schema(value_type = Object)]
    pub attributes: serde_json::Value,
    /// Set when the record is above the caller's clearance: only metadata is shown (see
    /// `crate::clearance`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub withheld: Option<crate::dto::ExcerptWithheld>,
    /// With `withheld`: the entity types of the withheld `entities`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entity_types: Option<Vec<String>>,
}

/// Engine bookkeeping for one finding (`sfd_findings::FindingNotes`): what was coalesced,
/// capped or not attached. All zeros for a finding the engine never touched. `messages` are
/// ready-to-show plain-text lines.
#[derive(Serialize, ToSchema)]
pub struct FindingNotes {
    pub observations: u64,
    pub evidence_omitted: u64,
    pub facts_omitted: u64,
    pub entities_omitted: u64,
    pub hypotheses_omitted: u64,
    /// Recurrences recorded while suppressed or marked false positive.
    pub recurrences_recorded: u64,
    pub stale_ignored: u64,
    pub mandatory_observations: u64,
    pub mandatory_capped: u64,
    /// Mandatory-rule observations that arrived while suppressed (counted; they do not reopen).
    pub mandatory_while_suppressed: u64,
    pub mandatory_while_false_positive: u64,
    pub mandatory_stale: u64,
    /// Observations held for the current 5-minute bucket, not yet applied.
    pub pending_observations: u64,
    /// Plain text.
    pub messages: Vec<String>,
}

/// Roles, ordered `viewer < operator < administrator`.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// Read findings, evidence, entities, observations, overview and health.
    Viewer,
    /// Viewer, plus triage (status changes, feedback) and delivery retry.
    Operator,
    /// Operator, plus sources, outputs, packs, monitors, users, tokens, configuration, audit.
    Administrator,
}

/// Service-token scopes. Not hierarchical: each endpoint lists the scopes it accepts
/// (`x-sfd-access` on every operation).
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum TokenScope {
    /// `POST /v1/events` (and OTLP) only. Refused on every read endpoint.
    Ingest,
    /// Findings and their evidence, revisions, feedback and deliveries.
    ReadFindings,
    /// Everything a viewer can read, plus configuration reads (never secrets) and metrics.
    ReadAll,
    /// Operator actions (triage, feedback, delivery retry) and the reads they need.
    Operate,
    /// Administrative actions and reads.
    Admin,
    /// `GET /metrics` only (for Prometheus scrapers).
    Metrics,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    TruePositive,
    FalsePositive,
    /// Real activity, correctly detected, but authorised or harmless.
    BenignTruePositive,
    Unsure,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum OutboxState {
    Pending,
    Leased,
    Delivered,
    Dead,
}

/// Operator feedback on a finding (append-only).
#[derive(Serialize, ToSchema)]
pub struct Feedback {
    pub tenant_id: String,
    pub feedback_id: String,
    pub finding_id: String,
    /// The finding revision the operator looked at.
    pub revision: u32,
    pub verdict: Verdict,
    /// Untrusted text: render as text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// `user:<user_id>` or `token:<token_id>`.
    pub actor: String,
    pub recorded_at: DateTime<Utc>,
    pub finding_type: String,
    pub pack_id: String,
    #[serde(default)]
    pub detector_ids: Vec<String>,
}
