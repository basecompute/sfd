//! Response and request types of the knowledge and case-memory routes.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};

/// One knowledge source: its dataset state, and for a configured source its mode and
/// classification ceiling from `knowledge.sources`.
#[derive(Serialize, ToSchema)]
pub struct KnowledgeSource {
    pub source_id: String,
    /// `false`: a dataset is in the store but the source is no longer configured.
    pub configured: bool,
    pub enabled: Option<bool>,
    /// `local`, `live` or `local_then_live`; `null` when not configured.
    pub mode: Option<String>,
    /// The highest classification of data an indicator may come from to be sent to the
    /// source; `null` when not configured.
    pub max_classification: Option<String>,
    /// The dataset is older than three refresh intervals.
    pub stale: Option<bool>,
    /// `mitre_attack`, `cisa_kev`, `cve`, `indicator_feed`, `http_lookup`,
    /// `asset_inventory`, `environment_facts` or `runbooks`.
    pub kind: String,
    /// When the dataset was last loaded (or found unchanged); `null`: never.
    pub loaded_at: Option<DateTime<Utc>>,
    pub records: u64,
    pub content_hash: Option<String>,
    /// `file`, `url` or `import`.
    pub origin: Option<String>,
    pub last_attempt_at: Option<DateTime<Utc>>,
    /// The last load failure; `null` after a successful load.
    pub last_error: Option<String>,
    /// Whether the source's endpoint can be reached: `false` when the egress policy refuses
    /// it or its circuit breaker is open; `null` when the source makes no network calls or
    /// is not configured.
    pub reachable: Option<bool>,
    /// Circuit breaker of an enabled source with live lookups: `closed`, `open` or
    /// `half_open`; `null` otherwise.
    pub breaker: Option<String>,
    /// The source is enabled and has a file path or URL to refresh from
    /// (`refreshKnowledgeSource` does something).
    pub refreshable: bool,
}

#[derive(Serialize, ToSchema)]
pub struct KnowledgeSourceList {
    pub items: Vec<KnowledgeSource>,
}

/// `POST /v1/knowledge/facts`: an environment fact written by an operator (stored as
/// `confirmed`).
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct FactCreateRequest {
    pub entity_type: String,
    /// The entity id, or with `match_kind: prefix` the start of the ids it covers.
    pub value: String,
    /// `exact` (default) or `prefix`.
    #[serde(default)]
    pub match_kind: Option<String>,
    /// One sentence, at most 300 characters.
    pub statement: String,
    /// `public`, `internal` (default), `confidential` or `restricted`.
    #[serde(default)]
    pub classification: Option<String>,
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,
}

/// What a fact applies to.
#[derive(Serialize, ToSchema)]
pub struct FactScope {
    pub entity_type: String,
    /// `exact` (one entity) or `prefix` (every entity of the type whose id starts with `value`).
    pub match_kind: String,
    pub value: String,
}

/// Where a proposed fact came from.
#[derive(Serialize, ToSchema)]
pub struct FactProvenance {
    pub investigation_id: String,
    pub stage: String,
    pub model: Option<String>,
    pub finding_id: Option<String>,
}

/// An environment fact. `proposed`: a model stage proposed it; it is not a fact, is shown to
/// no model and satisfies no rule until an operator confirms it.
#[derive(Serialize, ToSchema)]
pub struct EnvironmentFact {
    pub fact_id: String,
    /// `proposed`, `confirmed` or `rejected`.
    pub status: String,
    pub scope: FactScope,
    /// Untrusted text when proposed by a model: render as text.
    pub statement: String,
    /// `user:<id>`, `cli:<user>`, or `model-stage` for a proposal.
    pub author: String,
    pub classification: String,
    pub created_at: DateTime<Utc>,
    pub expires_at: Option<DateTime<Utc>>,
    pub provenance: Option<FactProvenance>,
    pub decided_by: Option<String>,
    pub decided_at: Option<DateTime<Utc>>,
}

#[derive(Serialize, ToSchema)]
pub struct EnvironmentFactPage {
    #[schema(value_type = Vec<EnvironmentFact>)]
    pub items: Vec<sfd_state::EnvironmentFact>,
    pub next_cursor: Option<String>,
}

#[derive(Debug, Clone, Deserialize, IntoParams)]
pub struct FactListParams {
    /// `proposed`, `confirmed` or `rejected` (default: all).
    pub status: Option<String>,
    #[param(minimum = 1, maximum = 200)]
    pub limit: Option<u32>,
    pub cursor: Option<String>,
}

/// `POST /v1/knowledge/facts/{id}/confirm`.
#[derive(Debug, Clone, Default, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct FactConfirmRequest {
    /// When the confirmed fact stops applying (default: never).
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,
}

/// An investigation's conclusion as stored on a case: model output, never a verdict.
#[derive(Serialize, ToSchema)]
pub struct ModelConclusion {
    /// The investigation's outcome word (for example `dismissed`).
    pub decision: String,
    /// The model's rationale. Untrusted text: render as text.
    pub summary: Option<String>,
    pub stage: Option<String>,
    pub model: Option<String>,
    pub at: DateTime<Utc>,
}

/// A case: a compact record of one finding and its outcome. Its weight is the operator's
/// verdict; `model_conclusion` is a model conclusion, unreviewed.
#[derive(Serialize, ToSchema)]
pub struct Case {
    pub case_id: String,
    pub finding_id: String,
    pub investigation_id: Option<String>,
    pub pack_id: String,
    pub finding_type: String,
    pub signal_types: Vec<String>,
    #[schema(value_type = Vec<crate::schema::EntityRef>)]
    pub entities: Vec<serde_json::Value>,
    /// `kind:value` keys of the indicators found in the finding's evidence.
    pub indicators: Vec<String>,
    pub severity: String,
    pub finding_status: String,
    /// Model conclusion, unreviewed.
    pub model_conclusion: Option<ModelConclusion>,
    /// The operator's verdict (`true_positive`, `benign`, `false_positive`); `null`: none yet.
    pub verdict: Option<String>,
    pub verdict_by: Option<String>,
    pub verdict_at: Option<DateTime<Utc>>,
    /// Who closed the finding: `operator`, `external` or `system`.
    pub closed_by: Option<String>,
    /// The finding's disposition as recorded by the host (kind, state, times).
    #[schema(value_type = Option<crate::schema::CaseDisposition>)]
    pub disposition: Option<serde_json::Value>,
    pub classification: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Serialize, ToSchema)]
pub struct CasePage {
    #[schema(value_type = Vec<Case>)]
    pub items: Vec<sfd_state::Case>,
    pub next_cursor: Option<String>,
}

/// How a finding became a member of its incident.
#[derive(Serialize, ToSchema)]
pub struct IncidentLinkReason {
    /// `origin` (the earliest founding member), `shared_entity` or `shared_indicator`.
    pub kind: String,
    /// The shared keys (`host:db-01`, `ipv4:203.0.113.9`), at most four.
    pub keys: Vec<String>,
    /// The finding it was linked through.
    pub with: Option<String>,
}

/// One member finding of an incident. Linking never changes the finding.
#[derive(Serialize, ToSchema)]
pub struct IncidentMember {
    pub finding_id: String,
    /// The finding's title (untrusted text); empty when the finding is above the caller's
    /// clearance or the member was stored before titles were kept.
    pub title: String,
    pub pack_id: String,
    pub finding_type: String,
    pub severity: String,
    pub status: String,
    /// The finding carries a likely-benign disposition in force: it stays a member and does
    /// not raise the incident's severity.
    pub likely_benign: bool,
    pub classification: String,
    pub first_activity: DateTime<Utc>,
    pub last_activity: DateTime<Utc>,
    pub joined_at: DateTime<Utc>,
    pub reason: IncidentLinkReason,
}

/// Related open findings the host linked because they share an entity or an indicator
/// within the linking window.
#[derive(Serialize, ToSchema)]
pub struct Incident {
    pub incident_id: String,
    pub first_activity: DateTime<Utc>,
    pub last_activity: DateTime<Utc>,
    /// Highest severity of the members not marked likely benign.
    pub severity: String,
    /// Highest classification of the members.
    pub classification: String,
    pub member_count: u32,
    pub packs: Vec<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Serialize, ToSchema)]
pub struct IncidentPage {
    #[schema(value_type = Vec<Incident>)]
    pub items: Vec<sfd_state::Incident>,
    pub next_cursor: Option<String>,
}

/// `GET /v1/incidents/{id}`.
#[derive(Serialize, ToSchema)]
pub struct IncidentDetail {
    #[schema(value_type = Incident)]
    pub incident: sfd_state::Incident,
    #[schema(value_type = Vec<IncidentMember>)]
    pub members: Vec<sfd_state::IncidentMember>,
}
