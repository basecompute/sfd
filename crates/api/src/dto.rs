//! Request and response types defined by the API (contract records are in [`crate::schema`]).

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sfd_contracts::{Entity, Finding, Observation};
use sfd_state::{Feedback, Role, TokenScope, Verdict};
use utoipa::{IntoParams, ToSchema};

use crate::control::{
    ApplyOutcome, ConfigDiffEntry, CoverageStatus, CoverageView, HealthReport, InferenceHealth,
    MonitorView, OutputView, OverallStatus, PackView, SourceView, ValidationReport,
};
use crate::schema;

/// Default page size.
pub const DEFAULT_LIMIT: u32 = 50;
/// Largest page size.
pub const MAX_LIMIT: u32 = 200;

/// `limit` and `cursor` of every paginated list.
#[derive(Debug, Clone, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct PageParams {
    /// Page size, 1-200 (default 50).
    #[param(minimum = 1, maximum = 200)]
    pub limit: Option<u32>,
    /// Opaque cursor from the previous page's `next_cursor`. Cursors are stable ids, not
    /// offsets: concurrent writes do not shift them.
    pub cursor: Option<String>,
}

macro_rules! page {
    ($(#[$m:meta])* $name:ident, $item:ty, $schema:ty) => {
        $(#[$m])*
        #[derive(Debug, Clone, Serialize, ToSchema)]
        pub struct $name {
            #[schema(value_type = Vec<$schema>)]
            pub items: Vec<$item>,
            /// Pass as `cursor` for the next page; `null` when there are no more.
            pub next_cursor: Option<String>,
        }
    };
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct PasswordPolicy {
    pub min_length: usize,
    pub max_length: usize,
}

/// `GET /v1/setup`.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct SetupStatus {
    /// True once any user exists. Setup is then refused.
    pub setup_complete: bool,
    /// Always true: `POST /v1/setup` must carry `setup_token` (on loopback too)
    /// (printed by the daemon at startup or set in configuration).
    pub setup_token_required: bool,
    pub password_policy: PasswordPolicy,
}

/// `POST /v1/setup`: creates the initial administrator and signs them in.
#[derive(Clone, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SetupRequest {
    /// 1-64 bytes of `[A-Za-z0-9._@+-]`, starting with a letter or digit.
    pub username: String,
    pub password: String,
    /// Required when `setup_token_required`.
    #[serde(default)]
    pub setup_token: Option<String>,
}

#[derive(Clone, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct LoginRequest {
    pub username: String,
    pub password: String,
}

#[derive(Clone, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PasswordChangeRequest {
    pub current_password: String,
    pub new_password: String,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct UserSummary {
    pub user_id: String,
    /// Untrusted text (chosen by an administrator): render as text.
    pub username: String,
    #[schema(value_type = schema::Role)]
    pub role: Role,
}

/// Feature areas this build serves. Pages for absent features should be hidden.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct Features {
    pub findings: bool,
    pub evidence: bool,
    pub entities: bool,
    pub observations: bool,
    pub overview: bool,
    pub sources: bool,
    pub outputs: bool,
    pub packs: bool,
    pub monitors: bool,
    /// Creating monitors from natural language (later phase).
    pub monitor_natural_language: bool,
    pub deliveries: bool,
    pub configuration: bool,
    pub audit: bool,
    pub users: bool,
    pub tokens: bool,
    pub live_stream: bool,
    /// The live event tail (`GET /v1/events/tail`) is available.
    pub event_tail: bool,
    /// Investigations and escalations run in this deployment.
    pub investigations: bool,
    pub escalations: bool,
    /// The inference gateway exists (providers, roles, policies, usage).
    pub inference: bool,
    pub replays: bool,
    /// Enterprise SSO (later phase).
    pub sso: bool,
    /// Incidents (`/v1/incidents`).
    pub incidents: bool,
    /// Knowledge sources and environment facts (`/v1/knowledge`).
    pub knowledge: bool,
    /// Case memory (`/v1/cases`).
    pub cases: bool,
}

/// `GET /v1/capabilities`.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct Capabilities {
    /// API major version (`1` for `/v1`).
    pub api_version: u32,
    /// The runtime version.
    pub server_version: String,
    /// What this deployment serves (the same for every caller).
    pub features: Features,
    /// What **this caller** may do: a feature can be served and still refused to the caller
    /// (`features.event_tail` with `permissions.open_event_tail: false` for a viewer).
    pub permissions: crate::permissions::Permissions,
}

/// The signed-in identity. Returned by `POST /v1/setup`, `POST /v1/auth/login`,
/// `POST /v1/auth/password` and `GET /v1/auth/session`.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct SessionInfo {
    pub user: UserSummary,
    /// The deployment's tenant (single tenant per deployment; never chosen by the client).
    pub tenant_id: String,
    /// Send this value in the `X-CSRF-Token` header on every state-changing request
    /// (POST, PUT, PATCH, DELETE) made with the session cookie. It changes whenever the
    /// session changes (login, password change).
    pub csrf_token: String,
    /// The header name for `csrf_token`: always `X-CSRF-Token`.
    pub csrf_header: String,
    /// Absolute expiry of the session.
    pub expires_at: DateTime<Utc>,
    /// Idle expiry: extended by activity.
    pub idle_expires_at: Option<DateTime<Utc>>,
    pub capabilities: Capabilities,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct UserDto {
    pub user_id: String,
    /// Untrusted text: render as text.
    pub username: String,
    #[schema(value_type = schema::Role)]
    pub role: Role,
    pub disabled: bool,
    /// Send as `If-Match: "<version>"` on `PATCH /v1/users/{id}`. Also the `ETag`.
    pub version: u64,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub password_changed_at: DateTime<Utc>,
    pub last_login_at: Option<DateTime<Utc>>,
    pub failed_logins: u32,
    /// Set while a lockout is in force.
    pub locked_until: Option<DateTime<Utc>>,
}

impl UserDto {
    pub fn from_user(u: sfd_state::User, now: DateTime<Utc>) -> Self {
        let locked = u.is_locked_at(now).then_some(u.locked_until).flatten();
        Self {
            user_id: u.user_id,
            username: u.username,
            role: u.role,
            disabled: u.disabled,
            version: u.version,
            created_at: u.created_at,
            updated_at: u.updated_at,
            password_changed_at: u.password_changed_at,
            last_login_at: u.last_login_at,
            failed_logins: u.failed_logins,
            locked_until: locked,
        }
    }
}

page!(UserPage, UserDto, UserDto);

#[derive(Clone, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateUserRequest {
    pub username: String,
    pub password: String,
    #[schema(value_type = schema::Role)]
    pub role: Role,
}

/// `PATCH /v1/users/{id}`; absent fields are unchanged. Changing the password, role or
/// enabled state signs the user out everywhere. A new password also clears any lockout.
#[derive(Clone, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateUserRequest {
    #[serde(default)]
    #[schema(value_type = Option<schema::Role>)]
    pub role: Option<Role>,
    #[serde(default)]
    pub disabled: Option<bool>,
    #[serde(default)]
    pub password: Option<String>,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct ServiceTokenDto {
    pub token_id: String,
    /// Untrusted text: render as text.
    pub name: String,
    #[schema(value_type = Vec<schema::TokenScope>)]
    pub scopes: Vec<TokenScope>,
    /// `user:<user_id>` or `token:<token_id>`.
    pub created_by: String,
    pub created_at: DateTime<Utc>,
    pub expires_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub last_used_at: Option<DateTime<Utc>>,
    /// Not revoked and not expired.
    pub active: bool,
    /// `ingest` tokens: the sources the token may write to; `null` otherwise or when unbound.
    pub ingest_sources: Option<Vec<String>>,
    /// An `ingest` token created before source binding: accepted for any source until an
    /// administrator binds it (`PUT /v1/tokens/{id}/sources`). Shown as a warning.
    pub ingest_unbound: bool,
    /// Why it was revoked: `revoked` (by an administrator), `creator demoted`, `creator
    /// disabled`, `creator removed` or `creator token revoked`.
    pub revoked_reason: Option<String>,
}

impl ServiceTokenDto {
    pub fn from_token(t: sfd_state::ServiceToken, now: DateTime<Utc>) -> Self {
        let active = t.revoked_at.is_none() && t.expires_at.is_none_or(|e| e > now);
        Self {
            token_id: t.token_id,
            name: t.name,
            scopes: t.scopes.into_iter().collect(),
            created_by: t.created_by,
            created_at: t.created_at,
            expires_at: t.expires_at,
            revoked_at: t.revoked_at,
            last_used_at: t.last_used_at,
            active,
            ingest_sources: None,
            ingest_unbound: false,
            revoked_reason: None,
        }
    }

    /// With the token's binding and revocation details.
    pub fn with_details(mut self, d: Option<sfd_state::TokenDetails>) -> Self {
        if let Some(d) = d {
            if self.scopes.contains(&TokenScope::Ingest) {
                self.ingest_unbound = d.source_ids.is_none();
                self.ingest_sources = d.source_ids;
            }
            self.revoked_reason = d.revoked_reason;
        }
        self
    }
}

page!(ServiceTokenPage, ServiceTokenDto, ServiceTokenDto);

#[derive(Clone, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateTokenRequest {
    /// 1-128 characters, no control characters.
    pub name: String,
    /// At least one.
    #[schema(value_type = Vec<schema::TokenScope>)]
    pub scopes: Vec<TokenScope>,
    /// Expiry, in the future, at most `token_max_lifetime` ahead (default two years).
    /// Default: `token_default_lifetime` from now (90 days).
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,
    /// Explicitly never expire (administrators only; audited as
    /// `token.created_without_expiry`). Not allowed with `expires_at`.
    #[serde(default)]
    pub never_expires: bool,
    /// Required with the `ingest` scope (and refused without it): the push sources (1-20
    /// source ids) the token may write to.
    #[serde(default)]
    pub sources: Option<Vec<String>>,
}

/// `PUT /v1/tokens/{id}/sources`: bind an ingest token to its sources.
#[derive(Clone, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct TokenSourcesRequest {
    /// 1-64 source ids.
    pub sources: Vec<String>,
}

/// `POST /v1/tokens`. `secret` is shown only here, once; it is stored only as a hash.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct CreatedToken {
    pub token: ServiceTokenDto,
    /// `sfd_st_` followed by 64 hex characters. Send as `Authorization: Bearer <secret>`.
    pub secret: String,
}

/// Listing order.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum FindingSortParam {
    /// Most recently changed first (the inbox order). A finding updated while you page moves
    /// to the front, so it can be seen twice or missed: refresh on `finding.updated` events.
    #[default]
    UpdatedDesc,
    /// Newest first by creation. Fully stable under concurrent writes.
    CreatedDesc,
    /// Highest severity first, then most recently changed (like `updated_desc` within a
    /// severity).
    SeverityDesc,
}

/// Filters for `GET /v1/findings`. List parameters accept repeated keys
/// (`status=open&status=acknowledged`) or comma-separated values (`status=open,acknowledged`).
#[derive(Debug, Clone, Default, IntoParams)]
#[into_params(parameter_in = Query)]
#[allow(dead_code)]
pub struct FindingListParams {
    #[param(value_type = Option<Vec<schema::FindingStatus>>)]
    pub status: Option<Vec<String>>,
    #[param(value_type = Option<Vec<schema::Severity>>)]
    pub severity: Option<Vec<String>>,
    /// Pack ids.
    pub pack: Option<Vec<String>>,
    /// Finding types, e.g. `security.suspected_data_exfiltration`.
    #[param(rename = "type")]
    pub finding_type: Option<Vec<String>>,
    #[param(value_type = Option<Vec<schema::AnalysisState>>)]
    pub analysis_state: Option<Vec<String>>,
    /// Confidence levels.
    #[param(value_type = Option<Vec<schema::ConfidenceLevel>>)]
    pub confidence: Option<Vec<String>>,
    /// Disposition states; `none` matches findings without a disposition.
    #[param(value_type = Option<Vec<schema::DispositionFilter>>)]
    pub disposition: Option<Vec<String>>,
    #[param(value_type = Option<Vec<schema::FindingPriority>>)]
    pub priority: Option<Vec<String>>,
    /// Include synthetic test findings (pack `sfd-test`; left out by default, and included
    /// anyway when `pack` names that pack). Each item carries `synthetic`.
    pub include_synthetic: Option<bool>,
    /// With `entity_id`: findings that reference this entity.
    pub entity_type: Option<String>,
    pub entity_id: Option<String>,
    /// Inclusive lower bound on the sort timestamp.
    pub from: Option<DateTime<Utc>>,
    /// Exclusive upper bound on the sort timestamp.
    pub to: Option<DateTime<Utc>>,
    /// Case-insensitive substring of the title or summary (at most 200 characters).
    pub q: Option<String>,
    pub sort: Option<FindingSortParam>,
}

page!(FindingPage, Value, schema::Finding);

/// `GET /v1/findings/{id}`: the finding and the engine's read-only notes about it.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct FindingDetail {
    #[schema(value_type = schema::Finding)]
    pub finding: Finding,
    #[schema(value_type = schema::FindingNotes)]
    pub notes: sfd_findings::FindingNotes,
    /// A synthetic test finding (setup check or output test): not real activity.
    pub synthetic: bool,
    /// How the finding got its initial severity and confidence, as far as stored data allows.
    pub origin: FindingOrigin,
    /// Its investigations, newest first (at most 20; empty without investigations).
    #[schema(value_type = Vec<crate::schema_analysis::InvestigationSummary>)]
    pub investigations: Vec<Value>,
    /// External systems' status reports on this finding (oldest first). Unapplied ones (on a
    /// protected finding) need an operator to confirm the reported status.
    pub external_assertions: Vec<crate::control::ExternalAssertion>,
    /// Why `analysis_state` is pending, incomplete, denied or complete, in plain words.
    pub analysis_explanation: Option<crate::dto_analysis::AnalysisExplanation>,
    /// The incident the finding is linked into (`GET /v1/incidents/{id}`); `null` when it is
    /// in none or the incident is above the caller's clearance.
    pub incident_id: Option<String>,
}

/// One severity or confidence change in the history.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct RationaleChange {
    pub revision: u32,
    pub revised_at: DateTime<Utc>,
    /// `{level, calibrated}` for confidence; a severity name for severity.
    #[schema(value_type = serde_json::Value)]
    pub from: Value,
    #[schema(value_type = serde_json::Value)]
    pub to: Value,
    /// The stated reason (untrusted text), when the change carried one.
    pub reason: Option<String>,
    #[schema(value_type = Option<schema::RevisionActor>)]
    pub actor: Option<Value>,
}

/// Rationale of the finding's severity and confidence.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct FindingOrigin {
    pub created_at: DateTime<Utc>,
    /// The actor of revision 1 (the engine component, a model stage, ...).
    #[schema(value_type = Option<schema::RevisionActor>)]
    pub created_by: Option<Value>,
    /// Severity and confidence as first stored (revision 1 snapshot).
    #[schema(value_type = Option<schema::Severity>)]
    pub initial_severity: Option<sfd_contracts::Severity>,
    #[schema(value_type = Option<schema::Confidence>)]
    pub initial_confidence: Option<Value>,
    /// `<pack>/<rule>` of the rule that last updated the finding (engine bookkeeping). The
    /// rule that created it is not recorded separately.
    pub last_rule: Option<String>,
    pub severity_changes: Vec<RationaleChange>,
    pub confidence_changes: Vec<RationaleChange>,
    /// What cannot be reconstructed from stored data. Plain text.
    pub limitations: Vec<String>,
}

/// Operator lifecycle actions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum FindingAction {
    Acknowledge,
    /// Mark investigating.
    Investigate,
    Resolve,
    Suppress,
    MarkFalsePositive,
    Reopen,
    /// Confirm the `likely_benign` disposition in force (it stays in force, marked
    /// confirmed). No status change. A `low_priority` disposition cannot be confirmed.
    ConfirmDisposition,
    /// Clear the disposition in force: the priority returns to normal and outputs receive
    /// the finding again. No status change.
    ClearDisposition,
}

/// `PATCH /v1/findings/{id}`.
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct FindingPatch {
    pub action: FindingAction,
}

/// A revision written since the one a client read (in a 412 `revision_conflict`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct RevisionChangeSummary {
    pub revision: u32,
    pub revised_at: DateTime<Utc>,
    /// The change kind (`updated`, `status_changed`, `recurrence`, ...).
    pub change: String,
    /// The actor kind (`engine`, `operator`, `sink_reconciliation`, `model_stage`).
    pub actor: Option<String>,
    /// For `updated`: the changed fields.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<String>,
    /// For `updated`: evidence references added by this revision.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_added: Option<u32>,
}

page!(
    /// Revisions oldest first.
    FindingRevisionPage,
    sfd_contracts::finding::AttributedRevision,
    schema::FindingRevision
);

#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct FeedbackRequest {
    #[schema(value_type = schema::Verdict)]
    pub verdict: Verdict,
    /// Free text, at most 4000 bytes; newlines allowed. Stored and returned as plain text.
    #[serde(default)]
    pub note: Option<String>,
    /// The revision the operator looked at (default: the current revision).
    #[serde(default)]
    pub revision: Option<u32>,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct FeedbackList {
    #[schema(value_type = Vec<schema::Feedback>)]
    pub items: Vec<Feedback>,
}

/// Why an excerpt is not returned.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum WithheldReason {
    /// The excerpt's classification is above what the caller may see.
    AboveClearance,
    /// The excerpt's retention lapsed or its source expired; metadata and hash remain.
    Expired,
    /// No excerpt was captured (policy forbade a snapshot, or the evidence is unavailable).
    NotCaptured,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct ExcerptWithheld {
    pub reason: WithheldReason,
    pub message: String,
    /// The evidence's classification.
    #[schema(value_type = schema::Classification)]
    pub classification: sfd_contracts::Classification,
    /// The highest classification the caller may see.
    #[schema(value_type = schema::Classification)]
    pub clearance: sfd_contracts::Classification,
}

/// An evidence record as the caller may see it.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct EvidenceView {
    pub evidence_id: String,
    pub source_id: String,
    #[schema(value_type = schema::EvidenceReference)]
    pub reference: Value,
    #[schema(value_type = Option<schema::TimeRange>)]
    pub time_range: Option<Value>,
    pub retrieved_at: DateTime<Utc>,
    /// `sha256:<hex>` of the excerpt or referenced content.
    pub content_hash: Option<String>,
    #[schema(value_type = schema::Classification)]
    pub classification: sfd_contracts::Classification,
    #[schema(value_type = schema::EvidenceAvailability)]
    pub availability: sfd_contracts::EvidenceAvailability,
    /// Untrusted text.
    pub availability_note: Option<String>,
    pub source_expires_at: Option<DateTime<Utc>>,
    /// True when the evidence has expired: the excerpt is gone, the reference and hash remain.
    pub expired: bool,
    /// The excerpt, when present and permitted. Untrusted telemetry: render as text.
    #[schema(value_type = Option<schema::Excerpt>)]
    pub excerpt: Option<Value>,
    /// Set when there is no excerpt in this response, with the reason.
    pub excerpt_withheld: Option<ExcerptWithheld>,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct EvidenceList {
    pub items: Vec<EvidenceView>,
    /// Referenced evidence ids with no stored record (never stored, or deleted by retention).
    pub missing: Vec<String>,
    /// For the ids of `missing` that retention deleted: when, under which policy and why
    /// (spec 18.2: evidence stays readable or reports explicit expiry).
    pub expired: Vec<EvidenceTombstoneView>,
}

/// What remains of an evidence record deleted by retention.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct EvidenceTombstoneView {
    pub evidence_id: String,
    pub source_id: String,
    /// Hash of the content it had (integrity reference), when known.
    pub content_hash: Option<String>,
    pub retrieved_at: DateTime<Utc>,
    /// When it was marked expired before deletion, if it was.
    pub expired_at: Option<DateTime<Utc>>,
    pub deleted_at: DateTime<Utc>,
    /// The retention policy or purge that deleted it.
    pub policy: String,
    /// Plain text.
    pub reason: String,
}

impl From<sfd_state::EvidenceTombstone> for EvidenceTombstoneView {
    fn from(t: sfd_state::EvidenceTombstone) -> Self {
        Self {
            evidence_id: t.evidence_id.to_string(),
            source_id: t.source_id,
            content_hash: t.content_hash,
            retrieved_at: t.retrieved_at,
            expired_at: t.expired_at,
            deleted_at: t.deleted_at,
            policy: t.policy,
            reason: t.reason,
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct EntityListParams {
    /// Entity type, e.g. `host`.
    #[serde(rename = "type")]
    #[param(rename = "type")]
    pub entity_type: Option<String>,
    /// Entity id prefix.
    pub q: Option<String>,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct EntitySummary {
    #[serde(rename = "type")]
    pub entity_type: String,
    pub id: String,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    #[schema(value_type = schema::Classification)]
    pub classification: sfd_contracts::Classification,
    pub alias_count: usize,
    pub relationship_count: usize,
    pub baseline_count: usize,
    /// Set (by the clearance layer) when the entity is above the caller's clearance: `id` is
    /// then `""`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub withheld: Option<ExcerptWithheld>,
}

impl From<&Entity> for EntitySummary {
    fn from(e: &Entity) -> Self {
        Self {
            entity_type: e.entity_type.to_string(),
            id: e.id.to_string(),
            first_seen: e.first_seen,
            last_seen: e.last_seen,
            classification: e.classification,
            alias_count: e.aliases.len(),
            relationship_count: e.relationships.len(),
            baseline_count: e.baselines.len(),
            withheld: None,
        }
    }
}

page!(EntityPage, EntitySummary, EntitySummary);

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct IncomingRelationshipView {
    #[schema(value_type = schema::EntityRef)]
    pub from: sfd_contracts::EntityRef,
    #[schema(value_type = schema::EntityRelationship)]
    pub relationship: sfd_contracts::entity::EntityRelationship,
}

/// `GET /v1/entities/{type}/{id}`.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct EntityDetail {
    #[schema(value_type = schema::Entity)]
    pub entity: Entity,
    pub incoming_relationships: Vec<IncomingRelationshipView>,
    /// The 20 most recently updated findings that reference the entity.
    #[schema(value_type = Vec<schema::Finding>)]
    pub findings: Vec<Value>,
    /// Cursor for `GET /v1/entities/{type}/{id}/findings`.
    pub findings_next_cursor: Option<String>,
    /// The 20 most recent observations of the entity.
    #[schema(value_type = Vec<schema::Observation>)]
    pub recent_observations: Vec<Observation>,
    /// Cursor for `GET /v1/entities/{type}/{id}/observations`.
    pub observations_next_cursor: Option<String>,
}

/// A finding's entity reference with the stored profile, if any.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct RelatedEntity {
    #[serde(rename = "ref")]
    #[schema(value_type = schema::EntityRef)]
    pub entity_ref: sfd_contracts::EntityRef,
    /// `null` when no profile is stored for it.
    pub profile: Option<EntitySummary>,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct RelatedEntities {
    pub items: Vec<RelatedEntity>,
}

page!(ObservationPage, Observation, schema::Observation);

#[derive(Debug, Clone, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct ObservationListParams {
    /// With `entity_id`: observations of this entity.
    pub entity_type: Option<String>,
    pub entity_id: Option<String>,
    /// Window start lower bound (inclusive). Default: 24 hours before `to`.
    pub from: Option<DateTime<Utc>>,
    /// Window start upper bound (exclusive). Default: now. At most 31 days after `from`.
    pub to: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct OverviewParams {
    /// Range start. Default: 24 hours before `to`.
    pub from: Option<DateTime<Utc>>,
    /// Range end. Default: now. The range is at most 90 days.
    pub to: Option<DateTime<Utc>>,
    /// Bucket length for `findings_over_time`, 60-86400 s. Default: range / 48, rounded up to
    /// a minute. At most 500 buckets.
    pub bucket_seconds: Option<u32>,
    /// Restrict finding figures to one pack.
    pub pack: Option<String>,
}

#[derive(Debug, Clone, Copy, Default, Serialize, ToSchema)]
pub struct SeverityCounts {
    pub info: u64,
    pub low: u64,
    pub medium: u64,
    pub high: u64,
    pub critical: u64,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct StatusCount {
    #[schema(value_type = schema::Severity)]
    pub severity: sfd_contracts::Severity,
    #[schema(value_type = schema::FindingStatus)]
    pub status: sfd_contracts::FindingStatus,
    pub count: u64,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct TimeBucketView {
    pub start: DateTime<Utc>,
    pub end: DateTime<Utc>,
    /// Findings created in the bucket, by severity.
    pub counts: SeverityCounts,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct SourceFreshness {
    pub id: String,
    #[serde(rename = "type")]
    pub source_type: String,
    pub mode: crate::control::SourceMode,
    pub state: crate::control::ComponentState,
    pub last_event_at: Option<DateTime<Utc>>,
    pub lag_seconds: Option<f64>,
    pub events_per_second: Option<f64>,
    /// No event for longer than the coverage staleness threshold.
    pub stale: bool,
    pub failing: bool,
    /// Treated as idle by the runtime: excluded from the low watermark, so processing does
    /// not wait for it (not a failure; it rejoins with its next event).
    pub idle: bool,
    /// Since when it has been treated as idle; `null` when not idle.
    pub idle_since: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct CoverageGap {
    /// `detector`, `correlator` or `install` (a pack requirement no source provides).
    pub kind: String,
    pub id: String,
    pub pack_id: Option<String>,
    pub status: CoverageStatus,
    /// Event kinds missing or stale.
    pub kinds: Vec<String>,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct PackCoverageSummary {
    pub id: String,
    pub enabled: bool,
    pub coverage: CoverageStatus,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct OutputBacklog {
    pub output_id: String,
    pub pending: u64,
    pub leased: u64,
    pub dead: u64,
    pub delivered: u64,
    pub oldest_pending_age_seconds: Option<i64>,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct DeliveryHealth {
    pub dead_total: u64,
    pub pending_total: u64,
    pub oldest_pending_age_seconds: Option<i64>,
    /// Outputs with dead-lettered or pending deliveries.
    pub outputs: Vec<OutputBacklog>,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct RuntimeSummary {
    pub status: OverallStatus,
    pub problems: Vec<String>,
    /// The problems, structured (see `HealthReport.problem_details`).
    pub problem_details: Vec<crate::control::HealthProblem>,
    pub config_revision: Option<u64>,
    pub taken_at: DateTime<Utc>,
}

/// `GET /v1/overview`: server-aggregated, bounded. An empty findings list never means the
/// environment is safe: check `coverage_gaps` and `sources`.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct OverviewResponse {
    pub from: DateTime<Utc>,
    pub to: DateTime<Utc>,
    pub bucket_seconds: u32,
    pub pack: Option<String>,
    /// When this was computed (freshness timestamp).
    pub generated_at: DateTime<Utc>,
    /// Open, acknowledged and investigating findings by severity (all time). Every count,
    /// bucket and list here covers only findings within the caller's clearance (`unknown`
    /// counts as restricted): findings above it are not counted.
    pub open_by_severity: SeverityCounts,
    /// All findings by severity and status (all time).
    pub status_counts: Vec<StatusCount>,
    /// True when `pack` is set and the counts stopped at the scan bound.
    pub counts_truncated: bool,
    /// Findings created in `[from, to)` per bucket.
    pub findings_over_time: Vec<TimeBucketView>,
    /// The 10 most recently created findings (synthetic test findings excluded).
    #[schema(value_type = Vec<schema::Finding>)]
    pub recent_findings: Vec<Value>,
    pub sources: Vec<SourceFreshness>,
    pub coverage_gaps: Vec<CoverageGap>,
    /// `null` while coverage has not been computed yet.
    pub coverage_as_of: Option<DateTime<Utc>>,
    pub packs: Vec<PackCoverageSummary>,
    pub delivery: DeliveryHealth,
    pub runtime: RuntimeSummary,
    /// Present when inference is configured.
    pub inference: Option<InferenceHealth>,
    /// Investigations by state, waits, queue and pending approvals, when investigations run.
    pub investigations: Option<crate::dto_analysis::InvestigationOverview>,
    /// Inference provider health and queue, when the gateway exists.
    pub inference_runtime: Option<crate::analysis::InferenceRuntime>,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct SourceList {
    pub items: Vec<SourceView>,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct OutputList {
    pub items: Vec<OutputView>,
}

/// A pack's declared display metadata (viewer-readable).
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct PackDisplay {
    pub id: String,
    pub version: String,
    pub enabled: bool,
    /// The pack's declared display metadata; `null` when it declares none (or none this API
    /// understands). Data only: never executed; all text is untrusted plain text.
    pub display: Option<PackDisplayMeta>,
}

/// A pack's display metadata (the `display` section of its manifest, validated when the
/// pack was installed).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct PackDisplayMeta {
    /// The pack's display name, e.g. `Network security`.
    pub label: String,
    /// One-line description.
    #[serde(default)]
    pub summary: Option<String>,
    /// Display names of the pack's entity types: entity type -> name
    /// (`{"host": "Host", "destination": "Destination"}`).
    #[serde(default)]
    pub entity_types: std::collections::BTreeMap<String, String>,
    /// Event or finding fields the dashboard may offer as filters, as paths
    /// (`attributes.proto`, `attributes["service.name"]`).
    #[serde(default)]
    pub filterable_fields: Vec<String>,
    #[serde(default)]
    pub summary_metrics: Vec<PackSummaryMetric>,
    #[serde(default)]
    pub charts: Vec<PackChart>,
}

/// A headline number the pack suggests: a count of findings of `finding_type` or a value of
/// `signal` (one of them is normally set).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct PackSummaryMetric {
    /// Stable id within the pack.
    pub id: String,
    pub label: String,
    #[serde(default)]
    pub finding_type: Option<String>,
    #[serde(default)]
    pub signal: Option<String>,
}

/// The fixed list of chart types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum PackChartType {
    TimeSeries,
    Counter,
    Table,
    Timeline,
    EntityGraph,
    Histogram,
    Bar,
}

/// A chart the pack suggests.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct PackChart {
    #[serde(rename = "type")]
    pub chart_type: PackChartType,
    pub title: String,
    /// The signal the chart plots, when it plots one.
    #[serde(default)]
    pub signal: Option<String>,
    /// The entity type it is about, when it is about one.
    #[serde(default)]
    pub entity_type: Option<String>,
}

impl PackDisplayMeta {
    /// The typed form of a runtime's display value.
    pub fn from_value(v: &Value) -> Option<Self> {
        let mut v = v.clone();
        if let Some(charts) = v.get_mut("charts").and_then(Value::as_array_mut) {
            charts.retain(|c| serde_json::from_value::<PackChart>(c.clone()).is_ok());
        }
        if let Some(m) = v.get_mut("summary_metrics").and_then(Value::as_array_mut) {
            m.retain(|c| serde_json::from_value::<PackSummaryMetric>(c.clone()).is_ok());
        }
        if let Some(f) = v.get_mut("filterable_fields").and_then(Value::as_array_mut) {
            f.retain(Value::is_string);
        }
        if let Some(e) = v.get_mut("entity_types").and_then(Value::as_object_mut) {
            e.retain(|_, n| n.is_string());
        }
        serde_json::from_value(v).ok()
    }
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct PackDisplayList {
    pub items: Vec<PackDisplay>,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct ConfigTypeList {
    pub items: Vec<crate::control::ConfigTypeView>,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct PackList {
    pub items: Vec<PackView>,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct MonitorList {
    pub items: Vec<MonitorView>,
}

/// `POST /v1/sources`, `/v1/outputs`, `/v1/monitors`: create from a configuration entry.
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateResourceRequest {
    /// The configuration revision you read (`GET /v1/config`). `null`: none yet.
    pub base_revision: Option<u64>,
    /// The configuration entry (credentials as `secret://` references only).
    #[schema(value_type = Object)]
    pub definition: Value,
    /// Change comment recorded on the revision (at most 500 characters).
    #[serde(default)]
    pub comment: Option<String>,
    /// Validate only; change nothing.
    #[serde(default)]
    pub dry_run: bool,
    /// Required (true) when the change widens egress (`egress_widening` of a dry run).
    #[serde(default)]
    pub confirm_egress_widening: bool,
}

/// `PATCH /v1/sources/{id}`, `/v1/outputs/{id}`, `/v1/monitors/{id}`.
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateResourceRequest {
    pub base_revision: Option<u64>,
    /// Enable/disable (pause/resume for monitors).
    #[serde(default)]
    pub enabled: Option<bool>,
    /// Replacement configuration entry.
    #[serde(default)]
    #[schema(value_type = Option<Object>)]
    pub definition: Option<Value>,
    #[serde(default)]
    pub comment: Option<String>,
    #[serde(default)]
    pub dry_run: bool,
    /// Required (true) when the change widens egress (`egress_widening` of a dry run).
    #[serde(default)]
    pub confirm_egress_widening: bool,
}

/// `PATCH /v1/packs/{id}`.
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdatePackRequest {
    pub base_revision: Option<u64>,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    #[schema(value_type = Option<Object>)]
    pub config: Option<Value>,
    #[serde(default)]
    pub comment: Option<String>,
    #[serde(default)]
    pub dry_run: bool,
    /// Required (true) when the change widens egress (`egress_widening` of a dry run).
    #[serde(default)]
    pub confirm_egress_widening: bool,
}

/// Result of a configuration write. With `dry_run` only `report` is set.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct ConfigWriteResult {
    pub dry_run: bool,
    pub report: ValidationReport,
    /// Dry runs of valid output changes: each output created or changed, described as it
    /// would be (destination, address class, whether data leaves the trust boundary, maximum
    /// classification, signing). Empty for other changes, for applied writes and when the
    /// runtime cannot describe the output.
    pub outputs: Vec<crate::control::ProposedOutput>,
    /// Everything the change widens (from the runtime's diff); applying needs
    /// `confirm_egress_widening: true` when this is not empty.
    pub egress_widening: Vec<crate::analysis::EgressWidening>,
    /// Set when the change was committed.
    pub applied: Option<ApplyOutcome>,
    /// True when this is a retry (same `Idempotency-Key`) whose first attempt had already
    /// committed `applied.revision`; nothing was applied again.
    pub recovered: bool,
}

#[derive(Debug, Clone, Default, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct MonitorValidateRequest {
    /// A proposed definition; absent to validate the current one.
    #[serde(default)]
    #[schema(value_type = Option<Object>)]
    pub definition: Option<Value>,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct CoverageResponse {
    /// `null` until the runtime has computed coverage.
    pub coverage: Option<CoverageView>,
}

#[derive(Debug, Clone, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct DeliveryListParams {
    #[param(value_type = Option<schema::OutboxState>)]
    pub state: Option<String>,
    /// Output (sink) id.
    pub output: Option<String>,
    pub finding: Option<String>,
}

/// One outbox delivery (payload omitted).
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct DeliveryView {
    pub event_id: String,
    /// The outbox's global enqueue order. Only for callers with full (restricted) clearance:
    /// for others it is `null` (gaps in it would count deliveries they are not shown).
    pub seq: Option<u64>,
    pub output_id: String,
    pub finding_id: String,
    pub revision: u32,
    /// `finding.created`, `finding.updated`, `finding.resolved`.
    pub event_type: String,
    #[schema(value_type = schema::OutboxState)]
    pub state: sfd_state::OutboxState,
    pub attempts: u32,
    pub next_attempt_at: DateTime<Utc>,
    pub leased_until: Option<DateTime<Utc>>,
    /// Bounded, untrusted text.
    pub last_error: Option<String>,
    pub dead_reason: Option<String>,
    pub external_id: Option<String>,
    /// Untrusted: show as text or a link only after the user chooses to follow it.
    pub external_url: Option<String>,
    pub receipt_detail: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub delivered_at: Option<DateTime<Utc>>,
}

impl From<sfd_state::Delivery> for DeliveryView {
    fn from(d: sfd_state::Delivery) -> Self {
        Self {
            event_id: d.event_id,
            seq: Some(d.seq),
            output_id: d.sink_id.to_string(),
            finding_id: d.finding_id.to_string(),
            revision: d.revision,
            event_type: d.event_type,
            state: d.state,
            attempts: d.attempts,
            next_attempt_at: d.next_attempt_at,
            leased_until: d.lease.map(|l| l.leased_until),
            last_error: d.last_error.as_deref().map(crate::redact::redact_text_urls),
            dead_reason: d
                .dead_reason
                .as_deref()
                .map(crate::redact::redact_text_urls),
            external_id: d.external_id,
            external_url: d.external_url,
            receipt_detail: d
                .receipt_detail
                .as_deref()
                .map(crate::redact::redact_text_urls),
            created_at: d.created_at,
            updated_at: d.updated_at,
            delivered_at: d.delivered_at,
        }
    }
}

page!(DeliveryPage, DeliveryView, DeliveryView);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryRetryOutcome {
    /// Pending again, due now, attempts reset.
    Requeued,
    /// Not retried: a newer revision of the same finding was already delivered to this
    /// output, so re-sending would move the destination back to older content. Nothing is
    /// lost: the newer delivery carried the full finding.
    Superseded,
    /// Not retried: only dead-lettered deliveries can be retried (see `state`).
    NotDead,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct DeliveryRetryResult {
    pub result: DeliveryRetryOutcome,
    /// For `superseded`: the newer revision already delivered.
    pub delivered_revision: Option<u32>,
    /// For `not_dead`: the delivery's current state.
    #[schema(value_type = Option<schema::OutboxState>)]
    pub state: Option<sfd_state::OutboxState>,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct ConfigRevisionSummaryView {
    pub revision: u64,
    pub based_on: Option<u64>,
    /// For rollbacks: the revision whose content was restored.
    pub restored_from: Option<u64>,
    pub content_hash: String,
    /// `user:<user_id>`, `token:<token_id>` or a component name.
    pub author: String,
    /// Untrusted text.
    pub comment: String,
    pub created_at: DateTime<Utc>,
}

impl From<sfd_state::ConfigRevisionSummary> for ConfigRevisionSummaryView {
    fn from(s: sfd_state::ConfigRevisionSummary) -> Self {
        Self {
            revision: s.revision,
            based_on: s.based_on,
            restored_from: s.restored_from,
            content_hash: s.content_hash,
            author: s.author,
            comment: s.comment,
            created_at: s.created_at,
        }
    }
}

page!(
    /// Newest first.
    ConfigRevisionPage,
    ConfigRevisionSummaryView,
    ConfigRevisionSummaryView
);

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct ConfigRevisionDetail {
    pub summary: ConfigRevisionSummaryView,
    /// The document, with anything secret-like redacted.
    #[schema(value_type = Object)]
    pub document: Value,
    /// The revision `diff` compares against (`based_on`); `null` for the first revision.
    pub diff_base: Option<u64>,
    /// Differences from `diff_base` (values redacted).
    pub diff: Vec<ConfigDiffEntry>,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct CurrentConfig {
    /// `null` when no configuration revision exists yet.
    pub revision: Option<ConfigRevisionSummaryView>,
    #[schema(value_type = Object)]
    pub document: Value,
    /// The egress policy in force (network mode and allowlist; `GET /v1/egress`); `null`
    /// when the runtime does not expose it.
    pub egress: Option<crate::control::EgressPolicyView>,
    /// Sections left out of `document` because they can only be changed in the
    /// configuration file (`secrets`: secret grants).
    pub file_only_sections: Vec<String>,
    /// Settings that can only be changed in the configuration file (show them read-only):
    /// `secrets`, `workers`, `worker_detectors`, `packs.directory`. A write or rollback that
    /// changes one is refused with 422 naming it.
    pub file_only_settings: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RollbackRequest {
    /// Must be the current revision.
    pub base_revision: u64,
    #[serde(default)]
    pub comment: Option<String>,
    /// Required (true) when restoring the target revision widens egress (see
    /// `validateRollback`'s `egress_widening`).
    #[serde(default)]
    pub confirm_egress_widening: bool,
}

/// `POST /v1/config/revisions/{revision}/validate-rollback`: the validation report plus what
/// restoring the revision would widen.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct RollbackValidation {
    #[serde(flatten)]
    pub report: crate::control::ValidationReport,
    /// Everything restoring the revision widens; the rollback then needs
    /// `confirm_egress_widening: true`.
    pub egress_widening: Vec<crate::analysis::EgressWidening>,
}

#[derive(Debug, Clone, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct AuditListParams {
    /// Exact actor, e.g. `user:usr_...`.
    pub actor: Option<String>,
    /// Action prefix, e.g. `config.` or `user.updated`.
    pub action: Option<String>,
    /// Exact target, e.g. `finding/fnd_...` or `/v1/findings/fnd_...` (for `api.request`).
    pub target: Option<String>,
    pub from: Option<DateTime<Utc>>,
    pub to: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct AuditRecordView {
    pub seq: u64,
    pub recorded_at: DateTime<Utc>,
    pub actor: String,
    pub action: String,
    pub target: String,
    /// Structured detail. Untrusted text inside: render as text.
    #[schema(value_type = Object)]
    pub detail: Value,
    pub prev_hash: String,
    pub hash: String,
}

/// Newest first, keyset-paginated by sequence number. Filtered pages are full (fewer than
/// `limit` items only on the last page).
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct AuditPage {
    pub items: Vec<AuditRecordView>,
    pub next_cursor: Option<String>,
    /// The newest sequence number when this page was read.
    pub head_seq: u64,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct AuditVerification {
    pub intact: bool,
    /// Records verified (when intact).
    pub records: Option<u64>,
    pub head_seq: Option<u64>,
    pub head_hash: Option<String>,
    /// First broken sequence number (when not intact).
    pub broken_at: Option<u64>,
    /// `missing`, `prev_hash_mismatch`, `hash_mismatch` or `head_mismatch`.
    pub reason: Option<String>,
    pub verified_at: DateTime<Utc>,
}

/// `GET /v1/health`. Without credentials only `live` and `setup_complete` are returned.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct HealthResponse {
    pub live: bool,
    pub setup_complete: bool,
    /// Present for authenticated viewers and above (`detail` only for administrators).
    pub report: Option<HealthReport>,
    /// The pipeline's durable coverage-gap records (operators and administrators; absent for
    /// viewers and when the runtime does not report them): every (processor, unit) that
    /// skipped work over its time budget (`pipeline.coverage_gap`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coverage_gaps: Option<Vec<CoverageGapView>>,
}

/// A coverage gap: events a processor (or one of its units) did not analyse because it ran
/// over its time budget.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct CoverageGapView {
    pub processor: String,
    /// `*` for the whole processor, else the unit (plugin, pack).
    pub unit: String,
    /// Times the unit was skipped (one per transaction).
    pub skips: u64,
    /// Events the unit did not process.
    pub events: u64,
    pub first_event_time: Option<DateTime<Utc>>,
    pub last_event_time: Option<DateTime<Utc>>,
    /// The most recent reason (bounded text).
    pub reason: String,
}

/// `ready` event: sent first on every stream connection.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct StreamReady {
    /// Opaque position the stream continues from (resume from it with `Last-Event-ID` or
    /// `?cursor=`). Positions are sealed per caller and per server start; compare nothing.
    pub cursor: String,
    /// Opaque position of the newest change at connection time.
    pub head: String,
    /// Heartbeat interval in seconds.
    pub heartbeat_seconds: u64,
}

/// `change` event (SSE `id` = `cursor`). References only: fetch the subject through its
/// endpoint (for findings `GET /v1/findings/{subject_id}`). Only changes to records within
/// the caller's clearance are delivered; others are not sent at all.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct StreamChange {
    /// Opaque position of this change (the SSE `id`); resume after it with `Last-Event-ID`.
    pub cursor: String,
    pub recorded_at: DateTime<Utc>,
    /// e.g. `finding.created`, `finding.updated`, `finding.resolved`. New kinds may appear.
    pub kind: String,
    /// e.g. `finding`, `delivery`, `config`.
    pub subject_type: String,
    pub subject_id: String,
    pub revision: Option<u32>,
    pub pack_id: Option<String>,
    #[schema(value_type = Option<schema::Severity>)]
    pub severity: Option<sfd_contracts::Severity>,
    pub status: Option<String>,
    /// The classification of the record that changed (always within the caller's
    /// clearance).
    #[schema(value_type = schema::Classification)]
    pub classification: sfd_contracts::Classification,
}

/// `reset` event: history after the client's cursor is no longer retained. Reload snapshots
/// through the list endpoints; the stream continues from `head`.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct StreamReset {
    /// `history_unavailable` (the history after the cursor was pruned) or `cursor_invalid`
    /// (the cursor is not one this server issued to you, e.g. after a restart).
    pub reason: String,
    /// Opaque position the stream continues from (the head).
    pub cursor: String,
}

/// `heartbeat` event.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct StreamHeartbeat {
    pub at: DateTime<Utc>,
    /// Opaque position the stream has reached (resume from it). A fresh token each time.
    pub cursor: String,
}

/// `GET /v1/events/stream` query.
#[derive(Debug, Clone, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct StreamParams {
    /// Resume after this opaque position (from `ready`, a `change` id or a `heartbeat`), or
    /// `start` for the oldest retained change. `Last-Event-ID` takes precedence. Absent: start
    /// at the current head (take snapshots after the `ready` event). A position this server
    /// did not issue to the caller gives a `reset` (`cursor_invalid`), not an error.
    pub cursor: Option<String>,
}
