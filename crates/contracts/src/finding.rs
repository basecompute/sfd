//! Finding: the canonical intelligence output.

use chrono::{DateTime, Utc};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::common::EntityRef;
use crate::conventions::{Classification, Confidence, SchemaVersion, Severity};
use crate::error::{ContractError, TransitionError};
use crate::ids::{
    DedupeKey, EvidenceId, FindingId, FindingType, InvestigationId, PackId, SinkId, StageId,
    TenantId,
};

/// Operator lifecycle of a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingStatus {
    Open,
    Acknowledged,
    Investigating,
    Resolved,
    Suppressed,
    FalsePositive,
}

impl FindingStatus {
    pub const ALL: [FindingStatus; 6] = [
        Self::Open,
        Self::Acknowledged,
        Self::Investigating,
        Self::Resolved,
        Self::Suppressed,
        Self::FalsePositive,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Acknowledged => "acknowledged",
            Self::Investigating => "investigating",
            Self::Resolved => "resolved",
            Self::Suppressed => "suppressed",
            Self::FalsePositive => "false_positive",
        }
    }

    /// Resolved, suppressed or false positive.
    pub const fn is_closed(self) -> bool {
        matches!(
            self,
            Self::Resolved | Self::Suppressed | Self::FalsePositive
        )
    }

    pub fn can_transition_to(self, next: FindingStatus) -> bool {
        use FindingStatus::*;
        match self {
            Open => next != Open,
            Acknowledged => matches!(next, Investigating | Resolved | Suppressed | FalsePositive),
            Investigating => matches!(next, Acknowledged | Resolved | Suppressed | FalsePositive),
            Resolved | Suppressed | FalsePositive => next == Open,
        }
    }

    pub fn transition(self, next: FindingStatus) -> Result<Self, TransitionError> {
        if self.can_transition_to(next) {
            Ok(next)
        } else {
            Err(TransitionError {
                machine: "finding",
                from: self.as_str(),
                to: next.as_str(),
            })
        }
    }

    /// What to do when the condition behind a finding in this status recurs at `recurred_at`.
    pub fn on_recurrence(
        self,
        closed_at: Option<DateTime<Utc>>,
        recurred_at: DateTime<Utc>,
        policy: &RecurrencePolicy,
    ) -> RecurrenceAction {
        let within_window = match (policy.reopen_window_seconds, closed_at) {
            (None, _) => true,
            (Some(_), None) => true,
            (Some(secs), Some(closed)) => {
                recurred_at.signed_duration_since(closed) <= window_duration(secs)
            }
        };
        match self {
            Self::Open | Self::Acknowledged | Self::Investigating => {
                RecurrenceAction::UpdateInPlace
            }
            Self::Suppressed => RecurrenceAction::RecordOnly,
            Self::Resolved => {
                if policy.reopen_resolved && within_window {
                    RecurrenceAction::Reopen
                } else {
                    RecurrenceAction::NewFinding
                }
            }
            Self::FalsePositive => {
                if policy.reopen_false_positive && within_window {
                    RecurrenceAction::Reopen
                } else {
                    RecurrenceAction::RecordOnly
                }
            }
        }
    }
}

/// Reopen-on-recurrence policy (spec 6.4: "Reopen a finding on recurrence according to policy").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecurrencePolicy {
    pub reopen_resolved: bool,
    pub reopen_false_positive: bool,
    /// Reopen only if the recurrence is at most this long after the finding closed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reopen_window_seconds: Option<u64>,
}

impl RecurrencePolicy {
    /// The largest reopen window a configuration may set: 400 days.
    pub const MAX_REOPEN_WINDOW_SECONDS: u64 = 400 * 24 * 60 * 60;

    /// Rejects a reopen window of zero or above [`Self::MAX_REOPEN_WINDOW_SECONDS`].
    pub fn validate(&self) -> Result<(), ContractError> {
        match self.reopen_window_seconds {
            Some(0) => Err(ContractError::invalid(
                "reopen_window_seconds",
                "must be at least 1",
            )),
            Some(s) if s > Self::MAX_REOPEN_WINDOW_SECONDS => Err(ContractError::invalid(
                "reopen_window_seconds",
                format!(
                    "{s} exceeds the maximum of {} (400 days)",
                    Self::MAX_REOPEN_WINDOW_SECONDS
                ),
            )),
            _ => Ok(()),
        }
    }
}

/// A reopen window as a duration, saturating at `TimeDelta::MAX` instead of panicking.
fn window_duration(secs: u64) -> chrono::TimeDelta {
    i64::try_from(secs)
        .ok()
        .and_then(chrono::TimeDelta::try_seconds)
        .unwrap_or(chrono::TimeDelta::MAX)
}

impl Default for RecurrencePolicy {
    fn default() -> Self {
        Self {
            reopen_resolved: true,
            reopen_false_positive: false,
            reopen_window_seconds: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecurrenceAction {
    UpdateInPlace,
    Reopen,
    RecordOnly,
    NewFinding,
}

/// How far model-assisted analysis has gone for the current revision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnalysisState {
    NotRequested,
    Pending,
    Complete,
    Incomplete,
    Denied,
}

impl AnalysisState {
    pub const fn may_present_as_cleared(self) -> bool {
        matches!(self, Self::NotRequested | Self::Complete)
    }
}

/// A factual claim backed by evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Fact {
    pub claim: String,
    pub evidence_refs: Vec<EvidenceId>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum HypothesisStatus {
    Unconfirmed,
    Supported,
    Confirmed,
    Refuted,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hypothesis {
    pub claim: String,
    pub status: HypothesisStatus,
    #[serde(default)]
    pub evidence_refs: Vec<EvidenceId>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalRef {
    pub sink_id: SinkId,
    pub external_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    pub delivered_revision: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivered_at: Option<DateTime<Utc>>,
}

/// How soon an operator should look at a finding, separate from its severity (impact) and status.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum FindingPriority {
    Low,
    #[default]
    Normal,
}

impl FindingPriority {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Normal => "normal",
        }
    }

    pub fn is_normal(&self) -> bool {
        *self == Self::Normal
    }
}

/// What a disposition says about a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DispositionKind {
    /// The activity is real but matches a host-recorded harmless explanation (the same
    /// activity on earlier days, or a recorded planned change). Never a status: the finding
    /// stays open at its severity.
    LikelyBenign,
    /// A model stage recognised the activity as a noisy but ordinary class and the host's
    /// bounds held. Not a benign mark: it cannot be confirmed and never withholds delivery.
    LowPriority,
}

impl DispositionKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LikelyBenign => "likely_benign",
            Self::LowPriority => "low_priority",
        }
    }
}

/// The classes of ordinary activity a model stage may name when it recommends `low_priority`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ActivityClass {
    PeerToPeer,
    ContentDeliveryOrUpdate,
    SecurityTesting,
    ConnectivityCheck,
    OtherRecognised,
}

impl ActivityClass {
    pub const ALL: [Self; 5] = [
        Self::PeerToPeer,
        Self::ContentDeliveryOrUpdate,
        Self::SecurityTesting,
        Self::ConnectivityCheck,
        Self::OtherRecognised,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PeerToPeer => "peer_to_peer",
            Self::ContentDeliveryOrUpdate => "content_delivery_or_update",
            Self::SecurityTesting => "security_testing",
            Self::ConnectivityCheck => "connectivity_check",
            Self::OtherRecognised => "other_recognised",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DispositionState {
    /// In force: the finding's priority is `low` and outputs do not receive it by default.
    Active,
    Confirmed,
    Cleared,
}

impl DispositionState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Confirmed => "confirmed",
            Self::Cleared => "cleared",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DispositionBasis {
    Recurrence {
        signal_type: crate::ids::SignalType,
        prior_occurrences: u32,
        distinct_days: u32,
        days_at_same_time_of_day: u32,
        minute_of_day: u16,
        /// Later observations must start within this many minutes of `minute_of_day`.
        time_of_day_tolerance_minutes: u16,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        peer: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        magnitude_median_milli: Option<i64>,
        /// Later magnitudes must be within this factor (in thousandths; 2000 is a factor of
        magnitude_factor_milli: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        first_prior_at: Option<DateTime<Utc>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        last_prior_at: Option<DateTime<Utc>>,
    },
    ChangeRecord {
        change_id: String,
        change_kind: String,
        starts_at: DateTime<Utc>,
        ends_at: DateTime<Utc>,
        source_id: crate::ids::SourceId,
    },
    /// A model stage's own reading of the evidence it cited (`low_priority` only). The host
    /// checked the bounds, not the reading.
    ModelAssessment {
        activity_class: ActivityClass,
        evidence_refs: Vec<EvidenceId>,
        /// The finding's severity when the priority was lowered; a later rise clears it.
        severity: Severity,
    },
}

impl DispositionBasis {
    pub const fn kind_str(&self) -> &'static str {
        match self {
            Self::Recurrence { .. } => "recurrence",
            Self::ChangeRecord { .. } => "change_record",
            Self::ModelAssessment { .. } => "model_assessment",
        }
    }
}

/// Why a disposition was cleared.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DispositionClearReason {
    Operator,
    MandatoryObservation,
    SeverityCritical,
    /// An observation of a type that is never eligible reached the finding.
    IneligibleObservation,
    DifferentPeer,
    MagnitudeOutOfRange,
    TimeOfDayOutOfRange,
    OutsideChangeWindow,
    Reopened,
    ConcurrentFinding,
    SeverityRaised,
}

impl DispositionClearReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Operator => "operator",
            Self::MandatoryObservation => "mandatory_observation",
            Self::SeverityCritical => "severity_critical",
            Self::IneligibleObservation => "ineligible_observation",
            Self::DifferentPeer => "different_peer",
            Self::MagnitudeOutOfRange => "magnitude_out_of_range",
            Self::TimeOfDayOutOfRange => "time_of_day_out_of_range",
            Self::OutsideChangeWindow => "outside_change_window",
            Self::Reopened => "reopened",
            Self::ConcurrentFinding => "concurrent_finding",
            Self::SeverityRaised => "severity_raised",
        }
    }
}

/// Who recommended a disposition (a model stage; the host decided to honour it).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DispositionSource {
    pub stage: StageId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub investigation_id: Option<InvestigationId>,
}

/// An operator's confirmation of a disposition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DispositionConfirmation {
    pub at: DateTime<Utc>,
    pub by: String,
}

/// How a disposition ended.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DispositionCleared {
    pub at: DateTime<Utc>,
    pub by: RevisionActor,
    pub reason: DispositionClearReason,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Disposition {
    pub kind: DispositionKind,
    pub state: DispositionState,
    pub basis: DispositionBasis,
    pub recommended_by: DispositionSource,
    pub fact_ref: String,
    pub set_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmed: Option<DispositionConfirmation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cleared: Option<DispositionCleared>,
}

impl Disposition {
    /// In force (`active` or `confirmed`).
    pub fn in_force(&self) -> bool {
        matches!(
            self.state,
            DispositionState::Active | DispositionState::Confirmed
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub schema_version: SchemaVersion,
    pub finding_id: FindingId,
    pub revision: u32,
    pub tenant_id: TenantId,
    pub pack_id: PackId,
    #[serde(rename = "type")]
    pub finding_type: FindingType,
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
    pub evidence_refs: Vec<EvidenceId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub investigation_id: Option<InvestigationId>,
    pub analysis_state: AnalysisState,
    pub dedupe_key: DedupeKey,
    #[serde(default)]
    pub external_refs: Vec<ExternalRef>,
    #[serde(default, skip_serializing_if = "Classification::is_unknown")]
    pub classification: Classification,
    pub created_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub closed_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disposition: Option<Disposition>,
    #[serde(default, skip_serializing_if = "FindingPriority::is_normal")]
    pub priority: FindingPriority,
}

/// What changed in a revision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RevisionChange {
    Created,
    StatusChanged {
        from: FindingStatus,
        to: FindingStatus,
    },
    Recurrence {
        action: RecurrenceAction,
    },
    AnalysisStateChanged {
        from: AnalysisState,
        to: AnalysisState,
    },
    SeverityChanged {
        from: Severity,
        to: Severity,
    },
    ContentUpdated,
    Updated {
        fields: Vec<FindingField>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        severity: Option<SeverityChange>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        confidence: Option<ConfidenceChange>,
    },
}

/// A content field of a finding, as reported in [`RevisionChange::Updated`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingField {
    Title,
    Summary,
    Severity,
    Confidence,
    Entities,
    FirstObservedAt,
    LastObservedAt,
    Facts,
    Hypotheses,
    RecommendedActions,
    EvidenceRefs,
    InvestigationId,
    Classification,
    Disposition,
    Priority,
}

/// A requested severity change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeverityUpdate {
    pub to: Severity,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence_refs: Vec<EvidenceId>,
}

/// A requested confidence change, with its justification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfidenceUpdate {
    pub to: Confidence,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence_refs: Vec<EvidenceId>,
}

/// A severity change as recorded in the revision history.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeverityChange {
    pub from: Severity,
    pub to: Severity,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence_refs: Vec<EvidenceId>,
}

/// A confidence change as recorded in the revision history.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfidenceChange {
    pub from: Confidence,
    pub to: Confidence,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence_refs: Vec<EvidenceId>,
}

/// A content update for [`Finding::apply_update`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct FindingUpdate {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity: Option<SeverityUpdate>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence: Option<ConfidenceUpdate>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_observed_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_observed_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub add_entities: Vec<EntityRef>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub add_evidence_refs: Vec<EvidenceId>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub add_facts: Vec<Fact>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub add_hypotheses: Vec<Hypothesis>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recommended_actions: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub investigation_id: Option<InvestigationId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub classification: Option<Classification>,
}

impl FindingUpdate {
    /// Checks the update on its own: non-empty texts and reasons, facts that cite evidence.
    pub fn validate(&self) -> Result<(), ContractError> {
        fn non_empty(field: &'static str, s: &str) -> Result<(), ContractError> {
            if s.trim().is_empty() {
                Err(ContractError::invalid(field, "must not be empty"))
            } else {
                Ok(())
            }
        }
        if let Some(t) = &self.title {
            non_empty("title", t)?;
        }
        if let Some(s) = &self.summary {
            non_empty("summary", s)?;
        }
        if let Some(s) = &self.severity {
            non_empty("severity.reason", &s.reason)?;
        }
        if let Some(c) = &self.confidence {
            non_empty("confidence.reason", &c.reason)?;
        }
        for f in &self.add_facts {
            non_empty("add_facts.claim", &f.claim)?;
            if f.evidence_refs.is_empty() {
                return Err(ContractError::invalid(
                    "add_facts",
                    "every fact must cite evidence",
                ));
            }
        }
        for h in &self.add_hypotheses {
            non_empty("add_hypotheses.claim", &h.claim)?;
        }
        for a in self.recommended_actions.iter().flatten() {
            non_empty("recommended_actions", a)?;
        }
        Ok(())
    }
}

pub const OBSERVED_TIME_REPAIR_COMPONENT: &str = "observed_time_repair";

/// Who or what made a revision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RevisionActor {
    Engine {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        component: Option<String>,
    },
    Operator {
        id: String,
    },
    SinkReconciliation {
        sink_id: SinkId,
    },
    ModelStage {
        stage: StageId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        model: Option<String>,
    },
}

impl RevisionActor {
    /// `Engine` with no component.
    pub fn engine() -> Self {
        Self::Engine { component: None }
    }
}

/// A [`FindingRevision`] with its actor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttributedRevision {
    #[serde(flatten)]
    pub revision: FindingRevision,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<RevisionActor>,
}

impl From<FindingRevision> for AttributedRevision {
    fn from(revision: FindingRevision) -> Self {
        Self {
            revision,
            actor: None,
        }
    }
}

impl FindingRevision {
    /// Attaches the actor that made this revision.
    pub fn by(self, actor: RevisionActor) -> AttributedRevision {
        AttributedRevision {
            revision: self,
            actor: Some(actor),
        }
    }
}

/// One entry of a finding's revision history.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindingRevision {
    pub finding_id: FindingId,
    pub revision: u32,
    pub revised_at: DateTime<Utc>,
    pub change: RevisionChange,
}

impl Finding {
    fn bump(&mut self, at: DateTime<Utc>, change: RevisionChange) -> FindingRevision {
        self.revision += 1;
        self.updated_at = Some(at);
        FindingRevision {
            finding_id: self.finding_id.clone(),
            revision: self.revision,
            revised_at: at,
            change,
        }
    }

    /// Changes the operator status, producing a new revision.
    pub fn transition(
        &mut self,
        to: FindingStatus,
        at: DateTime<Utc>,
    ) -> Result<FindingRevision, ContractError> {
        let from = self.status;
        self.status = from.transition(to)?;
        self.closed_at = if to.is_closed() { Some(at) } else { None };
        Ok(self.bump(at, RevisionChange::StatusChanged { from, to }))
    }

    /// Applies a recurrence observed at `at`.
    pub fn apply_recurrence(
        &mut self,
        at: DateTime<Utc>,
        policy: &RecurrencePolicy,
    ) -> (RecurrenceAction, Option<FindingRevision>) {
        self.apply_recurrence_at(at, at, policy)
    }

    pub fn apply_recurrence_at(
        &mut self,
        recurred_at: DateTime<Utc>,
        at: DateTime<Utc>,
        policy: &RecurrencePolicy,
    ) -> (RecurrenceAction, Option<FindingRevision>) {
        let action = self
            .status
            .on_recurrence(self.closed_at, recurred_at, policy);
        match action {
            RecurrenceAction::NewFinding => (action, None),
            RecurrenceAction::Reopen => {
                self.status = FindingStatus::Open;
                self.closed_at = None;
                self.last_observed_at = self.last_observed_at.max(recurred_at);
                (
                    action,
                    Some(self.bump(at, RevisionChange::Recurrence { action })),
                )
            }
            RecurrenceAction::UpdateInPlace | RecurrenceAction::RecordOnly => {
                self.last_observed_at = self.last_observed_at.max(recurred_at);
                (
                    action,
                    Some(self.bump(at, RevisionChange::Recurrence { action })),
                )
            }
        }
    }

    pub fn set_analysis_state(
        &mut self,
        to: AnalysisState,
        at: DateTime<Utc>,
    ) -> Option<FindingRevision> {
        let from = self.analysis_state;
        if from == to {
            return None;
        }
        self.analysis_state = to;
        Some(self.bump(at, RevisionChange::AnalysisStateChanged { from, to }))
    }

    /// Applies a content update (see [`FindingUpdate`]) as one revision.
    pub fn apply_update(
        &mut self,
        update: FindingUpdate,
        at: DateTime<Utc>,
    ) -> Result<Option<FindingRevision>, ContractError> {
        use std::collections::BTreeSet;
        update.validate()?;

        let mut next = self.clone();
        let mut fields: BTreeSet<FindingField> = BTreeSet::new();
        let mut cited: Vec<EvidenceId> = update.add_evidence_refs.clone();

        if let Some(t) = update.title
            && t != next.title
        {
            next.title = t;
            fields.insert(FindingField::Title);
        }
        if let Some(s) = update.summary
            && s != next.summary
        {
            next.summary = s;
            fields.insert(FindingField::Summary);
        }

        let mut severity_change = None;
        if let Some(s) = update.severity
            && s.to != next.severity
        {
            cited.extend(s.evidence_refs.iter().cloned());
            severity_change = Some(SeverityChange {
                from: next.severity,
                to: s.to,
                reason: s.reason,
                evidence_refs: s.evidence_refs,
            });
            next.severity = s.to;
            fields.insert(FindingField::Severity);
        }
        let mut confidence_change = None;
        if let Some(c) = update.confidence
            && c.to != next.confidence
        {
            cited.extend(c.evidence_refs.iter().cloned());
            confidence_change = Some(ConfidenceChange {
                from: next.confidence,
                to: c.to,
                reason: c.reason,
                evidence_refs: c.evidence_refs,
            });
            next.confidence = c.to;
            fields.insert(FindingField::Confidence);
        }

        if let Some(f) = update.first_observed_at
            && f < next.first_observed_at
        {
            next.first_observed_at = f;
            fields.insert(FindingField::FirstObservedAt);
        }
        if let Some(l) = update.last_observed_at
            && l > next.last_observed_at
        {
            next.last_observed_at = l;
            fields.insert(FindingField::LastObservedAt);
        }

        for e in update.add_entities {
            if !next.entities.contains(&e) {
                next.entities.push(e);
                fields.insert(FindingField::Entities);
            }
        }

        for fact in update.add_facts {
            cited.extend(fact.evidence_refs.iter().cloned());
            match next.facts.iter_mut().find(|f| f.claim == fact.claim) {
                Some(existing) => {
                    if union_into(&mut existing.evidence_refs, fact.evidence_refs) {
                        fields.insert(FindingField::Facts);
                    }
                }
                None => {
                    let mut fact = fact;
                    dedup_in_order(&mut fact.evidence_refs);
                    next.facts.push(fact);
                    fields.insert(FindingField::Facts);
                }
            }
        }
        for hyp in update.add_hypotheses {
            cited.extend(hyp.evidence_refs.iter().cloned());
            match next.hypotheses.iter_mut().find(|h| h.claim == hyp.claim) {
                Some(existing) => {
                    let mut changed = union_into(&mut existing.evidence_refs, hyp.evidence_refs);
                    if existing.status != hyp.status {
                        existing.status = hyp.status;
                        changed = true;
                    }
                    if changed {
                        fields.insert(FindingField::Hypotheses);
                    }
                }
                None => {
                    let mut hyp = hyp;
                    dedup_in_order(&mut hyp.evidence_refs);
                    next.hypotheses.push(hyp);
                    fields.insert(FindingField::Hypotheses);
                }
            }
        }

        if let Some(mut actions) = update.recommended_actions {
            dedup_in_order(&mut actions);
            if actions != next.recommended_actions {
                next.recommended_actions = actions;
                fields.insert(FindingField::RecommendedActions);
            }
        }

        if union_into(&mut next.evidence_refs, cited) {
            fields.insert(FindingField::EvidenceRefs);
        }

        if let Some(i) = update.investigation_id
            && next.investigation_id.as_ref() != Some(&i)
        {
            next.investigation_id = Some(i);
            fields.insert(FindingField::InvestigationId);
        }
        if let Some(c) = update.classification {
            let joined = next.classification.join(c);
            if joined != next.classification {
                next.classification = joined;
                fields.insert(FindingField::Classification);
            }
        }

        if fields.is_empty() {
            return Ok(None);
        }
        next.validate()?;
        let rev = next.bump(
            at,
            RevisionChange::Updated {
                fields: fields.into_iter().collect(),
                severity: severity_change,
                confidence: confidence_change,
            },
        );
        *self = next;
        Ok(Some(rev))
    }

    pub fn clamp_observed_times(
        &mut self,
        bound: DateTime<Utc>,
        at: DateTime<Utc>,
    ) -> Option<FindingRevision> {
        if self.last_observed_at <= bound {
            return None;
        }
        let mut fields = Vec::with_capacity(2);
        if self.first_observed_at > bound {
            self.first_observed_at = bound;
            fields.push(FindingField::FirstObservedAt);
        }
        self.last_observed_at = bound;
        fields.push(FindingField::LastObservedAt);
        Some(self.bump(
            at,
            RevisionChange::Updated {
                fields,
                severity: None,
                confidence: None,
            },
        ))
    }

    pub fn clamp_observed_times_by(
        &mut self,
        bound: DateTime<Utc>,
        at: DateTime<Utc>,
        actor: RevisionActor,
    ) -> Option<AttributedRevision> {
        self.clamp_observed_times(bound, at).map(|r| r.by(actor))
    }

    /// [`Finding::transition`] attributed to `actor`.
    pub fn transition_by(
        &mut self,
        to: FindingStatus,
        at: DateTime<Utc>,
        actor: RevisionActor,
    ) -> Result<AttributedRevision, ContractError> {
        Ok(self.transition(to, at)?.by(actor))
    }

    /// [`Finding::apply_recurrence`] attributed to `actor`.
    pub fn apply_recurrence_by(
        &mut self,
        at: DateTime<Utc>,
        policy: &RecurrencePolicy,
        actor: RevisionActor,
    ) -> (RecurrenceAction, Option<AttributedRevision>) {
        let (action, rev) = self.apply_recurrence(at, policy);
        (action, rev.map(|r| r.by(actor)))
    }

    pub fn apply_recurrence_at_by(
        &mut self,
        recurred_at: DateTime<Utc>,
        at: DateTime<Utc>,
        policy: &RecurrencePolicy,
        actor: RevisionActor,
    ) -> (RecurrenceAction, Option<AttributedRevision>) {
        let (action, rev) = self.apply_recurrence_at(recurred_at, at, policy);
        (action, rev.map(|r| r.by(actor)))
    }

    /// [`Finding::set_analysis_state`] attributed to `actor`.
    pub fn set_analysis_state_by(
        &mut self,
        to: AnalysisState,
        at: DateTime<Utc>,
        actor: RevisionActor,
    ) -> Option<AttributedRevision> {
        self.set_analysis_state(to, at).map(|r| r.by(actor))
    }

    /// [`Finding::apply_update`] attributed to `actor`.
    pub fn apply_update_by(
        &mut self,
        update: FindingUpdate,
        at: DateTime<Utc>,
        actor: RevisionActor,
    ) -> Result<Option<AttributedRevision>, ContractError> {
        Ok(self.apply_update(update, at)?.map(|r| r.by(actor)))
    }

    /// Whether a disposition is in force.
    pub fn disposition_in_force(&self) -> bool {
        self.disposition.as_ref().is_some_and(Disposition::in_force)
    }

    /// Whether a `likely_benign` disposition is in force (a `low_priority` one is not a
    /// benign mark).
    pub fn likely_benign_in_force(&self) -> bool {
        self.disposition
            .as_ref()
            .is_some_and(|d| d.in_force() && d.kind == DispositionKind::LikelyBenign)
    }

    fn disposition_revision(
        &mut self,
        at: DateTime<Utc>,
        priority_changed: bool,
    ) -> FindingRevision {
        let mut fields = vec![FindingField::Disposition];
        if priority_changed {
            fields.push(FindingField::Priority);
        }
        self.bump(
            at,
            RevisionChange::Updated {
                fields,
                severity: None,
                confidence: None,
            },
        )
    }

    /// Records `disposition` (which must be in force) and lowers the priority, as one revision.
    pub fn set_disposition(
        &mut self,
        disposition: Disposition,
        at: DateTime<Utc>,
    ) -> Option<FindingRevision> {
        if self.status.is_closed()
            || !disposition.in_force()
            || self.disposition.as_ref() == Some(&disposition)
        {
            return None;
        }
        let priority_changed = self.priority != FindingPriority::Low;
        self.disposition = Some(disposition);
        self.priority = FindingPriority::Low;
        Some(self.disposition_revision(at, priority_changed))
    }

    /// Marks a disposition in force as confirmed by operator `by`.
    pub fn confirm_disposition(&mut self, by: &str, at: DateTime<Utc>) -> Option<FindingRevision> {
        let d = self.disposition.as_mut()?;
        if d.state != DispositionState::Active || d.kind == DispositionKind::LowPriority {
            return None;
        }
        d.state = DispositionState::Confirmed;
        d.confirmed = Some(DispositionConfirmation {
            at,
            by: by.to_owned(),
        });
        Some(self.disposition_revision(at, false))
    }

    pub fn clear_disposition(
        &mut self,
        reason: DispositionClearReason,
        detail: Option<String>,
        by: RevisionActor,
        at: DateTime<Utc>,
    ) -> Option<FindingRevision> {
        let d = self.disposition.as_mut()?;
        if !d.in_force() {
            return None;
        }
        d.state = DispositionState::Cleared;
        d.cleared = Some(DispositionCleared {
            at,
            by,
            reason,
            detail,
        });
        let priority_changed = self.priority != FindingPriority::Normal;
        self.priority = FindingPriority::Normal;
        Some(self.disposition_revision(at, priority_changed))
    }

    pub fn validate(&self) -> Result<(), ContractError> {
        self.schema_version.check_supported()?;
        if (self.priority == FindingPriority::Low) != self.disposition_in_force() {
            return Err(ContractError::invalid(
                "priority",
                "low exactly while a disposition is in force",
            ));
        }
        if let Some(d) = &self.disposition {
            let model_basis = matches!(d.basis, DispositionBasis::ModelAssessment { .. });
            if (d.kind == DispositionKind::LowPriority) != model_basis {
                return Err(ContractError::invalid(
                    "disposition",
                    "low_priority exactly with a model_assessment basis",
                ));
            }
            if d.kind == DispositionKind::LowPriority && d.state == DispositionState::Confirmed {
                return Err(ContractError::invalid(
                    "disposition",
                    "a low_priority disposition cannot be confirmed",
                ));
            }
        }
        if self.revision == 0 {
            return Err(ContractError::invalid("revision", "starts at 1"));
        }
        if self.title.trim().is_empty() {
            return Err(ContractError::invalid("title", "must not be empty"));
        }
        if self.first_observed_at > self.last_observed_at {
            return Err(ContractError::invalid(
                "first_observed_at",
                "must not be after last_observed_at",
            ));
        }
        for fact in &self.facts {
            if fact.evidence_refs.is_empty() {
                return Err(ContractError::invalid(
                    "facts",
                    "every fact must cite evidence",
                ));
            }
        }
        let cited = self
            .facts
            .iter()
            .flat_map(|f| &f.evidence_refs)
            .chain(self.hypotheses.iter().flat_map(|h| &h.evidence_refs));
        for r in cited {
            if !self.evidence_refs.contains(r) {
                return Err(ContractError::invalid(
                    "evidence_refs",
                    format!("{r} is cited by a claim but not listed in evidence_refs"),
                ));
            }
        }
        if self.closed_at.is_some() && !self.status.is_closed() {
            return Err(ContractError::invalid("closed_at", "set only while closed"));
        }
        Ok(())
    }
}

fn dedup_in_order<T: PartialEq>(v: &mut Vec<T>) {
    let mut i = 0;
    while i < v.len() {
        if v[..i].contains(&v[i]) {
            v.remove(i);
        } else {
            i += 1;
        }
    }
}

fn union_into<T: PartialEq>(target: &mut Vec<T>, extra: Vec<T>) -> bool {
    let mut added = false;
    for x in extra {
        if !target.contains(&x) {
            target.push(x);
            added = true;
        }
    }
    added
}
