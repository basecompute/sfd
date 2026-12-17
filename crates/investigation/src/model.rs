//! Persisted orchestration documents: the investigation's durable state machine and the escalation
//! records.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sfd_contracts::common::TimeRange;
use sfd_contracts::investigation::IncompleteReason;
use sfd_contracts::triage::TriageDecision;
use sfd_contracts::{
    AnalysisState, EntityRef, EscalationId, EvidenceId, FindingId, InvestigationStatus, PackId,
    ReasonCode, Severity, StageId,
};
use sfd_inference::Priority;

/// The durable state machine position (see the crate docs for the transitions).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "phase", rename_all = "snake_case")]
pub enum Phase {
    Admit,
    Call,
    Act,
    Gather,
    Gate { escalation_id: EscalationId },
    AwaitApproval { escalation_id: EscalationId },
    Done,
}

impl Phase {
    pub fn name(&self) -> &'static str {
        match self {
            Self::Admit => "admit",
            Self::Call => "call",
            Self::Act => "act",
            Self::Gather => "gather",
            Self::Gate { .. } => "gate",
            Self::AwaitApproval { .. } => "await_approval",
            Self::Done => "done",
        }
    }
}

/// Why deeper analysis is forced regardless of what the triage model says.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ForcedReason {
    Trigger { trigger: String },
    Recommended { at: Severity },
    Operator { requested_by: String },
    PackContext { predicate: String },
}

impl ForcedReason {
    pub fn reason_code(&self) -> ReasonCode {
        let s = match self {
            Self::Trigger { trigger } => trigger.as_str(),
            Self::Recommended { .. } => "pack_recommended_severity",
            Self::Operator { .. } => "operator_request",
            Self::PackContext { .. } => "pack_context_trigger",
        };
        ReasonCode::new(s.to_owned())
            .unwrap_or_else(|_| ReasonCode::new("forced_escalation").expect("valid reason code"))
    }
}

/// An evidence item gathered by a query, with the provenance the validator needs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatheredEvidence {
    pub evidence_id: EvidenceId,
    pub capability: String,
    pub entities: Vec<EntityRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time_range: Option<TimeRange>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
}

/// A model call whose intent is durable but whose result is not yet checkpointed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingCall {
    pub call: u32,
    pub stage: String,
    pub role: String,
    pub idempotency_key: String,
    pub started_at: DateTime<Utc>,
    pub packet_hash: String,
    pub dispatches: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Contribution {
    pub at: DateTime<Utc>,
    pub stage: String,
    pub call: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    pub classification: sfd_contracts::Classification,
    pub model_written: bool,
    pub facts_kept: Vec<ContributedClaim>,
    pub facts_demoted: Vec<ContributedClaim>,
    pub hypotheses_added: Vec<ContributedClaim>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity_proposed: Option<Severity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity_applied: Option<Severity>,
    pub uncertainty: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence_applied: Option<sfd_contracts::ConfidenceLevel>,
    pub summary_applied: bool,
    pub recommended_actions_kept: Vec<String>,
    pub dropped: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub adjustments: Vec<String>,
}

impl Contribution {
    pub const MAX_ITEMS: usize = 16;
    pub const MAX_KEPT: usize = 8;
}

/// One model-written claim in a [`Contribution`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContributedClaim {
    pub claim: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence_refs: Vec<EvidenceId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StageGrant {
    pub escalation_id: EscalationId,
    pub stage: StageId,
    pub hosted_allowed: bool,
    #[serde(default)]
    pub approved_classification: sfd_contracts::Classification,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Assessment {
    pub at: DateTime<Utc>,
    pub stage: String,
    pub kind: AssessmentKind,
    pub reason_codes: Vec<ReasonCode>,
    pub rationale: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence_refs: Vec<EvidenceId>,
    pub applied: String,
    #[serde(default)]
    pub classification: sfd_contracts::Classification,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssessmentKind {
    Dismissal,
    DismissalOfMandatoryIgnored,
    /// A stronger stage concluded the incident is not material: recorded, never resolving.
    Refutation,
    Abstention,
}

/// The final outcome as applied to the finding and the investigation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutcomeRecord {
    pub status: InvestigationStatus,
    pub analysis_state: AnalysisState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub incomplete_reason: Option<IncompleteReason>,
    pub reason: String,
    pub at: DateTime<Utc>,
}

/// Which investigator runs an investigation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvestigatorKey {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pack: Option<PackId>,
    pub id: String,
    pub version: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub builtin: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RunState {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finding_id: Option<FindingId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub investigator: Option<InvestigatorKey>,
    pub priority: Priority,
    pub group: String,
    pub mandatory: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_severity: Option<Severity>,
    #[serde(default)]
    pub forced: Vec<ForcedReason>,
    #[serde(default)]
    pub forced_requested: bool,
    pub phase: Phase,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage: Option<StageId>,
    #[serde(default)]
    pub escalations_used: u32,
    #[serde(default)]
    pub escalation_seq: u32,
    #[serde(default)]
    pub escalations: Vec<EscalationId>,
    #[serde(default)]
    pub model_calls: u32,
    #[serde(default)]
    pub generated_tokens: u64,
    #[serde(default)]
    pub retries: std::collections::BTreeMap<String, u32>,
    #[serde(default)]
    pub evidence_rounds: u32,
    #[serde(default)]
    pub gathered: Vec<GatheredEvidence>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_call: Option<PendingCall>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_escalation: Option<EscalationId>,
    #[serde(default)]
    pub assessments: Vec<Assessment>,
    #[serde(default)]
    pub contributions: Vec<Contribution>,
    #[serde(default)]
    pub sampled_for_review: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome: Option<OutcomeRecord>,
    pub last_progress_at: DateTime<Utc>,
    #[serde(default)]
    pub pending_reason_codes: Vec<ReasonCode>,
    #[serde(default)]
    pub packet_classification: sfd_contracts::Classification,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prior: Option<PriorSummary>,
    #[serde(default)]
    pub reclaims: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub packet_bytes_override: Option<usize>,
    #[serde(default)]
    pub queue_wait_ms: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pack_context: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage_grant: Option<StageGrant>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pack_context_classification: Option<sfd_contracts::Classification>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route_wait_since: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub proposed_fact_calls: Vec<u32>,
    #[serde(default)]
    pub needs_recheck: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision: Option<StoredDecision>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned_revision: Option<sfd_contracts::ConfigRevision>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub migrated_from: Vec<sfd_contracts::ConfigRevision>,
    #[serde(default)]
    pub notes: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dispositions: Vec<DispositionOutcome>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub swarm: Option<crate::swarm::SwarmState>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PriorSummary {
    pub stage: String,
    pub reason_codes: Vec<String>,
    pub missing_evidence: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rationale: Option<String>,
    #[serde(default)]
    pub classification: sfd_contracts::Classification,
}

pub const MAX_NOTES: usize = 64;

impl RunState {
    /// The state of a newly admitted investigation.
    #[allow(clippy::too_many_arguments)]
    pub fn initial(
        finding_id: Option<FindingId>,
        investigator: Option<InvestigatorKey>,
        priority: Priority,
        group: String,
        mandatory: bool,
        rule_severity: Option<Severity>,
        forced: Vec<ForcedReason>,
        now: DateTime<Utc>,
    ) -> Self {
        Self {
            finding_id,
            investigator,
            priority,
            group,
            mandatory,
            rule_severity,
            forced,
            forced_requested: false,
            phase: Phase::Admit,
            stage: None,
            escalations_used: 0,
            escalation_seq: 0,
            escalations: Vec::new(),
            model_calls: 0,
            generated_tokens: 0,
            retries: Default::default(),
            evidence_rounds: 0,
            gathered: Vec::new(),
            pending_call: None,
            active_escalation: None,
            assessments: Vec::new(),
            contributions: Vec::new(),
            sampled_for_review: false,
            outcome: None,
            last_progress_at: now,
            pending_reason_codes: Vec::new(),
            packet_classification: sfd_contracts::Classification::Unknown,
            prior: None,
            reclaims: 0,
            packet_bytes_override: None,
            queue_wait_ms: 0,
            pack_context: Vec::new(),
            pack_context_classification: None,
            stage_grant: None,
            route_wait_since: None,
            proposed_fact_calls: Vec::new(),
            needs_recheck: false,
            decision: None,
            pinned_revision: None,
            migrated_from: Vec::new(),
            notes: Vec::new(),
            dispositions: Vec::new(),
            swarm: None,
        }
    }

    pub fn note(&mut self, s: impl Into<String>) {
        if self.notes.len() < MAX_NOTES {
            self.notes.push(s.into());
        }
    }
}

/// A validated decision awaiting the `Act` (or `Gather`) step.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StoredDecision {
    pub call: u32,
    pub stage: String,
    pub decision: TriageDecision,
    pub resolved: Vec<(String, EvidenceId)>,
    pub sent_evidence: Vec<EvidenceId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default)]
    pub classification: sfd_contracts::Classification,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub host_facts: Vec<(String, crate::packet::HostFactKind)>,
    #[serde(default)]
    pub disposition_offered: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub priority_lowering_offered: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DispositionOutcome {
    pub at: DateTime<Utc>,
    pub stage: String,
    pub call: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    pub recommended: bool,
    /// The recommended kind when it is not `likely_benign`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub activity_class: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fact_refs: Vec<String>,
    /// Every bound that did not hold (`reason` is the first).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub checks_failed: Vec<String>,
    pub honoured: bool,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub basis: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub host_facts: Vec<(String, String)>,
}

impl DispositionOutcome {
    pub const MAX_KEPT: usize = 8;
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct EscalationExt {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage: Option<StageId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage_index: Option<usize>,
    #[serde(default)]
    pub hosted_allowed: bool,
    #[serde(default)]
    pub forced: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recheck_denied: Vec<String>,
    #[serde(default)]
    pub evaluations: u32,
    #[serde(default)]
    pub latency_ms: u64,
    #[serde(default)]
    pub input_tokens: u64,
    #[serde(default)]
    pub output_tokens: u64,
    #[serde(default)]
    pub estimated_cost_micros: u64,
    #[serde(default)]
    pub priced_calls: u32,
    #[serde(default)]
    pub unpriced_calls: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome: Option<String>,
}
