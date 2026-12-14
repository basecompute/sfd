//! Investigation: a durable, bounded job that gathers evidence, tests hypotheses
//! and returns zero or more findings.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::common::{EntityRef, ModelRef, TimeRange, TokenUsage, UsdMicros};
use crate::conventions::{Classification, SchemaVersion};
use crate::error::{ContractError, TransitionError};
use crate::ids::{
    AttemptId, CapabilityName, ConfigRevision, EscalationId, EvidenceId, FindingId,
    InvestigationId, MonitorId, ObservationId, PackId, PolicyId, SourceId, TenantId,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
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

impl InvestigationStatus {
    pub const ALL: [InvestigationStatus; 7] = [
        Self::Queued,
        Self::Running,
        Self::Waiting,
        Self::Completed,
        Self::Failed,
        Self::Cancelled,
        Self::BudgetExhausted,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Running => "running",
            Self::Waiting => "waiting",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
            Self::BudgetExhausted => "budget_exhausted",
        }
    }

    pub const fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Completed | Self::Failed | Self::Cancelled | Self::BudgetExhausted
        )
    }

    pub fn can_transition_to(self, next: InvestigationStatus) -> bool {
        use InvestigationStatus::*;
        matches!(
            (self, next),
            (Queued, Running | Cancelled)
                | (
                    Running,
                    Waiting | Completed | Failed | Cancelled | BudgetExhausted
                )
                | (Waiting, Running | Completed | Cancelled)
        )
    }

    pub fn transition(self, next: InvestigationStatus) -> Result<Self, TransitionError> {
        if self.can_transition_to(next) {
            Ok(next)
        } else {
            Err(TransitionError {
                machine: "investigation",
                from: self.as_str(),
                to: next.as_str(),
            })
        }
    }
}

/// Why a `waiting` investigation is blocked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WaitingReason {
    ApprovalRequired,
    RouteUnavailable,
    BudgetWindow,
    RateLimited,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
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
    /// Admission refused the investigation because its priority class queue was full.
    AdmissionQueueFull,
    AdmissionNotEligible,
    SwarmQuorumNotMet,
}

impl IncompleteReason {
    /// Every reason (the API schema is checked against this list).
    pub const ALL: [Self; 17] = [
        Self::WaitExpired,
        Self::RouteUnavailable,
        Self::EscalationDenied,
        Self::InvalidModelOutput,
        Self::EvidenceUnavailable,
        Self::ModelAbstained,
        Self::MandatoryDismissalIgnored,
        Self::MaxRoundsReached,
        Self::AmbiguousModelCall,
        Self::RouteWaitExpired,
        Self::ModelCallBudgetDenied,
        Self::ModelCallPolicyDenied,
        Self::OperatorCancelled,
        Self::AdmissionGrouped,
        Self::AdmissionQueueFull,
        Self::AdmissionNotEligible,
        Self::SwarmQuorumNotMet,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::WaitExpired => "wait_expired",
            Self::RouteUnavailable => "route_unavailable",
            Self::EscalationDenied => "escalation_denied",
            Self::InvalidModelOutput => "invalid_model_output",
            Self::EvidenceUnavailable => "evidence_unavailable",
            Self::ModelAbstained => "model_abstained",
            Self::MandatoryDismissalIgnored => "mandatory_dismissal_ignored",
            Self::MaxRoundsReached => "max_rounds_reached",
            Self::AmbiguousModelCall => "ambiguous_model_call",
            Self::RouteWaitExpired => "route_wait_expired",
            Self::ModelCallBudgetDenied => "model_call_budget_denied",
            Self::ModelCallPolicyDenied => "model_call_policy_denied",
            Self::OperatorCancelled => "operator_cancelled",
            Self::AdmissionGrouped => "admission_grouped",
            Self::AdmissionQueueFull => "admission_queue_full",
            Self::AdmissionNotEligible => "admission_not_eligible",
            Self::SwarmQuorumNotMet => "swarm_quorum_not_met",
        }
    }

    /// The terminal status an investigation carrying this reason must have.
    pub const fn required_status(self) -> InvestigationStatus {
        match self {
            Self::OperatorCancelled
            | Self::AdmissionGrouped
            | Self::AdmissionQueueFull
            | Self::AdmissionNotEligible => InvestigationStatus::Cancelled,
            _ => InvestigationStatus::Completed,
        }
    }
}

fn reason_status_error(
    reason: IncompleteReason,
    status: InvestigationStatus,
    completed_msg: &'static str,
) -> Option<ContractError> {
    let required = reason.required_status();
    if required == status {
        return None;
    }
    Some(match required {
        InvestigationStatus::Completed => {
            ContractError::invalid("incomplete_reason", completed_msg)
        }
        _ => ContractError::invalid(
            "incomplete_reason",
            format!(
                "{} requires status {}, not {}",
                reason.as_str(),
                required.as_str(),
                status.as_str()
            ),
        ),
    })
}

/// What started the investigation (spec 9.3 step 1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Trigger {
    Observation {
        observation_id: ObservationId,
    },
    ExternalAlert {
        source_id: SourceId,
        external_id: String,
    },
    Schedule {
        monitor_id: MonitorId,
    },
    Manual {
        requested_by: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct InvestigationScope {
    #[serde(default)]
    pub entities: Vec<EntityRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time_range: Option<TimeRange>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pack_id: Option<PackId>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BudgetLimits {
    pub max_wall_clock_seconds: u64,
    pub max_model_tokens: u64,
    pub max_tool_calls: u32,
    pub max_query_lookback_seconds: u64,
    pub max_result_bytes: u64,
    pub max_concurrency: u32,
    #[serde(default)]
    pub max_hosted_cost: UsdMicros,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct BudgetUsage {
    #[serde(default)]
    pub wall_clock_seconds: u64,
    #[serde(default)]
    pub model_tokens: u64,
    #[serde(default)]
    pub tool_calls: u32,
    #[serde(default)]
    pub result_bytes: u64,
    #[serde(default)]
    pub hosted_cost_reserved: UsdMicros,
    #[serde(default)]
    pub hosted_cost_spent: UsdMicros,
}

/// Which budget dimension ran out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BudgetDimension {
    WallClock,
    ModelTokens,
    ToolCalls,
    ResultBytes,
    HostedCost,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvestigationBudget {
    pub limits: BudgetLimits,
    #[serde(default)]
    pub used: BudgetUsage,
}

impl InvestigationBudget {
    pub fn new(limits: BudgetLimits) -> Self {
        Self {
            limits,
            used: BudgetUsage::default(),
        }
    }

    /// The first dimension with no capacity left for another unit of work, if any.
    pub fn exhausted(&self) -> Option<BudgetDimension> {
        let (l, u) = (&self.limits, &self.used);
        if u.wall_clock_seconds >= l.max_wall_clock_seconds {
            Some(BudgetDimension::WallClock)
        } else if u.model_tokens >= l.max_model_tokens {
            Some(BudgetDimension::ModelTokens)
        } else if u.tool_calls >= l.max_tool_calls {
            Some(BudgetDimension::ToolCalls)
        } else if u.result_bytes >= l.max_result_bytes {
            Some(BudgetDimension::ResultBytes)
        } else {
            None
        }
    }

    pub fn can_reserve_hosted_cost(&self, amount: UsdMicros) -> bool {
        self.used
            .hosted_cost_reserved
            .saturating_add(self.used.hosted_cost_spent)
            .saturating_add(amount)
            <= self.limits.max_hosted_cost
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StepKind {
    Triage,
    ModelCall,
    EvidenceQuery,
    ToolCall,
    Escalation,
    Validation,
    Wait,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StepOutcome {
    InProgress,
    Succeeded,
    Failed,
    TimedOut,
    Denied,
    InvalidOutput,
    Abstained,
    Cancelled,
    Ambiguous,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepRecord {
    pub seq: u32,
    pub kind: StepKind,
    pub started_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<DateTime<Utc>>,
    pub outcome: StepOutcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<ModelRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool: Option<CapabilityName>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub input_refs: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub output_refs: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage: Option<TokenUsage>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub escalation_id: Option<EscalationId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempt_id: Option<AttemptId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Investigation {
    pub schema_version: SchemaVersion,
    pub investigation_id: InvestigationId,
    pub tenant_id: TenantId,
    pub trigger: Trigger,
    pub observation_refs: Vec<ObservationId>,
    pub scope: InvestigationScope,
    pub policy_id: PolicyId,
    pub config_revision: ConfigRevision,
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
    pub evidence_refs: Vec<EvidenceId>,
    pub result_refs: Vec<FindingId>,
    #[serde(default, skip_serializing_if = "Classification::is_unknown")]
    pub classification: Classification,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completed_at: Option<DateTime<Utc>>,
}

/// Arguments to [`Investigation::new`].
#[derive(Debug, Clone)]
pub struct NewInvestigation {
    pub investigation_id: InvestigationId,
    pub tenant_id: TenantId,
    pub trigger: Trigger,
    pub observation_refs: Vec<ObservationId>,
    pub scope: InvestigationScope,
    pub policy_id: PolicyId,
    pub config_revision: ConfigRevision,
    pub budget: BudgetLimits,
    pub classification: Classification,
    pub created_at: DateTime<Utc>,
}

impl Investigation {
    /// A new `queued` investigation.
    pub fn new(n: NewInvestigation) -> Self {
        Self {
            schema_version: SchemaVersion::CURRENT,
            investigation_id: n.investigation_id,
            tenant_id: n.tenant_id,
            trigger: n.trigger,
            observation_refs: n.observation_refs,
            scope: n.scope,
            policy_id: n.policy_id,
            config_revision: n.config_revision,
            status: InvestigationStatus::Queued,
            waiting_reason: None,
            waiting_since: None,
            wait_deadline: None,
            incomplete_reason: None,
            step_records: Vec::new(),
            budget: InvestigationBudget::new(n.budget),
            evidence_refs: Vec::new(),
            result_refs: Vec::new(),
            classification: n.classification,
            created_at: n.created_at,
            updated_at: n.created_at,
            completed_at: None,
        }
    }

    fn set_status(
        &mut self,
        next: InvestigationStatus,
        at: DateTime<Utc>,
    ) -> Result<(), ContractError> {
        self.status = self.status.transition(next)?;
        self.updated_at = at;
        if next.is_terminal() {
            self.completed_at = Some(at);
        }
        Ok(())
    }

    fn clear_wait(&mut self) {
        self.waiting_reason = None;
        self.waiting_since = None;
        self.wait_deadline = None;
    }

    /// `queued -> running`.
    pub fn start(&mut self, at: DateTime<Utc>) -> Result<(), ContractError> {
        self.set_status(InvestigationStatus::Running, at)
    }

    /// `running -> waiting`, recording why and until when.
    pub fn begin_wait(
        &mut self,
        reason: WaitingReason,
        at: DateTime<Utc>,
        max_wait: chrono::Duration,
    ) -> Result<(), ContractError> {
        if max_wait <= chrono::Duration::zero() {
            return Err(ContractError::invalid("max_wait", "must be positive"));
        }
        let deadline = at.checked_add_signed(max_wait).ok_or_else(|| {
            ContractError::invalid("max_wait", "the wait deadline is out of range")
        })?;
        self.set_status(InvestigationStatus::Waiting, at)?;
        self.waiting_reason = Some(reason);
        self.waiting_since = Some(at);
        self.wait_deadline = Some(deadline);
        Ok(())
    }

    /// `waiting -> running`.
    pub fn resume(&mut self, at: DateTime<Utc>) -> Result<(), ContractError> {
        self.set_status(InvestigationStatus::Running, at)?;
        self.clear_wait();
        Ok(())
    }

    pub fn expire_wait(&mut self, now: DateTime<Utc>) -> Result<bool, ContractError> {
        let expired = self.status == InvestigationStatus::Waiting
            && self.wait_deadline.is_some_and(|d| now >= d);
        if !expired {
            return Ok(false);
        }
        self.set_status(InvestigationStatus::Completed, now)?;
        self.incomplete_reason = Some(IncompleteReason::WaitExpired);
        self.waiting_since = None;
        self.wait_deadline = None;
        Ok(true)
    }

    /// Moves to a terminal state.
    pub fn finish(
        &mut self,
        status: InvestigationStatus,
        incomplete: Option<IncompleteReason>,
        at: DateTime<Utc>,
    ) -> Result<(), ContractError> {
        if !status.is_terminal() {
            return Err(ContractError::invalid(
                "status",
                "finish requires a terminal status",
            ));
        }
        if let Some(r) = incomplete
            && let Some(e) = reason_status_error(
                r,
                status,
                "only a completed investigation can be marked incomplete",
            )
        {
            return Err(e);
        }
        self.set_status(status, at)?;
        self.clear_wait();
        self.incomplete_reason = incomplete;
        Ok(())
    }

    /// Appends a step with the next sequence number and returns that number.
    pub fn push_step(&mut self, mut step: StepRecord) -> u32 {
        let seq = self.step_records.last().map_or(1, |s| s.seq + 1);
        step.seq = seq;
        self.step_records.push(step);
        seq
    }

    pub fn validate(&self) -> Result<(), ContractError> {
        self.schema_version.check_supported()?;
        let waiting = self.status == InvestigationStatus::Waiting;
        let expired = self.status == InvestigationStatus::Completed
            && self.incomplete_reason == Some(IncompleteReason::WaitExpired);
        match (waiting, self.waiting_reason.is_some()) {
            (true, false) => {
                return Err(ContractError::invalid(
                    "waiting_reason",
                    "required while waiting",
                ));
            }
            (false, true) if !expired => {
                return Err(ContractError::invalid(
                    "waiting_reason",
                    "only set while waiting or after a wait expired",
                ));
            }
            _ => {}
        }
        if waiting && self.wait_deadline.is_none() {
            return Err(ContractError::invalid(
                "wait_deadline",
                "required while waiting",
            ));
        }
        if let Some(r) = self.incomplete_reason
            && let Some(e) = reason_status_error(
                r,
                self.status,
                "only a completed investigation can be incomplete",
            )
        {
            return Err(e);
        }
        if self.status.is_terminal() != self.completed_at.is_some() {
            return Err(ContractError::invalid(
                "completed_at",
                "set exactly when the status is terminal",
            ));
        }
        if self.step_records.windows(2).any(|w| w[1].seq <= w[0].seq) {
            return Err(ContractError::invalid(
                "step_records",
                "seq must strictly increase",
            ));
        }
        if let Some(r) = &self.scope.time_range {
            r.validate()?;
        }
        Ok(())
    }
}
