//! Model escalation request and decision.

use chrono::{DateTime, Utc};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::common::{TokenUsage, TrustZone, UsdMicros};
use crate::conventions::{Classification, SchemaVersion, Severity, Uncertainty};
use crate::error::{ContractError, TransitionError};
use crate::ids::{
    AttemptId, CapabilityName, CitedRef, ConfigRevision, EscalationId, EvidenceId, IdempotencyKey,
    InvestigationId, ObservationId, PolicyId, ProviderId, ReasonCode, StageId, TenantId,
};
use crate::triage::{TriageAction, TriageDecision};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EscalationOriginKind {
    Model,
    Detector,
    MonitorRule,
    Operator,
    HostPolicy,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EscalationOrigin {
    pub kind: EscalationOriginKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
}

/// The model-authored part of an escalation request: what a model may say, and nothing else.
/// Models never specify ids, endpoints, credentials, budgets or permission overrides.
/// Strict (model output); its JSON schema is [`crate::schema::escalation_request_schema`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ModelEscalationRequest {
    pub requested_capability: CapabilityName,
    #[schemars(length(min = 1, max = 32))]
    pub reason_codes: Vec<ReasonCode>,
    #[schemars(length(min = 1, max = 1000))]
    pub reason_summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity_estimate: Option<Severity>,
    pub uncertainty: Uncertainty,
    #[serde(default)]
    #[schemars(length(max = 32))]
    pub evidence_refs: Vec<CitedRef>,
    #[serde(default)]
    #[schemars(length(max = 32), inner(length(min = 1, max = 500)))]
    pub missing_evidence: Vec<String>,
}

impl ModelEscalationRequest {
    /// Parses and validates raw model output.
    pub fn parse(json: &str) -> Result<Self, crate::error::ModelOutputError> {
        let r: ModelEscalationRequest = serde_json::from_str(json)?;
        r.validate()?;
        Ok(r)
    }

    /// Same bounds as the triage decision.
    pub fn validate(&self) -> Result<(), ContractError> {
        self.as_triage().validate()
    }

    fn as_triage(&self) -> TriageDecision {
        TriageDecision {
            decision: TriageAction::RequestEscalation,
            reason_codes: self.reason_codes.clone(),
            severity_estimate: self.severity_estimate,
            uncertainty: self.uncertainty,
            reason_summary: self.reason_summary.clone(),
            evidence_refs: self.evidence_refs.clone(),
            requested_capability: Some(self.requested_capability.clone()),
            missing_evidence: self.missing_evidence.clone(),
            evidence_requests: Vec::new(),
            finding: None,
            disposition: None,
            proposed_facts: Vec::new(),
            disagreements: Vec::new(),
        }
    }
}

impl TriageDecision {
    pub fn escalation_request(&self) -> Option<ModelEscalationRequest> {
        if self.decision != TriageAction::RequestEscalation {
            return None;
        }
        Some(ModelEscalationRequest {
            requested_capability: self.requested_capability.clone()?,
            reason_codes: self.reason_codes.clone(),
            reason_summary: self.reason_summary.clone(),
            severity_estimate: self.severity_estimate,
            uncertainty: self.uncertainty,
            evidence_refs: self.evidence_refs.clone(),
            missing_evidence: self.missing_evidence.clone(),
        })
    }
}

/// The durable, versioned escalation request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EscalationRequest {
    pub schema_version: SchemaVersion,
    pub escalation_id: EscalationId,
    pub tenant_id: TenantId,
    pub investigation_id: InvestigationId,
    pub observation_refs: Vec<ObservationId>,
    pub from_stage: StageId,
    pub requested_capability: CapabilityName,
    pub reason_codes: Vec<ReasonCode>,
    pub reason_summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity_estimate: Option<Severity>,
    pub uncertainty: Uncertainty,
    pub evidence_refs: Vec<EvidenceId>,
    #[serde(default)]
    pub missing_evidence: Vec<String>,
    pub created_at: DateTime<Utc>,
    pub config_revision: ConfigRevision,
    pub origin: EscalationOrigin,
    #[serde(default, skip_serializing_if = "Classification::is_unknown")]
    pub classification: Classification,
}

/// Host-side fields for [`EscalationRequest::from_model`].
#[derive(Debug, Clone)]
pub struct EscalationContext {
    pub escalation_id: EscalationId,
    pub tenant_id: TenantId,
    pub investigation_id: InvestigationId,
    pub observation_refs: Vec<ObservationId>,
    pub from_stage: StageId,
    pub created_at: DateTime<Utc>,
    pub config_revision: ConfigRevision,
    pub model_route: Option<String>,
    pub classification: Classification,
}

impl EscalationRequest {
    /// Builds the durable request from validated model output.
    pub fn from_model(
        ctx: EscalationContext,
        model: ModelEscalationRequest,
        resolve: impl Fn(&CitedRef) -> Option<EvidenceId>,
    ) -> Result<Self, ContractError> {
        model.validate()?;
        let evidence_refs = model
            .evidence_refs
            .iter()
            .map(|c| {
                resolve(c).ok_or_else(|| {
                    ContractError::invalid("evidence_refs", format!("unresolved citation {c}"))
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            schema_version: SchemaVersion::CURRENT,
            escalation_id: ctx.escalation_id,
            tenant_id: ctx.tenant_id,
            investigation_id: ctx.investigation_id,
            observation_refs: ctx.observation_refs,
            from_stage: ctx.from_stage,
            requested_capability: model.requested_capability,
            reason_codes: model.reason_codes,
            reason_summary: model.reason_summary,
            severity_estimate: model.severity_estimate,
            uncertainty: model.uncertainty,
            evidence_refs,
            missing_evidence: model.missing_evidence,
            created_at: ctx.created_at,
            config_revision: ctx.config_revision,
            origin: EscalationOrigin {
                kind: EscalationOriginKind::Model,
                id: ctx.model_route,
            },
            classification: ctx.classification,
        })
    }

    /// The idempotency key for dispatching this request.
    pub fn idempotency_key(&self) -> IdempotencyKey {
        IdempotencyKey::for_escalation(
            &self.tenant_id,
            &self.investigation_id,
            &self.from_stage,
            &self.escalation_id,
        )
    }

    pub fn validate(&self) -> Result<(), ContractError> {
        self.schema_version.check_supported()?;
        if self.reason_codes.is_empty() {
            return Err(ContractError::invalid(
                "reason_codes",
                "at least one is required",
            ));
        }
        if self.reason_summary.trim().is_empty() {
            return Err(ContractError::invalid(
                "reason_summary",
                "must not be empty",
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EscalationDecisionKind {
    Approved,
    Denied,
    Queued,
    ApprovalRequired,
}

/// Dispatch state of an escalation after its decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EscalationStatus {
    Pending,
    Dispatched,
    Completed,
    Failed,
    Cancelled,
}

impl EscalationStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Dispatched => "dispatched",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
        }
    }

    pub fn can_transition_to(self, next: EscalationStatus) -> bool {
        use EscalationStatus::*;
        matches!(
            (self, next),
            (Pending, Dispatched | Cancelled)
                | (Dispatched, Completed | Failed | Cancelled)
                | (Failed, Dispatched)
        )
    }

    pub fn transition(self, next: EscalationStatus) -> Result<Self, TransitionError> {
        if self.can_transition_to(next) {
            Ok(next)
        } else {
            Err(TransitionError {
                machine: "escalation",
                from: self.as_str(),
                to: next.as_str(),
            })
        }
    }
}

/// The route chosen by policy, outside the model.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SelectedRoute {
    pub provider_id: ProviderId,
    pub model: String,
    pub trust_zone: TrustZone,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage: Option<StageId>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BudgetReservation {
    pub max_input_tokens: u64,
    pub max_output_tokens: u64,
    pub estimated_cost: UsdMicros,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DataPolicyOutcome {
    Allowed,
    AllowedWithRedaction,
    Blocked,
}

/// Result of the data-classification and egress check, made outside the model.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataPolicyResult {
    pub outcome: DataPolicyOutcome,
    pub classification: Classification,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redaction_profile: Option<String>,
}

/// The durable escalation decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EscalationDecision {
    pub schema_version: SchemaVersion,
    pub escalation_id: EscalationId,
    pub tenant_id: TenantId,
    pub decision: EscalationDecisionKind,
    pub policy_id: PolicyId,
    pub policy_revision: ConfigRevision,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected_route: Option<SelectedRoute>,
    pub reason_codes: Vec<ReasonCode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reserved_budget: Option<BudgetReservation>,
    pub data_policy_result: DataPolicyResult,
    pub decided_at: DateTime<Utc>,
    pub status: EscalationStatus,
    #[serde(default)]
    pub attempt_refs: Vec<AttemptId>,
    pub idempotency_key: IdempotencyKey,
}

impl EscalationDecision {
    pub fn validate(&self) -> Result<(), ContractError> {
        self.schema_version.check_supported()?;
        if self.decision == EscalationDecisionKind::Approved {
            if self.selected_route.is_none() {
                return Err(ContractError::invalid(
                    "selected_route",
                    "required when approved",
                ));
            }
            if self.data_policy_result.outcome == DataPolicyOutcome::Blocked {
                return Err(ContractError::invalid(
                    "decision",
                    "cannot be approved when the data policy blocked the payload",
                ));
            }
        }
        if self.decision == EscalationDecisionKind::Denied && self.reason_codes.is_empty() {
            return Err(ContractError::invalid(
                "reason_codes",
                "a denial must give a reason",
            ));
        }
        if self.decision != EscalationDecisionKind::Approved
            && matches!(
                self.status,
                EscalationStatus::Dispatched | EscalationStatus::Completed
            )
        {
            return Err(ContractError::invalid(
                "status",
                "only approved escalations dispatch",
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttemptOutcome {
    InProgress,
    Succeeded,
    Failed,
    TimedOut,
    Denied,
    InvalidOutput,
    Ambiguous,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EscalationAttempt {
    pub schema_version: SchemaVersion,
    pub attempt_id: AttemptId,
    pub tenant_id: TenantId,
    pub escalation_id: EscalationId,
    pub route: SelectedRoute,
    pub started_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<DateTime<Utc>>,
    pub outcome: AttemptOutcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage: Option<TokenUsage>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}
