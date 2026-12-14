//! JSON Schemas for model-output types, for structured-output requests.

use crate::escalation::ModelEscalationRequest;
use crate::triage::TriageDecision;

pub fn triage_decision_schema() -> serde_json::Value {
    schemars::schema_for!(TriageDecision).to_value()
}

/// Schema for the model-authored escalation request, [`ModelEscalationRequest`].
pub fn escalation_request_schema() -> serde_json::Value {
    schemars::schema_for!(ModelEscalationRequest).to_value()
}
