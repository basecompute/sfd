//! The structured triage decision returned by the initial model.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::conventions::{Severity, Uncertainty};
use crate::error::{ContractError, ModelOutputError};
use crate::finding::HypothesisStatus;
use crate::ids::{CapabilityName, CitedRef, ReasonCode};

/// Bounds applied by [`TriageDecision::validate`] and advertised in the JSON schema.
pub mod limits {
    pub const MAX_REASON_SUMMARY_CHARS: usize = 1000;
    pub const MAX_TITLE_CHARS: usize = 200;
    pub const MAX_FINDING_SUMMARY_CHARS: usize = 2000;
    pub const MAX_TEXT_ITEM_CHARS: usize = 500;
    pub const MAX_LIST_ITEMS: usize = 32;
}

/// The model's chosen next step.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TriageAction {
    /// No material finding. Auditable and sampled for false-negative evaluation.
    Dismiss,
    /// Sufficient evidence: `finding` is required.
    EmitFinding,
    /// Needs more evidence first: `evidence_requests` is required.
    GatherEvidence,
    /// Needs stronger reasoning: `requested_capability` and `reason_codes` are required.
    RequestEscalation,
    /// The model declines to decide.
    Abstain,
}

/// A bounded, read-only evidence query the model asks for, chosen from the query capabilities
/// offered in the incident packet. Parameters are bound by the host from the investigation
/// scope; the model does not write queries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EvidenceRequest {
    pub capability: CapabilityName,
    #[schemars(length(min = 1, max = 500))]
    pub reason: String,
    /// For the knowledge capabilities only: the indicator to look up (a CVE id, hash, IP
    /// address, domain, URL or technique id). It is a *selection*, not a parameter: the host
    /// runs the lookup only when this exact indicator appears in the investigation's own
    /// evidence or packet, and refuses it otherwise. Absent: the host chooses from those.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1, max = 256))]
    pub indicator: Option<String>,
}

/// Longest [`EvidenceRequest::indicator`], in characters.
pub const MAX_REQUEST_INDICATOR_CHARS: usize = 256;

/// A statement about the environment a model stage proposes to remember (for example "this
/// host is the nightly backup server"). It is only a proposal: the host stores it as
/// `proposed`, scoped to the investigation's subject entity, never shows it to a later model
/// as a fact, and it becomes an environment fact only when an operator confirms it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProposedFact {
    #[schemars(length(min = 1, max = 300))]
    pub statement: String,
    /// The parts of the packet the proposal rests on (optional; resolved like citations).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(length(max = 8))]
    pub evidence_refs: Vec<CitedRef>,
}

/// Most [`ProposedFact`]s one decision may carry, and the longest statement.
pub const MAX_PROPOSED_FACTS: usize = 2;
pub const MAX_PROPOSED_FACT_CHARS: usize = 300;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DraftFact {
    #[schemars(length(min = 1, max = 500))]
    pub claim: String,
    #[schemars(length(min = 1, max = 32))]
    pub evidence_refs: Vec<CitedRef>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DraftHypothesis {
    #[schemars(length(min = 1, max = 500))]
    pub claim: String,
    pub status: HypothesisStatus,
    #[serde(default)]
    #[schemars(length(max = 32))]
    pub evidence_refs: Vec<CitedRef>,
}

/// The content of a finding proposed by the model. The host assigns ids, type, entities,
/// severity policy and classification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FindingDraft {
    #[schemars(length(min = 1, max = 200))]
    pub title: String,
    #[schemars(length(min = 1, max = 2000))]
    pub summary: String,
    #[serde(default)]
    #[schemars(length(max = 32))]
    pub facts: Vec<DraftFact>,
    #[serde(default)]
    #[schemars(length(max = 32))]
    pub hypotheses: Vec<DraftHypothesis>,
    #[serde(default)]
    #[schemars(length(max = 32), inner(length(min = 1, max = 500)))]
    pub recommended_actions: Vec<String>,
}

/// An optional recommendation that the host record a disposition on the finding. It is only
/// a recommendation: the host honours it when its own rules hold (the feature is enabled,
/// the finding is eligible, a cited host fact supports it, nothing contradicts it) and
/// records a refusal otherwise; either way the decision it accompanies is handled as usual.
/// It never closes a finding and never changes its severity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DispositionRecommendation {
    pub kind: crate::finding::DispositionKind,
    /// `likely_benign`: packet references of the host-authored facts it rests on (a
    /// recurrence fact or a change record). At least one; the host checks each.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(length(max = 8))]
    pub fact_refs: Vec<CitedRef>,
    /// `low_priority`: the class of ordinary activity the model recognised.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub activity_class: Option<crate::finding::ActivityClass>,
    /// `low_priority`: packet references of the evidence that shows the class. At least one;
    /// the host refuses any that was not sent or holds no stored evidence.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(length(max = 8))]
    pub evidence_refs: Vec<CitedRef>,
}

/// Most host facts a [`DispositionRecommendation`] may cite.
pub const MAX_DISPOSITION_FACT_REFS: usize = 8;

/// The triage decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TriageDecision {
    pub decision: TriageAction,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(length(max = 32))]
    pub reason_codes: Vec<ReasonCode>,
    /// Advisory severity estimate. Not a substitute for deterministic severity rules.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity_estimate: Option<Severity>,
    /// Required; `unknown` when the model cannot say.
    pub uncertainty: Uncertainty,
    /// The short rationale.
    #[schemars(length(min = 1, max = 1000))]
    pub reason_summary: String,
    #[serde(default)]
    #[schemars(length(max = 32))]
    pub evidence_refs: Vec<CitedRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_capability: Option<CapabilityName>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(length(max = 32), inner(length(min = 1, max = 500)))]
    pub missing_evidence: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(length(max = 32))]
    pub evidence_requests: Vec<EvidenceRequest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finding: Option<FindingDraft>,
    /// See [`DispositionRecommendation`]. Its `fact_refs` are not evidence citations (they
    /// are not part of [`TriageDecision::cited_refs`]): the host resolves them separately,
    /// and one that does not name a host fact of the packet makes the recommendation refused,
    /// not the response invalid.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disposition: Option<DispositionRecommendation>,
    /// See [`ProposedFact`]. Accepted with any decision; the host stores them (as proposals
    /// only) with a final one. Their refs are not evidence citations.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(length(max = 2))]
    pub proposed_facts: Vec<ProposedFact>,
    /// Swarm lead only: where the specialist reports it reconciled disagree, one short
    /// statement each. The host computes its own list and treats this one as model text.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(length(max = 8), inner(length(min = 1, max = 500)))]
    pub disagreements: Vec<String>,
}

/// Most [`TriageDecision::disagreements`] entries.
pub const MAX_DISAGREEMENTS: usize = 8;

fn check_text(field: &'static str, s: &str, max: usize) -> Result<(), ContractError> {
    if s.trim().is_empty() {
        return Err(ContractError::invalid(field, "must not be empty"));
    }
    if s.chars().count() > max {
        return Err(ContractError::invalid(
            field,
            format!("longer than {max} characters"),
        ));
    }
    Ok(())
}

fn check_len<T>(field: &'static str, v: &[T], min: usize) -> Result<(), ContractError> {
    if v.len() < min {
        return Err(ContractError::invalid(
            field,
            format!("needs at least {min} item(s)"),
        ));
    }
    if v.len() > limits::MAX_LIST_ITEMS {
        return Err(ContractError::invalid(
            field,
            format!("more than {} items", limits::MAX_LIST_ITEMS),
        ));
    }
    Ok(())
}

impl TriageDecision {
    /// Parses and validates raw model output.
    pub fn parse(json: &str) -> Result<Self, ModelOutputError> {
        let d: TriageDecision = serde_json::from_str(json)?;
        d.validate()?;
        Ok(d)
    }

    pub fn validate(&self) -> Result<(), ContractError> {
        use TriageAction::*;
        use limits::*;
        check_text(
            "reason_summary",
            &self.reason_summary,
            MAX_REASON_SUMMARY_CHARS,
        )?;
        check_len("reason_codes", &self.reason_codes, 0)?;
        check_len("evidence_refs", &self.evidence_refs, 0)?;
        check_len("missing_evidence", &self.missing_evidence, 0)?;
        for m in &self.missing_evidence {
            check_text("missing_evidence", m, MAX_TEXT_ITEM_CHARS)?;
        }

        let escalating = self.decision == RequestEscalation;
        if escalating {
            if self.requested_capability.is_none() {
                return Err(ContractError::invalid(
                    "requested_capability",
                    "required for request_escalation",
                ));
            }
            check_len("reason_codes", &self.reason_codes, 1)?;
        } else if self.requested_capability.is_some() {
            return Err(ContractError::invalid(
                "requested_capability",
                "only allowed with request_escalation",
            ));
        }

        if self.decision == GatherEvidence {
            check_len("evidence_requests", &self.evidence_requests, 1)?;
            for r in &self.evidence_requests {
                check_text("evidence_requests.reason", &r.reason, MAX_TEXT_ITEM_CHARS)?;
                if let Some(i) = &r.indicator {
                    check_text(
                        "evidence_requests.indicator",
                        i,
                        MAX_REQUEST_INDICATOR_CHARS,
                    )?;
                }
            }
        } else if !self.evidence_requests.is_empty() {
            return Err(ContractError::invalid(
                "evidence_requests",
                "only allowed with gather_evidence",
            ));
        }

        if self.proposed_facts.len() > MAX_PROPOSED_FACTS {
            return Err(ContractError::invalid(
                "proposed_facts",
                format!("more than {MAX_PROPOSED_FACTS} items"),
            ));
        }
        for p in &self.proposed_facts {
            check_text(
                "proposed_facts.statement",
                &p.statement,
                MAX_PROPOSED_FACT_CHARS,
            )?;
            if p.evidence_refs.len() > 8 {
                return Err(ContractError::invalid(
                    "proposed_facts.evidence_refs",
                    "more than 8 items",
                ));
            }
        }

        if self.disagreements.len() > MAX_DISAGREEMENTS {
            return Err(ContractError::invalid(
                "disagreements",
                format!("more than {MAX_DISAGREEMENTS} items"),
            ));
        }
        for d in &self.disagreements {
            check_text("disagreements", d, MAX_TEXT_ITEM_CHARS)?;
        }

        if let Some(d) = &self.disposition {
            let low = d.kind == crate::finding::DispositionKind::LowPriority;
            if !low && d.fact_refs.is_empty() {
                return Err(ContractError::invalid(
                    "disposition.fact_refs",
                    "needs at least 1 item(s)",
                ));
            }
            if d.evidence_refs.len() > MAX_DISPOSITION_FACT_REFS {
                return Err(ContractError::invalid(
                    "disposition.evidence_refs",
                    format!("more than {MAX_DISPOSITION_FACT_REFS} items"),
                ));
            }
            if d.fact_refs.len() > MAX_DISPOSITION_FACT_REFS {
                return Err(ContractError::invalid(
                    "disposition.fact_refs",
                    format!("more than {MAX_DISPOSITION_FACT_REFS} items"),
                ));
            }
        }

        match (&self.finding, self.decision) {
            (Some(f), EmitFinding) => {
                if self.severity_estimate.is_none() {
                    return Err(ContractError::invalid(
                        "severity_estimate",
                        "required for emit_finding",
                    ));
                }
                check_text("finding.title", &f.title, MAX_TITLE_CHARS)?;
                check_text("finding.summary", &f.summary, MAX_FINDING_SUMMARY_CHARS)?;
                check_len("finding.facts", &f.facts, 0)?;
                check_len("finding.hypotheses", &f.hypotheses, 0)?;
                check_len("finding.recommended_actions", &f.recommended_actions, 0)?;
                for fact in &f.facts {
                    check_text("finding.facts.claim", &fact.claim, MAX_TEXT_ITEM_CHARS)?;
                    check_len("finding.facts.evidence_refs", &fact.evidence_refs, 1)?;
                }
                for h in &f.hypotheses {
                    check_text("finding.hypotheses.claim", &h.claim, MAX_TEXT_ITEM_CHARS)?;
                    check_len("finding.hypotheses.evidence_refs", &h.evidence_refs, 0)?;
                }
                for a in &f.recommended_actions {
                    check_text("finding.recommended_actions", a, MAX_TEXT_ITEM_CHARS)?;
                }
            }
            (None, EmitFinding) => {
                return Err(ContractError::invalid(
                    "finding",
                    "required for emit_finding",
                ));
            }
            (Some(_), _) => {
                return Err(ContractError::invalid(
                    "finding",
                    "only allowed with emit_finding",
                ));
            }
            (None, _) => {}
        }
        Ok(())
    }

    /// Every reference the model cited, for resolution against the incident packet.
    pub fn cited_refs(&self) -> impl Iterator<Item = &CitedRef> {
        let finding_refs = self.finding.iter().flat_map(|f| {
            f.facts
                .iter()
                .flat_map(|x| &x.evidence_refs)
                .chain(f.hypotheses.iter().flat_map(|h| &h.evidence_refs))
        });
        self.evidence_refs.iter().chain(finding_refs)
    }
}
