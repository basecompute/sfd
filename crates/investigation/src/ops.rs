//! The operations API for the daemon / API layer: typed, no HTTP.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sfd_contracts::common::TimeRange;
use sfd_contracts::escalation::{
    BudgetReservation, DataPolicyResult, EscalationAttempt, EscalationDecisionKind,
    EscalationStatus, SelectedRoute,
};
use sfd_contracts::finding::RevisionActor;
use sfd_contracts::investigation::Trigger;
use sfd_contracts::{
    AnalysisState, EntityRef, EscalationId, FindingId, Investigation, InvestigationId,
    InvestigationStatus, PackId, ReasonCode,
};
use sfd_findings::set_analysis_state_in;
use sfd_state::{
    Approval, ApprovalFilter, ApprovalVerdict, CancelOutcome, DecideOutcome, EscalationStats,
    Escalations, Findings, InvestigationCursor, InvestigationFilter, Investigations, QueueState,
};
use std::collections::BTreeMap;

use crate::engine::Orchestrator;
use crate::error::{InvestigationError, Result};
use crate::model::{Assessment, OutcomeRecord};
use crate::planner::{EnqueueOutcome, EnqueueRequest};

/// `POST /v1/investigations`: a bounded investigation of a finding or of an entity scope.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StartRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finding_id: Option<FindingId>,
    #[serde(default)]
    pub entities: Vec<EntityRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time_range: Option<TimeRange>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pack_id: Option<PackId>,
    #[serde(default)]
    pub deeper: bool,
    pub idempotency_key: String,
}

/// Bounds on an operator-requested scope.
pub const MAX_START_ENTITIES: usize = 16;
pub const MAX_START_RANGE_DAYS: i64 = 30;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum StartOutcome {
    Started { investigation_id: InvestigationId },
    Existing { investigation_id: InvestigationId },
    Refused { reason: String },
}

/// One stage of an investigation's history (an escalation and what came of it).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StageView {
    pub escalation_id: EscalationId,
    pub requested_at: DateTime<Utc>,
    pub origin: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin_id: Option<String>,
    pub from_stage: String,
    pub requested_capability: String,
    pub request_reason_codes: Vec<ReasonCode>,
    /// The requester's short rationale (model text when a model asked: untrusted).
    pub request_summary: String,
    #[serde(default)]
    pub request_classification: sfd_contracts::Classification,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision: Option<EscalationDecisionKind>,
    pub decision_reason_codes: Vec<ReasonCode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected_stage: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected_route: Option<SelectedRoute>,
    pub hosted_allowed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<EscalationStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decided_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_policy: Option<DataPolicyResult>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reserved_budget: Option<BudgetReservation>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recheck_denied: Vec<String>,
    pub attempts: Vec<EscalationAttempt>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    pub latency_ms: u64,
    pub input_tokens: u64,
    pub output_tokens: u64,
    #[serde(default)]
    pub estimated_cost_usd_micros: Option<u64>,
    #[serde(default)]
    pub unpriced_calls: u32,
}

/// `GET /v1/investigations/{id}`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InvestigationView {
    pub investigation: Investigation,
    pub queue: QueueState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finding_id: Option<FindingId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub investigator: Option<String>,
    pub phase: String,
    pub stage: String,
    pub priority: String,
    pub group: String,
    pub mandatory: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome: Option<OutcomeRecord>,
    pub assessments: Vec<Assessment>,
    pub sampled_for_review: bool,
    pub model_calls: u32,
    pub notes: Vec<String>,
    pub stages: Vec<StageView>,
    #[serde(default)]
    pub contributions: Vec<crate::model::Contribution>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dispositions: Vec<crate::model::DispositionOutcome>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub swarm: Option<crate::swarm::SwarmState>,
}

/// One row of `GET /v1/investigations`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InvestigationSummary {
    pub investigation_id: InvestigationId,
    pub status: InvestigationStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub waiting_reason: Option<sfd_contracts::WaitingReason>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finding_id: Option<FindingId>,
    pub phase: String,
    pub stage: String,
    pub priority: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub analysis_state: Option<AnalysisState>,
    pub sampled_for_review: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InvestigationList {
    pub items: Vec<InvestigationSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next: Option<InvestigationCursor>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum EscalationRequestOutcome {
    Recorded { investigation_id: InvestigationId },
    Started { investigation_id: InvestigationId },
    Refused { reason: String },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum DecisionOutcome {
    Decided {
        decision: EscalationDecisionKind,
    },
    /// Not awaiting approval (already decided, expired or never needed approval).
    NotPending {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        current: Option<EscalationDecisionKind>,
    },
}

/// Queue depth and age of one class.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct QueueStat {
    pub depth: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oldest_age_seconds: Option<i64>,
}

/// Investigation counts visible at one clearance ([`Orchestrator::investigation_metrics_cleared`]).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ClearedInvestigationMetrics {
    pub at: DateTime<Utc>,
    pub max_classification: String,
    pub by_status: BTreeMap<String, u64>,
    pub running: u64,
    pub waiting_by_reason: BTreeMap<String, u64>,
    pub queue: BTreeMap<String, QueueStat>,
    pub truncated: bool,
}

impl ClearedInvestigationMetrics {
    pub const SCAN_LIMIT: usize = 20_000;
}

/// Per-stage model usage.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct StageUsage {
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub estimated_cost_usd_micros: u64,
    pub decisions: BTreeMap<String, u64>,
}

/// Health and metrics snapshot (spec 17.3 "Model escalation"; 9.5 control plane).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct MetricsSnapshot {
    pub at: DateTime<Utc>,
    pub queue: BTreeMap<String, QueueStat>,
    pub by_status: BTreeMap<String, u64>,
    pub running: u64,
    pub waiting_by_reason: BTreeMap<String, u64>,
    pub completions_by_terminal_state: BTreeMap<String, u64>,
    pub analysis_outcomes: BTreeMap<String, u64>,
    pub outcome_reasons: BTreeMap<String, u64>,
    pub triage_decisions: BTreeMap<String, u64>,
    pub escalation_requests_by_origin: BTreeMap<String, u64>,
    pub escalation_decisions: BTreeMap<String, u64>,
    pub escalation_reasons: BTreeMap<String, u64>,
    pub escalation_store: EscalationStats,
    pub per_stage: BTreeMap<String, StageUsage>,
    pub model_calls: u64,
    pub invalid_outputs: u64,
    pub abstentions: u64,
    pub ambiguous_dispatches: u64,
    pub invalid_output_rate: f64,
    pub abstention_rate: f64,
    pub budget_exhausted: u64,
    pub hosted_spend_today_usd_micros: u64,
    pub hosted_limit_today_usd_micros: u64,
    pub hosted_budget_utilisation: f64,
    pub unauthorised_tool_requests: u64,
    pub queries_by_availability: BTreeMap<String, u64>,
    pub dismissals: BTreeMap<String, u64>,
    #[serde(default)]
    pub dispositions: BTreeMap<String, u64>,
    #[serde(default)]
    pub swarm: BTreeMap<String, u64>,
    pub admission: BTreeMap<String, u64>,
    pub escalation_mode: String,
    pub evaluation_mode: bool,
    pub counters: BTreeMap<String, u64>,
}

fn label<T: Serialize>(v: &T) -> String {
    serde_json::to_value(v)
        .ok()
        .and_then(|x| x.as_str().map(str::to_owned))
        .unwrap_or_default()
}

impl Orchestrator {
    /// `POST /v1/investigations`.
    pub async fn start(&self, req: StartRequest, requested_by: &str) -> Result<StartOutcome> {
        let t = self.tenant().clone();
        if req.idempotency_key.trim().is_empty() || req.idempotency_key.len() > 128 {
            return Err(InvestigationError::Invalid(
                "idempotency_key: 1-128 characters".into(),
            ));
        }
        if req.entities.len() > MAX_START_ENTITIES {
            return Err(InvestigationError::Invalid(format!(
                "at most {MAX_START_ENTITIES} entities"
            )));
        }
        if let Some(r) = &req.time_range
            && (r.validate().is_err()
                || r.end - r.start > chrono::Duration::days(MAX_START_RANGE_DAYS))
        {
            return Err(InvestigationError::Invalid(format!(
                "time_range must be valid and at most {MAX_START_RANGE_DAYS} days"
            )));
        }
        let mut tx = self.store().begin_write().await?;
        let finding = match &req.finding_id {
            Some(id) => Some(
                Findings::get(&mut tx, &t, id)
                    .await?
                    .ok_or_else(|| InvestigationError::NotFound(id.to_string()))?,
            ),
            None => None,
        };
        if finding.is_none() && req.entities.is_empty() {
            return Err(InvestigationError::Invalid(
                "give a finding or at least one entity".into(),
            ));
        }
        if let Some(f) = &finding {
            let active = Investigations::list(
                &mut tx,
                &t,
                &InvestigationFilter {
                    finding_id: Some(f.finding_id.clone()),
                    statuses: vec![
                        InvestigationStatus::Queued,
                        InvestigationStatus::Running,
                        InvestigationStatus::Waiting,
                    ],
                    ..InvestigationFilter::default()
                },
                None,
                1,
            )
            .await?;
            if let Some(a) = active.items.first() {
                return Ok(StartOutcome::Existing {
                    investigation_id: a.investigation.investigation_id.clone(),
                });
            }
        }
        let out = self
            .enqueue_in(
                &mut tx,
                EnqueueRequest {
                    finding: finding.clone(),
                    observation: None,
                    trigger: Trigger::Manual {
                        requested_by: requested_by.to_owned(),
                    },
                    incarnation: req.idempotency_key.clone(),
                    mandatory: false,
                    operator: req.deeper.then(|| requested_by.to_owned()),
                    entities: req.entities.clone(),
                    time_range: req.time_range,
                    pack: req.pack_id.clone(),
                    actor: requested_by.to_owned(),
                },
            )
            .await?;
        let res = match out {
            EnqueueOutcome::Created(id) => {
                if let Some(f) = &finding {
                    set_analysis_state_in(
                        &mut tx,
                        &t,
                        &self.inner.routing,
                        &f.finding_id,
                        None,
                        AnalysisState::Pending,
                        RevisionActor::Operator {
                            id: requested_by.to_owned(),
                        },
                    )
                    .await?;
                }
                StartOutcome::Started {
                    investigation_id: id,
                }
            }
            EnqueueOutcome::Existing(id) => StartOutcome::Existing {
                investigation_id: id,
            },
            EnqueueOutcome::Grouped => StartOutcome::Refused {
                reason: "grouped".into(),
            },
            EnqueueOutcome::QueueFull => StartOutcome::Refused {
                reason: "queue_full".into(),
            },
            EnqueueOutcome::NotEligible(r) => StartOutcome::Refused { reason: r },
        };
        tx.commit().await?;
        Ok(res)
    }

    /// `POST /v1/investigations/{id}/escalations`: deeper analysis under the same gate.
    pub async fn request_escalation(
        &self,
        id: &InvestigationId,
        requested_by: &str,
    ) -> Result<EscalationRequestOutcome> {
        let t = self.tenant().clone();
        let mut tx = self.store().begin_write().await?;
        let s = Investigations::get(&mut tx, &t, id)
            .await?
            .ok_or_else(|| InvestigationError::NotFound(id.to_string()))?;
        let run = crate::store::run_of(&s)?;
        if !s.investigation.status.is_terminal() {
            if run
                .as_ref()
                .is_some_and(|r| matches!(r.phase, crate::model::Phase::AwaitApproval { .. }))
            {
                return Ok(EscalationRequestOutcome::Refused {
                    reason: "an escalation of this investigation is awaiting approval".into(),
                });
            }
            Investigations::add_operator_request(
                &mut tx,
                &t,
                id,
                crate::engine::OPERATOR_DEEPER,
                requested_by,
                &serde_json::json!({}),
            )
            .await?;
            tx.commit().await?;
            return Ok(EscalationRequestOutcome::Recorded {
                investigation_id: id.clone(),
            });
        }
        let mandatory = run.as_ref().is_some_and(|r| r.mandatory);
        let Some(fid) = run
            .as_ref()
            .and_then(|r| r.finding_id.clone())
            .or_else(|| s.investigation.result_refs.first().cloned())
        else {
            return Ok(EscalationRequestOutcome::Refused {
                reason: "the investigation has no finding; start a new one".into(),
            });
        };
        let Some(f) = Findings::get(&mut tx, &t, &fid).await? else {
            return Err(InvestigationError::NotFound(fid.to_string()));
        };
        let n = Escalations::list_for_investigation(&mut tx, &t, id)
            .await?
            .len();
        let out = self
            .enqueue_in(
                &mut tx,
                EnqueueRequest {
                    finding: Some(f),
                    observation: None,
                    trigger: Trigger::Manual {
                        requested_by: requested_by.to_owned(),
                    },
                    incarnation: format!("deeper:{id}:{n}:{requested_by}"),
                    mandatory,
                    operator: Some(requested_by.to_owned()),
                    entities: Vec::new(),
                    time_range: None,
                    pack: None,
                    actor: requested_by.to_owned(),
                },
            )
            .await?;
        let res = match out {
            EnqueueOutcome::Created(nid) => {
                set_analysis_state_in(
                    &mut tx,
                    &t,
                    &self.inner.routing,
                    &fid,
                    None,
                    AnalysisState::Pending,
                    RevisionActor::Operator {
                        id: requested_by.to_owned(),
                    },
                )
                .await?;
                EscalationRequestOutcome::Started {
                    investigation_id: nid,
                }
            }
            EnqueueOutcome::Existing(nid) => EscalationRequestOutcome::Started {
                investigation_id: nid,
            },
            other => EscalationRequestOutcome::Refused {
                reason: format!("{other:?}"),
            },
        };
        tx.commit().await?;
        Ok(res)
    }

    /// `POST /v1/escalations/{id}/decision`: approve or reject a pending escalation, exactly once.
    pub async fn decide(
        &self,
        escalation_id: &EscalationId,
        approve: bool,
        actor: &str,
        reason_codes: Vec<ReasonCode>,
        comment: Option<String>,
    ) -> Result<DecisionOutcome> {
        let t = self.tenant().clone();
        let mut codes = reason_codes;
        if !approve && codes.is_empty() {
            codes.push(crate::gate::code("operator_rejected"));
        }
        let mut tx = self.store().begin_write().await?;
        let out = Escalations::decide(
            &mut tx,
            &t,
            escalation_id,
            &Approval {
                verdict: if approve {
                    ApprovalVerdict::Approve
                } else {
                    ApprovalVerdict::Reject
                },
                actor: actor.to_owned(),
                reason_codes: codes,
                comment,
            },
        )
        .await?;
        let r = match out {
            DecideOutcome::Decided(s) => DecisionOutcome::Decided {
                decision: s
                    .decision
                    .as_ref()
                    .map_or(EscalationDecisionKind::Denied, |d| d.decision),
            },
            DecideOutcome::NotPending { current } => DecisionOutcome::NotPending { current },
        };
        tx.commit().await?;
        Ok(r)
    }

    /// `POST /v1/investigations/{id}/cancel`.
    pub async fn cancel(&self, id: &InvestigationId, actor: &str) -> Result<CancelOutcome> {
        let t = self.tenant().clone();
        let mut tx = self.store().begin_write().await?;
        let r = Investigations::request_cancel(&mut tx, &t, id, actor).await?;
        tx.commit().await?;
        Ok(r)
    }

    /// `GET /v1/investigations/{id}`.
    pub async fn get(&self, id: &InvestigationId) -> Result<Option<InvestigationView>> {
        let t = self.tenant().clone();
        let mut conn = self.store().read().await?;
        let Some(s) = Investigations::get(&mut conn, &t, id).await? else {
            return Ok(None);
        };
        let run = crate::store::run_of(&s)?;
        let mut stages = Vec::new();
        for e in Escalations::list_for_investigation(&mut conn, &t, id).await? {
            let eid = e.request.escalation_id.clone();
            let ext = self.repo().ext(&mut conn, &eid).await?.unwrap_or_default();
            let attempts = Escalations::attempts(&mut conn, &t, &eid).await?;
            let d = e.decision.as_ref();
            stages.push(StageView {
                escalation_id: eid,
                requested_at: e.request.created_at,
                origin: label(&e.request.origin.kind),
                origin_id: e.request.origin.id.clone(),
                from_stage: e.request.from_stage.to_string(),
                requested_capability: e.request.requested_capability.to_string(),
                request_reason_codes: e.request.reason_codes.clone(),
                request_summary: e.request.reason_summary.clone(),
                request_classification: e.request.classification,
                decision: d.map(|d| d.decision),
                decision_reason_codes: d.map(|d| d.reason_codes.clone()).unwrap_or_default(),
                selected_stage: ext.stage.as_ref().map(|s| s.to_string()),
                selected_route: d.and_then(|d| d.selected_route.clone()),
                hosted_allowed: ext.hosted_allowed,
                status: d.map(|d| d.status),
                decided_by: e.decided_by.clone(),
                data_policy: d.map(|d| d.data_policy_result.clone()),
                reserved_budget: d.and_then(|d| d.reserved_budget),
                recheck_denied: ext.recheck_denied.clone(),
                attempts,
                provider: ext.provider.clone(),
                model: ext.model.clone(),
                latency_ms: ext.latency_ms,
                input_tokens: ext.input_tokens,
                output_tokens: ext.output_tokens,
                estimated_cost_usd_micros: (ext.priced_calls > 0
                    || (ext.unpriced_calls == 0 && ext.estimated_cost_micros > 0))
                    .then_some(ext.estimated_cost_micros),
                unpriced_calls: ext.unpriced_calls,
            });
        }
        if let Some(r) = &run {
            stages.sort_by_key(|st| {
                r.escalations
                    .iter()
                    .position(|e| e == &st.escalation_id)
                    .unwrap_or(usize::MAX)
            });
        }
        let cfg = self.config();
        Ok(Some(InvestigationView {
            finding_id: run.as_ref().and_then(|r| r.finding_id.clone()),
            investigator: run
                .as_ref()
                .and_then(|r| r.investigator.as_ref())
                .map(|k| format!("{}@{}", k.id, k.version)),
            phase: run
                .as_ref()
                .map_or_else(|| "unknown".into(), |r| r.phase.name().to_owned()),
            stage: run.as_ref().map_or_else(String::new, |r| {
                r.stage
                    .as_ref()
                    .map_or_else(|| cfg.escalation.initial_role.clone(), |s| s.to_string())
            }),
            priority: run
                .as_ref()
                .map_or_else(String::new, |r| r.priority.as_str().to_owned()),
            group: run.as_ref().map_or_else(String::new, |r| r.group.clone()),
            mandatory: run.as_ref().is_some_and(|r| r.mandatory),
            outcome: run.as_ref().and_then(|r| r.outcome.clone()),
            assessments: run
                .as_ref()
                .map(|r| r.assessments.clone())
                .unwrap_or_default(),
            sampled_for_review: run.as_ref().is_some_and(|r| r.sampled_for_review),
            model_calls: run.as_ref().map_or(0, |r| r.model_calls),
            notes: run.as_ref().map(|r| r.notes.clone()).unwrap_or_default(),
            contributions: run
                .as_ref()
                .map(|r| r.contributions.clone())
                .unwrap_or_default(),
            dispositions: run
                .as_ref()
                .map(|r| r.dispositions.clone())
                .unwrap_or_default(),
            swarm: run.as_ref().and_then(|r| r.swarm.clone()),
            investigation: s.investigation,
            queue: s.queue,
            stages,
        }))
    }

    pub async fn list(
        &self,
        filter: &InvestigationFilter,
        after: Option<&InvestigationCursor>,
        limit: u32,
        sampled_only: bool,
    ) -> Result<InvestigationList> {
        let t = self.tenant().clone();
        let mut conn = self.store().read().await?;
        let page = Investigations::list(&mut conn, &t, filter, after, limit).await?;
        Self::summaries(page, sampled_only)
    }

    pub async fn list_cleared(
        &self,
        filter: &InvestigationFilter,
        after: Option<&InvestigationCursor>,
        limit: u32,
        sampled_only: bool,
        max: sfd_contracts::EffectiveClassification,
    ) -> Result<InvestigationList> {
        let t = self.tenant().clone();
        let mut conn = self.store().read().await?;
        let page = Investigations::list_cleared(&mut conn, &t, filter, after, limit, max).await?;
        Self::summaries(page, sampled_only)
    }

    fn summaries(
        page: sfd_state::InvestigationPage,
        sampled_only: bool,
    ) -> Result<InvestigationList> {
        let mut items = Vec::new();
        for s in page.items {
            let id = s.investigation.investigation_id.clone();
            let run = crate::store::run_of(&s)?;
            if sampled_only && !run.as_ref().is_some_and(|r| r.sampled_for_review) {
                continue;
            }
            items.push(InvestigationSummary {
                investigation_id: id,
                status: s.investigation.status,
                waiting_reason: s.investigation.waiting_reason,
                finding_id: run.as_ref().and_then(|r| r.finding_id.clone()),
                phase: run
                    .as_ref()
                    .map_or_else(|| "unknown".into(), |r| r.phase.name().to_owned()),
                stage: run
                    .as_ref()
                    .and_then(|r| r.stage.as_ref().map(|s| s.to_string()))
                    .unwrap_or_else(|| "triage".into()),
                priority: run
                    .as_ref()
                    .map_or_else(String::new, |r| r.priority.as_str().to_owned()),
                analysis_state: run
                    .as_ref()
                    .and_then(|r| r.outcome.as_ref())
                    .map(|o| o.analysis_state),
                sampled_for_review: run.as_ref().is_some_and(|r| r.sampled_for_review),
                created_at: s.investigation.created_at,
                updated_at: s.investigation.updated_at,
            });
        }
        Ok(InvestigationList {
            items,
            next: page.next,
        })
    }

    /// The approvals queue, oldest first.
    pub async fn pending_approvals(&self, limit: u32) -> Result<Vec<sfd_state::StoredEscalation>> {
        let t = self.tenant().clone();
        let mut conn = self.store().read().await?;
        Ok(
            Escalations::pending_approvals(&mut conn, &t, &ApprovalFilter::default(), None, limit)
                .await?
                .items,
        )
    }

    /// Health and metrics snapshot.
    pub async fn investigation_metrics_cleared(
        &self,
        range: TimeRange,
        max: sfd_contracts::EffectiveClassification,
    ) -> Result<ClearedInvestigationMetrics> {
        let t = self.tenant().clone();
        let now = self.inner.clock.now();
        let mut m = ClearedInvestigationMetrics {
            at: now,
            max_classification: format!("{max:?}").to_lowercase(),
            ..ClearedInvestigationMetrics::default()
        };
        let mut conn = self.store().read().await?;
        let mut scanned = 0usize;
        let filters = [
            InvestigationFilter {
                statuses: vec![
                    InvestigationStatus::Queued,
                    InvestigationStatus::Running,
                    InvestigationStatus::Waiting,
                ],
                ..InvestigationFilter::default()
            },
            InvestigationFilter {
                statuses: vec![
                    InvestigationStatus::Completed,
                    InvestigationStatus::Failed,
                    InvestigationStatus::Cancelled,
                    InvestigationStatus::BudgetExhausted,
                ],
                from: Some(range.start),
                to: Some(range.end),
                ..InvestigationFilter::default()
            },
        ];
        'outer: for filter in &filters {
            let mut after: Option<InvestigationCursor> = None;
            loop {
                let page =
                    Investigations::list_cleared(&mut conn, &t, filter, after.as_ref(), 200, max)
                        .await?;
                for s in &page.items {
                    scanned += 1;
                    if scanned > ClearedInvestigationMetrics::SCAN_LIMIT {
                        m.truncated = true;
                        break 'outer;
                    }
                    let inv = &s.investigation;
                    *m.by_status
                        .entry(inv.status.as_str().to_owned())
                        .or_default() += 1;
                    match inv.status {
                        InvestigationStatus::Queued => {
                            let q = m
                                .queue
                                .entry(s.queue.priority.as_str().to_owned())
                                .or_default();
                            q.depth += 1;
                            let age = (now - s.queue.enqueued_at).num_seconds();
                            q.oldest_age_seconds =
                                Some(q.oldest_age_seconds.map_or(age, |a| a.max(age)));
                        }
                        InvestigationStatus::Running => m.running += 1,
                        InvestigationStatus::Waiting => {
                            let r = inv
                                .waiting_reason
                                .map_or_else(|| "unknown".into(), |w| label(&w));
                            *m.waiting_by_reason.entry(r).or_default() += 1;
                        }
                        _ => {}
                    }
                }
                match page.next {
                    Some(c) => after = Some(c),
                    None => break,
                }
            }
        }
        Ok(m)
    }

    pub async fn metrics(&self, range: TimeRange) -> Result<MetricsSnapshot> {
        let t = self.tenant().clone();
        let now = self.inner.clock.now();
        let mut conn = self.store().read().await?;
        let counters = self.repo().metrics(&mut conn, range).await?;
        let mut m = MetricsSnapshot {
            at: now,
            ..MetricsSnapshot::default()
        };
        for (s, n) in Investigations::counts_by_status(&mut conn, &t).await? {
            m.by_status.insert(s.as_str().to_owned(), n);
            if s == InvestigationStatus::Running {
                m.running = n;
            }
        }
        let backlog = Investigations::backlog(&mut conn, &t).await?;
        for g in &backlog.groups {
            match g.status {
                InvestigationStatus::Queued => {
                    let q = m.queue.entry(g.priority.as_str().to_owned()).or_default();
                    q.depth += g.count;
                    let age = g.oldest_age.num_seconds();
                    q.oldest_age_seconds = Some(q.oldest_age_seconds.map_or(age, |a| a.max(age)));
                }
                InvestigationStatus::Waiting => {
                    let r = g
                        .waiting_reason
                        .map_or_else(|| "unknown".into(), |w| label(&w));
                    *m.waiting_by_reason.entry(r).or_default() += g.count;
                }
                _ => {}
            }
        }
        m.escalation_store = Escalations::stats(&mut conn, &t, range).await?;
        drop(conn);
        for (k, v) in &counters {
            let mut it = k.splitn(2, '/');
            let (head, rest) = (it.next().unwrap_or(""), it.next().unwrap_or(""));
            match head {
                "completed" => {
                    m.completions_by_terminal_state.insert(rest.to_owned(), *v);
                }
                "analysis" => {
                    m.analysis_outcomes.insert(rest.to_owned(), *v);
                }
                "outcome" => {
                    m.outcome_reasons.insert(rest.to_owned(), *v);
                }
                "triage" => {
                    m.triage_decisions.insert(rest.to_owned(), *v);
                }
                "escalation" => {
                    if let Some(o) = rest.strip_prefix("requested/") {
                        m.escalation_requests_by_origin.insert(o.to_owned(), *v);
                    } else {
                        m.escalation_decisions.insert(rest.to_owned(), *v);
                    }
                }
                "escalation_reason" => {
                    m.escalation_reasons.insert(rest.to_owned(), *v);
                }
                "tokens" => {
                    if let Some((stage, kind)) = rest.rsplit_once('/') {
                        let s = m.per_stage.entry(stage.to_owned()).or_default();
                        if kind == "input" {
                            s.input_tokens += v;
                        } else {
                            s.output_tokens += v;
                        }
                    }
                }
                "cost_micros" => {
                    m.per_stage
                        .entry(rest.to_owned())
                        .or_default()
                        .estimated_cost_usd_micros += v;
                }
                "triage_by_stage" => {
                    if let Some((stage, kind)) = rest.rsplit_once('/') {
                        m.per_stage
                            .entry(stage.to_owned())
                            .or_default()
                            .decisions
                            .insert(kind.to_owned(), *v);
                    }
                }
                "queries" => {
                    if rest == "unauthorised" {
                        m.unauthorised_tool_requests = *v;
                    } else {
                        m.queries_by_availability.insert(rest.to_owned(), *v);
                    }
                }
                "dismissals" => {
                    m.dismissals.insert(rest.to_owned(), *v);
                }
                "disposition" => {
                    m.dispositions.insert(rest.to_owned(), *v);
                }
                "swarm" => {
                    m.swarm.insert(rest.to_owned(), *v);
                }
                "admission" => {
                    m.admission.insert(rest.to_owned(), *v);
                }
                "budget_exhausted" => m.budget_exhausted = *v,
                "model" => match rest {
                    "calls" => m.model_calls = *v,
                    "invalid_output" => m.invalid_outputs = *v,
                    "abstain" => m.abstentions = *v,
                    "ambiguous" => m.ambiguous_dispatches = *v,
                    _ => {}
                },
                _ => {}
            }
        }
        if m.model_calls > 0 {
            m.invalid_output_rate = m.invalid_outputs as f64 / m.model_calls as f64;
            m.abstention_rate = m.abstentions as f64 / m.model_calls as f64;
        }
        let cfg = self.config();
        if let Ok(d) = self
            .gateway()
            .ledger()
            .day_totals(&t, &sfd_inference::budget::utc_day(now))
            .await
        {
            m.hosted_spend_today_usd_micros = d.hosted.committed.saturating_add(d.hosted.held);
        }
        m.hosted_limit_today_usd_micros = cfg.escalation.tenant_day_hosted_limit().0;
        m.escalation_mode = cfg.escalation.mode.as_str().to_owned();
        m.evaluation_mode = cfg.escalation.is_evaluation_mode();
        if m.hosted_limit_today_usd_micros > 0 {
            m.hosted_budget_utilisation =
                m.hosted_spend_today_usd_micros as f64 / m.hosted_limit_today_usd_micros as f64;
        }
        m.counters = counters;
        Ok(m)
    }

    pub async fn validate_investigators(&self) -> Vec<String> {
        let cfg = self.config();
        let invs = self.investigators();
        let catalogue: Vec<sfd_plugins::query::QueryCapability> = self
            .inner
            .queries
            .catalogue()
            .await
            .into_iter()
            .map(|o| o.capability)
            .collect();
        let mut out = Vec::new();
        let mut missing = Vec::new();
        let mut check = |def: &crate::investigator::InvestigatorDefinition,
                         grant: Option<&crate::investigator::PackGrant>,
                         role: Option<&str>| {
            match crate::investigator::ResolvedInvestigator::resolve(
                def,
                grant,
                &cfg.investigations,
                &cfg.escalation.initial_role,
                role,
            ) {
                Err(e) => out.push(format!("{}: {}", e.path(), e.message)),
                Ok(r) => {
                    if let Err(e) = r.check_capabilities(&catalogue) {
                        out.push(format!("{}: {}", e.path(), e.message));
                    }
                }
            }
        };
        for g in invs.grants() {
            for def in g.investigators.values() {
                check(def, Some(g), None);
                for r in g.by_finding_type.values().filter(|r| r.workflow == def.id) {
                    if r.model_role.is_some() {
                        check(def, Some(g), r.model_role.as_deref());
                    }
                }
            }
            for (t, r) in &g.by_finding_type {
                if !g.investigators.contains_key(&r.workflow) {
                    missing.push(format!(
                        "finding type {t}: workflow {:?} is not an investigator of the pack",
                        r.workflow
                    ));
                }
            }
        }
        if cfg.investigations.default_investigator.enabled {
            match crate::investigator::ResolvedInvestigator::resolve_builtin(
                &cfg.investigations,
                &cfg.escalation.initial_role,
                None,
            ) {
                Err(e) => out.push(format!("{}: {}", e.path(), e.message)),
                Ok(r) => {
                    if let Err(e) = r.check_capabilities(&catalogue) {
                        out.push(format!("{}: {}", e.path(), e.message));
                    }
                }
            }
        }
        out.extend(missing);
        out
    }

    /// The findings this investigation updated (for convenience in tests and views).
    pub async fn finding_of(&self, id: &InvestigationId) -> Result<Option<FindingId>> {
        let mut conn = self.store().read().await?;
        let Some(s) = Investigations::get(&mut conn, self.tenant(), id).await? else {
            return Ok(None);
        };
        Ok(crate::store::run_of(&s)?
            .and_then(|r| r.finding_id)
            .or_else(|| s.investigation.result_refs.first().cloned()))
    }
}

pub use sfd_state::CancelOutcome as CancelResult;
