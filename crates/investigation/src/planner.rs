//! Enqueueing (spec 9.3 steps 1-2).

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde_json::json;
use sfd_contracts::common::TimeRange;
use sfd_contracts::finding::RevisionActor;
use sfd_contracts::investigation::{
    BudgetLimits, IncompleteReason, InvestigationScope, NewInvestigation, Trigger,
};
use sfd_contracts::{
    AnalysisState, Finding, Investigation, InvestigationId, InvestigationStatus, Observation,
    PolicyId, Severity,
};
use sfd_findings::{
    AnalysisPlanner, FindingEngine, FindingEvent, FindingEventKind, FindingHook, Outcome,
    set_analysis_state_in,
};
use sfd_inference::Priority;
use sfd_plugins::{ObservationConsumer, ObservationContext, PluginError, is_mandatory};
use sfd_state::{
    CreateOutcome, FindingFilter, FindingSort, Findings, InvestigationFilter,
    InvestigationPriority, Investigations, RateCounters, RateOutcome, WriteTx,
};
use std::sync::Arc;

use crate::config::{MandatoryTrigger, chrono_of};
use crate::engine::{MANDATORY_OBSERVATION, OPERATOR_DEEPER, Orchestrator, RuntimeConfig};
use crate::error::Result;
use crate::investigator::{InvestigatorDefinition, ResolvedInvestigator};
use crate::model::ForcedReason;

/// What enqueueing did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnqueueOutcome {
    Created(InvestigationId),
    Existing(InvestigationId),
    Grouped,
    QueueFull,
    NotEligible(String),
}

/// What to enqueue.
#[derive(Debug, Clone)]
pub struct EnqueueRequest {
    pub finding: Option<Finding>,
    pub observation: Option<Observation>,
    pub trigger: Trigger,
    pub incarnation: String,
    pub mandatory: bool,
    pub operator: Option<String>,
    pub entities: Vec<sfd_contracts::EntityRef>,
    pub time_range: Option<TimeRange>,
    pub pack: Option<sfd_contracts::PackId>,
    pub actor: String,
}

pub(crate) fn group_of(f: Option<&Finding>, pack: Option<&sfd_contracts::PackId>) -> String {
    match f {
        Some(f) => format!("{}/{}", f.pack_id, f.finding_type),
        None => format!(
            "{}/manual",
            pack.map_or_else(|| "none".to_owned(), |p| p.to_string())
        ),
    }
}

/// The deterministic triggers that force deeper analysis for a finding.
pub fn forced_reasons(
    cfg: &RuntimeConfig,
    r: &ResolvedInvestigator,
    mandatory: bool,
    severity: Severity,
    finding_type: Option<&str>,
) -> Vec<ForcedReason> {
    let mut forced = Vec::new();
    let Some(finding_type) = finding_type else {
        return forced;
    };
    let sw = &cfg.investigations.swarm;
    if sw.enabled && sw.eligible.matches(finding_type, severity) {
        forced.push(ForcedReason::Trigger {
            trigger: "swarm_eligible".to_owned(),
        });
    }
    for trig in &cfg.escalation.mandatory_triggers {
        if trig.applies(mandatory, severity) {
            forced.push(ForcedReason::Trigger {
                trigger: trig.as_str().to_owned(),
            });
        }
    }
    if let Some(at) = r.escalate_at_severity
        && severity >= at
        && !forced.iter().any(|x| {
            matches!(x, ForcedReason::Trigger { trigger }
                if trigger == MandatoryTrigger::HighSeverityRule.as_str())
        })
    {
        forced.push(ForcedReason::Recommended { at });
    }
    forced
}

/// Whether the enqueue policy selects this finding (no counters).
pub fn policy_selects(cfg: &RuntimeConfig, f: &Finding, mandatory: bool) -> bool {
    let ic = &cfg.investigations;
    if !ic.enabled {
        return false;
    }
    let e = &ic.enqueue;
    if mandatory && e.mandatory {
        return true;
    }
    (e.packs.is_empty() || e.packs.contains(&f.pack_id))
        && (e.finding_types.is_empty()
            || e.finding_types.iter().any(|t| t == f.finding_type.as_str()))
        && f.severity >= e.min_severity
}

fn analysis_for(out: &EnqueueOutcome) -> AnalysisState {
    match out {
        EnqueueOutcome::Created(_) | EnqueueOutcome::Existing(_) => AnalysisState::Pending,
        _ => AnalysisState::Incomplete,
    }
}

impl Orchestrator {
    /// The synchronous planner (for engines that do not install [`Orchestrator::hook`]).
    pub fn planner(&self) -> InvestigationPlanner {
        InvestigationPlanner { orch: self.clone() }
    }

    /// The transactional finding hook to install with `FindingEngine::with_hook`.
    pub fn hook(&self) -> Arc<InvestigationHook> {
        Arc::new(InvestigationHook { orch: self.clone() })
    }

    pub(crate) fn select(
        &self,
        cfg: &RuntimeConfig,
        f: Option<&Finding>,
        pack: Option<&sfd_contracts::PackId>,
    ) -> Option<(InvestigatorDefinition, ResolvedInvestigator)> {
        let invs = self.investigators();
        let builtin = cfg.investigations.default_investigator.enabled;
        let sel = match f {
            Some(f) => invs.select(&f.pack_id, &f.finding_type, builtin)?,
            None => match pack {
                Some(p) => {
                    let g = invs.grant(p)?;
                    let id = g
                        .default_investigator
                        .clone()
                        .or_else(|| g.investigators.keys().next().cloned());
                    match id {
                        Some(id) => invs.by_id(Some(p), &id)?,
                        None => invs.builtin(Some(p), builtin)?,
                    }
                }
                None => invs.builtin(None, builtin)?,
            },
        };
        let def = sel.definition.clone().into_owned();
        let r = sel
            .resolve(&cfg.investigations, &cfg.escalation.initial_role)
            .ok()?;
        Some((def, r))
    }

    pub(crate) fn resolve_error(
        &self,
        cfg: &RuntimeConfig,
        f: Option<&Finding>,
        pack: Option<&sfd_contracts::PackId>,
    ) -> Option<String> {
        let invs = self.investigators();
        let builtin = cfg.investigations.default_investigator.enabled;
        let sel = match (f, pack) {
            (Some(f), _) => invs.select(&f.pack_id, &f.finding_type, builtin)?,
            (None, Some(p)) => {
                let g = invs.grant(p)?;
                let id = g
                    .default_investigator
                    .clone()
                    .or_else(|| g.investigators.keys().next().cloned())?;
                invs.by_id(Some(p), &id)?
            }
            (None, None) => return None,
        };
        let def = sel.definition.clone().into_owned();
        sel.resolve(&cfg.investigations, &cfg.escalation.initial_role)
            .err()
            .map(|e| format!("investigator {} does not resolve: {e}", def.id))
    }

    #[allow(clippy::too_many_arguments)]
    async fn record_refusal(
        &self,
        tx: &mut WriteTx,
        cfg: &RuntimeConfig,
        id: &InvestigationId,
        req: &EnqueueRequest,
        group: &str,
        scope: InvestigationScope,
        reason: IncompleteReason,
        detail: Option<String>,
    ) -> Result<bool> {
        let t = self.tenant().clone();
        let now = tx.now();
        let g = &cfg.investigations.grouping;
        if !RateCounters::try_increment(
            tx,
            &t,
            &format!("admission-record:{group}"),
            chrono_of(g.window),
            u64::from(g.max_recorded_refusals_per_window),
        )
        .await?
        .is_counted()
        {
            return Ok(false);
        }
        let mut inv = Investigation::new(NewInvestigation {
            investigation_id: id.clone(),
            tenant_id: t.clone(),
            trigger: req.trigger.clone(),
            observation_refs: req
                .observation
                .iter()
                .map(|o| o.observation_id.clone())
                .collect(),
            scope,
            policy_id: PolicyId::new("default").expect("valid"),
            config_revision: cfg.revision.clone(),
            budget: BudgetLimits {
                max_wall_clock_seconds: 0,
                max_model_tokens: 0,
                max_tool_calls: 0,
                max_query_lookback_seconds: 0,
                max_result_bytes: 0,
                max_concurrency: 0,
                max_hosted_cost: sfd_contracts::UsdMicros::ZERO,
            },
            classification: req
                .finding
                .as_ref()
                .map_or(sfd_contracts::Classification::Unknown, |f| f.classification),
            created_at: now,
        });
        if let Some(f) = &req.finding {
            inv.result_refs = vec![f.finding_id.clone()];
        }
        let created =
            match Investigations::create(tx, &t, &inv, InvestigationPriority::Routine, &req.actor)
                .await?
            {
                CreateOutcome::Created(s) => s,
                CreateOutcome::Existing(_) => return Ok(true),
            };
        let mut done = created.investigation;
        if let Some(d) = detail {
            done.push_step(sfd_contracts::investigation::StepRecord {
                seq: 0,
                kind: sfd_contracts::investigation::StepKind::Validation,
                started_at: now,
                finished_at: Some(now),
                outcome: sfd_contracts::investigation::StepOutcome::Denied,
                model: None,
                tool: None,
                input_refs: Vec::new(),
                output_refs: Vec::new(),
                usage: None,
                escalation_id: None,
                attempt_id: None,
                detail: Some(sfd_contracts::text::neutralise_bounded(&d, 1000).into_owned()),
            });
        }
        done.finish(InvestigationStatus::Cancelled, Some(reason), now)?;
        Investigations::update(tx, &t, created.queue.version, &done).await?;
        Ok(true)
    }

    /// Creates an investigation inside `tx` (see the module docs for admission).
    pub async fn enqueue_in(
        &self,
        tx: &mut WriteTx,
        req: EnqueueRequest,
    ) -> Result<EnqueueOutcome> {
        let cfg = self.config();
        let t = self.tenant().clone();
        let now = tx.now();
        let f = req.finding.as_ref();
        let pack = f.map(|f| f.pack_id.clone()).or(req.pack.clone());
        let id = InvestigationId::derive(&t, &req.trigger, &req.incarnation)?;
        if let Some(s) = Investigations::get(tx, &t, &id).await? {
            return Ok(EnqueueOutcome::Existing(s.investigation.investigation_id));
        }
        let group = group_of(f, pack.as_ref());
        let scope = InvestigationScope {
            entities: match f {
                Some(f) => f.entities.clone(),
                None => req.entities.clone(),
            },
            time_range: match f {
                Some(f) => TimeRange::new(f.first_observed_at, f.last_observed_at).ok(),
                None => req.time_range,
            },
            pack_id: pack.clone(),
        };
        let Some((_def, r)) = self.select(&cfg, f, pack.as_ref()) else {
            self.repo().bump(tx, "admission/not_eligible", 1).await?;
            let detail = self.resolve_error(&cfg, f, pack.as_ref());
            if let Some(d) = &detail {
                tracing::error!(group = %group, "{d}");
                self.repo()
                    .bump(tx, "admission/investigator_unresolvable", 1)
                    .await?;
            }
            self.record_refusal(
                tx,
                &cfg,
                &id,
                &req,
                &group,
                scope,
                IncompleteReason::AdmissionNotEligible,
                detail,
            )
            .await?;
            return Ok(EnqueueOutcome::NotEligible("no investigator".into()));
        };
        let severity = f.map_or(Severity::Info, |f| f.severity);
        let operator = req.operator.is_some();
        let priority = if req.mandatory || severity == Severity::Critical {
            Priority::Urgent
        } else if operator {
            Priority::Interactive
        } else {
            Priority::Background
        };
        let store_priority = match priority {
            Priority::Background => InvestigationPriority::Routine,
            _ => InvestigationPriority::Urgent,
        };
        if !operator && !req.mandatory {
            let g = &cfg.investigations.grouping;
            let out = RateCounters::try_increment(
                tx,
                &t,
                &format!("admission:group:{group}"),
                chrono_of(g.window),
                u64::from(g.max_admitted_per_window),
            )
            .await?;
            if let RateOutcome::LimitReached { .. } = out {
                self.repo().bump(tx, "admission/grouped", 1).await?;
                self.record_refusal(
                    tx,
                    &cfg,
                    &id,
                    &req,
                    &group,
                    scope,
                    IncompleteReason::AdmissionGrouped,
                    None,
                )
                .await?;
                return Ok(EnqueueOutcome::Grouped);
            }
        }
        let q = &cfg.investigations.queue;
        let cap = match store_priority {
            InvestigationPriority::Urgent => u64::from(q.urgent) + u64::from(q.interactive),
            InvestigationPriority::Routine => u64::from(q.background),
        };
        let queued: u64 = Investigations::backlog(tx, &t)
            .await?
            .groups
            .iter()
            .filter(|g| g.priority == store_priority && g.status == InvestigationStatus::Queued)
            .map(|g| g.count)
            .sum();
        if queued >= cap {
            self.repo().bump(tx, "admission/queue_full", 1).await?;
            self.record_refusal(
                tx,
                &cfg,
                &id,
                &req,
                &group,
                scope,
                IncompleteReason::AdmissionQueueFull,
                None,
            )
            .await?;
            return Ok(EnqueueOutcome::QueueFull);
        }
        let l = r.limits;
        let mut inv = Investigation::new(NewInvestigation {
            investigation_id: id.clone(),
            tenant_id: t.clone(),
            trigger: req.trigger.clone(),
            observation_refs: req
                .observation
                .iter()
                .map(|o| o.observation_id.clone())
                .collect(),
            scope,
            policy_id: PolicyId::new("default").expect("valid"),
            config_revision: cfg.revision.clone(),
            budget: BudgetLimits {
                max_wall_clock_seconds: l.max_duration_seconds,
                max_model_tokens: l.max_model_tokens,
                max_tool_calls: l.max_tool_calls,
                max_query_lookback_seconds: l.max_query_lookback_seconds,
                max_result_bytes: l.max_result_bytes,
                max_concurrency: l.max_query_concurrency,
                max_hosted_cost: cfg.escalation.per_investigation_hosted_limit(),
            },
            classification: f.map_or(sfd_contracts::Classification::Unknown, |f| f.classification),
            created_at: now,
        });
        if let Some(f) = f {
            inv.evidence_refs = f.evidence_refs.clone();
            inv.result_refs = vec![f.finding_id.clone()];
        }
        match Investigations::create(tx, &t, &inv, store_priority, &req.actor).await? {
            CreateOutcome::Existing(s) => {
                return Ok(EnqueueOutcome::Existing(s.investigation.investigation_id));
            }
            CreateOutcome::Created(_) => {}
        }
        if let Some(by) = &req.operator {
            Investigations::add_operator_request(tx, &t, &id, OPERATOR_DEEPER, by, &json!({}))
                .await?;
        }
        self.repo()
            .bump(tx, &format!("enqueued/{}", priority.as_str()), 1)
            .await?;
        Ok(EnqueueOutcome::Created(id))
    }

    pub async fn enqueue_for_finding_in(
        &self,
        tx: &mut WriteTx,
        finding: &Finding,
        observation: &Observation,
    ) -> Result<EnqueueOutcome> {
        let out = self
            .enqueue_in(tx, self.created_request(finding, observation))
            .await?;
        if analysis_for(&out) == AnalysisState::Incomplete
            && finding.analysis_state == AnalysisState::Pending
        {
            let t = self.tenant().clone();
            set_analysis_state_in(
                tx,
                &t,
                &self.inner.routing,
                &finding.finding_id,
                None,
                AnalysisState::Incomplete,
                RevisionActor::Engine {
                    component: Some("investigation-admission".into()),
                },
            )
            .await?;
        }
        Ok(out)
    }

    fn created_request(&self, finding: &Finding, observation: &Observation) -> EnqueueRequest {
        EnqueueRequest {
            finding: Some(finding.clone()),
            observation: Some(observation.clone()),
            trigger: Trigger::Observation {
                observation_id: observation.observation_id.clone(),
            },
            incarnation: "1".into(),
            mandatory: is_mandatory(observation),
            operator: None,
            entities: Vec::new(),
            time_range: None,
            pack: None,
            actor: "sfd:investigation-planner".into(),
        }
    }

    pub async fn reconcile_pending(&self, limit: u32) -> Result<usize> {
        let t = self.tenant().clone();
        let page = {
            let mut conn = self.store().read().await?;
            Findings::list(
                &mut conn,
                &t,
                &FindingFilter {
                    analysis_states: vec![AnalysisState::Pending],
                    ..FindingFilter::default()
                },
                FindingSort::UpdatedDesc,
                None,
                limit,
            )
            .await?
        };
        let mut n = 0;
        for f in page.items {
            let mut tx = self.store().begin_write().await?;
            if has_active(&mut tx, &t, &f).await?.is_some() {
                continue;
            }
            let out = self
                .enqueue_in(
                    &mut tx,
                    EnqueueRequest {
                        finding: Some(f.clone()),
                        observation: None,
                        trigger: Trigger::Manual {
                            requested_by: "sfd:recovery".into(),
                        },
                        incarnation: format!("{}:r{}", f.finding_id, f.revision),
                        mandatory: false,
                        operator: None,
                        entities: Vec::new(),
                        time_range: None,
                        pack: None,
                        actor: "sfd:investigation-recovery".into(),
                    },
                )
                .await?;
            if analysis_for(&out) == AnalysisState::Incomplete {
                set_analysis_state_in(
                    &mut tx,
                    &t,
                    &self.inner.routing,
                    &f.finding_id,
                    None,
                    AnalysisState::Incomplete,
                    RevisionActor::Engine {
                        component: Some("investigation-admission".into()),
                    },
                )
                .await?;
            }
            tx.commit().await?;
            if matches!(out, EnqueueOutcome::Created(_)) {
                n += 1;
            }
        }
        Ok(n)
    }
}

async fn has_active(
    tx: &mut WriteTx,
    t: &sfd_contracts::TenantId,
    f: &Finding,
) -> Result<Option<InvestigationId>> {
    let active = Investigations::list(
        tx,
        t,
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
    Ok(active
        .items
        .first()
        .map(|s| s.investigation.investigation_id.clone()))
}

/// The finding engine's transactional hook (see the module docs).
#[derive(Clone)]
pub struct InvestigationHook {
    orch: Orchestrator,
}

impl std::fmt::Debug for InvestigationHook {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("InvestigationHook")
    }
}

impl InvestigationHook {
    async fn handle(
        &self,
        tx: &mut WriteTx,
        event: FindingEvent<'_>,
    ) -> Result<Option<AnalysisState>> {
        let o = &self.orch;
        let cfg = o.config();
        let f = event.finding;
        let obs = event.observation;
        let mandatory = is_mandatory(obs);
        match event.kind {
            FindingEventKind::Created => {
                if !policy_selects(&cfg, f, mandatory)
                    || (o.select(&cfg, Some(f), None).is_none()
                        && o.resolve_error(&cfg, Some(f), None).is_none())
                {
                    return Ok(Some(AnalysisState::NotRequested));
                }
                let out = o.enqueue_in(tx, o.created_request(f, obs)).await?;
                Ok(Some(analysis_for(&out)))
            }
            FindingEventKind::Reopened => {
                if !policy_selects(&cfg, f, mandatory) {
                    return Ok(None);
                }
                if has_active(tx, o.tenant(), f).await?.is_some() {
                    return Ok(None);
                }
                let mut req = o.created_request(f, obs);
                req.incarnation = format!("reopen:{}", f.revision);
                let out = o.enqueue_in(tx, req).await?;
                Ok(Some(analysis_for(&out)))
            }
            FindingEventKind::MandatoryObservation => {
                let t = o.tenant().clone();
                if let Some(active) = has_active(tx, &t, f).await? {
                    let pending = Investigations::operator_requests(tx, &t, &active).await?;
                    if !pending.iter().any(|r| r.kind == MANDATORY_OBSERVATION) {
                        Investigations::add_operator_request(
                            tx,
                            &t,
                            &active,
                            MANDATORY_OBSERVATION,
                            "sfd:engine",
                            &json!({"observation_id": obs.observation_id.as_str()}),
                        )
                        .await?;
                    }
                    return Ok(None);
                }
                if !policy_selects(&cfg, f, true)
                    || !RateCounters::try_increment(
                        tx,
                        &t,
                        &format!("mandatory-reinvestigation:{}", f.finding_id),
                        chrono::Duration::hours(1),
                        1,
                    )
                    .await?
                    .is_counted()
                {
                    return Ok(None);
                }
                let mut req = o.created_request(f, obs);
                req.incarnation = format!("mandatory:{}", obs.observation_id);
                let out = o.enqueue_in(tx, req).await?;
                Ok(Some(analysis_for(&out)))
            }
        }
    }
}

#[async_trait]
impl FindingHook for InvestigationHook {
    async fn on_finding(
        &self,
        tx: &mut WriteTx,
        event: FindingEvent<'_>,
    ) -> Result<Option<AnalysisState>, PluginError> {
        self.handle(tx, event)
            .await
            .map_err(|e| PluginError::Failed(e.to_string()))
    }
}

/// The finding engine's synchronous planner: `pending` for findings the policy investigates.
#[derive(Clone)]
pub struct InvestigationPlanner {
    orch: Orchestrator,
}

impl std::fmt::Debug for InvestigationPlanner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("InvestigationPlanner")
    }
}

impl AnalysisPlanner for InvestigationPlanner {
    fn initial_state(&self, finding: &Finding, observation: &Observation) -> AnalysisState {
        let cfg = self.orch.config();
        if policy_selects(&cfg, finding, is_mandatory(observation))
            && self.orch.select(&cfg, Some(finding), None).is_some()
        {
            AnalysisState::Pending
        } else {
            AnalysisState::NotRequested
        }
    }
}

/// The finding engine plus enqueueing after the engine call, in the same transaction.
pub struct InvestigatingConsumer {
    engine: Arc<FindingEngine>,
    orch: Orchestrator,
    name: String,
}

impl InvestigatingConsumer {
    pub fn new(engine: Arc<FindingEngine>, orch: Orchestrator) -> Self {
        let name = format!("{}+investigations", engine.config().component);
        Self { engine, orch, name }
    }

    /// The engine call plus enqueueing, inside `tx`.
    pub async fn process(
        &self,
        tx: &mut WriteTx,
        clock: &dyn sfd_contracts::Clock,
        observations: &[Observation],
        low_watermark: Option<DateTime<Utc>>,
    ) -> Result<Vec<(Outcome, Option<EnqueueOutcome>)>> {
        let t = self.orch.tenant().clone();
        let outcomes = self
            .engine
            .process_with_watermark(tx, &t, clock, observations, low_watermark)
            .await?;
        let mut out = Vec::with_capacity(outcomes.len());
        for (o, obs) in outcomes.into_iter().zip(observations) {
            let mut eo = None;
            if let Outcome::Created(fid) = &o
                && let Some(f) = Findings::get(tx, &t, fid).await?
                && f.analysis_state == AnalysisState::Pending
            {
                eo = Some(self.orch.enqueue_for_finding_in(tx, &f, obs).await?);
            }
            out.push((o, eo));
        }
        Ok(out)
    }
}

#[async_trait]
impl ObservationConsumer for InvestigatingConsumer {
    fn name(&self) -> &str {
        &self.name
    }

    async fn consume(
        &self,
        ctx: &ObservationContext<'_>,
        observations: &[Observation],
        tx: &mut WriteTx,
    ) -> Result<(), PluginError> {
        self.process(tx, ctx.clock, observations, ctx.low_watermark)
            .await
            .map(|_| ())
            .map_err(|e| PluginError::Failed(e.to_string()))
    }
}
