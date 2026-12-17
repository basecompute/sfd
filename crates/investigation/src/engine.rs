//! The orchestrator: an explicit, durable state machine per investigation.

use chrono::{DateTime, Utc};
use sfd_connectors::NetworkMode;
use sfd_contracts::escalation::{
    AttemptOutcome as EscAttemptOutcome, EscalationAttempt, EscalationContext,
    EscalationDecisionKind, EscalationOrigin, EscalationOriginKind, EscalationRequest,
    EscalationStatus,
};
use sfd_contracts::finding::{FindingUpdate, RevisionActor};
use sfd_contracts::investigation::{
    IncompleteReason, StepKind, StepOutcome, StepRecord, WaitingReason,
};
use sfd_contracts::triage::{TriageAction, TriageDecision};
use sfd_contracts::{
    AnalysisState, CapabilityName, Confidence, ConfidenceLevel, ConfigRevision, EscalationDecision,
    EscalationId, EvidenceId, Finding, IdempotencyKey, Investigation, InvestigationStatus,
    ModelRef, ReasonCode, SchemaVersion, SharedClock, StageId, TenantId, TokenUsage, TrustZone,
    UsdMicros,
};
use sfd_findings::RoutingPolicy;
use sfd_inference::budget::{ScopeBudget, ZonedScopeBudget, utc_day};
use sfd_inference::gateway::CallOptions;
use sfd_inference::policy::PartAction;
use sfd_inference::provider::ErrorKind;
use sfd_inference::usage::UsageRecord;
use sfd_inference::{AttemptOutcome, InferenceFailure, InferenceGateway, PinnedRoutes};
use sfd_state::{
    Approval, ApprovalVerdict, CheckpointExtras, ClaimClass, ClaimOptions, ClaimPolicy,
    ClaimReason, ClaimedInvestigation, Entities, Escalations, EvidenceStore, Findings,
    Investigations, Observations, RateCounters, RateOutcome, StateError, Store, WriteTx,
};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, RwLock};
use tokio_util::sync::CancellationToken;

use crate::config::{
    EscalationConfig, FailureAction, InvestigationsConfig, OutcomeRule, chrono_of, stage_role,
};
use crate::error::{InvestigationError, Result};
use crate::gate::{self, Counters, DenialClass, GateInput};
use crate::investigator::{Investigators, ResolvedInvestigator};
use crate::model::{
    Assessment, AssessmentKind, EscalationExt, ForcedReason, GatheredEvidence, OutcomeRecord,
    PendingCall, Phase, PriorSummary, RunState, StoredDecision,
};
use crate::packet::{
    self, EvidenceInput, Packet, PacketInput, PriorStage, bound_str, untrusted_text,
};
use crate::query::{self, Offered, QueryBounds, QueryRegistry, Refusal};
use crate::store::{Repo, escalation_id, run_of};
use crate::validate::{self, DraftContext};

mod swarm_run;
pub use swarm_run::points as swarm_points;

/// Operator request kind for deeper analysis (`Investigations::add_operator_request`).
pub const OPERATOR_DEEPER: &str = "deeper_analysis";
pub const MANDATORY_OBSERVATION: &str = "mandatory_observation";

/// Reclaims (crashes or stalls) after which an investigation is failed rather than resumed.
pub const MAX_RECLAIMS: u32 = 3;

/// Configuration the orchestrator runs with (replaced atomically on reconfiguration).
#[derive(Debug, Clone)]
pub struct RuntimeConfig {
    pub investigations: InvestigationsConfig,
    pub escalation: EscalationConfig,
    pub inference: sfd_inference::InferenceConfig,
    pub revision: ConfigRevision,
}

#[derive(Debug, Default)]
pub struct Hooks {
    armed: Mutex<BTreeMap<String, (u32, u32)>>,
}

impl Hooks {
    /// Fires at the next hit of `point`.
    pub fn arm(&self, point: &str) {
        self.arm_nth(point, 1);
    }

    /// Fires at the `n`-th hit (1-based) of `point` from now.
    pub fn arm_nth(&self, point: &str, n: u32) {
        let mut m = self.armed.lock().unwrap_or_else(|p| p.into_inner());
        let e = m.entry(point.to_owned()).or_insert((0, 0));
        if e.1 == 0 {
            e.0 = n.saturating_sub(1);
        }
        e.1 += 1;
    }

    pub fn fire(&self, point: &str) -> bool {
        let mut m = self.armed.lock().unwrap_or_else(|p| p.into_inner());
        match m.get_mut(point) {
            Some((skip, left)) if *left > 0 => {
                if *skip > 0 {
                    *skip -= 1;
                    false
                } else {
                    *left -= 1;
                    true
                }
            }
            _ => false,
        }
    }
}

/// Crash points (see [`Hooks`]).
pub mod points {
    pub const ADMIT: &str = "admit.before_commit";
    pub const CALL_INTENT: &str = "call.after_intent";
    pub const CALL_RESULT: &str = "call.before_result_commit";
    pub const ACT: &str = "act.before_commit";
    pub const GATHER: &str = "gather.before_commit";
    pub const GATE: &str = "gate.before_commit";
    pub const FINISH: &str = "finish.before_commit";
}

/// What the orchestrator needs.
pub struct Deps {
    pub tenant: TenantId,
    pub store: Store,
    pub clock: SharedClock,
    pub gateway: InferenceGateway,
    pub network: NetworkMode,
    pub routing: RoutingPolicy,
    pub queries: QueryRegistry,
    pub investigators: Investigators,
    pub config: RuntimeConfig,
}

pub(crate) struct Inner {
    pub tenant: TenantId,
    pub store: Store,
    pub clock: SharedClock,
    pub gateway: InferenceGateway,
    pub network: NetworkMode,
    pub routing: RoutingPolicy,
    pub queries: QueryRegistry,
    pub investigators: RwLock<Arc<Investigators>>,
    pub config: RwLock<Arc<RuntimeConfig>>,
    pub repo: Repo,
    pub hooks: Hooks,
    pub poll: Polling,
    pub(crate) grants: std::sync::Mutex<Option<gate::GrantMinter>>,
}

/// What a packet of an investigation is built from (see `Orchestrator::material`).
pub(crate) struct Material {
    pub finding: Option<Finding>,
    pub observations: Vec<sfd_contracts::Observation>,
    pub entities: Vec<sfd_contracts::Entity>,
    pub evidence: Vec<EvidenceInput>,
    pub related: Vec<sfd_contracts::Observation>,
    pub related_note: Option<String>,
    pub host_facts: Vec<packet::HostFactPart>,
    pub disposition_offered: bool,
    pub priority_lowering: Vec<sfd_contracts::finding::ActivityClass>,
    pub knowledge: Vec<packet::KnowledgePart>,
    pub proposed_facts_offered: bool,
    pub offered: Vec<Offered>,
    pub has_indicators: bool,
    pub incident: Option<packet::IncidentPart>,
    pub sibling_signals: Vec<String>,
}

struct GatherBatch {
    steps: Vec<StepRecord>,
    plans: Vec<query::QueryPlan>,
    runs: Vec<query::QueryRun>,
    plan_indicators: Vec<Option<Vec<crate::knowledge::ClassifiedIndicator>>>,
    indicator_refusals: Vec<(String, &'static str)>,
    refusal_hashes: Vec<String>,
    unauthorised: u64,
    duplicates: u32,
}

struct Prepared {
    packet: Packet,
    finding: Option<Finding>,
    role: String,
    gate_only: bool,
    approved: Option<gate::ApprovedStage>,
}

struct KnowledgeMaterial {
    indicators: BTreeMap<sfd_contracts::Indicator, sfd_contracts::Classification>,
    signal_types: Vec<String>,
    subject_classification: sfd_contracts::Classification,
}

/// Real-time polling while a model call runs (cancellation and lease renewal).
#[derive(Debug, Clone, Copy)]
pub struct Polling {
    pub cancel_poll: std::time::Duration,
}

impl Default for Polling {
    fn default() -> Self {
        Self {
            cancel_poll: std::time::Duration::from_millis(500),
        }
    }
}

#[derive(Clone)]
pub struct Orchestrator {
    pub(crate) inner: Arc<Inner>,
}

impl std::fmt::Debug for Orchestrator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Orchestrator").finish_non_exhaustive()
    }
}

/// What one claim did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunReport {
    pub investigation_id: sfd_contracts::InvestigationId,
    pub status: InvestigationStatus,
    pub phase: String,
}

enum Flow {
    Continue,
    Yield,
}

struct Job {
    consumed_requests: Option<u64>,
    lease: sfd_state::Lease,
    version: u64,
    inv: Investigation,
    run: RunState,
    cfg: Arc<RuntimeConfig>,
    resolved: Option<ResolvedInvestigator>,
    pinned: PinnedRoutes,
    pending_disposition: Option<sfd_contracts::finding::Disposition>,
}

impl Job {
    fn id(&self) -> &sfd_contracts::InvestigationId {
        &self.inv.investigation_id
    }

    fn stage_label(&self) -> String {
        match &self.run.stage {
            Some(s) => s.to_string(),
            None => self
                .resolved
                .as_ref()
                .map_or_else(|| "triage".into(), |r| r.role.clone()),
        }
    }

    fn stage_id(&self) -> StageId {
        StageId::new(self.stage_label().replace('/', "-"))
            .unwrap_or_else(|_| StageId::new("triage").expect("valid"))
    }

    fn stage_index(&self) -> Option<usize> {
        self.run
            .stage
            .as_ref()
            .and_then(|s| self.cfg.escalation.stage_index(s))
    }
}

/// Classified failure of a model step (the policy table's rows).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureKind {
    InvalidOutput,
    Timeout,
    Abstain,
    NoEligibleRoute,
    AllRoutesFailed,
    BudgetDenied,
    QueueRejected,
    PolicyDenied,
}

impl FailureKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InvalidOutput => "invalid_output",
            Self::Timeout => "timeout",
            Self::Abstain => "abstain",
            Self::NoEligibleRoute => "no_eligible_route",
            Self::AllRoutesFailed => "all_routes_failed",
            Self::BudgetDenied => "budget_denied",
            Self::QueueRejected => "queue_rejected",
            Self::PolicyDenied => "policy_denied",
        }
    }

    fn rule(self, cfg: &InvestigationsConfig) -> OutcomeRule {
        let p = &cfg.outcome_policy;
        match self {
            Self::InvalidOutput => p.invalid_output,
            Self::Timeout => p.timeout,
            Self::Abstain => p.abstain,
            Self::NoEligibleRoute => p.no_eligible_route,
            Self::AllRoutesFailed => p.all_routes_failed,
            Self::BudgetDenied => p.budget_denied,
            Self::QueueRejected => p.queue_rejected,
            Self::PolicyDenied => p.policy_denied,
        }
    }

    fn step_outcome(self) -> StepOutcome {
        match self {
            Self::InvalidOutput => StepOutcome::InvalidOutput,
            Self::Timeout => StepOutcome::TimedOut,
            Self::Abstain => StepOutcome::Abstained,
            Self::PolicyDenied | Self::BudgetDenied => StepOutcome::Denied,
            _ => StepOutcome::Failed,
        }
    }
}

pub fn failure_cause(f: &InferenceFailure) -> Option<&'static str> {
    let InferenceFailure::AllRoutesFailed { attempts, .. } = f else {
        return None;
    };
    attempts.iter().rev().find_map(|a| match &a.outcome {
        AttemptOutcome::Failed { error, code } => match (error, code.as_deref()) {
            (ErrorKind::ReasoningOnly, _) | (_, Some("reasoning_only")) => Some("reasoning_only"),
            (ErrorKind::IdempotencyConflict, _) => Some("idempotency_conflict"),
            (_, Some("whitespace_loop")) => Some("whitespace_loop"),
            _ => None,
        },
        _ => None,
    })
}

fn context_statement(o: &sfd_contracts::Observation, f: &Finding) -> String {
    let delta = (f.first_observed_at - o.window.start).num_minutes();
    let rel = if delta >= 0 {
        format!("{delta} min before the finding's first observation")
    } else {
        format!("{} min after the finding's first observation", -delta)
    };
    format!(
        "host: a {} observation (detector {}, id {}) was recorded on an entity of this finding for {} to {}, {}",
        o.signal_type.as_str(),
        o.detector_id.as_str(),
        o.observation_id.as_str(),
        o.window.start.format("%Y-%m-%d %H:%M UTC"),
        o.window.end.format("%H:%M UTC"),
        rel
    )
}

#[allow(clippy::too_many_arguments)]
async fn related_observations<D: sfd_state::Db>(
    db: &mut D,
    t: &TenantId,
    f: &Finding,
    signals: &[sfd_contracts::SignalType],
    within: sfd_connectors::ConfigDuration,
    max: usize,
    exclude: &[sfd_contracts::ObservationId],
    vis: &crate::query::ReaderVisibility,
) -> Result<Vec<sfd_contracts::Observation>> {
    let w = chrono_of(within);
    let Ok(window) =
        sfd_contracts::common::TimeRange::new(f.first_observed_at - w, f.last_observed_at + w)
    else {
        return Ok(Vec::new());
    };
    let mut out: Vec<sfd_contracts::Observation> = Vec::new();
    for e in f.entities.iter().take(4) {
        let found = sfd_state::Observations::find(
            db,
            t,
            &sfd_state::ObservationQuery {
                entity: Some(e.clone()),
                entity_type: None,
                signal_types: signals.to_vec(),
                window,
                limit: max + 1,
            },
        )
        .await
        .map_err(err_state)?;
        for o in found {
            if !exclude.contains(&o.observation_id)
                && signals.contains(&o.signal_type)
                && vis.sees_observation(&o)
                && !out.iter().any(|x| x.observation_id == o.observation_id)
            {
                out.push(o);
            }
        }
    }
    out.sort_by(|a, b| {
        (a.window.start, a.window.end, &a.observation_id).cmp(&(
            b.window.start,
            b.window.end,
            &b.observation_id,
        ))
    });
    out.truncate(max);
    Ok(out)
}

fn context_overflow(f: &InferenceFailure) -> Option<(u64, u64)> {
    let InferenceFailure::NoEligibleRoute { attempts, .. } = f else {
        return None;
    };
    let mut worst: Option<(u64, u64)> = None;
    for a in attempts {
        match &a.outcome {
            AttemptOutcome::Ineligible {
                reason: sfd_inference::Ineligible::ContextTooSmall { needed, limit },
            } => {
                if worst.is_none_or(|(_, l)| *limit < l) {
                    worst = Some((*needed, *limit));
                }
            }
            _ => return None,
        }
    }
    worst
}

fn last_failure(f: &InferenceFailure) -> Option<String> {
    let InferenceFailure::AllRoutesFailed { attempts, .. } = f else {
        return None;
    };
    attempts.iter().rev().find_map(|a| match &a.outcome {
        AttemptOutcome::Failed { error, code } => {
            let kind = serde_json::to_value(error)
                .ok()
                .and_then(|v| v.as_str().map(str::to_owned))
                .unwrap_or_else(|| format!("{error:?}"));
            Some(match code {
                Some(c) => format!("error kind {kind}, code {}", untrusted_text(c, 64)),
                None => format!("error kind {kind}"),
            })
        }
        _ => None,
    })
}

/// Classifies a gateway failure.
pub fn classify(f: &InferenceFailure) -> (FailureKind, bool) {
    match f {
        InferenceFailure::QueueRejected(_) => (FailureKind::QueueRejected, false),
        InferenceFailure::InvalidCall(_) | InferenceFailure::UnknownRole { .. } => {
            (FailureKind::NoEligibleRoute, false)
        }
        InferenceFailure::Cancelled { .. } => (FailureKind::AllRoutesFailed, false),
        InferenceFailure::NoEligibleRoute { attempts, .. } => {
            let scope = attempts.iter().any(|a| {
                matches!(
                    &a.outcome,
                    AttemptOutcome::BudgetDenied {
                        denial: sfd_inference::budget::BudgetDenial::Scope { .. }
                    }
                )
            });
            if attempts.iter().any(|a| {
                matches!(
                    &a.outcome,
                    AttemptOutcome::Ineligible {
                        reason: sfd_inference::Ineligible::BudgetUnavailable { .. }
                    }
                )
            }) {
                (FailureKind::QueueRejected, false)
            } else if attempts
                .iter()
                .any(|a| matches!(a.outcome, AttemptOutcome::BudgetDenied { .. }))
            {
                (FailureKind::BudgetDenied, scope)
            } else if !attempts.is_empty()
                && attempts
                    .iter()
                    .all(|a| matches!(a.outcome, AttemptOutcome::Denied))
            {
                (FailureKind::PolicyDenied, false)
            } else if !attempts.is_empty()
                && attempts.iter().all(|a| {
                    matches!(
                        &a.outcome,
                        AttemptOutcome::Ineligible {
                            reason: sfd_inference::Ineligible::ContextTooSmall { .. }
                        }
                    )
                })
            {
                (FailureKind::AllRoutesFailed, false)
            } else {
                (FailureKind::NoEligibleRoute, false)
            }
        }
        InferenceFailure::AllRoutesFailed { attempts, .. } => {
            let last = attempts.iter().rev().find_map(|a| match &a.outcome {
                AttemptOutcome::Failed { error, .. } => Some(*error),
                _ => None,
            });
            match last {
                Some(ErrorKind::Timeout | ErrorKind::StreamIncomplete) => {
                    (FailureKind::Timeout, false)
                }
                Some(ErrorKind::LocalBusy) => (FailureKind::QueueRejected, false),
                Some(
                    ErrorKind::InvalidStructuredOutput
                    | ErrorKind::InvalidToolCall
                    | ErrorKind::ReasoningOnly,
                ) => (FailureKind::InvalidOutput, false),
                _ => (FailureKind::AllRoutesFailed, false),
            }
        }
    }
}

fn err_state(e: StateError) -> InvestigationError {
    match e {
        StateError::LeaseLost { event_id, .. } => InvestigationError::LeaseLost(event_id),
        StateError::InvestigationVersionConflict {
            investigation_id, ..
        } => InvestigationError::LeaseLost(investigation_id),
        other => InvestigationError::State(other),
    }
}

fn step(kind: StepKind, at: DateTime<Utc>, outcome: StepOutcome) -> StepRecord {
    StepRecord {
        seq: 0,
        kind,
        started_at: at,
        finished_at: (outcome != StepOutcome::InProgress).then_some(at),
        outcome,
        model: None,
        tool: None,
        input_refs: Vec::new(),
        output_refs: Vec::new(),
        usage: None,
        escalation_id: None,
        attempt_id: None,
        detail: None,
    }
}

fn reason(s: &str) -> ReasonCode {
    ReasonCode::new(s.to_owned()).unwrap_or_else(|_| gate::code("unspecified"))
}

fn sent_indices(attempts: &[UsageRecord], packet: &Packet) -> Vec<usize> {
    let Some(p) = attempts
        .iter()
        .rev()
        .find(|a| matches!(a.outcome, AttemptOutcome::Succeeded))
        .and_then(|a| a.policy.as_ref())
    else {
        return Vec::new();
    };
    if p.parts.is_empty() && p.parts_summary.is_some() {
        let all = packet.system.iter().chain(packet.user.iter());
        return all
            .enumerate()
            .filter(|(_, part)| {
                p.outcome == sfd_inference::PolicyOutcome::Allowed || part.is_essential()
            })
            .map(|(i, _)| i)
            .collect();
    }
    p.parts
        .iter()
        .filter(|d| matches!(d.action, PartAction::Sent | PartAction::Projected { .. }))
        .map(|d| d.index)
        .collect()
}

fn usage_of(attempts: &[UsageRecord]) -> (u64, u64, UsdMicros, UsdMicros) {
    let mut i = 0;
    let mut o = 0;
    let mut hosted = UsdMicros::ZERO;
    let mut all = UsdMicros::ZERO;
    for a in attempts {
        i += a.input_tokens.unwrap_or(0);
        o += a.output_tokens.unwrap_or(0);
        if let Some(c) = a.estimated_cost {
            all = all.saturating_add(c);
            if a.target.trust_zone == TrustZone::ExternalHosted {
                hosted = hosted.saturating_add(c);
            }
        }
    }
    (i, o, hosted, all)
}

fn window_end(now: DateTime<Utc>, w: chrono::Duration) -> DateTime<Utc> {
    let ms = w.num_milliseconds().max(1000);
    let t = now.timestamp_millis();
    let start = t.div_euclid(ms) * ms;
    DateTime::<Utc>::from_timestamp_millis(start + ms).unwrap_or(now + w)
}

impl Orchestrator {
    /// A new orchestrator.
    pub fn new(d: Deps) -> Self {
        let grants = d.gateway.take_grant_issuer().map(gate::GrantMinter::new);
        if grants.is_none() {
            tracing::error!(
                "the inference gateway's escalation-grant issuer was already taken by another orchestrator: this one cannot dispatch escalation stages (gate-only roles); use Orchestrator::rebuild to replace an orchestrator"
            );
        }
        Self::with_minter(d, grants)
    }

    pub fn rebuild(&self, d: Deps) -> Orchestrator {
        let previous = self
            .inner
            .grants
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take();
        let grants = d
            .gateway
            .take_grant_issuer()
            .map(gate::GrantMinter::new)
            .or(previous);
        if grants.is_none() {
            tracing::error!(
                "rebuild: neither the previous orchestrator nor the gateway had an escalation-grant issuer; the new orchestrator cannot dispatch escalation stages"
            );
        }
        Self::with_minter(d, grants)
    }

    /// Whether this orchestrator can mint escalation grants (dispatch escalation stages).
    pub fn can_dispatch_stages(&self) -> bool {
        self.inner
            .grants
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .is_some()
    }

    fn with_minter(d: Deps, grants: Option<gate::GrantMinter>) -> Self {
        let repo = Repo::new(d.store.clone(), d.tenant.clone());
        Self {
            inner: Arc::new(Inner {
                grants: std::sync::Mutex::new(grants),
                tenant: d.tenant,
                store: d.store,
                clock: d.clock,
                gateway: d.gateway,
                network: d.network,
                routing: d.routing,
                queries: d.queries,
                investigators: RwLock::new(Arc::new(d.investigators)),
                config: RwLock::new(Arc::new(d.config)),
                repo,
                hooks: Hooks::default(),
                poll: Polling::default(),
            }),
        }
    }

    pub fn hooks(&self) -> &Hooks {
        &self.inner.hooks
    }

    pub fn tenant(&self) -> &TenantId {
        &self.inner.tenant
    }

    pub fn store(&self) -> &Store {
        &self.inner.store
    }

    pub fn gateway(&self) -> &InferenceGateway {
        &self.inner.gateway
    }

    pub(crate) fn repo(&self) -> &Repo {
        &self.inner.repo
    }

    pub fn config(&self) -> Arc<RuntimeConfig> {
        self.inner
            .config
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    pub fn investigators(&self) -> Arc<Investigators> {
        self.inner
            .investigators
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    pub fn reconfigure(&self, cfg: RuntimeConfig) {
        *self.inner.config.write().unwrap_or_else(|p| p.into_inner()) = Arc::new(cfg);
    }

    pub fn set_investigators(&self, i: Investigators) {
        *self
            .inner
            .investigators
            .write()
            .unwrap_or_else(|p| p.into_inner()) = Arc::new(i);
    }

    fn now(&self) -> DateTime<Utc> {
        self.inner.clock.now()
    }

    pub fn run_once<'a>(
        &'a self,
        worker: &'a str,
        shutdown: &'a CancellationToken,
    ) -> futures::future::BoxFuture<'a, Result<Option<RunReport>>> {
        Box::pin(self.run_once_inner(worker, ClaimClass::Any, shutdown))
    }

    pub fn run_once_class<'a>(
        &'a self,
        worker: &'a str,
        class: ClaimClass,
        shutdown: &'a CancellationToken,
    ) -> futures::future::BoxFuture<'a, Result<Option<RunReport>>> {
        Box::pin(self.run_once_inner(worker, class, shutdown))
    }

    async fn run_once_inner(
        &self,
        worker: &str,
        class: ClaimClass,
        shutdown: &CancellationToken,
    ) -> Result<Option<RunReport>> {
        let cfg = self.config();
        let ic = &cfg.investigations;
        let mut tx = self.inner.store.begin_write().await?;
        let max_concurrent = u32::try_from(ic.max_concurrent).unwrap_or(u32::MAX);
        let claimed = Investigations::claim_with(
            &mut tx,
            &self.inner.tenant,
            &ClaimOptions {
                worker: worker.to_owned(),
                lease_for: chrono_of(ic.lease),
                limit: 1,
                max_concurrent,
                starvation_bound: chrono_of(ic.starvation_bound),
            },
            &ClaimPolicy {
                class,
                reserve_urgent: u32::try_from(ic.reserved_urgent_workers)
                    .unwrap_or(0)
                    .min(max_concurrent),
            },
        )
        .await?;
        tx.commit().await?;
        let Some(c) = claimed.into_iter().next() else {
            return Ok(None);
        };
        let id = c.stored.investigation.investigation_id.clone();
        let lease = c.lease.clone();
        let fut: futures::future::BoxFuture<'_, Result<()>> = Box::pin(self.drive(c, shutdown));
        match fut.await {
            Ok(()) => {}
            Err(e @ InvestigationError::InjectedCrash(_)) => return Err(e),
            Err(InvestigationError::LeaseLost(_)) => {
                tracing::warn!(investigation = %id, "lease lost; step abandoned");
            }
            Err(InvestigationError::Shutdown) => {
                self.release(&id, &lease, None).await;
            }
            Err(e) => {
                tracing::error!(investigation = %id, error = %e, "investigation step failed; will retry");
                let at = self.now() + chrono_of(ic.retry_after);
                self.release(&id, &lease, Some(at)).await;
            }
        }
        let mut conn = self.inner.store.read().await?;
        let s = Investigations::get(&mut conn, &self.inner.tenant, &id).await?;
        let run = match &s {
            Some(s) => run_of(s)?,
            None => None,
        };
        Ok(Some(RunReport {
            investigation_id: id,
            status: s.map_or(InvestigationStatus::Failed, |s| s.investigation.status),
            phase: run.map_or_else(|| "unknown".into(), |r| r.phase.name().to_owned()),
        }))
    }

    async fn release(
        &self,
        id: &sfd_contracts::InvestigationId,
        lease: &sfd_state::Lease,
        at: Option<DateTime<Utc>>,
    ) {
        let r = async {
            let mut tx = self.inner.store.begin_write().await?;
            Investigations::release(&mut tx, &self.inner.tenant, id, lease, at).await?;
            tx.commit().await
        }
        .await;
        if let Err(e) = r {
            tracing::warn!(investigation = %id, error = %e, "lease release failed (it will expire)");
        }
    }

    fn resolve(&self, cfg: &RuntimeConfig, run: &RunState) -> Option<ResolvedInvestigator> {
        let key = run.investigator.as_ref()?;
        let invs = self.investigators();
        // Provenance from the stored key, set at selection: the built-in investigator only when the
        // key says so and the administrator still enables it; never by id.
        let sel = if key.builtin {
            invs.builtin(
                key.pack.as_ref(),
                cfg.investigations.default_investigator.enabled,
            )?
        } else {
            invs.by_id(key.pack.as_ref(), &key.id)?
        };
        sel.resolve(&cfg.investigations, &cfg.escalation.initial_role)
            .ok()
    }

    async fn drive(&self, c: ClaimedInvestigation, shutdown: &CancellationToken) -> Result<()> {
        let id = c.stored.investigation.investigation_id.clone();
        let cfg = self.config();
        let run = match run_of(&c.stored)? {
            Some(r) => r,
            None => self.initial_run(&cfg, &c.stored).await?,
        };
        let pinned = self.inner.gateway.pin();
        let mut job = Job {
            consumed_requests: None,
            lease: c.lease,
            version: c.stored.queue.version,
            inv: c.stored.investigation,
            resolved: self.resolve(&cfg, &run),
            run,
            cfg,
            pinned,
            pending_disposition: None,
        };
        let now = self.now();
        match c.reason {
            ClaimReason::CancelRequested => return self.finish_cancelled(&mut job).await,
            ClaimReason::WaitExpired => return self.expire_wait(&mut job).await,
            ClaimReason::Reclaimed => {
                job.run.reclaims += 1;
                if job.run.active_escalation.is_some() {
                    job.run.needs_recheck = true;
                }
                job.run.note(format!(
                    "reclaimed after a lost lease ({})",
                    job.run.reclaims
                ));
                {
                    let tx = self.inner.store.begin_write().await?;
                    self.commit(&mut job, tx, "reclaim").await?;
                }
                if job.run.reclaims > MAX_RECLAIMS {
                    return self
                        .finish(
                            &mut job,
                            InvestigationStatus::Failed,
                            AnalysisState::Incomplete,
                            None,
                            "repeated_worker_loss",
                            None,
                        )
                        .await;
                }
                if job.inv.status == InvestigationStatus::Waiting {
                    if job.inv.wait_deadline.is_some_and(|d| now >= d) {
                        return self.expire_wait(&mut job).await;
                    }
                    let tx = self.inner.store.begin_write().await?;
                    return self.commit_wait(&mut job, tx, None).await;
                }
            }
            ClaimReason::Woken | ClaimReason::Ready => {}
        }
        if job.resolved.is_none() {
            return self
                .finish(
                    &mut job,
                    InvestigationStatus::Completed,
                    AnalysisState::Incomplete,
                    None,
                    "investigator_unavailable",
                    None,
                )
                .await;
        }
        self.check_pin(&mut job, now);
        if job.inv.status == InvestigationStatus::Waiting {
            match &job.run.phase {
                Phase::AwaitApproval { escalation_id } => {
                    let e = escalation_id.clone();
                    match self.after_approval(&mut job, &e).await? {
                        Flow::Yield => return Ok(()),
                        Flow::Continue => {}
                    }
                }
                _ => {
                    job.inv.resume(now)?;
                    job.run.last_progress_at = now;
                }
            }
        }
        loop {
            if shutdown.is_cancelled() {
                return Err(InvestigationError::Shutdown);
            }
            {
                let mut conn = self.inner.store.read().await?;
                if Investigations::is_cancel_requested(&mut conn, &self.inner.tenant, &id).await? {
                    drop(conn);
                    return self.finish_cancelled(&mut job).await;
                }
            }
            if job.run.phase == Phase::Call && job.run.pending_call.is_none() {
                let requests = {
                    let mut conn = self.inner.store.read().await?;
                    Investigations::operator_requests(&mut conn, &self.inner.tenant, &id).await?
                };
                if let Some(req) = requests.last() {
                    job.consumed_requests = Some(req.seq);
                    let mut tx = self.inner.store.begin_write().await?;
                    if !requests.iter().any(|r| r.kind == OPERATOR_DEEPER) {
                        let trig = job
                            .cfg
                            .escalation
                            .mandatory_triggers
                            .contains(&crate::config::MandatoryTrigger::MandatoryRule);
                        job.run.note("a mandatory-rule observation reached the finding while it was investigated");
                        if !(trig && job.run.stage.is_none() && job.cfg.escalation.enabled) {
                            self.commit(&mut job, tx, points::GATE).await?;
                            continue;
                        }
                        job.run.forced.push(ForcedReason::Trigger {
                            trigger: "mandatory_rule".into(),
                        });
                        job.run.forced_requested = true;
                        let cap = job
                            .resolved
                            .as_ref()
                            .expect("resolved")
                            .deep_capability
                            .clone();
                        self.new_escalation(
                            &mut tx,
                            &mut job,
                            EscalationOrigin {
                                kind: EscalationOriginKind::Detector,
                                id: Some("mandatory_observation".into()),
                            },
                            cap,
                            vec![gate::code("mandatory_rule")],
                            "A mandatory-rule observation reached the finding during the investigation.".into(),
                            Vec::new(),
                            true,
                        )
                        .await?;
                        self.commit(&mut job, tx, points::GATE).await?;
                        continue;
                    }
                    let by = requests
                        .iter()
                        .rev()
                        .find(|r| r.kind == OPERATOR_DEEPER)
                        .map(|r| r.requested_by.clone())
                        .unwrap_or_default();
                    let cap = job
                        .resolved
                        .as_ref()
                        .expect("resolved")
                        .deep_capability
                        .clone();
                    job.run.forced.push(ForcedReason::Operator {
                        requested_by: by.clone(),
                    });
                    job.run.forced_requested = true;
                    self.new_escalation(
                        &mut tx,
                        &mut job,
                        EscalationOrigin {
                            kind: EscalationOriginKind::Operator,
                            id: Some(by),
                        },
                        cap,
                        vec![gate::code("operator_request")],
                        "Deeper analysis requested by an operator.".into(),
                        Vec::new(),
                        true,
                    )
                    .await?;
                    self.commit(&mut job, tx, points::GATE).await?;
                    continue;
                }
            }
            let flow = match job.run.phase.clone() {
                Phase::Admit => self.admit(&mut job).await?,
                Phase::Call if self.swarm_due(&job) => {
                    Box::pin(self.swarm(&mut job, shutdown)).await?
                }
                Phase::Call => self.call(&mut job, shutdown).await?,
                Phase::Act => self.act(&mut job).await?,
                Phase::Gather => self.gather(&mut job).await?,
                Phase::Gate { escalation_id } => self.gate(&mut job, &escalation_id).await?,
                Phase::AwaitApproval { escalation_id } => {
                    self.after_approval(&mut job, &escalation_id).await?
                }
                Phase::Done => Flow::Yield,
            };
            if let Flow::Yield = flow {
                return Ok(());
            }
        }
    }

    async fn initial_run(
        &self,
        cfg: &RuntimeConfig,
        stored: &sfd_state::StoredInvestigation,
    ) -> Result<RunState> {
        let t = &self.inner.tenant;
        let inv = &stored.investigation;
        let mut conn = self.inner.store.read().await?;
        let finding_id = inv.result_refs.first().cloned();
        let finding = match &finding_id {
            Some(f) => Findings::get(&mut conn, t, f).await?,
            None => None,
        };
        let mut mandatory = false;
        for o in &inv.observation_refs {
            if let Some(obs) = Observations::get(&mut conn, t, o).await? {
                mandatory |= sfd_plugins::is_mandatory(&obs);
            }
        }
        if let Some(f) = &finding_id {
            mandatory |= sfd_findings::finding_notes(&mut conn, t, f)
                .await?
                .mandatory_observations
                > 0;
        }
        let rule_severity = match &finding_id {
            Some(f) => sfd_findings::rule_severity(&mut conn, t, f)
                .await?
                .or(finding.as_ref().map(|f| f.severity)),
            None => None,
        };
        drop(conn);
        let selected = self.select(cfg, finding.as_ref(), inv.scope.pack_id.as_ref());
        let severity = finding
            .as_ref()
            .map_or(sfd_contracts::Severity::Info, |f| f.severity);
        let priority = match stored.queue.priority {
            sfd_state::InvestigationPriority::Urgent
                if mandatory || severity == sfd_contracts::Severity::Critical =>
            {
                sfd_inference::Priority::Urgent
            }
            sfd_state::InvestigationPriority::Urgent => sfd_inference::Priority::Interactive,
            sfd_state::InvestigationPriority::Routine => sfd_inference::Priority::Background,
        };
        let forced = match &selected {
            Some((_, r)) => crate::planner::forced_reasons(
                cfg,
                r,
                mandatory,
                severity,
                finding.as_ref().map(|f| f.finding_type.as_str()),
            ),
            None => Vec::new(),
        };
        Ok(RunState::initial(
            finding_id,
            selected
                .as_ref()
                .map(|(d, r)| crate::model::InvestigatorKey {
                    pack: r.pack.clone().or(inv.scope.pack_id.clone()),
                    id: d.id.clone(),
                    version: d.version.clone(),
                    builtin: r.builtin,
                }),
            priority,
            crate::planner::group_of(finding.as_ref(), inv.scope.pack_id.as_ref()),
            mandatory,
            rule_severity,
            forced,
            self.now(),
        ))
    }

    fn check_pin(&self, job: &mut Job, now: DateTime<Utc>) {
        let current = job.pinned.revision().clone();
        let Some(pinned) = job.run.pinned_revision.clone() else {
            return;
        };
        if pinned == current || job.inv.status == InvestigationStatus::Queued {
            return;
        }
        let mut st = step(StepKind::Validation, now, StepOutcome::Succeeded);
        st.detail = Some(format!(
            "configuration revision {current} is active; this investigation was pinned to {pinned}:              it continues under {current} from this step boundary{}",
            if job.run.active_escalation.is_some() {
                " (the active escalation is re-checked before its next dispatch)"
            } else {
                ""
            }
        ));
        job.inv.push_step(st);
        job.run.migrated_from.push(pinned);
        job.run.pinned_revision = Some(current.clone());
        job.inv.config_revision = current;
        if job.run.active_escalation.is_some() {
            job.run.needs_recheck = true;
        }
    }

    fn scope_budgets(&self, job: &Job) -> Vec<ZonedScopeBudget> {
        let cfg = &job.cfg;
        let mut out = vec![ZonedScopeBudget::only(
            ScopeBudget {
                id: hosted_scope(job.id()),
                limit: cfg.escalation.per_investigation_hosted_limit(),
            },
            [TrustZone::ExternalHosted],
        )];
        if let Some(usd) = cfg.escalation.max_private_cost_usd_per_investigation {
            out.push(ZonedScopeBudget::only(
                ScopeBudget {
                    id: private_scope(job.id()),
                    limit: sfd_inference::budget::usd_to_micros(usd),
                },
                [TrustZone::Local, TrustZone::PrivateDatacentre],
            ));
        }
        out
    }

    async fn settle_until(
        &self,
        job: &mut Job,
        now: DateTime<Utc>,
    ) -> Result<Option<DateTime<Utc>>> {
        let tc = job.cfg.investigations.triage;
        let applies = match tc.settle {
            crate::config::SettleMode::None => false,
            crate::config::SettleMode::All => true,
            crate::config::SettleMode::Routine => {
                job.run.priority == sfd_inference::Priority::Background && !job.run.mandatory
            }
        };
        let Some(fid) = job.run.finding_id.clone() else {
            return Ok(None);
        };
        if !applies {
            return Ok(None);
        }
        let deadline = job.inv.created_at + chrono_of(tc.settle_max_wait);
        let t = &self.inner.tenant;
        let mut conn = self.inner.store.read().await?;
        let Some(f) = Findings::get(&mut conn, t, &fid).await? else {
            return Ok(None);
        };
        let ledger = sfd_findings::read_ledger(&mut conn, t, &fid).await?;
        drop(conn);
        let pending = ledger.as_ref().and_then(|l| l.pending.clone());
        let bucket_end = match &pending {
            Some(p) => p.bucket_end,
            None => {
                let step = chrono_of(tc.settle_bucket)
                    .num_microseconds()
                    .unwrap_or(i64::MAX)
                    .max(1);
                let last = f.last_observed_at.timestamp_micros() - 1;
                DateTime::<Utc>::from_timestamp_micros(
                    (last.div_euclid(step) + 1).saturating_mul(step),
                )
                .unwrap_or(f.last_observed_at)
            }
        };
        let target = bucket_end + chrono_of(tc.settle_grace);
        if pending.is_none() && now >= target {
            return Ok(None);
        }
        if now >= deadline {
            job.run.note(format!(
                "settle wait reached its maximum ({}); triaging finding revision {} as it stands",
                tc.settle_max_wait, f.revision
            ));
            return Ok(None);
        }
        let next = if pending.is_none() {
            target
        } else {
            target.max(now + chrono::Duration::seconds(1))
        };
        Ok(Some(next.min(deadline)))
    }

    async fn extend_lease(
        &self,
        tx: &mut WriteTx,
        job: &mut Job,
        now: DateTime<Utc>,
    ) -> Result<()> {
        let lease = chrono_of(job.cfg.investigations.lease);
        if job.lease.leased_until - now < lease / 2 {
            job.lease =
                Investigations::renew(tx, &self.inner.tenant, job.id(), &job.lease, now + lease)
                    .await
                    .map_err(err_state)?;
        }
        Ok(())
    }

    async fn write_finding(
        &self,
        tx: &mut WriteTx,
        fid: &sfd_contracts::FindingId,
        update: Option<FindingUpdate>,
        analysis: Option<AnalysisState>,
        actor: RevisionActor,
    ) -> Result<bool> {
        Ok(
            Box::pin(self.write_finding_with(tx, fid, update, analysis, actor, None))
                .await?
                .0,
        )
    }

    async fn write_finding_with(
        &self,
        tx: &mut WriteTx,
        fid: &sfd_contracts::FindingId,
        update: Option<FindingUpdate>,
        analysis: Option<AnalysisState>,
        actor: RevisionActor,
        disposition: Option<sfd_contracts::finding::Disposition>,
    ) -> Result<(bool, Option<String>)> {
        let t = &self.inner.tenant;
        let u = update.unwrap_or_default();
        if disposition.is_some() {
            let r = sfd_findings::apply_update_in_with(
                tx,
                t,
                &self.inner.routing,
                fid,
                None,
                u.clone(),
                analysis,
                actor.clone(),
                sfd_findings::UpdateOptions {
                    set_disposition: disposition,
                    ..sfd_findings::UpdateOptions::default()
                },
            )
            .await;
            match r {
                Ok(_) => return Ok((true, None)),
                Err(sfd_findings::LifecycleError::NotFound(_)) => return Ok((false, None)),
                Err(sfd_findings::LifecycleError::Invalid(m))
                    if m.starts_with(sfd_findings::DISPOSITION_REFUSED_ERROR) =>
                {
                    let code = m.rsplit(": ").next().unwrap_or("refused").to_owned();
                    let done =
                        Box::pin(self.write_finding_with(tx, fid, Some(u), analysis, actor, None))
                            .await?
                            .0;
                    return Ok((done, Some(code)));
                }
                Err(_) => {
                    let done =
                        Box::pin(self.write_finding_with(tx, fid, Some(u), analysis, actor, None))
                            .await?
                            .0;
                    return Ok((done, Some("update_refused".to_owned())));
                }
            }
        }
        let r = sfd_findings::apply_update_in(
            tx,
            t,
            &self.inner.routing,
            fid,
            None,
            u.clone(),
            analysis,
            actor.clone(),
        )
        .await;
        Ok((
            self.finding_write_result(tx, fid, r, u, analysis, actor)
                .await?,
            None,
        ))
    }

    async fn finding_write_result(
        &self,
        tx: &mut WriteTx,
        fid: &sfd_contracts::FindingId,
        r: std::result::Result<Finding, sfd_findings::LifecycleError>,
        u: FindingUpdate,
        analysis: Option<AnalysisState>,
        actor: RevisionActor,
    ) -> Result<bool> {
        let t = &self.inner.tenant;
        match r {
            Ok(_) => Ok(true),
            Err(sfd_findings::LifecycleError::NotFound(_)) => Ok(false),
            Err(sfd_findings::LifecycleError::Invalid(m))
                if m.starts_with(sfd_findings::SEVERITY_FLOOR_ERROR) && u.severity.is_some() =>
            {
                tracing::warn!(finding = %fid, "severity below the rule floor refused; applied without it");
                let mut u = u;
                u.severity = None;
                sfd_findings::apply_update_in(
                    tx,
                    t,
                    &self.inner.routing,
                    fid,
                    None,
                    u,
                    analysis,
                    actor,
                )
                .await?;
                Ok(true)
            }
            // This engine's updates carry no status change (a model never closes a finding), so
            // this cannot happen; if it ever does it is recorded, not fatal.
            Err(sfd_findings::LifecycleError::Invalid(m))
                if m.starts_with(sfd_findings::OPERATOR_REQUIRED_ERROR) =>
            {
                tracing::error!(finding = %fid, "findings lifecycle refused the update as operator-only; recorded, investigation continues");
                self.inner
                    .repo
                    .bump(tx, "finding/operator_required_refused", 1)
                    .await?;
                Ok(true)
            }
            Err(e) => Err(e.into()),
        }
    }

    async fn commit(&self, job: &mut Job, mut tx: WriteTx, point: &str) -> Result<()> {
        let now = tx.now();
        let t = &self.inner.tenant;
        if job.inv.status == InvestigationStatus::Running
            || job.inv.status.is_terminal() && job.inv.completed_at == Some(now)
        {
            let d = (now - job.run.last_progress_at).num_seconds().max(0) as u64;
            job.inv.budget.used.wall_clock_seconds =
                job.inv.budget.used.wall_clock_seconds.saturating_add(d);
        }
        job.run.last_progress_at = now;
        self.extend_lease(&mut tx, job, now).await?;
        let state = serde_json::to_value(&job.run)
            .map_err(|e| InvestigationError::Corrupt(e.to_string()))?;
        let stored = Investigations::update_with(
            &mut tx,
            t,
            job.version,
            &job.inv,
            &job.lease,
            &CheckpointExtras {
                working_state: Some(&state),
                consumed_operator_requests: job.consumed_requests.take(),
            },
        )
        .await
        .map_err(err_state)?;
        job.version = stored.queue.version;
        job.inv = stored.investigation;
        if self.inner.hooks.fire(point) {
            drop(tx);
            return Err(InvestigationError::InjectedCrash(point.to_owned()));
        }
        tx.commit().await?;
        Ok(())
    }

    async fn commit_wait(
        &self,
        job: &mut Job,
        mut tx: WriteTx,
        wake: Option<DateTime<Utc>>,
    ) -> Result<()> {
        let t = self.inner.tenant.clone();
        let now = tx.now();
        job.run.last_progress_at = now;
        let state = serde_json::to_value(&job.run)
            .map_err(|e| InvestigationError::Corrupt(e.to_string()))?;
        let stored = Investigations::update_with(
            &mut tx,
            &t,
            job.version,
            &job.inv,
            &job.lease,
            &CheckpointExtras {
                working_state: Some(&state),
                consumed_operator_requests: job.consumed_requests.take(),
            },
        )
        .await
        .map_err(err_state)?;
        job.version = stored.queue.version;
        job.inv = stored.investigation;
        if let Phase::AwaitApproval { escalation_id } = &job.run.phase {
            Investigations::await_escalation(&mut tx, &t, job.id(), escalation_id).await?;
        }
        if let Some(w) = wake {
            Investigations::wake(&mut tx, &t, job.id(), w).await?;
        }
        Investigations::release(&mut tx, &t, job.id(), &job.lease, None)
            .await
            .map_err(err_state)?;
        tx.commit().await?;
        Ok(())
    }

    fn actor(&self, job: &Job, model: Option<String>) -> RevisionActor {
        RevisionActor::ModelStage {
            stage: job.stage_id(),
            model,
        }
    }

    async fn finish(
        &self,
        job: &mut Job,
        status: InvestigationStatus,
        analysis: AnalysisState,
        incomplete: Option<IncompleteReason>,
        why: &str,
        update: Option<(FindingUpdate, Option<String>)>,
    ) -> Result<()> {
        let mut tx = self.inner.store.begin_write().await?;
        self.finish_in(&mut tx, job, status, analysis, incomplete, why, update)
            .await?;
        self.commit(job, tx, crate::engine::points::FINISH).await
    }

    #[allow(clippy::too_many_arguments)]
    async fn finish_in(
        &self,
        tx: &mut WriteTx,
        job: &mut Job,
        status: InvestigationStatus,
        analysis: AnalysisState,
        incomplete: Option<IncompleteReason>,
        why: &str,
        update: Option<(FindingUpdate, Option<String>)>,
    ) -> Result<()> {
        let now = tx.now();
        let t = self.inner.tenant.clone();
        let swarm_pending = job
            .run
            .swarm
            .as_mut()
            .and_then(|s| s.pending.take())
            .is_some();
        if job.run.pending_call.take().is_some() || swarm_pending {
            for s in job
                .inv
                .step_records
                .iter_mut()
                .filter(|s| s.outcome == StepOutcome::InProgress)
            {
                s.outcome = StepOutcome::Ambiguous;
                s.finished_at = Some(now);
                s.detail = Some(format!(
                    "{}; outcome unknown after a worker loss; not dispatched again: the investigation ended ({why})",
                    s.detail.clone().unwrap_or_default()
                ));
            }
        }
        let mut followup = false;
        let pending_ops = Investigations::operator_requests(tx, &t, job.id()).await?;
        if let Some(last) = pending_ops.last() {
            job.consumed_requests = Some(last.seq);
        }
        if let Some(by) = pending_ops
            .iter()
            .rev()
            .find(|r| r.kind == OPERATOR_DEEPER)
            .map(|r| r.requested_by.clone())
            && let Some(fid) = job.run.finding_id.clone()
            && let Some(f) = Findings::get(tx, &t, &fid).await?
        {
            let req = crate::planner::EnqueueRequest {
                finding: Some(f),
                observation: None,
                trigger: sfd_contracts::investigation::Trigger::Manual {
                    requested_by: by.clone(),
                },
                incarnation: format!("deeper:{}", job.id()),
                mandatory: job.run.mandatory,
                operator: Some(by),
                entities: Vec::new(),
                time_range: None,
                pack: None,
                actor: "sfd:operator-request".into(),
            };
            let out = self.enqueue_in(tx, req).await?;
            job.run
                .note(format!("follow-up for the operator's request: {out:?}"));
            followup = matches!(out, crate::planner::EnqueueOutcome::Created(_));
        }
        if let Some(fid) = job.run.finding_id.clone() {
            let (u, model) = match update {
                Some((u, m)) => (Some(u), m),
                None => (None, None),
            };
            let actor = self.actor(job, model);
            let state = if followup {
                AnalysisState::Pending
            } else {
                analysis
            };
            let pending = job.pending_disposition.take();
            if followup && pending.is_some() {
                if let Some(o) = job.run.dispositions.last_mut() {
                    o.honoured = false;
                    o.reason = "follow_up_requested".into();
                    o.basis = None;
                }
                Box::pin(self.disposition_refused(tx, job, "follow_up_requested", None, now))
                    .await?;
            }
            let disposition = pending.filter(|_| !followup);
            let honoured = disposition.clone();
            let (written, refused) =
                Box::pin(self.write_finding_with(tx, &fid, u, Some(state), actor, disposition))
                    .await?;
            match written {
                true => {
                    if !job.inv.result_refs.contains(&fid) {
                        job.inv.result_refs.push(fid.clone());
                    }
                }
                false => job.run.note("the finding no longer exists (retention)"),
            }
            if let Some(d) = honoured {
                Box::pin(self.disposition_written(tx, job, &d, written, refused, now)).await?;
            }
        }
        job.pending_disposition = None;
        if job.inv.status == InvestigationStatus::Waiting
            && !matches!(
                status,
                InvestigationStatus::Completed | InvestigationStatus::Cancelled
            )
        {
            job.inv.resume(now)?;
        }
        if job.inv.status == InvestigationStatus::Queued && status != InvestigationStatus::Cancelled
        {
            job.inv.start(now)?;
        }
        let incomplete = incomplete.filter(|r| r.required_status() == status);
        job.inv.finish(status, incomplete, now)?;
        let mut s = step(StepKind::Validation, now, StepOutcome::Succeeded);
        s.detail = Some(format!(
            "finished: {}; finding analysis {}; {why}",
            status.as_str(),
            serde_json::to_value(analysis)
                .ok()
                .and_then(|v| v.as_str().map(str::to_owned))
                .unwrap_or_default()
        ));
        s.output_refs = job.run.finding_id.iter().map(|f| f.to_string()).collect();
        job.inv.push_step(s);
        job.run.outcome = Some(OutcomeRecord {
            status,
            analysis_state: analysis,
            incomplete_reason: job.inv.incomplete_reason,
            reason: why.to_owned(),
            at: now,
        });
        job.run.phase = Phase::Done;
        job.run.pending_call = None;
        job.run.decision = None;
        if let Some(s) = job.run.swarm.as_mut() {
            s.pending = None;
        }
        if let Some(fid) = job.run.finding_id.clone() {
            let material = Box::pin(self.knowledge_material(job)).await?;
            let last = job.run.assessments.last();
            let contribution = sfd_state::CaseContribution {
                investigation_id: Some(job.id().to_string()),
                model_conclusion: Some(sfd_state::ModelConclusion {
                    decision: why.chars().take(64).collect(),
                    summary: last.map(|a| {
                        packet::untrusted_text(&a.rationale, sfd_state::MAX_CONCLUSION_CHARS)
                    }),
                    stage: Some(job.stage_label()),
                    model: None,
                    at: now,
                }),
                signal_types: material.signal_types,
                indicators: material.indicators.into_keys().collect(),
            };
            sfd_state::Cases::refresh(tx, &t, &fid, Some(&contribution)).await?;
        }
        let r = &self.inner.repo;
        r.bump(tx, &format!("completed/{}", status.as_str()), 1)
            .await?;
        r.bump(
            tx,
            &format!(
                "analysis/{}",
                serde_json::to_value(analysis)
                    .ok()
                    .and_then(|v| v.as_str().map(str::to_owned))
                    .unwrap_or_default()
            ),
            1,
        )
        .await?;
        r.bump(tx, &format!("outcome/{why}"), 1).await?;
        if status == InvestigationStatus::BudgetExhausted {
            r.bump(tx, "budget_exhausted", 1).await?;
        }
        if let Some(e) = job.run.active_escalation.take()
            && let Some(se) = Escalations::get(tx, &t, &e).await?
            && let Some(d) = &se.decision
            && matches!(
                d.status,
                EscalationStatus::Pending | EscalationStatus::Dispatched
            )
        {
            let next = if d.status == EscalationStatus::Dispatched
                && status == InvestigationStatus::Completed
            {
                EscalationStatus::Completed
            } else {
                EscalationStatus::Cancelled
            };
            if d.status.can_transition_to(next) {
                Escalations::set_status(tx, &t, &e, next).await?;
            }
        }
        Ok(())
    }

    async fn finish_cancelled(&self, job: &mut Job) -> Result<()> {
        let mut tx = self.inner.store.begin_write().await?;
        let t = self.inner.tenant.clone();
        if let Phase::AwaitApproval { escalation_id } = &job.run.phase {
            Escalations::decide(
                &mut tx,
                &t,
                escalation_id,
                &Approval {
                    verdict: ApprovalVerdict::Reject,
                    actor: "sfd:investigation-cancelled".into(),
                    reason_codes: vec![gate::code("investigation_cancelled")],
                    comment: None,
                },
            )
            .await?;
        }
        let analysis = if job.run.finding_id.is_some() {
            AnalysisState::Incomplete
        } else {
            AnalysisState::NotRequested
        };
        self.finish_in(
            &mut tx,
            job,
            InvestigationStatus::Cancelled,
            analysis,
            Some(IncompleteReason::OperatorCancelled),
            "cancelled",
            None,
        )
        .await?;
        self.commit(job, tx, points::FINISH).await
    }

    async fn expire_wait(&self, job: &mut Job) -> Result<()> {
        let now = self.now();
        let mut tx = self.inner.store.begin_write().await?;
        let t = self.inner.tenant.clone();
        if let Phase::AwaitApproval { escalation_id } = &job.run.phase {
            let _ = Escalations::decide(
                &mut tx,
                &t,
                escalation_id,
                &Approval {
                    verdict: ApprovalVerdict::Reject,
                    actor: "sfd:approval-expiry".into(),
                    reason_codes: vec![gate::code("approval_expired")],
                    comment: None,
                },
            )
            .await?;
        }
        if job.inv.status == InvestigationStatus::Waiting {
            job.inv.expire_wait(now)?;
            let reason = job.inv.waiting_reason;
            let fid = job.run.finding_id.clone();
            if let Some(fid) = fid {
                let actor = self.actor(job, None);
                self.write_finding(&mut tx, &fid, None, Some(AnalysisState::Incomplete), actor)
                    .await?;
            }
            let mut s = step(StepKind::Wait, now, StepOutcome::TimedOut);
            s.detail = Some(format!(
                "wait expired ({}); finding marked incomplete",
                reason
                    .and_then(|r| serde_json::to_value(r).ok())
                    .and_then(|v| v.as_str().map(str::to_owned))
                    .unwrap_or_default()
            ));
            job.inv.push_step(s);
            job.run.outcome = Some(OutcomeRecord {
                status: InvestigationStatus::Completed,
                analysis_state: AnalysisState::Incomplete,
                incomplete_reason: Some(IncompleteReason::WaitExpired),
                reason: "wait_expired".into(),
                at: now,
            });
            job.run.phase = Phase::Done;
            job.run.active_escalation = None;
            let r = &self.inner.repo;
            r.bump(&mut tx, "completed/completed", 1).await?;
            r.bump(&mut tx, "analysis/incomplete", 1).await?;
            r.bump(&mut tx, "outcome/wait_expired", 1).await?;
            return self.commit(job, tx, points::FINISH).await;
        }
        drop(tx);
        Ok(())
    }

    async fn admit(&self, job: &mut Job) -> Result<Flow> {
        let now = self.now();
        if job.inv.status == InvestigationStatus::Queued
            && let Some(until) = self.settle_until(job, now).await?
        {
            let mut tx = self.inner.store.begin_write().await?;
            Investigations::release(
                &mut tx,
                &self.inner.tenant,
                job.id(),
                &job.lease,
                Some(until),
            )
            .await
            .map_err(err_state)?;
            tx.commit().await?;
            return Ok(Flow::Yield);
        }
        let mut tx = self.inner.store.begin_write().await?;
        if job.inv.status == InvestigationStatus::Queued {
            job.inv.start(now)?;
        }
        job.inv.config_revision = job.pinned.revision().clone();
        job.run.pinned_revision = Some(job.pinned.revision().clone());
        let requests =
            Investigations::operator_requests(&mut tx, &self.inner.tenant, job.id()).await?;
        if let Some(last) = requests.last() {
            job.consumed_requests = Some(last.seq);
        }
        if requests.iter().any(|r| r.kind == MANDATORY_OBSERVATION) {
            job.run.mandatory = true;
            if job
                .cfg
                .escalation
                .mandatory_triggers
                .contains(&crate::config::MandatoryTrigger::MandatoryRule)
                && !job.run.forced.iter().any(|f| {
                    matches!(f, ForcedReason::Trigger { trigger } if trigger == "mandatory_rule")
                })
            {
                job.run.forced.push(ForcedReason::Trigger {
                    trigger: "mandatory_rule".into(),
                });
            }
        }
        for r in requests.iter().filter(|r| r.kind == OPERATOR_DEEPER) {
            if !job
                .run
                .forced
                .iter()
                .any(|f| matches!(f, ForcedReason::Operator { .. }))
            {
                job.run.forced.push(ForcedReason::Operator {
                    requested_by: r.requested_by.clone(),
                });
            }
        }
        let r = job.resolved.clone().expect("resolved before admission");
        let mut s = step(StepKind::Validation, now, StepOutcome::Succeeded);
        s.detail = Some(format!(
            "admitted: investigator {}@{} role {}; priority {}; group {}; limits tokens {} tools {} wall {}s lookback {}s; config {}",
            r.id,
            r.version,
            r.role,
            job.run.priority.as_str(),
            job.run.group,
            job.inv.budget.limits.max_model_tokens,
            job.inv.budget.limits.max_tool_calls,
            job.inv.budget.limits.max_wall_clock_seconds,
            job.inv.budget.limits.max_query_lookback_seconds,
            job.inv.config_revision
        ));
        job.inv.push_step(s);
        job.run.last_progress_at = now;
        if !r.escalate_when.is_empty()
            && job.run.pack_context.is_empty()
            && let Some(fid) = job.run.finding_id.clone()
            && let Some(f) = Findings::get(&mut tx, &self.inner.tenant, &fid).await?
        {
            for p in &r.escalate_when {
                match p {
                    crate::investigator::EscalationPredicate::RelatedSignalWithin {
                        signals,
                        within,
                    } => {
                        let found = related_observations(
                            &mut tx,
                            &self.inner.tenant,
                            &f,
                            signals,
                            *within,
                            4,
                            &job.inv.observation_refs,
                            &self.visibility(job),
                        )
                        .await?;
                        for o in &found {
                            job.run.pack_context.push(context_statement(o, &f));
                            job.run.pack_context_classification = Some(
                                job.run
                                    .pack_context_classification
                                    .map_or(o.classification, |c| c.join(o.classification)),
                            );
                        }
                        if !found.is_empty() {
                            job.run.forced.push(ForcedReason::PackContext {
                                predicate: "related_signal_within".into(),
                            });
                            let mut s = step(StepKind::Validation, now, StepOutcome::Succeeded);
                            s.detail = Some(format!(
                                "pack context trigger: related_signal_within matched {} observation(s) ({}); deeper analysis recommended after triage",
                                found.len(),
                                found
                                    .iter()
                                    .map(|o| o.signal_type.as_str())
                                    .collect::<Vec<_>>()
                                    .join(", ")
                            ));
                            s.input_refs =
                                found.iter().map(|o| o.observation_id.to_string()).collect();
                            job.inv.push_step(s);
                            self.inner
                                .repo
                                .bump(&mut tx, "escalation/pack_context_trigger", 1)
                                .await?;
                        }
                    }
                }
            }
        }
        let operator = job.run.forced.iter().find_map(|f| match f {
            ForcedReason::Operator { requested_by } => Some(requested_by.clone()),
            _ => None,
        });
        if job.cfg.escalation.mode == crate::config::CascadeMode::AlwaysStrong
            && job.cfg.escalation.enabled
            && job.run.finding_id.is_some()
            && !job.run.forced_requested
        {
            job.run.forced_requested = true;
            let cap = r.deep_capability.clone();
            self.new_escalation(
                &mut tx,
                job,
                EscalationOrigin {
                    kind: EscalationOriginKind::HostPolicy,
                    id: Some("evaluation_always_strong".into()),
                },
                cap,
                vec![gate::code("evaluation_always_strong")],
                "Evaluation setting always_strong: the stronger stage analyses every investigated finding.".into(),
                Vec::new(),
                true,
            )
            .await?;
        } else if let Some(by) = operator
            && !job.run.forced_requested
        {
            job.run.forced_requested = true;
            let cap = r.deep_capability.clone();
            self.new_escalation(
                &mut tx,
                job,
                EscalationOrigin {
                    kind: EscalationOriginKind::Operator,
                    id: Some(by),
                },
                cap,
                vec![gate::code("operator_request")],
                "Deeper analysis requested by an operator.".into(),
                Vec::new(),
                true,
            )
            .await?;
        } else {
            job.run.phase = Phase::Call;
        }
        self.commit(job, tx, points::ADMIT).await?;
        Ok(Flow::Continue)
    }

    #[allow(clippy::too_many_arguments)]
    async fn new_escalation(
        &self,
        tx: &mut WriteTx,
        job: &mut Job,
        origin: EscalationOrigin,
        capability: CapabilityName,
        reason_codes: Vec<ReasonCode>,
        summary: String,
        evidence: Vec<EvidenceId>,
        forced: bool,
    ) -> Result<EscalationId> {
        let now = tx.now();
        let id = escalation_id(job.id(), job.run.escalation_seq);
        let req = EscalationRequest {
            schema_version: SchemaVersion::CURRENT,
            escalation_id: id.clone(),
            tenant_id: self.inner.tenant.clone(),
            investigation_id: job.id().clone(),
            observation_refs: job.inv.observation_refs.clone(),
            from_stage: job.stage_id(),
            requested_capability: capability,
            reason_codes: if reason_codes.is_empty() {
                vec![gate::code("unspecified")]
            } else {
                reason_codes
            },
            reason_summary: bound_str(&summary, 1000),
            severity_estimate: None,
            uncertainty: sfd_contracts::Uncertainty::Unknown,
            evidence_refs: evidence,
            missing_evidence: Vec::new(),
            created_at: now,
            config_revision: job.inv.config_revision.clone(),
            origin,
            classification: if job.run.packet_classification.is_unknown() {
                job.inv.classification
            } else {
                job.run.packet_classification
            },
        };
        self.store_escalation(tx, job, req, forced).await?;
        Ok(id)
    }

    async fn store_escalation(
        &self,
        tx: &mut WriteTx,
        job: &mut Job,
        req: EscalationRequest,
        forced: bool,
    ) -> Result<()> {
        let now = tx.now();
        let id = req.escalation_id.clone();
        let origin = req.origin.kind;
        let ext = EscalationExt {
            forced,
            ..EscalationExt::default()
        };
        let ext_v =
            serde_json::to_value(&ext).map_err(|e| InvestigationError::Corrupt(e.to_string()))?;
        Escalations::request_with(tx, &self.inner.tenant, &req, None, Some(&ext_v)).await?;
        job.run.escalation_seq += 1;
        if !job.run.escalations.contains(&id) {
            job.run.escalations.push(id.clone());
        }
        let mut s = step(StepKind::Escalation, now, StepOutcome::Succeeded);
        s.escalation_id = Some(id.clone());
        s.detail = Some(format!(
            "escalation requested by {}: {}; reasons {}",
            serde_json::to_value(origin)
                .ok()
                .and_then(|v| v.as_str().map(str::to_owned))
                .unwrap_or_default(),
            req.requested_capability,
            req.reason_codes
                .iter()
                .map(|r| r.as_str())
                .collect::<Vec<_>>()
                .join(",")
        ));
        s.input_refs = req.evidence_refs.iter().map(|e| e.to_string()).collect();
        job.inv.push_step(s);
        self.inner
            .repo
            .bump(
                tx,
                &format!(
                    "escalation/requested/{}",
                    serde_json::to_value(origin)
                        .ok()
                        .and_then(|v| v.as_str().map(str::to_owned))
                        .unwrap_or_default()
                ),
                1,
            )
            .await?;
        job.run.phase = Phase::Gate { escalation_id: id };
        Ok(())
    }

    async fn packet_for(&self, job: &Job) -> Result<(Packet, Vec<Offered>, Option<Finding>)> {
        let m = Box::pin(self.material(job)).await?;
        let stage = job.stage_label();
        let packet = match job.run.swarm.as_ref().filter(|s| s.lead_stage(&stage)) {
            Some(sw) => self.lead_packet(job, &m, sw, &stage),
            None => packet::build(&self.packet_input(job, &m, &stage)),
        };
        Ok((packet, m.offered, m.finding))
    }

    async fn material(&self, job: &Job) -> Result<Material> {
        let t = &self.inner.tenant;
        let r = job.resolved.as_ref().expect("resolved");
        let mut conn = self.inner.store.read().await?;
        let finding = match &job.run.finding_id {
            Some(f) => Findings::get(&mut conn, t, f).await?,
            None => None,
        };
        let mut observations = Vec::new();
        for o in &job.inv.observation_refs {
            if let Some(obs) = Observations::get(&mut conn, t, o).await? {
                observations.push(obs);
            }
        }
        let mut entity_refs: Vec<sfd_contracts::EntityRef> = job.inv.scope.entities.clone();
        if let Some(f) = &finding {
            for e in &f.entities {
                if !entity_refs.contains(e) {
                    entity_refs.push(e.clone());
                }
            }
        }
        entity_refs.sort();
        let mut entities = Vec::new();
        if r.packet.include_entity_baselines {
            for e in entity_refs.iter().take(8) {
                if let Some(ent) = Entities::get(&mut conn, t, e).await? {
                    entities.push(ent);
                }
            }
        }
        let mut prov: BTreeMap<EvidenceId, EvidenceInput> = BTreeMap::new();
        let mut add = |id: &EvidenceId,
                       ents: &[sfd_contracts::EntityRef],
                       hint: Option<sfd_contracts::common::TimeRange>,
                       by: Option<String>| {
            let e = prov.entry(id.clone()).or_insert_with(|| EvidenceInput {
                record: None,
                evidence_id: id.clone(),
                entities: Vec::new(),
                time_hint: hint,
                gathered_by: by,
            });
            for x in ents {
                if !e.entities.contains(x) {
                    e.entities.push(x.clone());
                }
            }
        };
        if let Some(f) = &finding {
            let hint =
                sfd_contracts::common::TimeRange::new(f.first_observed_at, f.last_observed_at).ok();
            for id in &f.evidence_refs {
                add(id, &f.entities, hint, None);
            }
        }
        for o in &observations {
            for id in &o.evidence_refs {
                add(id, &o.entities, Some(o.window), None);
            }
        }
        for g in &job.run.gathered {
            add(
                &g.evidence_id,
                &g.entities,
                g.time_range,
                Some(g.capability.clone()),
            );
        }
        let (related, related_note) = match (&r.packet.entity_observations, &finding) {
            (Some(spec), Some(f)) => {
                let found = related_observations(
                    &mut conn,
                    t,
                    f,
                    &spec.signals,
                    spec.within,
                    spec.max_items(),
                    &job.inv.observation_refs,
                    &self.visibility(job),
                )
                .await?;
                for o in &found {
                    for id in &o.evidence_refs {
                        add(id, &o.entities, Some(o.window), None);
                    }
                }
                let note = format!(
                    "related observations on the same entity: signals {} within {} of the finding window ({} found)",
                    spec.signals
                        .iter()
                        .map(|x| x.as_str())
                        .collect::<Vec<_>>()
                        .join(", "),
                    spec.within,
                    found.len()
                );
                (found, Some(note))
            }
            _ => (Vec::new(), None),
        };
        let ids: Vec<EvidenceId> = prov.keys().cloned().collect();
        let set = EvidenceStore::get_many(&mut conn, t, &ids).await?;
        for rec in set.records {
            if let Some(p) = prov.get_mut(&rec.evidence_id) {
                p.record = Some(rec);
            }
        }
        let bd = &job.cfg.investigations.benign_disposition;
        let mut host_facts: Vec<packet::HostFactPart> = Vec::new();
        let mut disposition_offered = false;
        if let (Some(f), Some(occ)) = (&finding, crate::facts::occurrence_of(&observations)) {
            let th = crate::facts::Thresholds::from(bd);
            let mut supported = false;
            if let Some(fact) = Box::pin(crate::facts::recurrence(
                &mut conn,
                t,
                f,
                occ,
                &job.inv.observation_refs,
                &self.visibility(job),
                &th,
            ))
            .await?
            {
                supported |= fact.supports(&th).is_ok();
                host_facts.push(packet::HostFactPart {
                    packet_ref: crate::facts::RECURRENCE_REF.to_owned(),
                    kind: packet::HostFactKind::Recurrence,
                    data: fact.render(&th),
                    classification: fact.classification,
                });
            }
            for c in Box::pin(crate::facts::changes(
                &mut conn,
                t,
                f,
                occ,
                &bd.context_sources,
                crate::config::chrono_of(bd.max_change_window),
            ))
            .await?
            {
                supported |= bd.change_records;
                host_facts.push(packet::HostFactPart {
                    packet_ref: c.packet_ref.clone(),
                    kind: packet::HostFactKind::ChangeRecord {
                        change_id: c.record.change_id.clone(),
                    },
                    data: c.render(),
                    classification: c.classification(),
                });
            }
            disposition_offered = bd.enabled
                && supported
                && !job.run.mandatory
                && sfd_findings::disposition::guard(&mut conn, t, f)
                    .await?
                    .is_none();
        }
        let pl = &job.cfg.investigations.priority_lowering;
        let mut priority_lowering = Vec::new();
        if let Some(f) = finding
            .as_ref()
            .filter(|f| pl.enabled && !job.run.mandatory && f.severity <= pl.max_severity)
            && sfd_findings::disposition::guard_low_priority(&mut conn, t, f)
                .await?
                .is_none()
        {
            priority_lowering = pl.classes.clone();
        }
        let has_indicators = finding.as_ref().is_some_and(|f| {
            let records: Vec<sfd_contracts::Evidence> =
                prov.values().filter_map(|p| p.record.clone()).collect();
            !crate::knowledge::indicators_of(Some(f), &observations, &records).is_empty()
        });
        let (incident, sibling_signals) = match &finding {
            Some(f) => Box::pin(self.incident_part(&mut conn, job, f)).await?,
            None => (None, Vec::new()),
        };
        let mut knowledge_parts = Vec::new();
        let mut proposed_facts_offered = false;
        if let (Some(k), Some(f)) = (self.inner.queries.knowledge(), &finding) {
            let records: Vec<sfd_contracts::Evidence> =
                prov.values().filter_map(|p| p.record.clone()).collect();
            let indicators = crate::knowledge::indicators_of(Some(f), &observations, &records);
            let occ = crate::facts::occurrence_of(&observations);
            let subject = occ.and_then(|o| crate::facts::subject_of(f, o));
            let signals: Vec<String> = {
                let mut v: Vec<String> = observations
                    .iter()
                    .map(|o| o.signal_type.to_string())
                    .collect();
                v.sort();
                v.dedup();
                v
            };
            knowledge_parts = Box::pin(crate::knowledge::packet_parts(
                k,
                &mut conn,
                f,
                subject.as_ref(),
                occ.map_or(f.classification, |o| o.classification),
                &signals,
                &indicators,
                &self.visibility(job),
                job.id().as_str(),
                self.now(),
            ))
            .await?;
            let pf = &k.config().proposed_facts;
            proposed_facts_offered = pf.enabled
                && subject.is_some()
                && (job.run.proposed_fact_calls.len() as u32) < pf.max_per_investigation;
        }
        drop(conn);
        let offered = self
            .inner
            .queries
            .allowed(r, &job.cfg.investigations.query)
            .await;
        Ok(Material {
            finding,
            observations,
            entities,
            evidence: prov.into_values().collect(),
            related,
            related_note,
            host_facts,
            disposition_offered,
            priority_lowering,
            knowledge: knowledge_parts,
            proposed_facts_offered,
            offered,
            has_indicators,
            incident,
            sibling_signals,
        })
    }

    fn packet_input<'a>(&self, job: &'a Job, m: &'a Material, stage: &'a str) -> PacketInput<'a> {
        let r = job.resolved.as_ref().expect("resolved");
        let offered = &m.offered;
        let indicator_selection = offered.iter().any(|o| {
            o.capability.scope == crate::query::BUILTIN_SCOPE
                && crate::knowledge::indicator_kinds(o.capability.name.as_str()).is_some()
        });
        let esc = &job.cfg.escalation;
        let mut allowed_steps = vec!["dismiss", "emit_finding", "abstain"];
        let b = &job.inv.budget;
        if !offered.is_empty()
            && job.run.evidence_rounds < job.cfg.investigations.triage.max_evidence_rounds
            && b.used.tool_calls < b.limits.max_tool_calls
        {
            allowed_steps.push("gather_evidence");
        }
        let allowed_gather = allowed_steps.contains(&"gather_evidence");
        // Offered only when a stronger stage exists after the current one.
        let stronger = (0..esc.stages.len()).any(|i| job.stage_index().is_none_or(|c| i > c));
        if esc.enabled
            && stronger
            && job.run.escalations_used < esc.max_escalations_per_investigation
        {
            allowed_steps.push("request_escalation");
        }
        let prior = job.run.prior.as_ref().map(|p| PriorStage {
            stage: p.stage.clone(),
            reason_codes: p.reason_codes.clone(),
            missing_evidence: p.missing_evidence.clone(),
            rationale: p.rationale.clone(),
            classification: if p.classification.is_unknown() {
                job.run.packet_classification
            } else {
                p.classification
            },
        });
        PacketInput {
            investigation_id: job.id().as_str(),
            stage,
            finding: m.finding.as_ref(),
            finding_revision: m.finding.as_ref().map(|f| f.revision),
            observations: m.observations.clone(),
            entities: m.entities.clone(),
            evidence: m.evidence.clone(),
            capabilities: offered.iter().map(|o| o.capability.clone()).collect(),
            already_run: {
                let mut v: Vec<String> = job
                    .run
                    .gathered
                    .iter()
                    .map(|g| g.capability.clone())
                    .collect();
                v.sort();
                v.dedup();
                v
            },
            allowed_steps,
            prior,
            instructions: &r.instructions,
            instruction_classification: r.instruction_classification,
            instruction_name: &r.id,
            limits: {
                let mut l = r.packet.limits;
                if let Some(b) = job.run.packet_bytes_override {
                    l.max_packet_bytes = l.max_packet_bytes.min(b);
                }
                l
            },
            include_entity_baselines: r.packet.include_entity_baselines,
            include_related_observations: r.packet.include_related_observations,
            related_entity_observations: m.related.clone(),
            related_note: m.related_note.clone(),
            host_context: if job.stage_index().is_some() {
                job.run.pack_context.clone()
            } else {
                Vec::new()
            },
            host_context_classification: job
                .run
                .pack_context_classification
                .unwrap_or(sfd_contracts::Classification::Unknown),
            host_facts: m.host_facts.clone(),
            disposition_offered: m.disposition_offered,
            priority_lowering: m.priority_lowering.clone(),
            knowledge: m.knowledge.clone(),
            indicator_selection: indicator_selection && allowed_gather,
            proposed_facts_offered: m.proposed_facts_offered,
            preamble: None,
            role: None,
            incident: m.incident.clone(),
            schema: packet::PacketSchema::Triage,
        }
    }

    fn visibility(&self, job: &Job) -> crate::query::ReaderVisibility {
        let ic = &job.cfg.investigations;
        let pack = job
            .resolved
            .as_ref()
            .and_then(|r| r.pack.clone())
            .or_else(|| job.inv.scope.pack_id.clone());
        let deployment_level = job.resolved.as_ref().is_none_or(|r| r.pack.is_none());
        crate::query::ReaderVisibility {
            signals: pack
                .as_ref()
                .map(|p| ic.cross_pack_reads.signals_for(p))
                .unwrap_or_default(),
            pack,
            all: deployment_level && ic.builtin_full_visibility,
            context_sources: ic.benign_disposition.context_sources.clone(),
        }
    }

    fn role_for(&self, job: &Job, hosted_allowed: bool) -> String {
        let Some(si) = job.stage_index() else {
            return job
                .resolved
                .as_ref()
                .map(|r| r.role.clone())
                .unwrap_or_default();
        };
        let stage = &job.cfg.escalation.stages[si];
        let zones: Vec<Option<sfd_inference::config::TrustZoneConfig>> = stage
            .routes
            .iter()
            .map(|r| {
                job.cfg
                    .inference
                    .providers
                    .get(&r.provider)
                    .map(|p| p.trust_zone)
            })
            .collect();
        let hosted = sfd_inference::config::TrustZoneConfig::ExternalHosted;
        let has_hosted = zones.contains(&Some(hosted));
        let has_other = zones.iter().any(|z| *z != Some(hosted));
        if hosted_allowed || !has_hosted || !has_other {
            stage_role(&stage.id, true)
        } else {
            stage_role(&stage.id, false)
        }
    }

    fn max_output(&self, job: &Job) -> u32 {
        let base = match job.stage_index() {
            Some(i) => job.cfg.escalation.stages[i].max_output_tokens,
            None => job.cfg.investigations.triage.max_output_tokens,
        };
        let r = job.resolved.as_ref().expect("resolved");
        let left_gen = r
            .limits
            .max_generated_tokens
            .saturating_sub(job.run.generated_tokens);
        let b = &job.inv.budget;
        let left_all = b
            .limits
            .max_model_tokens
            .saturating_sub(b.used.model_tokens);
        u32::try_from(u64::from(base).min(left_gen).min(left_all).max(1)).unwrap_or(base)
    }

    async fn budget_spent(&self, job: &mut Job, now: DateTime<Utc>) -> Result<bool> {
        let cfg = job.cfg.clone();
        let r = job.resolved.clone().expect("resolved");
        let b = job.inv.budget;
        let wall = (b.used.wall_clock_seconds
            + (now - job.run.last_progress_at).num_seconds().max(0) as u64)
            .saturating_sub(job.run.queue_wait_ms / 1000);
        let exhausted = if wall >= b.limits.max_wall_clock_seconds {
            Some(format!(
                "budget_exhausted: wall clock {wall}s of {}s (investigator {} limit {}, administrator max_duration {}s{}; gateway queue wait {}s excluded)",
                b.limits.max_wall_clock_seconds,
                r.id,
                r.limits
                    .declared_max_duration_seconds
                    .map_or_else(|| "unset".to_owned(), |d| format!("{d}s")),
                cfg.investigations.max_duration.0.as_secs(),
                cfg.investigations
                    .duration_floor
                    .map_or(String::new(), |f| format!(", floor {}s", f.0.as_secs())),
                job.run.queue_wait_ms / 1000
            ))
        } else if b.used.model_tokens >= b.limits.max_model_tokens {
            Some(format!(
                "budget_exhausted: model tokens {} of {}",
                b.used.model_tokens, b.limits.max_model_tokens
            ))
        } else if job.run.generated_tokens >= r.limits.max_generated_tokens {
            Some(format!(
                "budget_exhausted: generated tokens {} of {}",
                job.run.generated_tokens, r.limits.max_generated_tokens
            ))
        } else {
            None
        };
        if let Some(why) = exhausted {
            job.run.note(why.clone());
            self.finish(
                job,
                InvestigationStatus::BudgetExhausted,
                AnalysisState::Incomplete,
                None,
                &why,
                None,
            )
            .await?;
            return Ok(true);
        }
        Ok(false)
    }

    async fn prepare_dispatch(
        &self,
        job: &mut Job,
        now: DateTime<Utc>,
    ) -> Result<Option<Prepared>> {
        let mut hosted_allowed = false;
        if let Some(e) = job.run.active_escalation.clone() {
            let mut conn = self.inner.store.read().await?;
            let ext = self
                .inner
                .repo
                .ext(&mut conn, &e)
                .await?
                .unwrap_or_default();
            drop(conn);
            hosted_allowed = ext.hosted_allowed;
            if job.run.needs_recheck {
                let (packet, _, _) = self.packet_for(job).await?;
                let verdict = self
                    .evaluate(job, &e, &packet, Some((ext.stage_index.unwrap_or(0), true)))
                    .await?;
                if verdict.kind != EscalationDecisionKind::Approved {
                    let mut tx = self.inner.store.begin_write().await?;
                    let mut ext2 = ext.clone();
                    ext2.recheck_denied = verdict.reasons.iter().map(|r| r.to_string()).collect();
                    self.inner.repo.put_ext(&mut tx, &e, &ext2).await?;
                    let mut s = step(StepKind::Escalation, now, StepOutcome::Denied);
                    s.escalation_id = Some(e.clone());
                    s.detail = Some(format!(
                        "approved escalation refused at dispatch by the current configuration: {}",
                        ext2.recheck_denied.join(",")
                    ));
                    job.inv.push_step(s);
                    self.inner
                        .repo
                        .bump(&mut tx, "escalation/recheck_denied", 1)
                        .await?;
                    let class = verdict.denial.unwrap_or(DenialClass::Policy);
                    let (st, an) = match class {
                        DenialClass::Policy => {
                            (InvestigationStatus::Completed, AnalysisState::Denied)
                        }
                        DenialClass::Unavailable => {
                            (InvestigationStatus::Completed, AnalysisState::Incomplete)
                        }
                        DenialClass::Budget => (
                            InvestigationStatus::BudgetExhausted,
                            AnalysisState::Incomplete,
                        ),
                    };
                    let inc = (st == InvestigationStatus::Completed)
                        .then_some(IncompleteReason::EscalationDenied);
                    self.finish_in(&mut tx, job, st, an, inc, "recheck_denied", None)
                        .await?;
                    self.commit(job, tx, points::FINISH).await?;
                    return Ok(None);
                }
                job.run.needs_recheck = false;
            }
        }
        let (packet, _offered, packet_finding) = self.packet_for(job).await?;
        let role = self.role_for(job, hosted_allowed);
        // Stage roles only with the gate's grant for this escalation and stage; any other `sfd-`
        // role never (review M3: a reserved role must not be reachable around the gate).
        let gate_only = role.starts_with(crate::investigator::RESERVED_ROLE_PREFIX)
            || job.cfg.inference.role_access(&role) == sfd_inference::grant::RoleAccess::GateOnly;
        let approved = gate::approved_stage(
            job.run.stage_grant.as_ref(),
            job.run.active_escalation.as_ref(),
            job.run.stage.as_ref(),
            &role,
            |h| self.role_for(job, h),
        );
        let granted = !gate_only || approved.is_some();
        if !granted {
            let mut s = step(StepKind::Validation, now, StepOutcome::Denied);
            s.detail = Some(format!(
                "dispatch refused: role {role:?} is reserved for gate-approved escalation stages and no gate grant covers it"
            ));
            job.inv.push_step(s);
            let mut tx = self.inner.store.begin_write().await?;
            self.inner
                .repo
                .bump(&mut tx, "model/reserved_role_refused", 1)
                .await?;
            self.finish_in(
                &mut tx,
                job,
                InvestigationStatus::Completed,
                AnalysisState::Incomplete,
                Some(IncompleteReason::ModelCallPolicyDenied),
                "reserved_role_without_grant",
                None,
            )
            .await?;
            self.commit(job, tx, points::FINISH).await?;
            return Ok(None);
        }
        if let (Some(g), Some(e)) = (
            job.run.stage_grant.clone(),
            job.run.active_escalation.clone(),
        ) && packet.classification.effective() > g.approved_classification.effective()
        {
            let verdict = self.evaluate(job, &e, &packet, None).await?;
            let reapproval = verdict.kind == EscalationDecisionKind::ApprovalRequired
                || verdict.kind == EscalationDecisionKind::Denied;
            if reapproval {
                let mut s = step(StepKind::Escalation, now, StepOutcome::Denied);
                s.escalation_id = Some(e.clone());
                s.detail = Some(format!(
                    "dispatch refused: the stage packet is {} but the escalation was approved for {}; approval rules now say {}",
                    packet.classification.as_str(),
                    g.approved_classification.as_str(),
                    verdict
                        .reasons
                        .iter()
                        .map(|r| r.as_str())
                        .collect::<Vec<_>>()
                        .join(",")
                ));
                job.inv.push_step(s);
                let mut tx = self.inner.store.begin_write().await?;
                self.inner
                    .repo
                    .bump(&mut tx, "escalation/classification_rise_refused", 1)
                    .await?;
                self.finish_in(
                    &mut tx,
                    job,
                    InvestigationStatus::Completed,
                    AnalysisState::Incomplete,
                    Some(IncompleteReason::EscalationDenied),
                    "classification_rose_after_approval",
                    None,
                )
                .await?;
                self.commit(job, tx, points::FINISH).await?;
                return Ok(None);
            }
            if let Some(g) = job.run.stage_grant.as_mut() {
                g.approved_classification = packet.classification;
            }
        }
        Ok(Some(Prepared {
            packet,
            finding: packet_finding,
            role,
            gate_only,
            approved,
        }))
    }

    async fn call(&self, job: &mut Job, shutdown: &CancellationToken) -> Result<Flow> {
        let now = self.now();
        let cfg = job.cfg.clone();
        if self.budget_spent(job, now).await? {
            return Ok(Flow::Yield);
        }
        let resuming = job.run.pending_call.clone();
        if resuming.is_none() && job.run.model_calls >= cfg.investigations.triage.max_rounds {
            self.finish(
                job,
                InvestigationStatus::Completed,
                AnalysisState::Incomplete,
                Some(IncompleteReason::MaxRoundsReached),
                "max_rounds",
                None,
            )
            .await?;
            return Ok(Flow::Yield);
        }
        let Some(Prepared {
            packet,
            finding: packet_finding,
            role,
            gate_only,
            approved,
        }) = self.prepare_dispatch(job, now).await?
        else {
            return Ok(Flow::Yield);
        };
        let finding_revision = packet_finding.as_ref().map(|f| f.revision);
        let max_out = self.max_output(job);
        let call_no = match &resuming {
            Some(p) => p.call,
            None => job.run.model_calls + 1,
        };
        let stage_label = job.stage_label();
        let key = match &resuming {
            Some(p) if p.packet_hash == packet.hash => {
                IdempotencyKey::new(p.idempotency_key.clone())?
            }
            _ => IdempotencyKey::new(format!(
                "investigation:{}:{}:{}:call{}:{}",
                self.inner.tenant,
                job.id(),
                stage_label,
                call_no,
                sfd_contracts::AttemptId::generate(self.inner.clock.as_ref()).body()
            ))?,
        };
        {
            let mut tx = self.inner.store.begin_write().await?;
            if let Some(p) = &resuming {
                if let Some(last) = job
                    .inv
                    .step_records
                    .iter_mut()
                    .rev()
                    .find(|s| s.outcome == StepOutcome::InProgress)
                {
                    last.outcome = StepOutcome::Ambiguous;
                    last.finished_at = Some(now);
                    last.detail = Some(format!(
                        "outcome unknown after a worker loss; call {} {}",
                        p.call,
                        if p.dispatches >= 2 {
                            "not dispatched again"
                        } else {
                            "dispatched again with the same idempotency key"
                        }
                    ));
                }
                self.inner.repo.bump(&mut tx, "model/ambiguous", 1).await?;
                if p.dispatches >= 2 {
                    job.run.pending_call = None;
                    self.finish_in(
                        &mut tx,
                        job,
                        InvestigationStatus::Completed,
                        AnalysisState::Incomplete,
                        Some(IncompleteReason::AmbiguousModelCall),
                        "repeated_ambiguous_dispatch",
                        None,
                    )
                    .await?;
                    self.commit(job, tx, points::FINISH).await?;
                    return Ok(Flow::Yield);
                }
            } else {
                job.run.model_calls = call_no;
            }
            job.run.pending_call = Some(PendingCall {
                call: call_no,
                stage: stage_label.clone(),
                role: role.clone(),
                idempotency_key: key.to_string(),
                started_at: now,
                packet_hash: packet.hash.clone(),
                dispatches: resuming.as_ref().map_or(1, |p| p.dispatches + 1),
            });
            job.run.packet_classification = packet.classification;
            let kind = if job.run.stage.is_some() {
                StepKind::ModelCall
            } else {
                StepKind::Triage
            };
            let mut s = step(kind, now, StepOutcome::InProgress);
            s.input_refs = std::iter::once(packet.hash.clone())
                .chain(packet.refs.values().filter_map(|t| match t {
                    packet::PacketTarget::Evidence { evidence_id, .. } => {
                        Some(evidence_id.to_string())
                    }
                    _ => None,
                }))
                .collect();
            s.escalation_id = job.run.active_escalation.clone();
            s.detail = Some(format!(
                "call {call_no} at stage {stage_label} via role {role}; packet {} bytes, classification {}; finding revision {}",
                packet.bytes,
                packet.classification.as_str(),
                finding_revision.map_or_else(|| "-".to_owned(), |r| r.to_string())
            ));
            job.inv.push_step(s);
            if let Some(e) = &job.run.active_escalation
                && let Some(se) = Escalations::get(&mut tx, &self.inner.tenant, e).await?
                && se
                    .decision
                    .as_ref()
                    .is_some_and(|d| d.status.can_transition_to(EscalationStatus::Dispatched))
            {
                Escalations::set_status(
                    &mut tx,
                    &self.inner.tenant,
                    e,
                    EscalationStatus::Dispatched,
                )
                .await?;
            }
            self.inner.repo.bump(&mut tx, "model/calls", 1).await?;
            self.commit(job, tx, points::CALL_INTENT).await?;
        }
        let mut opts = CallOptions::new(self.inner.tenant.clone(), role.clone(), job.run.priority);
        opts.pack = job.inv.scope.pack_id.clone();
        opts.pinned = Some(job.pinned.clone());
        opts.scope_budgets = self.scope_budgets(job);
        opts.idempotency_key = Some(key.clone());
        let call_cancel = shutdown.child_token();
        opts.cancel = call_cancel.clone();
        let (timeout, timeout_source) = match job
            .stage_index()
            .and_then(|i| cfg.escalation.stages.get(i))
            .and_then(|s| s.timeout.map(|t| (t.0, format!("stage {} timeout", s.id))))
        {
            Some(t) => t,
            None => (
                cfg.investigations.triage.call_timeout.0,
                "investigations.triage.call_timeout".to_owned(),
            ),
        };
        if gate_only && let Some(a) = &approved {
            let until = now
                + chrono_of(sfd_connectors::ConfigDuration(timeout))
                + chrono::Duration::seconds(60);
            opts.grant = self
                .inner
                .grants
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .as_ref()
                .map(|m| m.mint(a, &self.inner.tenant, job.id(), until));
        }
        let req = packet.request(max_out);
        let call_started = std::time::Instant::now();
        let gw = self.inner.gateway.clone();
        let call = AbortOnDrop(tokio::spawn(async move {
            tokio::time::timeout(timeout, gw.generate(opts, req)).await
        }));
        let fut = async move {
            let mut call = call;
            match (&mut call.0).await {
                Ok(r) => r,
                Err(_) => Ok(Err(InferenceFailure::Cancelled {
                    attempts: Vec::new(),
                })),
            }
        };
        tokio::pin!(fut);
        let mut operator_cancelled = false;
        let result = loop {
            tokio::select! {
                r = &mut fut => break r,
                _ = tokio::time::sleep(self.inner.poll.cancel_poll) => {
                    let now = self.now();
                    let id = job.id().clone();
                    if !operator_cancelled {
                        let mut conn = self.inner.store.read().await?;
                        if Investigations::is_cancel_requested(&mut conn, &self.inner.tenant, &id).await? {
                            operator_cancelled = true;
                            call_cancel.cancel();
                        }
                    }
                    let mut tx = self.inner.store.begin_write().await?;
                    self.extend_lease(&mut tx, job, now).await?;
                    tx.commit().await?;
                }
            }
        };
        let call_elapsed = call_started.elapsed();
        if operator_cancelled {
            let now = self.now();
            if let Some(st) = job
                .inv
                .step_records
                .iter_mut()
                .rev()
                .find(|x| x.outcome == StepOutcome::InProgress)
            {
                st.outcome = StepOutcome::Cancelled;
                st.finished_at = Some(now);
                st.detail = Some(format!(
                    "generation cancelled by an operator after {} ms",
                    call_elapsed.as_millis()
                ));
                if let Ok(Err(f)) = &result {
                    st.attempt_id = f.attempts().last().map(|a| a.attempt_id.clone());
                }
            }
            job.run.pending_call = None;
            self.finish_cancelled(job).await?;
            return Ok(Flow::Yield);
        }
        if shutdown.is_cancelled() && !matches!(result, Ok(Ok(_))) {
            return Err(InvestigationError::Shutdown);
        }
        let now = self.now();
        let mut tx = self.inner.store.begin_write().await?;
        let repo = self.inner.repo.clone();
        let seq = job
            .inv
            .step_records
            .iter()
            .rev()
            .find(|s| s.outcome == StepOutcome::InProgress)
            .map(|s| s.seq);
        if let Ok(Ok(c)) = &result {
            job.run.queue_wait_ms = job
                .run
                .queue_wait_ms
                .saturating_add(c.queue_time.as_millis() as u64);
        }
        let attempts: Vec<UsageRecord> = match &result {
            Ok(Ok(c)) => c.attempts.clone(),
            Ok(Err(f)) => f.attempts().to_vec(),
            Err(_) => Vec::new(),
        };
        let (ti, to, _all) = self.account(&mut tx, job, &stage_label, &attempts).await?;
        job.run.pending_call = None;
        let latency_ms: u64 = attempts.iter().filter_map(|a| a.latency_ms).sum();
        let replayed = attempts.iter().any(|a| a.replayed);
        if replayed {
            repo.bump(&mut tx, "model/replayed", 1).await?;
        }
        let set_step = |job: &mut Job,
                        outcome: StepOutcome,
                        detail: String,
                        model: Option<ModelRef>,
                        out: Vec<String>| {
            if let Some(seq) = seq
                && let Some(s) = job.inv.step_records.iter_mut().find(|s| s.seq == seq)
            {
                s.outcome = outcome;
                s.finished_at = Some(now);
                s.detail = Some(format!(
                    "{detail}; finding revision {}{}; latency {latency_ms} ms; call wall {} ms",
                    finding_revision.map_or_else(|| "-".to_owned(), |r| r.to_string()),
                    if replayed {
                        "; replayed by the provider from its idempotency cache (not charged)"
                    } else {
                        ""
                    },
                    call_elapsed.as_millis()
                ));
                s.model = model;
                s.output_refs = out;
                s.usage = Some(TokenUsage {
                    input_tokens: ti,
                    output_tokens: to,
                    estimated_cost: Some(_all),
                });
                s.attempt_id = attempts.last().map(|a| a.attempt_id.clone());
            }
        };
        match result {
            Ok(Ok(c)) => {
                let g = &c.output;
                let model = ModelRef {
                    provider_id: g.target.provider.clone(),
                    model: g.model_reported.clone(),
                    revision: g.model_revision.clone(),
                };
                let sent: BTreeSet<String> = packet
                    .sent_refs(&sent_indices(&c.attempts, &packet))
                    .into_iter()
                    .collect();
                let parsed = TriageDecision::parse(g.text.trim());
                match parsed {
                    Err(_) => {
                        set_step(
                            job,
                            StepOutcome::InvalidOutput,
                            format!("invalid structured output from {}", g.target),
                            Some(model),
                            Vec::new(),
                        );
                        repo.bump(&mut tx, "model/invalid_output", 1).await?;
                        return self
                            .on_failure(job, tx, FailureKind::InvalidOutput, "schema")
                            .await;
                    }
                    Ok(d) => match validate::resolve_citations(&d, &packet, &sent) {
                        Err(rej) => {
                            set_step(
                                job,
                                StepOutcome::InvalidOutput,
                                format!("response rejected: {}", rej.code()),
                                Some(model),
                                Vec::new(),
                            );
                            repo.bump(&mut tx, "model/invalid_output", 1).await?;
                            repo.bump(&mut tx, "model/unresolved_citation", 1).await?;
                            let validate::Rejection::UnresolvedCitation(r) = &rej;
                            job.run.note(format!(
                                "call {call_no}: citation did not resolve to a sent packet part ({r})"
                            ));
                            return self
                                .on_failure(job, tx, FailureKind::InvalidOutput, rej.code())
                                .await;
                        }
                        Ok(resolved) => {
                            let kind = serde_json::to_value(d.decision)
                                .ok()
                                .and_then(|v| v.as_str().map(str::to_owned))
                                .unwrap_or_default();
                            if !step_allowed(&d.decision, &packet) {
                                set_step(
                                    job,
                                    StepOutcome::InvalidOutput,
                                    format!("decision {kind} was not among the allowed next steps"),
                                    Some(model),
                                    Vec::new(),
                                );
                                repo.bump(&mut tx, "model/invalid_output", 1).await?;
                                return self
                                    .on_failure(
                                        job,
                                        tx,
                                        FailureKind::InvalidOutput,
                                        "step_not_allowed",
                                    )
                                    .await;
                            }
                            set_step(
                                job,
                                StepOutcome::Succeeded,
                                format!(
                                    "decision {kind}; reason codes {}",
                                    d.reason_codes
                                        .iter()
                                        .map(|r| r.as_str())
                                        .collect::<Vec<_>>()
                                        .join(",")
                                ),
                                Some(model.clone()),
                                resolved.iter().map(|(_, e)| e.to_string()).collect(),
                            );
                            repo.bump(&mut tx, &format!("triage/{kind}"), 1).await?;
                            repo.bump(&mut tx, &format!("triage_by_stage/{stage_label}/{kind}"), 1)
                                .await?;
                            let sd = StoredDecision {
                                classification: packet.classification,
                                call: call_no,
                                stage: stage_label.clone(),
                                decision: d,
                                resolved,
                                sent_evidence: packet
                                    .refs
                                    .iter()
                                    .filter(|(k, _)| sent.contains(*k))
                                    .filter_map(|(_, t)| match t {
                                        packet::PacketTarget::Evidence { evidence_id, .. } => {
                                            Some(evidence_id.clone())
                                        }
                                        _ => None,
                                    })
                                    .collect(),
                                model: Some(format!("{}/{}", model.provider_id, model.model)),
                                host_facts: packet
                                    .refs
                                    .iter()
                                    .filter(|(k, _)| sent.contains(*k))
                                    .filter_map(|(k, t)| match t {
                                        packet::PacketTarget::HostFact(kind) => {
                                            Some((k.clone(), kind.clone()))
                                        }
                                        _ => None,
                                    })
                                    .collect(),
                                disposition_offered: packet.disposition_offered,
                                priority_lowering_offered: !packet.priority_lowering.is_empty(),
                            };
                            if job
                                .run
                                .swarm
                                .as_ref()
                                .is_some_and(|s| s.lead_stage(&stage_label))
                            {
                                let model = sd.model.clone();
                                Box::pin(self.lead_decided(
                                    &mut tx,
                                    job,
                                    &sd.decision,
                                    model.as_deref(),
                                ))
                                .await?;
                            }
                            job.run.decision = Some(sd);
                            job.run.route_wait_since = None;
                            job.run.phase = Phase::Act;
                            self.commit(job, tx, points::CALL_RESULT).await?;
                            Ok(Flow::Continue)
                        }
                    },
                }
            }
            Ok(Err(f)) => {
                if let Some((needed, limit)) = context_overflow(&f) {
                    let current = job
                        .run
                        .packet_bytes_override
                        .unwrap_or(packet.bytes)
                        .min(packet.bytes);
                    let target = (current as u128 * u128::from(limit) * 85
                        / (u128::from(needed.max(1)) * 100))
                        as usize;
                    let shrinks = job.run.retries.get("context_shrink").copied().unwrap_or(0);
                    if shrinks < 2 && target >= 2048 && target < current {
                        job.run.retries.insert("context_shrink".into(), shrinks + 1);
                        job.run.packet_bytes_override = Some(target);
                        set_step(
                            job,
                            StepOutcome::Failed,
                            format!(
                                "context_too_small: packet needs {needed} tokens, the route allows {limit}; rebuilding it at {target} bytes"
                            ),
                            None,
                            Vec::new(),
                        );
                        repo.bump(&mut tx, "model/context_shrink", 1).await?;
                        job.run.note(format!(
                            "call {call_no}: packet of {} bytes needed {needed} tokens (limit {limit}); next packet limited to {target} bytes",
                            packet.bytes
                        ));
                        job.run.phase = Phase::Call;
                        self.commit(job, tx, points::CALL_RESULT).await?;
                        return Ok(Flow::Continue);
                    }
                }
                let (kind, scope_budget) = classify(&f);
                let cause = failure_cause(&f);
                let label = match cause {
                    Some(c) => format!("{} ({c})", kind.as_str()),
                    None => match last_failure(&f) {
                        Some(d) => format!("{} ({d})", kind.as_str()),
                        None => kind.as_str().to_owned(),
                    },
                };
                set_step(
                    job,
                    kind.step_outcome(),
                    format!("{label}: {f}"),
                    None,
                    Vec::new(),
                );
                repo.bump(&mut tx, &format!("model/failure/{}", kind.as_str()), 1)
                    .await?;
                if let Some(c) = cause {
                    repo.bump(&mut tx, &format!("model/failure/{c}"), 1).await?;
                    job.run.note(format!(
                        "call {call_no}: {}",
                        match c {
                            "reasoning_only" => "the model answered only in its reasoning channel (no answer content); set `reasoning: off` for this model or role",
                            "idempotency_conflict" => "the provider refused the idempotency key as already used for a different request (nothing ran); a retry is a new call intent with a new key",
                            _ => "the structured-output stream degenerated into whitespace and was aborted",
                        }
                    ));
                }
                if kind == FailureKind::InvalidOutput {
                    repo.bump(&mut tx, "model/invalid_output", 1).await?;
                }
                if scope_budget {
                    self.finish_in(
                        &mut tx,
                        job,
                        InvestigationStatus::BudgetExhausted,
                        AnalysisState::Incomplete,
                        None,
                        "investigation_hosted_budget",
                        None,
                    )
                    .await?;
                    self.commit(job, tx, points::FINISH).await?;
                    return Ok(Flow::Yield);
                }
                self.on_failure(job, tx, kind, cause.unwrap_or(kind.as_str()))
                    .await
            }
            Err(_) => {
                set_step(
                    job,
                    StepOutcome::TimedOut,
                    format!(
                        "call_timeout: the call exceeded {}s ({timeout_source})",
                        timeout.as_secs()
                    ),
                    None,
                    Vec::new(),
                );
                repo.bump(&mut tx, "model/failure/timeout", 1).await?;
                job.run.note(format!(
                    "call {call_no}: exceeded its {}s call timeout ({timeout_source})",
                    timeout.as_secs()
                ));
                self.on_failure(job, tx, FailureKind::Timeout, "call_timeout")
                    .await
            }
        }
    }

    async fn account(
        &self,
        tx: &mut WriteTx,
        job: &mut Job,
        stage_label: &str,
        attempts: &[UsageRecord],
    ) -> Result<(u64, u64, UsdMicros)> {
        let repo = self.inner.repo.clone();
        let (ti, to, hosted_cost, _all) = usage_of(attempts);
        job.inv.budget.used.model_tokens = job.inv.budget.used.model_tokens.saturating_add(ti + to);
        job.inv.budget.used.hosted_cost_spent = job
            .inv
            .budget
            .used
            .hosted_cost_spent
            .saturating_add(hosted_cost);
        job.run.generated_tokens = job.run.generated_tokens.saturating_add(to);
        repo.bump(tx, &format!("tokens/{stage_label}/input"), ti)
            .await?;
        repo.bump(tx, &format!("tokens/{stage_label}/output"), to)
            .await?;
        repo.bump(tx, &format!("cost_micros/{stage_label}"), _all.0)
            .await?;
        if let Some(e) = job.run.active_escalation.clone() {
            let mut ext = repo.ext(tx, &e).await?.unwrap_or_default();
            for a in attempts
                .iter()
                .filter(|a| !matches!(a.outcome, AttemptOutcome::Ineligible { .. }))
            {
                let outcome = match &a.outcome {
                    AttemptOutcome::Succeeded => EscAttemptOutcome::Succeeded,
                    AttemptOutcome::Denied | AttemptOutcome::BudgetDenied { .. } => {
                        EscAttemptOutcome::Denied
                    }
                    AttemptOutcome::Failed { error, .. } => match error {
                        ErrorKind::Timeout | ErrorKind::StreamIncomplete => {
                            EscAttemptOutcome::TimedOut
                        }
                        ErrorKind::InvalidStructuredOutput
                        | ErrorKind::InvalidToolCall
                        | ErrorKind::ReasoningOnly => EscAttemptOutcome::InvalidOutput,
                        _ => EscAttemptOutcome::Failed,
                    },
                    _ => EscAttemptOutcome::Failed,
                };
                let att = EscalationAttempt {
                    schema_version: SchemaVersion::CURRENT,
                    attempt_id: a.attempt_id.clone(),
                    tenant_id: self.inner.tenant.clone(),
                    escalation_id: e.clone(),
                    route: sfd_contracts::escalation::SelectedRoute {
                        stage: job.run.stage.clone(),
                        ..a.selected_route()
                    },
                    started_at: a.at,
                    finished_at: Some(
                        a.at + chrono::Duration::milliseconds(a.latency_ms.unwrap_or(0) as i64),
                    ),
                    outcome,
                    usage: Some(TokenUsage {
                        input_tokens: a.input_tokens.unwrap_or(0),
                        output_tokens: a.output_tokens.unwrap_or(0),
                        estimated_cost: a.estimated_cost,
                    }),
                    error: None,
                };
                Escalations::record_attempt(tx, &self.inner.tenant, &att).await?;
                ext.latency_ms += a.latency_ms.unwrap_or(0);
                ext.input_tokens += a.input_tokens.unwrap_or(0);
                ext.output_tokens += a.output_tokens.unwrap_or(0);
                ext.estimated_cost_micros += a.estimated_cost.map_or(0, |c| c.0);
                if matches!(
                    a.outcome,
                    AttemptOutcome::Succeeded | AttemptOutcome::Failed { .. }
                ) {
                    let priced = a.estimated_cost.is_some()
                        && job
                            .cfg
                            .inference
                            .providers
                            .get(a.target.provider.as_str())
                            .is_some_and(|p| p.pricing.contains_key(&a.target.model));
                    if priced {
                        ext.priced_calls += 1;
                    } else {
                        ext.unpriced_calls += 1;
                    }
                }
                ext.provider = Some(a.target.provider.to_string());
                ext.model = Some(a.target.model.clone());
            }
            repo.put_ext(tx, &e, &ext).await?;
        }
        Ok((ti, to, _all))
    }

    /// Applies the failure/abstention policy table (never a dismissal).
    async fn on_failure(
        &self,
        job: &mut Job,
        mut tx: WriteTx,
        kind: FailureKind,
        detail: &str,
    ) -> Result<Flow> {
        let now = tx.now();
        let cfg = job.cfg.clone();
        let rule = kind.rule(&cfg.investigations);
        // The finish reason names a structured-output cause an operator must see.
        let finish_reason = match detail {
            "reasoning_only" | "whitespace_loop" | "idempotency_conflict" | "call_timeout" => {
                format!("{}/{detail}", kind.as_str())
            }
            _ => kind.as_str().to_owned(),
        };
        let used = job.run.retries.get(kind.as_str()).copied().unwrap_or(0);
        if used < rule.retries {
            job.run.retries.insert(kind.as_str().to_owned(), used + 1);
            job.run.note(format!(
                "{}: retry {} at the same stage",
                kind.as_str(),
                used + 1
            ));
            job.run.phase = Phase::Call;
            self.commit(job, tx, points::CALL_RESULT).await?;
            return Ok(Flow::Continue);
        }
        let incomplete_reason = match kind {
            FailureKind::InvalidOutput => Some(IncompleteReason::InvalidModelOutput),
            FailureKind::NoEligibleRoute
            | FailureKind::AllRoutesFailed
            | FailureKind::Timeout
            | FailureKind::QueueRejected => Some(IncompleteReason::RouteUnavailable),
            FailureKind::Abstain => Some(IncompleteReason::ModelAbstained),
            FailureKind::BudgetDenied => Some(IncompleteReason::ModelCallBudgetDenied),
            FailureKind::PolicyDenied => Some(IncompleteReason::ModelCallPolicyDenied),
        };
        match rule.then {
            FailureAction::Escalate => {
                let r = job.resolved.clone().expect("resolved");
                let mut codes = vec![reason(kind.as_str())];
                codes.append(&mut job.run.pending_reason_codes);
                let origin = EscalationOrigin {
                    kind: EscalationOriginKind::HostPolicy,
                    id: Some(kind.as_str().to_owned()),
                };
                let forced = job.run.mandatory || !job.run.forced.is_empty();
                self.new_escalation(
                    &mut tx,
                    job,
                    origin,
                    r.deep_capability.clone(),
                    codes,
                    format!("Host policy escalates after {} ({detail}).", kind.as_str()),
                    Vec::new(),
                    forced,
                )
                .await?;
                job.run.forced_requested = true;
                self.commit(job, tx, points::CALL_RESULT).await?;
                Ok(Flow::Continue)
            }
            FailureAction::Incomplete => {
                self.finish_in(
                    &mut tx,
                    job,
                    InvestigationStatus::Completed,
                    AnalysisState::Incomplete,
                    incomplete_reason,
                    &finish_reason,
                    None,
                )
                .await?;
                self.commit(job, tx, points::FINISH).await?;
                Ok(Flow::Yield)
            }
            FailureAction::Denied => {
                self.finish_in(
                    &mut tx,
                    job,
                    InvestigationStatus::Completed,
                    AnalysisState::Denied,
                    incomplete_reason,
                    &finish_reason,
                    None,
                )
                .await?;
                self.commit(job, tx, points::FINISH).await?;
                Ok(Flow::Yield)
            }
            FailureAction::Wait => {
                let since = *job.run.route_wait_since.get_or_insert(now);
                let deadline = since + chrono_of(cfg.investigations.max_wait);
                if now >= deadline {
                    self.finish_in(
                        &mut tx,
                        job,
                        InvestigationStatus::Completed,
                        AnalysisState::Incomplete,
                        Some(IncompleteReason::RouteWaitExpired),
                        "route_unavailable",
                        None,
                    )
                    .await?;
                    self.commit(job, tx, points::FINISH).await?;
                    return Ok(Flow::Yield);
                }
                let wake = (now + chrono_of(cfg.investigations.retry_after)).min(deadline);
                job.inv
                    .begin_wait(WaitingReason::RouteUnavailable, now, deadline - now)?;
                let mut s = step(StepKind::Wait, now, StepOutcome::Succeeded);
                s.detail = Some(format!(
                    "waiting for an eligible route until {deadline}; retry at {wake}"
                ));
                job.inv.push_step(s);
                job.run.phase = Phase::Call;
                self.inner
                    .repo
                    .bump(&mut tx, "waits/route_unavailable", 1)
                    .await?;
                self.commit_wait(job, tx, Some(wake)).await?;
                Ok(Flow::Yield)
            }
        }
    }

    async fn consider_disposition(
        &self,
        tx: &mut WriteTx,
        job: &mut Job,
        sd: &StoredDecision,
        finding: Option<&Finding>,
        final_decision: bool,
    ) -> Result<()> {
        if final_decision {
            self.store_proposed_facts(tx, job, sd, finding).await?;
        }
        let rec = sd.decision.disposition.as_ref();
        let offered = sd.disposition_offered || sd.priority_lowering_offered;
        if rec.is_none() && !(offered && final_decision) {
            return Ok(());
        }
        let now = tx.now();
        let vis = self.visibility(job);
        let stage = job.stage_id();
        let ctx = crate::disposition::Context {
            tenant: &self.inner.tenant,
            cfg: &job.cfg.investigations.benign_disposition,
            vis: &vis,
            mandatory: job.run.mandatory,
            observation_refs: &job.inv.observation_refs,
            investigation_id: job.id(),
            stage,
            stage_label: &sd.stage,
            call: sd.call,
            model: sd.model.clone(),
            host_facts: &sd.host_facts,
            final_decision,
            now,
            swarm_refusal: job
                .run
                .swarm
                .as_ref()
                .filter(|s| s.lead_stage(&sd.stage) && s.disagreement)
                .map(|_| "specialists_disagree"),
            lowering: &job.cfg.investigations.priority_lowering,
            resolved: &sd.resolved,
            sent_evidence: &sd.sent_evidence,
            severity_estimate: sd.decision.severity_estimate,
            uncertainty: sd.decision.uncertainty,
        };
        let eval = Box::pin(crate::disposition::evaluate(tx, &ctx, finding, rec)).await?;
        let repo = self.inner.repo.clone();
        job.pending_disposition = eval.disposition;
        job.run.dispositions.push(eval.outcome.clone());
        if eval.outcome.recommended {
            repo.bump(tx, "disposition/recommended", 1).await?;
            if !eval.outcome.honoured {
                self.disposition_refused(
                    tx,
                    job,
                    &eval.outcome.reason,
                    eval.outcome.detail.as_deref(),
                    now,
                )
                .await?;
            }
        } else {
            repo.bump(tx, "disposition/not_recommended", 1).await?;
        }
        let n = job.run.dispositions.len();
        if n > crate::model::DispositionOutcome::MAX_KEPT {
            job.run
                .dispositions
                .drain(..n - crate::model::DispositionOutcome::MAX_KEPT);
        }
        Ok(())
    }

    async fn store_proposed_facts(
        &self,
        tx: &mut WriteTx,
        job: &mut Job,
        sd: &StoredDecision,
        finding: Option<&Finding>,
    ) -> Result<()> {
        use sfd_contracts::triage::TriageAction;
        let d = &sd.decision;
        if d.proposed_facts.is_empty()
            || !matches!(
                d.decision,
                TriageAction::Dismiss | TriageAction::EmitFinding
            )
            || job.run.proposed_fact_calls.contains(&sd.call)
        {
            return Ok(());
        }
        let Some(k) = self.inner.queries.knowledge() else {
            return Ok(());
        };
        let cfg = k.config().proposed_facts;
        let repo = self.inner.repo.clone();
        let t = self.inner.tenant.clone();
        let now = tx.now();
        job.run.proposed_fact_calls.push(sd.call);
        if !cfg.enabled {
            repo.bump(tx, "knowledge/facts_ignored", d.proposed_facts.len() as u64)
                .await?;
            return Ok(());
        }
        let mut observations = Vec::new();
        for o in job.inv.observation_refs.iter().take(64) {
            if let Some(obs) = Observations::get(tx, &t, o).await? {
                observations.push(obs);
            }
        }
        let subject = crate::facts::occurrence_of(&observations)
            .and_then(|o| o.entities.first().cloned())
            .or_else(|| finding.and_then(|f| f.entities.first().cloned()));
        let Some(subject) = subject else {
            return Ok(());
        };
        let already =
            sfd_state::EnvironmentFacts::proposed_by_investigation(tx, &t, job.id().as_str())
                .await?;
        let room = u64::from(cfg.max_per_investigation).saturating_sub(already) as usize;
        let mut stored = 0u64;
        for p in d.proposed_facts.iter().take(room) {
            let statement = packet::untrusted_text(
                &p.statement,
                sfd_contracts::triage::MAX_PROPOSED_FACT_CHARS,
            );
            let new = sfd_state::NewEnvironmentFact {
                status: sfd_state::FactStatus::Proposed,
                scope: sfd_state::FactScope::exact(&subject),
                statement,
                author: "model-stage".into(),
                classification: sd
                    .classification
                    .join(sfd_contracts::Classification::Internal),
                expires_at: Some(
                    now + chrono::Duration::from_std(cfg.ttl.0)
                        .unwrap_or(chrono::Duration::days(30)),
                ),
                provenance: Some(sfd_state::FactProvenance {
                    investigation_id: job.id().to_string(),
                    stage: sd.stage.clone(),
                    model: sd.model.clone(),
                    finding_id: job.run.finding_id.as_ref().map(|f| f.to_string()),
                }),
            };
            match sfd_state::EnvironmentFacts::insert(
                tx,
                &t,
                &new,
                sfd_state::DEFAULT_MAX_ENVIRONMENT_FACTS,
            )
            .await
            {
                Ok(_) => stored += 1,
                Err(StateError::InvalidRecord(_)) => {}
                Err(e) => return Err(err_state(e)),
            }
        }
        repo.bump(tx, "knowledge/facts_proposed", stored).await?;
        if stored > 0 {
            let mut s = step(StepKind::Validation, now, StepOutcome::Succeeded);
            s.detail = Some(format!(
                "{stored} proposed environment fact(s) stored for an operator to confirm or reject; not facts until confirmed"
            ));
            job.inv.push_step(s);
        }
        Ok(())
    }

    async fn knowledge_material(&self, job: &Job) -> Result<KnowledgeMaterial> {
        let t = &self.inner.tenant;
        let mut conn = self.inner.store.read().await?;
        let finding = match &job.run.finding_id {
            Some(f) => Findings::get(&mut conn, t, f).await?,
            None => None,
        };
        let mut observations = Vec::new();
        for o in job.inv.observation_refs.iter().take(64) {
            if let Some(obs) = Observations::get(&mut conn, t, o).await? {
                observations.push(obs);
            }
        }
        let mut ids: Vec<EvidenceId> = Vec::new();
        let all = finding
            .iter()
            .flat_map(|f| f.evidence_refs.iter())
            .chain(observations.iter().flat_map(|o| o.evidence_refs.iter()))
            .chain(job.run.gathered.iter().map(|g| &g.evidence_id));
        for id in all {
            if ids.len() < 48 && !ids.contains(id) {
                ids.push(id.clone());
            }
        }
        let records = EvidenceStore::get_many(&mut conn, t, &ids).await?.records;
        let mut signal_types: Vec<String> = observations
            .iter()
            .map(|o| o.signal_type.to_string())
            .collect();
        signal_types.sort();
        signal_types.dedup();
        Ok(KnowledgeMaterial {
            indicators: crate::knowledge::indicators_of(finding.as_ref(), &observations, &records),
            signal_types,
            subject_classification: crate::facts::occurrence_of(&observations)
                .map(|o| o.classification)
                .or(finding.as_ref().map(|f| f.classification))
                .unwrap_or_default(),
        })
    }

    async fn disposition_refused(
        &self,
        tx: &mut WriteTx,
        job: &mut Job,
        reason: &str,
        detail: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<()> {
        let repo = self.inner.repo.clone();
        repo.bump(tx, "disposition/refused", 1).await?;
        repo.bump(tx, &format!("disposition/refused/{reason}"), 1)
            .await?;
        let kind = job
            .run
            .dispositions
            .last()
            .and_then(|o| o.kind.clone())
            .unwrap_or_else(|| "likely_benign".to_owned());
        let text = format!(
            "{kind} recommendation refused by the host: {reason}{}; the decision is handled as usual",
            detail.map_or(String::new(), |d| format!(" ({d})"))
        );
        let mut s = step(StepKind::Validation, now, StepOutcome::Denied);
        s.detail = Some(text.clone());
        job.inv.push_step(s);
        job.run.note(text);
        Ok(())
    }

    async fn disposition_written(
        &self,
        tx: &mut WriteTx,
        job: &mut Job,
        d: &sfd_contracts::finding::Disposition,
        written: bool,
        refused: Option<String>,
        now: DateTime<Utc>,
    ) -> Result<()> {
        if !written {
            return Ok(());
        }
        if let Some(code) = refused {
            let reason = format!("guard_{code}");
            if let Some(o) = job.run.dispositions.last_mut() {
                o.honoured = false;
                o.reason = reason.clone();
                o.basis = None;
            }
            return self.disposition_refused(tx, job, &reason, None, now).await;
        }
        let repo = self.inner.repo.clone();
        repo.bump(tx, "disposition/honoured", 1).await?;
        repo.bump(
            tx,
            &format!("disposition/honoured/{}", d.basis.kind_str()),
            1,
        )
        .await?;
        let mut s = step(StepKind::Validation, now, StepOutcome::Succeeded);
        s.detail = Some(format!(
            "{} disposition recorded by the host on {} {} ({}); the finding stays open at its severity, priority low",
            d.kind.as_str(),
            match d.kind {
                sfd_contracts::finding::DispositionKind::LikelyBenign => "host fact",
                sfd_contracts::finding::DispositionKind::LowPriority => "cited evidence",
            },
            d.fact_ref,
            d.basis.kind_str()
        ));
        s.output_refs = job.run.finding_id.iter().map(|f| f.to_string()).collect();
        job.inv.push_step(s);
        Ok(())
    }

    fn forced_pending(&self, job: &Job) -> bool {
        !job.run.forced_requested && !job.run.forced.is_empty() && job.cfg.escalation.enabled
    }

    async fn act(&self, job: &mut Job) -> Result<Flow> {
        let now = self.now();
        let sd = job.run.decision.clone();
        let Some(sd) = sd else {
            job.run.phase = Phase::Call;
            let tx = self.inner.store.begin_write().await?;
            self.commit(job, tx, points::ACT).await?;
            return Ok(Flow::Continue);
        };
        let d = sd.decision.clone();
        let mut tx = self.inner.store.begin_write().await?;
        let repo = self.inner.repo.clone();
        let stage = sd.stage.clone();
        let escalated = job.run.stage.is_some();
        let refs: Vec<EvidenceId> = sd.resolved.iter().map(|(_, e)| e.clone()).collect();
        job.run.prior = Some(PriorSummary {
            stage: stage.clone(),
            reason_codes: d.reason_codes.iter().map(|r| r.to_string()).collect(),
            missing_evidence: d
                .missing_evidence
                .iter()
                .filter(|x| !validate::decision_vocabulary_or_refs(x))
                .cloned()
                .collect(),
            rationale: Some(untrusted_text(&d.reason_summary, 1000)),
            classification: sd.classification,
        });
        job.run.decision = None;
        let cfg = job.cfg.clone();
        let r = job.resolved.clone().expect("resolved");
        let finding = match &job.run.finding_id {
            Some(f) => Findings::get(&mut tx, &self.inner.tenant, f).await?,
            None => None,
        };
        match d.decision {
            TriageAction::Dismiss => {
                let mandatory = job.run.mandatory;
                if mandatory && !escalated {
                    job.run.assessments.push(Assessment {
                        at: now,
                        stage: stage.clone(),
                        kind: AssessmentKind::DismissalOfMandatoryIgnored,
                        reason_codes: d.reason_codes.clone(),
                        rationale: untrusted_text(&d.reason_summary, 500),
                        evidence_refs: refs.clone(),
                        applied: "ignored: a model must not suppress a mandatory rule finding"
                            .into(),
                        classification: job.run.packet_classification,
                    });
                    repo.bump(&mut tx, "dismissals/mandatory_ignored", 1)
                        .await?;
                    Box::pin(self.consider_disposition(&mut tx, job, &sd, finding.as_ref(), false))
                        .await?;
                    let mut s = step(StepKind::Validation, now, StepOutcome::Denied);
                    s.detail = Some("dismissal of a mandatory-rule finding ignored".into());
                    job.inv.push_step(s);
                    if self.forced_pending(job) {
                        job.run.forced_requested = true;
                        let codes = forced_codes(job, Some("mandatory_rule_dismissed"));
                        self.new_escalation(&mut tx, job, EscalationOrigin { kind: EscalationOriginKind::Detector, id: Some("mandatory_trigger".into()) }, r.deep_capability.clone(), codes, "A mandatory rule forces deeper analysis; the triage dismissal was ignored.".into(), refs, true).await?;
                        self.commit(job, tx, points::ACT).await?;
                        return Ok(Flow::Continue);
                    }
                    self.finish_in(
                        &mut tx,
                        job,
                        InvestigationStatus::Completed,
                        AnalysisState::Incomplete,
                        Some(IncompleteReason::MandatoryDismissalIgnored),
                        "mandatory_dismissal_ignored",
                        None,
                    )
                    .await?;
                    self.commit(job, tx, points::FINISH).await?;
                    return Ok(Flow::Yield);
                }
                if !escalated && self.forced_pending(job) {
                    job.run.assessments.push(Assessment {
                        at: now,
                        stage: stage.clone(),
                        kind: AssessmentKind::Dismissal,
                        reason_codes: d.reason_codes.clone(),
                        rationale: untrusted_text(&d.reason_summary, 500),
                        evidence_refs: refs.clone(),
                        applied: "not applied: a deterministic trigger forces deeper analysis"
                            .into(),
                        classification: job.run.packet_classification,
                    });
                    job.run.forced_requested = true;
                    Box::pin(self.consider_disposition(&mut tx, job, &sd, finding.as_ref(), false))
                        .await?;
                    let codes = forced_codes(job, None);
                    self.new_escalation(&mut tx, job, forced_origin(job), r.deep_capability.clone(), codes, "A deterministic trigger forces deeper analysis regardless of the triage decision.".into(), refs, true).await?;
                    self.commit(job, tx, points::ACT).await?;
                    return Ok(Flow::Continue);
                }
                // Recorded disposition; never closes or hides the finding.
                let kind = if escalated {
                    AssessmentKind::Refutation
                } else {
                    AssessmentKind::Dismissal
                };
                let label = if escalated { "refutation" } else { "dismissal" };
                let sampled = validate::sampled(job.id(), r.dismissal_sample_rate);
                job.run.sampled_for_review |= sampled;
                job.run.assessments.push(Assessment {
                    at: now,
                    stage: stage.clone(),
                    kind,
                    reason_codes: d.reason_codes.clone(),
                    rationale: untrusted_text(&d.reason_summary, 500),
                    evidence_refs: refs.clone(),
                    applied: "recorded as an unconfirmed assessment; status and severity unchanged"
                        .into(),
                    classification: job.run.packet_classification,
                });
                repo.bump(&mut tx, &format!("dismissals/{label}"), 1)
                    .await?;
                if sampled {
                    repo.bump(&mut tx, "dismissals/sampled", 1).await?;
                }
                let mut update = FindingUpdate {
                    add_hypotheses: vec![validate::assessment_hypothesis(
                        &stage,
                        label,
                        &d.reason_summary,
                        refs.clone(),
                    )],
                    investigation_id: Some(job.id().clone()),
                    classification: Some(job.run.packet_classification),
                    ..FindingUpdate::default()
                };
                if cfg.investigations.dismissal.effect
                    == crate::config::DismissalEffect::LowerConfidence
                    && !mandatory
                    && let Some(f) = &finding
                {
                    let to = match f.confidence.level {
                        ConfidenceLevel::High => ConfidenceLevel::Medium,
                        _ => ConfidenceLevel::Low,
                    };
                    if to != f.confidence.level {
                        update.confidence = Some(sfd_contracts::finding::ConfidenceUpdate {
                            to: Confidence::uncalibrated(to),
                            reason: format!(
                                "Dismissal policy: model stage {stage} assessed the incident as not material (unconfirmed)."
                            ),
                            evidence_refs: Vec::new(),
                        });
                    }
                }
                Box::pin(self.consider_disposition(&mut tx, job, &sd, finding.as_ref(), true))
                    .await?;
                self.finish_in(
                    &mut tx,
                    job,
                    InvestigationStatus::Completed,
                    AnalysisState::Complete,
                    None,
                    if escalated { "refuted" } else { "dismissed" },
                    Some((update, sd.model.clone())),
                )
                .await?;
                self.commit(job, tx, points::FINISH).await?;
                Ok(Flow::Yield)
            }
            TriageAction::EmitFinding => {
                let draft = d.finding.clone().expect("validated");
                let Some(f) = finding else {
                    job.run
                        .note("emit_finding without a finding in scope: recorded only");
                    Box::pin(self.consider_disposition(&mut tx, job, &sd, None, true)).await?;
                    self.finish_in(
                        &mut tx,
                        job,
                        InvestigationStatus::Completed,
                        AnalysisState::Complete,
                        None,
                        "draft_recorded",
                        None,
                    )
                    .await?;
                    self.commit(job, tx, points::FINISH).await?;
                    return Ok(Flow::Yield);
                };
                let resolved: BTreeMap<String, EvidenceId> = sd
                    .resolved
                    .iter()
                    .map(|(_, e)| (e.to_string(), e.clone()))
                    .collect();
                drop(tx);
                let (packet, _, _) = self.packet_for(job).await?;
                let mut tx = self.inner.store.begin_write().await?;
                let lookback = chrono::Duration::seconds(
                    i64::try_from(r.limits.max_query_lookback_seconds).unwrap_or(0),
                );
                let scope =
                    sfd_contracts::common::TimeRange::new(f.first_observed_at, f.last_observed_at)
                        .ok();
                let ctx = DraftContext {
                    finding: &f,
                    packet: &packet,
                    resolved: &resolved,
                    investigation_id: job.id(),
                    relevance: validate::relevance_window(scope.as_ref(), lookback),
                    limits: cfg.investigations.severity_policy.for_pack(&f.pack_id),
                    mandatory: job.run.mandatory,
                    rule_severity: job.run.rule_severity,
                    classification: job.run.packet_classification,
                };
                let res = validate::draft_update(&ctx, &d, &draft, &stage);
                for n in &res.notes {
                    job.run.note(n.clone());
                }
                {
                    use crate::model::{ContributedClaim, Contribution};
                    let max = Contribution::MAX_ITEMS;
                    let demoted: BTreeSet<&str> =
                        res.demoted.iter().map(|(c, _)| c.as_str()).collect();
                    let status = |s: sfd_contracts::finding::HypothesisStatus| {
                        serde_json::to_value(s)
                            .ok()
                            .and_then(|v| v.as_str().map(str::to_owned))
                    };
                    job.run.contributions.push(Contribution {
                        at: now,
                        stage: stage.clone(),
                        call: job.run.model_calls,
                        model: sd.model.clone(),
                        classification: sd.classification,
                        model_written: true,
                        facts_kept: res
                            .update
                            .add_facts
                            .iter()
                            .take(max)
                            .map(|f| ContributedClaim {
                                claim: f.claim.clone(),
                                status: None,
                                evidence_refs: f.evidence_refs.clone(),
                                reason: None,
                            })
                            .collect(),
                        facts_demoted: res
                            .demoted
                            .iter()
                            .take(max)
                            .map(|(c, why)| ContributedClaim {
                                claim: c.clone(),
                                status: Some("unconfirmed".into()),
                                evidence_refs: Vec::new(),
                                reason: Some(why.clone()),
                            })
                            .collect(),
                        hypotheses_added: res
                            .update
                            .add_hypotheses
                            .iter()
                            .filter(|h| !demoted.contains(h.claim.as_str()))
                            .take(max)
                            .map(|h| ContributedClaim {
                                claim: h.claim.clone(),
                                status: status(h.status),
                                evidence_refs: h.evidence_refs.clone(),
                                reason: None,
                            })
                            .collect(),
                        severity_proposed: d.severity_estimate,
                        severity_applied: res.update.severity.as_ref().map(|s| s.to),
                        uncertainty: serde_json::to_value(d.uncertainty)
                            .ok()
                            .and_then(|v| v.as_str().map(str::to_owned))
                            .unwrap_or_default(),
                        confidence_applied: res.update.confidence.as_ref().map(|c| c.to.level),
                        summary_applied: res.update.summary.is_some(),
                        recommended_actions_kept: res
                            .actions_added
                            .iter()
                            .take(max)
                            .cloned()
                            .collect(),
                        dropped: res
                            .dropped
                            .iter()
                            .take(max)
                            .map(|(f, why)| format!("{f} ({why})"))
                            .collect(),
                        adjustments: res.adjustments.iter().take(max).cloned().collect(),
                    });
                    let n = job.run.contributions.len();
                    if n > Contribution::MAX_KEPT {
                        job.run.contributions.drain(..n - Contribution::MAX_KEPT);
                    }
                }
                repo.bump(
                    &mut tx,
                    "validation/facts_validated",
                    res.validated_facts as u64,
                )
                .await?;
                repo.bump(
                    &mut tx,
                    "validation/facts_demoted",
                    res.demoted_facts as u64,
                )
                .await?;
                let mut s = step(StepKind::Validation, now, StepOutcome::Succeeded);
                s.detail = Some(format!(
                    "draft validated: {} fact(s) kept, {} demoted to hypotheses; {}{}",
                    res.validated_facts,
                    res.demoted_facts,
                    res.notes.join("; "),
                    if res.dropped.is_empty() {
                        String::new()
                    } else {
                        format!(
                            "; dropped as not operator-facing text: {}",
                            res.dropped
                                .iter()
                                .map(|(f, why)| format!("{f} ({why})"))
                                .collect::<Vec<_>>()
                                .join(", ")
                        )
                    }
                ));
                s.input_refs = refs.iter().map(|e| e.to_string()).collect();
                job.inv.push_step(s);
                for e in &res.update.add_evidence_refs {
                    if !job.inv.evidence_refs.contains(e) {
                        job.inv.evidence_refs.push(e.clone());
                    }
                }
                if !escalated && self.forced_pending(job) {
                    let fid = f.finding_id.clone();
                    let actor = self.actor(job, sd.model.clone());
                    self.write_finding(&mut tx, &fid, Some(res.update), None, actor)
                        .await?;
                    Box::pin(self.consider_disposition(&mut tx, job, &sd, Some(&f), false)).await?;
                    job.run.forced_requested = true;
                    let codes = forced_codes(job, None);
                    self.new_escalation(&mut tx, job, forced_origin(job), r.deep_capability.clone(), codes, "A deterministic trigger forces deeper analysis even though triage was confident.".into(), refs, true).await?;
                    self.commit(job, tx, points::ACT).await?;
                    return Ok(Flow::Continue);
                }
                Box::pin(self.consider_disposition(&mut tx, job, &sd, Some(&f), true)).await?;
                self.finish_in(
                    &mut tx,
                    job,
                    InvestigationStatus::Completed,
                    AnalysisState::Complete,
                    None,
                    "finding_emitted",
                    Some((res.update, sd.model.clone())),
                )
                .await?;
                self.commit(job, tx, points::FINISH).await?;
                Ok(Flow::Yield)
            }
            TriageAction::GatherEvidence => {
                Box::pin(self.consider_disposition(&mut tx, job, &sd, finding.as_ref(), false))
                    .await?;
                job.run.decision = Some(sd.clone());
                job.run.phase = Phase::Gather;
                self.commit(job, tx, points::ACT).await?;
                Ok(Flow::Continue)
            }
            TriageAction::RequestEscalation => {
                let Some(m) = d.escalation_request() else {
                    return self
                        .on_failure(job, tx, FailureKind::InvalidOutput, "escalation_request")
                        .await;
                };
                // Model text is stored as untrusted data (control characters neutralised).
                let mut m = m;
                m.reason_summary = untrusted_text(&m.reason_summary, 1000);
                m.missing_evidence
                    .retain(|x| !validate::decision_vocabulary_or_refs(x));
                for x in &mut m.missing_evidence {
                    *x = untrusted_text(x, 500);
                }
                let mut cited: Vec<sfd_contracts::CitedRef> = Vec::new();
                for c in &m.evidence_refs {
                    for (_, e) in sd.resolved.iter().filter(|(k, _)| k == c.as_str()) {
                        if let Ok(x) = sfd_contracts::CitedRef::new(e.to_string())
                            && !cited.contains(&x)
                        {
                            cited.push(x);
                        }
                    }
                }
                cited.truncate(32);
                m.evidence_refs = cited;
                let resolved: BTreeMap<String, EvidenceId> = sd
                    .resolved
                    .iter()
                    .map(|(_, e)| (e.to_string(), e.clone()))
                    .collect();
                let ctx = EscalationContext {
                    escalation_id: escalation_id(job.id(), job.run.escalation_seq),
                    tenant_id: self.inner.tenant.clone(),
                    investigation_id: job.id().clone(),
                    observation_refs: job.inv.observation_refs.clone(),
                    from_stage: job.stage_id(),
                    created_at: now,
                    config_revision: job.inv.config_revision.clone(),
                    model_route: sd.model.clone(),
                    classification: job.run.packet_classification,
                };
                match EscalationRequest::from_model(ctx, m, |c| resolved.get(c.as_str()).cloned()) {
                    Err(_) => {
                        self.on_failure(job, tx, FailureKind::InvalidOutput, "escalation_request")
                            .await
                    }
                    Ok(req) => {
                        Box::pin(self.consider_disposition(
                            &mut tx,
                            job,
                            &sd,
                            finding.as_ref(),
                            false,
                        ))
                        .await?;
                        let forced = self.forced_pending(job) || job.run.mandatory;
                        if self.forced_pending(job) {
                            job.run.forced_requested = true;
                        }
                        self.store_escalation(&mut tx, job, req, forced).await?;
                        self.commit(job, tx, points::ACT).await?;
                        Ok(Flow::Continue)
                    }
                }
            }
            TriageAction::Abstain => {
                Box::pin(self.consider_disposition(&mut tx, job, &sd, finding.as_ref(), false))
                    .await?;
                job.run.assessments.push(Assessment {
                    at: now,
                    stage: stage.clone(),
                    kind: AssessmentKind::Abstention,
                    reason_codes: d.reason_codes.clone(),
                    rationale: untrusted_text(&d.reason_summary, 500),
                    evidence_refs: refs,
                    applied: "abstention: deterministic policy decides".into(),
                    classification: job.run.packet_classification,
                });
                repo.bump(&mut tx, "model/abstain", 1).await?;
                job.run.pending_reason_codes = vec![gate::code("insufficient_confidence")];
                self.on_failure(job, tx, FailureKind::Abstain, "abstain")
                    .await
            }
        }
    }

    async fn run_requests(
        &self,
        job: &Job,
        allowed: &[Offered],
        requests: &[sfd_contracts::triage::EvidenceRequest],
        left_calls: u32,
        planned: &[(String, Option<String>)],
        now: DateTime<Utc>,
    ) -> Result<GatherBatch> {
        let cfg = job.cfg.clone();
        let r = job.resolved.clone().expect("resolved");
        let (entities, ftype) = {
            let mut conn = self.inner.store.read().await?;
            match &job.run.finding_id {
                Some(f) => match Findings::get(&mut conn, &self.inner.tenant, f).await? {
                    Some(f) => (f.entities.clone(), f.finding_type.to_string()),
                    None => (job.inv.scope.entities.clone(), String::new()),
                },
                None => (job.inv.scope.entities.clone(), String::new()),
            }
        };
        let bounds = QueryBounds {
            now,
            max_lookback: chrono::Duration::seconds(
                i64::try_from(job.inv.budget.limits.max_query_lookback_seconds).unwrap_or(0),
            ),
            max_rows: r.max_rows,
        };
        let mut steps = Vec::new();
        let mut plans = Vec::new();
        let mut plan_indicators: Vec<Option<Vec<crate::knowledge::ClassifiedIndicator>>> =
            Vec::new();
        let mut indicator_refusals: Vec<(String, &'static str)> = Vec::new();
        let knowledge = self.inner.queries.knowledge().cloned();
        let material = match &knowledge {
            Some(_)
                if requests
                    .iter()
                    .any(|r| crate::knowledge::CAPABILITIES.contains(&r.capability.as_str())) =>
            {
                Some(Box::pin(self.knowledge_material(job)).await?)
            }
            _ => None,
        };
        let mut unauthorised = 0u64;
        let mut duplicates = 0u32;
        for (i, req) in requests.iter().enumerate() {
            if i as u32 >= cfg.investigations.triage.max_queries_per_round {
                let mut s = step(StepKind::EvidenceQuery, now, StepOutcome::Denied);
                s.tool = Some(req.capability.clone());
                s.detail = Some("over the per-round query limit; not run".into());
                steps.push(s);
                continue;
            }
            if plans.len() as u32 >= left_calls {
                let mut s = step(StepKind::EvidenceQuery, now, StepOutcome::Denied);
                s.tool = Some(req.capability.clone());
                s.detail = Some("tool-call budget exhausted; not run".into());
                steps.push(s);
                continue;
            }
            // Knowledge lookups: the model may select an indicator, never supply one.
            let mut selected = None;
            if let (Some(k), Some(m), Some(_)) = (
                &knowledge,
                &material,
                crate::knowledge::indicator_kinds(req.capability.as_str()),
            ) && allowed.iter().any(|o| o.capability.name == req.capability)
            {
                match crate::knowledge::select_indicators(
                    req.capability.as_str(),
                    req.indicator.as_deref(),
                    &m.indicators,
                    k.config().limits.indicators_per_request as usize,
                ) {
                    Ok(v) if v.is_empty() => {
                        let mut s = step(StepKind::EvidenceQuery, now, StepOutcome::Denied);
                        s.tool = Some(req.capability.clone());
                        s.detail = Some(
                            "the incident's data holds no indicator this capability looks up; not run"
                                .into(),
                        );
                        steps.push(s);
                        duplicates += 1;
                        continue;
                    }
                    Ok(v) => selected = Some(v),
                    Err(refusal) => {
                        let mut s = step(StepKind::EvidenceQuery, now, StepOutcome::Denied);
                        s.tool = Some(req.capability.clone());
                        s.detail = Some(format!(
                            "refused by the host: {} (a lookup may only name an indicator that appears in the incident's own data); nothing was sent",
                            refusal.code()
                        ));
                        steps.push(s);
                        indicator_refusals
                            .push((req.indicator.clone().unwrap_or_default(), refusal.code()));
                        continue;
                    }
                }
            }
            let subject_key =
                selected
                    .as_ref()
                    .map(|v: &Vec<crate::knowledge::ClassifiedIndicator>| {
                        v.iter()
                            .map(|i| format!("{}:{}", i.kind.as_str(), i.value))
                            .collect::<Vec<_>>()
                            .join(",")
                    });
            if job.run.gathered.iter().any(|g| {
                g.capability == req.capability.as_str()
                    && g.entities.first() == entities.first()
                    && g.subject == subject_key
            }) || (allowed.iter().any(|o| o.capability.name == req.capability)
                && planned
                    .iter()
                    .any(|(c, sub)| c == req.capability.as_str() && *sub == subject_key))
            {
                let mut s = step(StepKind::EvidenceQuery, now, StepOutcome::Denied);
                s.tool = Some(req.capability.clone());
                s.detail = Some("already gathered in this investigation; not run again".into());
                steps.push(s);
                duplicates += 1;
                continue;
            }
            match query::plan(
                allowed,
                &req.capability,
                &r,
                &entities,
                job.inv.scope.pack_id.as_ref(),
                &ftype,
                bounds,
            ) {
                Ok(p) => {
                    plans.push(p);
                    plan_indicators.push(selected);
                }
                Err(refusal) => {
                    if refusal == Refusal::NotAllowed {
                        unauthorised += 1;
                    }
                    let mut s = step(StepKind::EvidenceQuery, now, StepOutcome::Denied);
                    s.tool = Some(req.capability.clone());
                    s.detail = Some(format!(
                        "refused by the host: {}{}",
                        refusal.code(),
                        match &refusal {
                            Refusal::InvalidParameters(m) => format!(" ({m})"),
                            _ => String::new(),
                        }
                    ));
                    steps.push(s);
                }
            }
        }
        let vis = self.visibility(job);
        for (p, sel) in plans.iter_mut().zip(plan_indicators.iter()) {
            if p.offered.capability.scope == crate::query::BUILTIN_SCOPE
                && crate::knowledge::CAPABILITIES.contains(&p.request.capability.as_str())
                && let (Some(m), Some(mat)) = (p.request.params.as_object_mut(), &material)
            {
                let params = crate::knowledge::KnowledgeParams {
                    reader: vis.clone(),
                    investigation_id: job.id().to_string(),
                    indicators: sel.clone().unwrap_or_else(|| {
                        if p.request.capability.as_str() == crate::knowledge::SIMILAR_CASES {
                            mat.indicators
                                .iter()
                                .map(|(i, c)| crate::knowledge::ClassifiedIndicator {
                                    kind: i.kind,
                                    value: i.value.clone(),
                                    classification: *c,
                                })
                                .collect()
                        } else {
                            Vec::new()
                        }
                    }),
                    finding_id: job.run.finding_id.as_ref().map(|f| f.to_string()),
                    finding_type: ftype.clone(),
                    pack: job.inv.scope.pack_id.clone(),
                    signal_types: mat.signal_types.clone(),
                    entities: entities.clone(),
                    subject_classification: mat.subject_classification,
                };
                m.insert(
                    crate::knowledge::KNOWLEDGE_PARAM.into(),
                    serde_json::to_value(&params).unwrap_or(serde_json::Value::Null),
                );
                continue;
            }
            if p.offered.capability.scope == crate::query::BUILTIN_SCOPE
                && let Some(m) = p.request.params.as_object_mut()
            {
                m.insert(
                    crate::query::READER_PARAM.into(),
                    serde_json::to_value(&vis).unwrap_or(serde_json::Value::Null),
                );
            }
        }
        let timeout = cfg.investigations.query_timeout.0;
        let budget_left = job
            .inv
            .budget
            .limits
            .max_result_bytes
            .saturating_sub(job.inv.budget.used.result_bytes);
        let per_query = budget_left / (plans.len().max(1) as u64);
        let tenant = self.inner.tenant.clone();
        let conc = r.limits.max_query_concurrency.max(1) as usize;
        let mut runs: Vec<query::QueryRun> = Vec::with_capacity(plans.len());
        for chunk in plans.chunks(conc) {
            let mut futs = Vec::with_capacity(chunk.len());
            for p in chunk {
                futs.push(Box::pin(query::execute(
                    p, &tenant, now, timeout, per_query,
                )));
            }
            runs.extend(futures::future::join_all(futs).await);
        }
        let mut refusal_hashes = Vec::new();
        if let Some(k) = &knowledge {
            for (raw, _) in &indicator_refusals {
                refusal_hashes.push(
                    k.indicator_hash(raw)
                        .await
                        .unwrap_or_else(|_| "unavailable".into()),
                );
            }
        }
        Ok(GatherBatch {
            steps,
            plans,
            runs,
            plan_indicators,
            indicator_refusals,
            refusal_hashes,
            unauthorised,
            duplicates,
        })
    }

    async fn apply_batch(
        &self,
        tx: &mut WriteTx,
        job: &mut Job,
        batch: &GatherBatch,
        now: DateTime<Utc>,
    ) -> Result<Vec<EvidenceId>> {
        let GatherBatch {
            plans,
            runs,
            plan_indicators,
            indicator_refusals,
            refusal_hashes,
            ..
        } = batch;
        let mut steps = batch.steps.clone();
        let unauthorised = batch.unauthorised;
        let tenant = self.inner.tenant.clone();
        let mut stored = Vec::new();
        let repo = self.inner.repo.clone();
        // A lookup of something that is not in the incident's data: counted and audited (the keyed
        // hash only: the string itself may be what an injection tried to leak).
        {
            for ((raw, code), hash) in indicator_refusals.iter().zip(refusal_hashes.iter()) {
                sfd_state::AuditLog::append(
                    tx,
                    &tenant,
                    sfd_state::NewAuditRecord::new(
                        "investigation",
                        "knowledge.lookup.refused",
                        format!("investigation/{}", job.id()),
                        serde_json::json!({"reason": code, "requested_hmac": hash,
                            "requested_chars": raw.chars().count()}),
                    ),
                )
                .await?;
                repo.bump(tx, &format!("knowledge/refused/{code}"), 1)
                    .await?;
            }
        }
        for ((p, run), sel) in plans.iter().zip(runs.iter()).zip(plan_indicators.iter()) {
            let ev = &run.evidence;
            EvidenceStore::insert(tx, &tenant, ev).await?;
            stored.push(ev.evidence_id.clone());
            job.inv.budget.used.tool_calls += 1;
            job.inv.budget.used.result_bytes += run.excerpt_bytes;
            if !job.inv.evidence_refs.contains(&ev.evidence_id) {
                job.inv.evidence_refs.push(ev.evidence_id.clone());
            }
            if !job
                .run
                .gathered
                .iter()
                .any(|g| g.evidence_id == ev.evidence_id)
            {
                job.run.gathered.push(GatheredEvidence {
                    evidence_id: ev.evidence_id.clone(),
                    capability: p.request.capability.to_string(),
                    entities: p.entities.clone(),
                    time_range: ev.time_range,
                    subject: sel.as_ref().map(|v| {
                        v.iter()
                            .map(|i| format!("{}:{}", i.kind.as_str(), i.value))
                            .collect::<Vec<_>>()
                            .join(",")
                    }),
                });
            }
            let avail = serde_json::to_value(ev.availability)
                .ok()
                .and_then(|v| v.as_str().map(str::to_owned))
                .unwrap_or_default();
            let mut s = step(
                StepKind::EvidenceQuery,
                now,
                if ev.availability == sfd_contracts::EvidenceAvailability::Unavailable {
                    StepOutcome::Failed
                } else {
                    StepOutcome::Succeeded
                },
            );
            s.tool = Some(p.request.capability.clone());
            s.input_refs = vec![format!(
                "range {}..{} (requested from {}), limit {}",
                p.request.time_range.start.to_rfc3339(),
                p.request.time_range.end.to_rfc3339(),
                p.requested_range.start.to_rfc3339(),
                p.request.limit
            )];
            s.output_refs = vec![ev.evidence_id.to_string()];
            s.detail = Some(format!(
                "{} row(s), availability {avail}, classification {}",
                run.rows,
                ev.classification.as_str()
            ));
            steps.push(s);
            repo.bump(tx, &format!("queries/{avail}"), 1).await?;
        }
        for s in steps {
            job.inv.push_step(s);
        }
        repo.bump(tx, "queries/unauthorised", unauthorised).await?;
        Ok(stored)
    }

    async fn gather(&self, job: &mut Job) -> Result<Flow> {
        let now = self.now();
        let sd = job.run.decision.clone();
        let Some(sd) = sd else {
            job.run.phase = Phase::Call;
            let tx = self.inner.store.begin_write().await?;
            self.commit(job, tx, points::GATHER).await?;
            return Ok(Flow::Continue);
        };
        let cfg = job.cfg.clone();
        let r = job.resolved.clone().expect("resolved");
        let allowed = self
            .inner
            .queries
            .allowed(&r, &cfg.investigations.query)
            .await;
        let left_calls = job
            .inv
            .budget
            .limits
            .max_tool_calls
            .saturating_sub(job.inv.budget.used.tool_calls);
        let batch = self
            .run_requests(
                job,
                &allowed,
                &d_requests(&sd.decision),
                left_calls,
                &[],
                now,
            )
            .await?;
        let mut tx = self.inner.store.begin_write().await?;
        self.apply_batch(&mut tx, job, &batch, now).await?;
        let GatherBatch {
            plans,
            indicator_refusals,
            unauthorised,
            duplicates,
            ..
        } = batch;
        job.run.decision = None;
        job.run.evidence_rounds += 1;
        if plans.is_empty() && duplicates > 0 {
            job.run.evidence_rounds = cfg.investigations.triage.max_evidence_rounds;
            job.run
                .note("gather_evidence repeated queries already run; gathering closed");
            job.run.phase = Phase::Call;
            self.commit(job, tx, points::GATHER).await?;
            return Ok(Flow::Continue);
        }
        if plans.is_empty() && !indicator_refusals.is_empty() && unauthorised == 0 {
            job.run.evidence_rounds = cfg.investigations.triage.max_evidence_rounds;
            job.run.note(
                "gather_evidence asked for a lookup of something not in the incident's data; refused, gathering closed",
            );
            job.run.phase = Phase::Call;
            self.commit(job, tx, points::GATHER).await?;
            return Ok(Flow::Continue);
        }
        if plans.is_empty() {
            job.run
                .note("gather_evidence named no permitted capability; nothing ran");
            return self
                .on_failure(
                    job,
                    tx,
                    FailureKind::InvalidOutput,
                    "capability_not_allowed",
                )
                .await;
        }
        job.run.phase = Phase::Call;
        self.commit(job, tx, points::GATHER).await?;
        Ok(Flow::Continue)
    }

    async fn evaluate(
        &self,
        job: &Job,
        e: &EscalationId,
        packet: &Packet,
        recheck: Option<(usize, bool)>,
    ) -> Result<gate::Verdict> {
        let cfg = &job.cfg;
        let t = &self.inner.tenant;
        let mut conn = self.inner.store.read().await?;
        let se = Escalations::get(&mut conn, t, e)
            .await?
            .ok_or_else(|| InvestigationError::NotFound(e.to_string()))?;
        let ext = self.inner.repo.ext(&mut conn, e).await?.unwrap_or_default();
        let rl = &cfg.escalation.rate_limits;
        let window = chrono_of(rl.window);
        let cooldown = chrono_of(rl.group_cooldown);
        let now = self.now();
        let counters = Counters {
            escalations_in_window: RateCounters::peek(&mut conn, t, "escalation:all", window)
                .await?,
            hosted_in_window: RateCounters::peek(&mut conn, t, "escalation:hosted", window).await?,
            group_in_cooldown: RateCounters::peek(
                &mut conn,
                t,
                &format!("escalation:group:{}", job.run.group),
                cooldown,
            )
            .await?,
            window_end: Some(window_end(now, window)),
            cooldown_end: Some(window_end(now, cooldown)),
            tenant_day_hosted: {
                let d = self
                    .inner
                    .gateway
                    .ledger()
                    .day_totals(t, &utc_day(now))
                    .await
                    .map_err(|e| InvestigationError::Invalid(e.to_string()))?;
                UsdMicros(d.hosted.committed.saturating_add(d.hosted.held))
            },
            investigation_spend: {
                let s = self
                    .inner
                    .gateway
                    .ledger()
                    .scope_totals(t, &hosted_scope(job.id()))
                    .await
                    .map_err(|e| InvestigationError::Invalid(e.to_string()))?;
                UsdMicros(s.committed.saturating_add(s.held))
            },
        };
        drop(conn);
        let preview = packet.request(self.max_output(job));
        let providers = self.inner.gateway.providers_view();
        let forced = ext.forced || se.request.origin.kind != EscalationOriginKind::Model;
        Ok(gate::decide(&GateInput {
            tenant: t,
            origin: se.request.origin.kind,
            forced,
            capability: &se.request.requested_capability,
            current_stage: job.stage_index(),
            escalations_used: job.run.escalations_used,
            pack: job.inv.scope.pack_id.as_ref(),
            budget: &job.inv.budget,
            preview: &preview,
            classification: packet.classification,
            esc: &cfg.escalation,
            inference: &cfg.inference,
            network: self.inner.network,
            providers: &providers,
            counters,
            now,
            approved_recheck: recheck,
        }))
    }

    async fn gate(&self, job: &mut Job, e: &EscalationId) -> Result<Flow> {
        let now = self.now();
        let t = self.inner.tenant.clone();
        let cfg = job.cfg.clone();
        let stored = {
            let mut conn = self.inner.store.read().await?;
            Escalations::get(&mut conn, &t, e)
                .await?
                .ok_or_else(|| InvestigationError::NotFound(e.to_string()))?
        };
        if let Some(d) = &stored.decision
            && d.decision != EscalationDecisionKind::Queued
        {
            return self.follow_decision(job, e, d.clone(), None).await;
        }
        let (packet, _, _) = self.packet_for(job).await?;
        job.run.packet_classification = packet.classification;
        let mut v = self.evaluate(job, e, &packet, None).await?;
        let mut tx = self.inner.store.begin_write().await?;
        let operator = stored.request.origin.kind == EscalationOriginKind::Operator;
        if v.kind == EscalationDecisionKind::Approved && !operator {
            // Count against the rate limits atomically (the peek above may race).
            let rl = &cfg.escalation.rate_limits;
            let window = chrono_of(rl.window);
            let cooldown = chrono_of(rl.group_cooldown);
            let mut limited: Option<(DateTime<Utc>, &'static str)> = None;
            let checks: Vec<(String, chrono::Duration, u64, &'static str)> = {
                let mut c = vec![(
                    format!("escalation:group:{}", job.run.group),
                    cooldown,
                    u64::from(rl.group_burst),
                    "group_cooldown",
                )];
                c.push((
                    "escalation:all".into(),
                    window,
                    u64::from(rl.max_escalations),
                    "escalation_rate_limit",
                ));
                if v.hosted_allowed {
                    c.push((
                        "escalation:hosted".into(),
                        window,
                        u64::from(rl.max_hosted_escalations),
                        "hosted_escalation_rate_limit",
                    ));
                }
                c
            };
            for (key, w, limit, code) in checks {
                if let RateOutcome::LimitReached { window_end, .. } =
                    RateCounters::try_increment(&mut tx, &t, &key, w, limit).await?
                {
                    limited = Some((window_end, code));
                    break;
                }
            }
            if let Some((wake, code)) = limited {
                v.kind = EscalationDecisionKind::Queued;
                v.reasons = vec![gate::code(code)];
                v.wait = Some((WaitingReason::RateLimited, wake));
            }
        }
        let decision = EscalationDecision {
            schema_version: SchemaVersion::CURRENT,
            escalation_id: e.clone(),
            tenant_id: t.clone(),
            decision: v.kind,
            policy_id: job.inv.policy_id.clone(),
            policy_revision: cfg.revision.clone(),
            selected_route: v.route.clone(),
            reason_codes: if v.reasons.is_empty() {
                vec![gate::code("unspecified")]
            } else {
                v.reasons.clone()
            },
            reserved_budget: v.reservation,
            data_policy_result: v.data_policy.clone(),
            decided_at: now,
            status: if v.kind == EscalationDecisionKind::Denied {
                EscalationStatus::Cancelled
            } else {
                EscalationStatus::Pending
            },
            attempt_refs: Vec::new(),
            idempotency_key: stored.idempotency_key.clone(),
        };
        Escalations::record_decision(&mut tx, &t, &decision).await?;
        let mut ext = self.inner.repo.ext(&mut tx, e).await?.unwrap_or_default();
        ext.evaluations += 1;
        if let Some((i, s)) = &v.stage {
            ext.stage = Some(s.clone());
            ext.stage_index = Some(*i);
        }
        ext.hosted_allowed = v.hosted_allowed;
        self.inner.repo.put_ext(&mut tx, e, &ext).await?;
        let kind = serde_json::to_value(v.kind)
            .ok()
            .and_then(|x| x.as_str().map(str::to_owned))
            .unwrap_or_default();
        self.inner
            .repo
            .bump(&mut tx, &format!("escalation/{kind}"), 1)
            .await?;
        for rc in &v.reasons {
            self.inner
                .repo
                .bump(&mut tx, &format!("escalation_reason/{kind}/{rc}"), 1)
                .await?;
        }
        let mut s = step(
            StepKind::Escalation,
            now,
            match v.kind {
                EscalationDecisionKind::Approved => StepOutcome::Succeeded,
                EscalationDecisionKind::Denied => StepOutcome::Denied,
                _ => StepOutcome::Succeeded,
            },
        );
        s.escalation_id = Some(e.clone());
        s.detail = Some(format!(
            "gate decision {kind}: {}; stage {}; route {}; data policy {:?}; reserved {}",
            v.reasons
                .iter()
                .map(|r| r.as_str())
                .collect::<Vec<_>>()
                .join(","),
            v.stage
                .as_ref()
                .map_or("-".to_owned(), |(_, s)| s.to_string()),
            v.route
                .as_ref()
                .map_or("-".to_owned(), |r| format!("{}/{}", r.provider_id, r.model)),
            v.data_policy.outcome,
            v.reservation.map_or(0, |r| r.estimated_cost.0)
        ));
        job.inv.push_step(s);
        self.follow_decision_in(job, tx, e, decision, Some(v)).await
    }

    async fn follow_decision(
        &self,
        job: &mut Job,
        e: &EscalationId,
        d: EscalationDecision,
        v: Option<gate::Verdict>,
    ) -> Result<Flow> {
        let tx = self.inner.store.begin_write().await?;
        self.follow_decision_in(job, tx, e, d, v).await
    }

    async fn follow_decision_in(
        &self,
        job: &mut Job,
        mut tx: WriteTx,
        e: &EscalationId,
        d: EscalationDecision,
        v: Option<gate::Verdict>,
    ) -> Result<Flow> {
        let now = tx.now();
        let cfg = job.cfg.clone();
        let ext = self.inner.repo.ext(&mut tx, e).await?.unwrap_or_default();
        let decided_on = Escalations::get(&mut tx, &self.inner.tenant, e)
            .await?
            .map_or(d.data_policy_result.classification, |se| {
                se.request.classification
            });
        match d.decision {
            EscalationDecisionKind::Approved => {
                job.run.stage = ext.stage.clone();
                job.run.stage_grant = ext.stage.clone().map(|stage| crate::model::StageGrant {
                    escalation_id: e.clone(),
                    stage,
                    hosted_allowed: ext.hosted_allowed,
                    approved_classification: decided_on,
                });
                job.run.escalations_used += 1;
                job.run.active_escalation = Some(e.clone());
                job.run.retries.clear();
                job.run.phase = Phase::Call;
                self.commit(job, tx, points::GATE).await?;
                Ok(Flow::Continue)
            }
            EscalationDecisionKind::ApprovalRequired => {
                if job.inv.status == InvestigationStatus::Running {
                    job.inv.begin_wait(
                        WaitingReason::ApprovalRequired,
                        now,
                        chrono_of(cfg.escalation.approval.max_wait),
                    )?;
                }
                job.run.phase = Phase::AwaitApproval {
                    escalation_id: e.clone(),
                };
                self.inner
                    .repo
                    .bump(&mut tx, "waits/approval_required", 1)
                    .await?;
                self.commit_wait(job, tx, None).await?;
                Ok(Flow::Yield)
            }
            EscalationDecisionKind::Queued => {
                let (reason_w, wake) = v.as_ref().and_then(|v| v.wait).unwrap_or((
                    WaitingReason::RateLimited,
                    now + chrono_of(cfg.investigations.retry_after),
                ));
                if job.inv.status == InvestigationStatus::Running {
                    job.inv
                        .begin_wait(reason_w, now, chrono_of(cfg.investigations.max_wait))?;
                }
                let deadline = job.inv.wait_deadline;
                let wake = deadline.map_or(wake, |d| wake.min(d));
                job.run.phase = Phase::Gate {
                    escalation_id: e.clone(),
                };
                let w = serde_json::to_value(reason_w)
                    .ok()
                    .and_then(|x| x.as_str().map(str::to_owned))
                    .unwrap_or_default();
                self.inner
                    .repo
                    .bump(&mut tx, &format!("waits/{w}"), 1)
                    .await?;
                self.commit_wait(job, tx, Some(wake)).await?;
                Ok(Flow::Yield)
            }
            EscalationDecisionKind::Denied => {
                let class = v.as_ref().and_then(|v| v.denial).unwrap_or(
                    if d.reason_codes.iter().any(|r| {
                        matches!(
                            r.as_str(),
                            "operator_rejected"
                                | "data_policy_blocked"
                                | "hosted_auto_escalation_disabled"
                        )
                    }) {
                        DenialClass::Policy
                    } else {
                        DenialClass::Unavailable
                    },
                );
                let (st, an, why) = match class {
                    DenialClass::Policy => (
                        InvestigationStatus::Completed,
                        AnalysisState::Denied,
                        "escalation_denied",
                    ),
                    DenialClass::Unavailable => (
                        InvestigationStatus::Completed,
                        AnalysisState::Incomplete,
                        "escalation_unavailable",
                    ),
                    DenialClass::Budget => (
                        InvestigationStatus::BudgetExhausted,
                        AnalysisState::Incomplete,
                        "escalation_budget",
                    ),
                };
                let inc = (st == InvestigationStatus::Completed)
                    .then_some(IncompleteReason::EscalationDenied);
                self.finish_in(&mut tx, job, st, an, inc, why, None).await?;
                self.commit(job, tx, points::FINISH).await?;
                Ok(Flow::Yield)
            }
        }
    }

    async fn after_approval(&self, job: &mut Job, e: &EscalationId) -> Result<Flow> {
        let now = self.now();
        let t = self.inner.tenant.clone();
        let stored = {
            let mut conn = self.inner.store.read().await?;
            Escalations::get(&mut conn, &t, e)
                .await?
                .ok_or_else(|| InvestigationError::NotFound(e.to_string()))?
        };
        let Some(d) = stored.decision.clone() else {
            return Err(InvestigationError::Corrupt(format!("{e}: no decision")));
        };
        match d.decision {
            EscalationDecisionKind::ApprovalRequired => {
                let tx = self.inner.store.begin_write().await?;
                self.commit_wait(job, tx, None).await?;
                Ok(Flow::Yield)
            }
            EscalationDecisionKind::Approved => {
                if job.inv.status == InvestigationStatus::Waiting {
                    job.inv.resume(now)?;
                }
                job.run.last_progress_at = now;
                job.run.needs_recheck = true;
                let mut s = step(StepKind::Escalation, now, StepOutcome::Succeeded);
                s.escalation_id = Some(e.clone());
                s.detail = Some(format!(
                    "approved by {}; policy and egress re-checked at dispatch",
                    stored.decided_by.as_deref().unwrap_or("an operator")
                ));
                job.inv.push_step(s);
                let mut tx = self.inner.store.begin_write().await?;
                self.inner
                    .repo
                    .bump(&mut tx, "escalation/operator_approved", 1)
                    .await?;
                self.follow_decision_in(job, tx, e, d, None).await
            }
            _ => {
                let mut s = step(StepKind::Escalation, now, StepOutcome::Denied);
                s.escalation_id = Some(e.clone());
                s.detail = Some(format!(
                    "rejected by {}",
                    stored.decided_by.as_deref().unwrap_or("an operator")
                ));
                job.inv.push_step(s);
                let mut tx = self.inner.store.begin_write().await?;
                self.inner
                    .repo
                    .bump(&mut tx, "escalation/operator_rejected", 1)
                    .await?;
                job.run.active_escalation = None;
                self.finish_in(
                    &mut tx,
                    job,
                    InvestigationStatus::Completed,
                    AnalysisState::Denied,
                    Some(IncompleteReason::EscalationDenied),
                    "approval_rejected",
                    None,
                )
                .await?;
                self.commit(job, tx, points::FINISH).await?;
                Ok(Flow::Yield)
            }
        }
    }
}

struct AbortOnDrop<T>(tokio::task::JoinHandle<T>);

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// The gateway budget scope of an investigation's hosted spend.
pub fn hosted_scope(id: &sfd_contracts::InvestigationId) -> String {
    format!("{id}/hosted")
}

/// The per-investigation private-spend scope (local and private-datacentre routes).
pub fn private_scope(id: &sfd_contracts::InvestigationId) -> String {
    format!("{id}/private")
}

fn d_requests(d: &TriageDecision) -> Vec<sfd_contracts::triage::EvidenceRequest> {
    d.evidence_requests.clone()
}

fn step_allowed(a: &TriageAction, packet: &Packet) -> bool {
    let name = match a {
        TriageAction::Dismiss => "dismiss",
        TriageAction::EmitFinding => "emit_finding",
        TriageAction::GatherEvidence => "gather_evidence",
        TriageAction::RequestEscalation => "request_escalation",
        TriageAction::Abstain => "abstain",
    };
    packet.allowed_steps.contains(&name)
}

fn forced_origin(job: &Job) -> EscalationOrigin {
    if !job.run.forced.is_empty()
        && job
            .run
            .forced
            .iter()
            .all(|f| matches!(f, ForcedReason::PackContext { .. }))
    {
        EscalationOrigin {
            kind: EscalationOriginKind::HostPolicy,
            id: Some("pack_context_trigger".into()),
        }
    } else {
        EscalationOrigin {
            kind: EscalationOriginKind::Detector,
            id: Some("severity_trigger".into()),
        }
    }
}

fn forced_codes(job: &Job, extra: Option<&str>) -> Vec<ReasonCode> {
    let mut v: Vec<ReasonCode> = job.run.forced.iter().map(|f| f.reason_code()).collect();
    if let Some(x) = extra {
        v.push(gate::code(x));
    }
    v.sort();
    v.dedup();
    v
}
