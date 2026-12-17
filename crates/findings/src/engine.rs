//! The finding engine: an [`ObservationConsumer`] that turns observations into findings inside the
//! pipeline transaction (spec 6.4, 9.1, 9.3 step 7).

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sfd_contracts::finding::{
    AttributedRevision, ConfidenceUpdate, DispositionClearReason, Fact, FindingUpdate, Hypothesis,
    HypothesisStatus, RecurrenceAction, RevisionActor, SeverityUpdate,
};
use sfd_contracts::{
    AnalysisState, Clock, Confidence, DedupeKey, EvidenceId, Finding, FindingId, FindingStatus,
    Observation, SchemaVersion, SourceId, TenantId,
};
use sfd_plugins::{
    FindingEventType, ObservationConsumer, ObservationContext, PluginError, is_mandatory,
};
use sfd_state::{EvidenceStore, Findings, WriteTx};

use crate::error::FindingsError;
use crate::pending::{
    FindingLedger, Pending, apply_pending, attached_finding, drop_index_key, due_pending,
    read_ledger, record_attachment, write_ledger, write_revisions,
};
use crate::policy::{Decision, MatchedRule, PolicySet};
use crate::record::{Delivery, Write, write_finding};
use crate::routing::RoutingPolicy;
use crate::synthetic::is_reserved;
use crate::template::{MAX_VALUE_CHARS, bound_text, format_number, json_text};

pub use crate::pending::LEDGER_NAMESPACE;

/// Bounds and intervals of the engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineConfig {
    pub component: String,
    pub update_interval: chrono::Duration,
    pub max_evidence_refs: usize,
    pub max_facts: usize,
    pub max_entities: usize,
    pub max_hypotheses: usize,
    pub max_claim_evidence: usize,
    pub max_title_chars: usize,
    pub max_summary_chars: usize,
    pub max_claim_chars: usize,
    pub max_composite_inputs_checked: usize,
    pub max_linked_findings: usize,
    pub max_flush_per_call: u32,
    pub max_future_skew: chrono::Duration,
    pub max_future_skew_per_source: std::collections::BTreeMap<SourceId, chrono::Duration>,
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            component: "finding-engine".into(),
            update_interval: chrono::Duration::minutes(5),
            max_evidence_refs: 100,
            max_facts: 25,
            max_entities: 50,
            max_hypotheses: 10,
            max_claim_evidence: 10,
            max_title_chars: 200,
            max_summary_chars: 2000,
            max_claim_chars: 500,
            max_composite_inputs_checked: 50,
            max_linked_findings: 10,
            max_flush_per_call: 256,
            max_future_skew: chrono::Duration::minutes(5),
            max_future_skew_per_source: std::collections::BTreeMap::new(),
        }
    }
}

/// Decides the `analysis_state` of a newly created finding.
pub trait AnalysisPlanner: Send + Sync + 'static {
    fn initial_state(&self, finding: &Finding, observation: &Observation) -> AnalysisState;
}

#[derive(Debug, Clone, Copy, Default)]
pub struct NoAnalysis;

impl AnalysisPlanner for NoAnalysis {
    fn initial_state(&self, _: &Finding, _: &Observation) -> AnalysisState {
        AnalysisState::NotRequested
    }
}

pub const HOOK_ERROR: &str = "finding hook failed";

/// The engine events a [`FindingHook`] sees.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FindingEventKind {
    Created,
    Reopened,
    MandatoryObservation,
}

/// One engine event for a [`FindingHook`].
#[derive(Debug, Clone, Copy)]
pub struct FindingEvent<'a> {
    pub kind: FindingEventKind,
    pub tenant: &'a TenantId,
    pub finding: &'a Finding,
    pub observation: &'a Observation,
}

#[async_trait]
pub trait FindingHook: Send + Sync + 'static {
    async fn on_finding(
        &self,
        tx: &mut WriteTx,
        event: FindingEvent<'_>,
    ) -> Result<Option<AnalysisState>, PluginError>;
}

pub struct PlannerHook(pub Arc<dyn AnalysisPlanner>);

impl std::fmt::Debug for PlannerHook {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PlannerHook")
    }
}

#[async_trait]
impl FindingHook for PlannerHook {
    async fn on_finding(
        &self,
        _tx: &mut WriteTx,
        event: FindingEvent<'_>,
    ) -> Result<Option<AnalysisState>, PluginError> {
        Ok(match event.kind {
            FindingEventKind::Created => {
                Some(self.0.initial_state(event.finding, event.observation))
            }
            FindingEventKind::Reopened | FindingEventKind::MandatoryObservation => None,
        })
    }
}

/// What happened to one observation (for tests and metrics).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    RecordOnly,
    Created(FindingId),
    Updated(FindingId, u32),
    Reopened(FindingId, u32),
    Coalesced(FindingId),
    Unchanged(FindingId),
    RecurrenceRecorded(FindingId),
    StaleIgnored(FindingId),
    FutureRefused,
}

pub struct FindingEngine {
    policies: PolicySet,
    routing: RoutingPolicy,
    config: EngineConfig,
    hook: Arc<dyn FindingHook>,
    counters: EngineCounters,
}

#[derive(Debug, Default)]
struct EngineCounters {
    future_refused: AtomicU64,
    stale_ignored: AtomicU64,
    observed_time_repairs: AtomicU64,
    dispositions_cleared: AtomicU64,
}

/// Snapshot of the engine's counters ([`FindingEngine::metrics`]), for the daemon's metrics.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct EngineMetrics {
    /// Observations refused because their window ends beyond the clock plus `max_future_skew`.
    pub future_refused: u64,
    pub stale_ignored: u64,
    pub observed_time_repairs: u64,
    #[serde(default)]
    pub dispositions_cleared: u64,
}

impl std::fmt::Debug for FindingEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FindingEngine")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

struct Contribution {
    evidence: Vec<EvidenceId>,
    evidence_omitted: u64,
    entities: Vec<sfd_contracts::common::EntityRef>,
    entities_omitted: u64,
    facts: Vec<Fact>,
    facts_omitted: u64,
    hypotheses: Vec<Hypothesis>,
    hypotheses_omitted: u64,
    citable: Vec<EvidenceId>,
}

impl Contribution {
    fn capped(&self) -> bool {
        self.evidence_omitted + self.entities_omitted + self.facts_omitted + self.hypotheses_omitted
            > 0
    }

    fn count_into(&self, l: &mut FindingLedger) {
        l.evidence_omitted += self.evidence_omitted;
        l.facts_omitted += self.facts_omitted;
        l.entities_omitted += self.entities_omitted;
        l.hypotheses_omitted += self.hypotheses_omitted;
    }
}

/// Bucket index of an observation for an interval (see the module docs).
pub fn bucket_of(obs: &Observation, interval: chrono::Duration) -> i64 {
    let step = interval.num_microseconds().unwrap_or(i64::MAX).max(1);
    let end = obs.window.end.timestamp_micros();
    let last = if obs.window.end > obs.window.start {
        end - 1
    } else {
        end
    };
    last.div_euclid(step)
}

fn bucket_end(bucket: i64, interval: chrono::Duration) -> DateTime<Utc> {
    let step = interval.num_microseconds().unwrap_or(i64::MAX).max(1);
    let micros = bucket.saturating_add(1).saturating_mul(step);
    DateTime::from_timestamp_micros(micros).unwrap_or(DateTime::<Utc>::MAX_UTC)
}

fn canonical_order(obs: &[Observation]) -> Vec<usize> {
    let key = |i: &usize| {
        let o = &obs[*i];
        (
            o.is_composite(),
            o.window.start,
            o.window.end,
            o.observation_id.clone(),
        )
    };
    let mut detectors: Vec<usize> = (0..obs.len()).filter(|i| !obs[*i].is_composite()).collect();
    detectors.sort_by_key(key);
    let mut composites: Vec<usize> = (0..obs.len()).filter(|i| obs[*i].is_composite()).collect();
    composites.sort_by_key(key);
    // A composite after any composite input of the same call (stable otherwise).
    let ids: BTreeSet<_> = composites
        .iter()
        .map(|i| obs[*i].observation_id.clone())
        .collect();
    let mut done: BTreeSet<_> = BTreeSet::new();
    let mut ordered = Vec::with_capacity(composites.len());
    let mut rest = composites;
    while !rest.is_empty() {
        let pos =
            rest.iter()
                .position(|i| {
                    obs[*i].observation_refs.iter().all(|r| {
                        !ids.contains(r) || done.contains(r) || r == &obs[*i].observation_id
                    })
                })
                .unwrap_or(0); // a reference cycle cannot be stored; fall back to order
        let i = rest.remove(pos);
        done.insert(obs[i].observation_id.clone());
        ordered.push(i);
    }
    detectors.extend(ordered);
    detectors
}

impl FindingEngine {
    pub fn new(policies: PolicySet, routing: RoutingPolicy) -> Self {
        Self {
            policies,
            routing,
            config: EngineConfig::default(),
            hook: Arc::new(PlannerHook(Arc::new(NoAnalysis))),
            counters: EngineCounters::default(),
        }
    }

    /// The engine's counters since it was built (see [`EngineMetrics`]).
    pub fn metrics(&self) -> EngineMetrics {
        let c = &self.counters;
        EngineMetrics {
            future_refused: c.future_refused.load(Ordering::Relaxed),
            stale_ignored: c.stale_ignored.load(Ordering::Relaxed),
            observed_time_repairs: c.observed_time_repairs.load(Ordering::Relaxed),
            dispositions_cleared: c.dispositions_cleared.load(Ordering::Relaxed),
        }
    }

    pub fn with_config(mut self, config: EngineConfig) -> Self {
        self.config = config;
        self
    }

    /// The synchronous planner (adapted with [`PlannerHook`]); replaces any hook.
    pub fn with_planner(mut self, planner: Arc<dyn AnalysisPlanner>) -> Self {
        self.hook = Arc::new(PlannerHook(planner));
        self
    }

    /// A transactional hook (see [`FindingHook`]); replaces any planner.
    pub fn with_hook(mut self, hook: Arc<dyn FindingHook>) -> Self {
        self.hook = hook;
        self
    }

    pub fn routing(&self) -> &RoutingPolicy {
        &self.routing
    }

    pub fn config(&self) -> &EngineConfig {
        &self.config
    }

    fn actor(&self) -> RevisionActor {
        RevisionActor::Engine {
            component: Some(self.config.component.clone()),
        }
    }

    /// Processes observations inside `tx` without an idle flush (no watermark known).
    pub async fn process(
        &self,
        tx: &mut WriteTx,
        tenant: &TenantId,
        clock: &dyn Clock,
        observations: &[Observation],
    ) -> Result<Vec<Outcome>, FindingsError> {
        self.process_with_watermark(tx, tenant, clock, observations, None)
            .await
    }

    pub async fn process_with_watermark(
        &self,
        tx: &mut WriteTx,
        tenant: &TenantId,
        clock: &dyn Clock,
        observations: &[Observation],
        low_watermark: Option<DateTime<Utc>>,
    ) -> Result<Vec<Outcome>, FindingsError> {
        if let Some(o) = observations.iter().find(|o| &o.tenant_id != tenant) {
            return Err(FindingsError::Invalid(format!(
                "observation {} belongs to another tenant",
                o.observation_id
            )));
        }
        let mut out = vec![Outcome::RecordOnly; observations.len()];
        for i in canonical_order(observations) {
            out[i] = self
                .process_one(tx, tenant, clock, &observations[i])
                .await?;
        }
        if let Some(w) = low_watermark {
            self.flush_due(tx, tenant, w).await?;
        }
        Ok(out)
    }

    pub async fn flush_due(
        &self,
        tx: &mut WriteTx,
        tenant: &TenantId,
        watermark: DateTime<Utc>,
    ) -> Result<usize, FindingsError> {
        let due = due_pending(tx, tenant, watermark, self.config.max_flush_per_call).await?;
        let mut n = 0;
        for (key, id) in due {
            let flushed = match Findings::get(tx, tenant, &id).await? {
                Some(mut finding) => {
                    let (flushed, repaired) = crate::pending::flush_pending_counted(
                        tx,
                        tenant,
                        &self.routing,
                        &mut finding,
                        Some(self.largest_skew()),
                    )
                    .await?;
                    if repaired {
                        self.counters
                            .observed_time_repairs
                            .fetch_add(1, Ordering::Relaxed);
                    }
                    flushed
                }
                None => match read_ledger(tx, tenant, &id).await? {
                    Some(mut l) => {
                        let prev = l.pending.take().map(|p| p.bucket_end);
                        write_ledger(tx, tenant, &id, &l, prev).await?;
                        false
                    }
                    None => false,
                },
            };
            if flushed {
                n += 1;
            } else {
                drop_index_key(tx, tenant, &key).await?;
            }
        }
        Ok(n)
    }

    async fn process_one(
        &self,
        tx: &mut WriteTx,
        tenant: &TenantId,
        clock: &dyn Clock,
        obs: &Observation,
    ) -> Result<Outcome, FindingsError> {
        let Decision::Finding(m) = self.policies.decide(obs) else {
            return Ok(Outcome::RecordOnly);
        };
        let synthetic_check = self.policies.is_synthetic_check();
        if is_reserved(m.pack_id(), &m.spec.finding_type) != synthetic_check {
            tracing::warn!(rule = %m.key(), "refused: synthetic finding pack or type from a rule without the capability");
            return Ok(Outcome::RecordOnly);
        }
        let now = clock.now();
        // C1: never trust an observation time beyond the clock (a future-dated record must not pin
        // a finding's times or blind its recurrences).
        let skew = self.observation_skew(tx, tenant, obs).await?;
        if now
            .checked_add_signed(skew)
            .is_some_and(|limit| obs.window.end > limit)
        {
            tracing::warn!(observation = %obs.observation_id, end = %obs.window.end, "refused: observation window ends in the future");
            self.counters.future_refused.fetch_add(1, Ordering::Relaxed);
            return Ok(Outcome::FutureRefused);
        }
        let key = self.finding_key(&m, obs)?;
        let pack = m.pack_id().clone();
        let bound = now.checked_add_signed(self.largest_skew());
        if let Some(mut active) = self
            .lookup(tx, tenant, &key, &obs.dedupe_key, &pack, true)
            .await?
        {
            if let Some(b) = bound
                && crate::pending::repair_observed_times(tx, tenant, &self.routing, &mut active, b)
                    .await?
            {
                self.counters
                    .observed_time_repairs
                    .fetch_add(1, Ordering::Relaxed);
            }
            if is_reserved(&active.pack_id, &active.finding_type) != synthetic_check {
                tracing::warn!(finding = %active.finding_id, "refused: synthetic and ordinary findings do not update each other");
                return Ok(Outcome::RecordOnly);
            }
            return self.update_active(tx, tenant, now, m, obs, active).await;
        }
        if let Some(mut closed) = self
            .lookup(tx, tenant, &key, &obs.dedupe_key, &pack, false)
            .await?
        {
            if let Some(b) = bound
                && crate::pending::repair_observed_times(tx, tenant, &self.routing, &mut closed, b)
                    .await?
            {
                self.counters
                    .observed_time_repairs
                    .fetch_add(1, Ordering::Relaxed);
            }
            if is_reserved(&closed.pack_id, &closed.finding_type) != synthetic_check {
                tracing::warn!(finding = %closed.finding_id, "refused: synthetic and ordinary findings do not update each other");
                return Ok(Outcome::RecordOnly);
            }
            if synthetic_check {
                // A synthetic finding never recurs: a later run is a new dedupe key.
                return Ok(Outcome::RecordOnly);
            }
            return self
                .handle_closed(tx, tenant, now, m, obs, closed, &key)
                .await;
        }
        self.create(tx, tenant, now, m, obs, &key).await
    }

    pub fn finding_key(
        &self,
        m: &MatchedRule<'_>,
        obs: &Observation,
    ) -> Result<DedupeKey, FindingsError> {
        let raw = obs.dedupe_key.as_str();
        let pack = m.pack_id().as_str();
        if self.policies.is_synthetic_check() || raw.starts_with(&format!("{pack}--")) {
            return Ok(obs.dedupe_key.clone());
        }
        let k = format!("{pack}|{raw}");
        if k.len() <= 512 {
            return Ok(DedupeKey::new(k)?);
        }
        use sha2::{Digest, Sha256};
        let h = hex::encode(Sha256::digest(raw.as_bytes()));
        Ok(DedupeKey::new(format!("{pack}|sha256:{}", &h[..32]))?)
    }

    async fn lookup(
        &self,
        tx: &mut WriteTx,
        tenant: &TenantId,
        key: &DedupeKey,
        raw: &DedupeKey,
        pack: &sfd_contracts::PackId,
        active: bool,
    ) -> Result<Option<Finding>, FindingsError> {
        let get =
            async |tx: &mut WriteTx, k: &DedupeKey| -> Result<Option<Finding>, FindingsError> {
                Ok(if active {
                    Findings::active_by_dedupe_key(tx, tenant, k).await?
                } else {
                    Findings::latest_closed_by_dedupe_key(tx, tenant, k).await?
                })
            };
        let mut found = get(tx, key).await?;
        if found.is_none() && key != raw {
            found = get(tx, raw).await?;
        }
        Ok(found.filter(|f| &f.pack_id == pack))
    }

    fn actions(&self, m: &MatchedRule<'_>) -> Vec<String> {
        m.spec
            .recommended_actions
            .iter()
            .map(|a| bound_text(a, self.config.max_claim_chars))
            .filter(|a| !a.is_empty())
            .collect()
    }

    fn largest_skew(&self) -> chrono::Duration {
        self.config
            .max_future_skew_per_source
            .values()
            .copied()
            .fold(self.config.max_future_skew, chrono::Duration::max)
    }

    async fn observation_skew(
        &self,
        tx: &mut WriteTx,
        tenant: &TenantId,
        obs: &Observation,
    ) -> Result<chrono::Duration, FindingsError> {
        let default = self.config.max_future_skew;
        if self.config.max_future_skew_per_source.is_empty() || obs.evidence_refs.is_empty() {
            return Ok(default);
        }
        let set = EvidenceStore::get_many(tx, tenant, &obs.evidence_refs).await?;
        let skew = set
            .records
            .iter()
            .map(|e| {
                self.config
                    .max_future_skew_per_source
                    .get(&e.source_id)
                    .copied()
                    .unwrap_or(default)
            })
            .min()
            .unwrap_or(default);
        Ok(skew)
    }

    fn ledger_skew(&self) -> Option<i64> {
        let s = self.largest_skew();
        (s > crate::pending::FLUSH_FUTURE_LIMIT).then(|| s.num_seconds())
    }

    fn interval(&self, m: &MatchedRule<'_>) -> chrono::Duration {
        m.spec
            .update_interval_seconds
            .and_then(|s| i64::try_from(s).ok())
            .and_then(chrono::Duration::try_seconds)
            .unwrap_or(self.config.update_interval)
    }

    async fn create(
        &self,
        tx: &mut WriteTx,
        tenant: &TenantId,
        now: DateTime<Utc>,
        m: MatchedRule<'_>,
        obs: &Observation,
        key: &DedupeKey,
    ) -> Result<Outcome, FindingsError> {
        let finding_id = FindingId::derive(tenant, key, obs.observation_id.as_str())?;
        let c = self
            .contribution(tx, tenant, m, obs, None, None, &finding_id)
            .await?;
        let title = non_empty(
            m.spec.title.render(obs, self.config.max_title_chars),
            m.spec.finding_type.as_str(),
        );
        let summary = non_empty(
            m.spec
                .summary
                .render_multiline(obs, self.config.max_summary_chars),
            &title,
        );
        let mut finding = Finding {
            schema_version: SchemaVersion::CURRENT,
            finding_id: finding_id.clone(),
            revision: 1,
            tenant_id: tenant.clone(),
            pack_id: m.pack_id().clone(),
            finding_type: m.spec.finding_type.clone(),
            title,
            summary,
            severity: m.spec.severity.resolve(obs),
            confidence: Confidence::uncalibrated(m.confidence(obs)),
            status: FindingStatus::Open,
            entities: c.entities.clone(),
            first_observed_at: obs.window.start,
            last_observed_at: obs.window.end,
            facts: c.facts.clone(),
            hypotheses: c.hypotheses.clone(),
            recommended_actions: self.actions(&m),
            evidence_refs: c.evidence.clone(),
            investigation_id: None,
            analysis_state: AnalysisState::NotRequested,
            dedupe_key: key.clone(),
            external_refs: Vec::new(),
            classification: obs.classification,
            created_at: now,
            updated_at: None,
            closed_at: None,
            disposition: None,
            priority: Default::default(),
        };
        if let Some(state) = self
            .call_hook(tx, tenant, FindingEventKind::Created, &finding, obs)
            .await?
        {
            finding.analysis_state = state;
        }
        finding.validate()?;
        write_finding(
            tx,
            tenant,
            &finding,
            Write::Create,
            Delivery {
                event: Some(FindingEventType::Created),
                exclude: None,
            },
            &self.routing,
            &self.config.component,
        )
        .await?;
        let mandatory = is_mandatory(obs);
        let mut ledger = FindingLedger {
            rule: m.key(),
            observations: 1,
            ..FindingLedger::default()
        };
        c.count_into(&mut ledger);
        ledger.note_for_disposition(obs, m.benign_ineligibility(obs));
        if mandatory {
            ledger.mandatory_observations = 1;
            ledger.mandatory_capped = u64::from(c.capped());
            ledger.last_mandatory_bucket = Some(bucket_of(obs, self.interval(&m)));
        }
        ledger.future_skew_seconds = self.ledger_skew();
        write_ledger(tx, tenant, &finding_id, &ledger, None).await?;
        record_attachment(tx, tenant, &obs.observation_id, &finding_id).await?;
        Ok(Outcome::Created(finding_id))
    }

    fn escalations(
        &self,
        m: &MatchedRule<'_>,
        obs: &Observation,
        finding: &Finding,
        citable: &[EvidenceId],
        recurring: bool,
    ) -> (Option<SeverityUpdate>, Option<ConfidenceUpdate>) {
        let rule_key = m.key();
        let target = m.spec.severity.resolve(obs);
        let severity = (target != finding.severity
            && (m.spec.follow_observation_severity
                || (m.spec.raise_severity && target > finding.severity)))
            .then(|| SeverityUpdate {
                to: target,
                reason: bound_text(
                    &format!(
                        "Rule {rule_key} rates {}observation {} as {}{}.",
                        if recurring { "recurring " } else { "" },
                        obs.observation_id,
                        target.as_str(),
                        if target < finding.severity {
                            " (the rule follows the observation's severity)"
                        } else {
                            ""
                        }
                    ),
                    self.config.max_claim_chars,
                ),
                evidence_refs: citable.to_vec(),
            });
        let level = m.confidence(obs);
        let confidence = (level > finding.confidence.level).then(|| ConfidenceUpdate {
            to: Confidence::uncalibrated(level),
            reason: bound_text(
                &format!(
                    "Rule {rule_key} supports {} confidence for observation {}{}.",
                    level.as_str(),
                    obs.observation_id,
                    if m.corroborated(obs) {
                        " (corroborated)"
                    } else {
                        ""
                    }
                ),
                self.config.max_claim_chars,
            ),
            evidence_refs: citable.to_vec(),
        });
        (severity, confidence)
    }

    #[allow(clippy::too_many_arguments)]
    fn merge_pending(
        &self,
        pending: &mut Option<Pending>,
        finding: &Finding,
        c: &Contribution,
        obs: &Observation,
        bucket: i64,
        interval: chrono::Duration,
    ) -> bool {
        let p = pending.get_or_insert_with(|| Pending {
            bucket,
            bucket_end: bucket_end(bucket, interval),
            component: self.config.component.clone(),
            first_observed_at: finding.first_observed_at,
            last_observed_at: finding.last_observed_at,
            evidence_refs: Vec::new(),
            facts: Vec::new(),
            hypotheses: Vec::new(),
            classification: finding.classification,
            observations: 0,
        });
        let mut new = false;
        if obs.window.start < p.first_observed_at {
            p.first_observed_at = obs.window.start;
            new = true;
        }
        if obs.window.end > p.last_observed_at {
            p.last_observed_at = obs.window.end;
            new = true;
        }
        for e in &c.evidence {
            if !p.evidence_refs.contains(e) {
                p.evidence_refs.push(e.clone());
                new = true;
            }
        }
        for f in &c.facts {
            if !p.facts.iter().any(|x| x.claim == f.claim) {
                p.facts.push(f.clone());
                new = true;
            }
        }
        for h in &c.hypotheses {
            if !p.hypotheses.iter().any(|x| x.claim == h.claim) {
                p.hypotheses.push(h.clone());
                new = true;
            }
        }
        let joined = p.classification.join(obs.classification);
        if joined != p.classification {
            p.classification = joined;
            new = true;
        }
        if new {
            p.observations += 1;
        }
        new
    }

    async fn update_active(
        &self,
        tx: &mut WriteTx,
        tenant: &TenantId,
        now: DateTime<Utc>,
        m: MatchedRule<'_>,
        obs: &Observation,
        mut finding: Finding,
    ) -> Result<Outcome, FindingsError> {
        let id = finding.finding_id.clone();
        let interval = self.interval(&m);
        let bucket = bucket_of(obs, interval);
        let mandatory = is_mandatory(obs);
        let mut ledger = read_ledger(tx, tenant, &id).await?.unwrap_or_default();
        let previous_pending = ledger.pending.as_ref().map(|p| p.bucket_end);
        // Ordinary content never qualifies: a bucket's *end* may lie ahead of the clock, its
        // observed times cannot.
        if let Some(limit) = now.checked_add_signed(self.largest_skew())
            && let Some(p) = ledger.pending.as_mut()
            && p.last_observed_at > limit
        {
            p.bucket = bucket;
            p.bucket_end = bucket_end(bucket, interval);
            p.last_observed_at = p.last_observed_at.min(limit);
            p.first_observed_at = p.first_observed_at.min(p.last_observed_at);
        }
        ledger.observations += 1;
        if mandatory {
            ledger.mandatory_observations += 1;
        }
        let ineligible = m.benign_ineligibility(obs);
        ledger.note_for_disposition(obs, ineligible);
        let mut wrote = false;

        if let Some(p) = ledger.pending.take_if(|p| p.bucket < bucket) {
            let expected = finding.revision;
            if let Some(rev) = apply_pending(&mut finding, p, now, self.actor())? {
                write_revisions(
                    tx,
                    tenant,
                    &self.routing,
                    &finding,
                    expected,
                    std::slice::from_ref(&rev),
                    &self.config.component,
                )
                .await?;
                wrote = true;
            }
        }

        let c = self
            .contribution(
                tx,
                tenant,
                m,
                obs,
                Some(&finding),
                ledger.pending.as_ref(),
                &id,
            )
            .await?;
        c.count_into(&mut ledger);
        if mandatory && c.capped() {
            ledger.mandatory_capped += 1;
        }
        let rule_key = m.key();
        let rule_changed = !ledger.rule.is_empty() && ledger.rule != rule_key;
        if ledger.rule.is_empty() {
            ledger.rule = rule_key.clone();
        }
        let (severity, confidence) = self.escalations(&m, obs, &finding, &c.citable, false);
        let mandatory_first = mandatory && ledger.last_mandatory_bucket != Some(bucket);
        // Synthetic findings are never coalesced: the storm controls are for real traffic.
        let escalating = self.policies.is_synthetic_check()
            || severity.is_some()
            || confidence.is_some()
            || !c.entities.is_empty()
            || rule_changed
            || mandatory_first;

        let mut pending = ledger.pending.take();
        let added = self.merge_pending(&mut pending, &finding, &c, obs, bucket, interval);
        if let Some(p) = &mut pending {
            p.bucket = p.bucket.max(bucket);
        }

        let expected_before = finding.revision;
        let mut revisions: Vec<AttributedRevision> = Vec::new();
        let mut outcome = if escalating {
            let mut update = pending.take().map(Pending::into_update).unwrap_or_default();
            update.severity = severity;
            update.confidence = confidence;
            update.add_entities = c.entities.clone();
            if rule_changed {
                update.title = Some(non_empty(
                    m.spec.title.render(obs, self.config.max_title_chars),
                    m.spec.finding_type.as_str(),
                ));
                update.summary = Some(non_empty(
                    m.spec
                        .summary
                        .render_multiline(obs, self.config.max_summary_chars),
                    m.spec.finding_type.as_str(),
                ));
                update.recommended_actions = Some(self.actions(&m));
            }
            if mandatory_first {
                ledger.last_mandatory_bucket = Some(bucket);
            }
            ledger.rule = rule_key;
            match finding.apply_update_by(update, now, self.actor())? {
                Some(rev) => {
                    revisions.push(rev);
                    Outcome::Updated(id.clone(), finding.revision)
                }
                None if wrote => Outcome::Updated(id.clone(), finding.revision),
                None => {
                    ledger.unchanged += 1;
                    Outcome::Unchanged(id.clone())
                }
            }
        } else if added {
            ledger.coalesced += 1;
            if wrote {
                Outcome::Updated(id.clone(), finding.revision)
            } else {
                Outcome::Coalesced(id.clone())
            }
        } else {
            if pending.as_ref().is_some_and(|p| p.observations == 0) {
                pending = None;
            }
            ledger.unchanged += 1;
            if wrote {
                Outcome::Updated(id.clone(), finding.revision)
            } else {
                Outcome::Unchanged(id.clone())
            }
        };
        if mandatory
            && let Some(state) = self
                .call_hook(
                    tx,
                    tenant,
                    FindingEventKind::MandatoryObservation,
                    &finding,
                    obs,
                )
                .await?
            && let Some(rev) = finding.set_analysis_state_by(state, now, self.actor())
        {
            revisions.push(rev);
            outcome = Outcome::Updated(id.clone(), finding.revision);
        }
        let mut cleared = false;
        if let Some(d) = finding.disposition.as_ref().filter(|d| d.in_force()) {
            let oid = obs.observation_id.as_str();
            let why = if mandatory {
                Some((
                    DispositionClearReason::MandatoryObservation,
                    format!("observation {oid} comes from a mandatory rule"),
                ))
            } else if finding.severity >= sfd_contracts::Severity::Critical {
                Some((
                    DispositionClearReason::SeverityCritical,
                    format!("observation {oid} raised the finding to critical"),
                ))
            } else if let Some(detail) = crate::disposition::low_priority_outgrown(&finding) {
                Some((DispositionClearReason::SeverityRaised, detail))
            } else if d.kind == sfd_contracts::finding::DispositionKind::LowPriority {
                None
            } else if let Some(reason) = ineligible {
                Some((
                    DispositionClearReason::IneligibleObservation,
                    format!(
                        "observation {oid} comes from a rule that is never eligible ({reason})"
                    ),
                ))
            } else {
                crate::disposition::contradiction(&d.basis, obs)
            };
            if let Some((reason, detail)) = why
                && let Some(rev) =
                    finding.clear_disposition(reason, Some(detail), self.actor(), now)
            {
                revisions.push(rev.by(self.actor()));
                outcome = Outcome::Updated(id.clone(), finding.revision);
                cleared = true;
            }
        }
        if !revisions.is_empty() {
            self.write(tx, tenant, &finding, expected_before, &revisions)
                .await?;
        }
        if cleared {
            self.counters
                .dispositions_cleared
                .fetch_add(1, Ordering::Relaxed);
            crate::disposition::audit_disposition(
                tx,
                tenant,
                &finding,
                &self.config.component,
                "cleared",
            )
            .await?;
        }
        ledger.pending = pending;
        ledger.future_skew_seconds = self.ledger_skew();
        write_ledger(tx, tenant, &id, &ledger, previous_pending).await?;
        record_attachment(tx, tenant, &obs.observation_id, &id).await?;
        Ok(outcome)
    }

    async fn call_hook(
        &self,
        tx: &mut WriteTx,
        tenant: &TenantId,
        kind: FindingEventKind,
        finding: &Finding,
        observation: &Observation,
    ) -> Result<Option<AnalysisState>, FindingsError> {
        self.hook
            .on_finding(
                tx,
                FindingEvent {
                    kind,
                    tenant,
                    finding,
                    observation,
                },
            )
            .await
            .map_err(|e| FindingsError::Invalid(format!("{HOOK_ERROR}: {e}")))
    }

    async fn write(
        &self,
        tx: &mut WriteTx,
        tenant: &TenantId,
        finding: &Finding,
        expected: u32,
        revisions: &[AttributedRevision],
    ) -> Result<(), FindingsError> {
        write_revisions(
            tx,
            tenant,
            &self.routing,
            finding,
            expected,
            revisions,
            &self.config.component,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_closed(
        &self,
        tx: &mut WriteTx,
        tenant: &TenantId,
        now: DateTime<Utc>,
        m: MatchedRule<'_>,
        obs: &Observation,
        mut finding: Finding,
        key: &DedupeKey,
    ) -> Result<Outcome, FindingsError> {
        let id = finding.finding_id.clone();
        let recurred_at = obs.window.end;
        let mandatory = is_mandatory(obs);
        let interval = self.interval(&m);
        let bucket = bucket_of(obs, interval);
        let horizon = finding.closed_at.map_or(finding.last_observed_at, |c| {
            finding.last_observed_at.min(c)
        });
        if recurred_at <= horizon {
            let mut ledger = read_ledger(tx, tenant, &id).await?.unwrap_or_default();
            let prev = ledger.pending.as_ref().map(|p| p.bucket_end);
            ledger.stale_ignored += 1;
            if mandatory {
                ledger.mandatory_observations += 1;
                ledger.mandatory_not_attached += 1;
                ledger.mandatory_stale += 1;
            }
            ledger.future_skew_seconds = self.ledger_skew();
            write_ledger(tx, tenant, &id, &ledger, prev).await?;
            self.counters.stale_ignored.fetch_add(1, Ordering::Relaxed);
            return Ok(Outcome::StaleIgnored(id));
        }
        let policy = m.recurrence();
        match finding
            .status
            .on_recurrence(finding.closed_at, recurred_at, &policy)
        {
            RecurrenceAction::NewFinding => self.create(tx, tenant, now, m, obs, key).await,
            RecurrenceAction::RecordOnly | RecurrenceAction::UpdateInPlace => {
                let mut ledger = read_ledger(tx, tenant, &id).await?.unwrap_or_default();
                let prev = ledger.pending.as_ref().map(|p| p.bucket_end);
                ledger.observations += 1;
                ledger.recurrences_recorded += 1;
                if mandatory {
                    // Counted, never reopened: the operator's decision stands.
                    ledger.mandatory_observations += 1;
                    ledger.mandatory_not_attached += 1;
                    if finding.status == FindingStatus::Suppressed {
                        ledger.mandatory_while_suppressed += 1;
                    } else {
                        ledger.mandatory_while_false_positive += 1;
                    }
                }
                if ledger.last_recurrence_bucket.is_none_or(|b| b < bucket) {
                    let expected = finding.revision;
                    let (_, rev) =
                        finding.apply_recurrence_at_by(recurred_at, now, &policy, self.actor());
                    if let Some(rev) = rev {
                        self.write(tx, tenant, &finding, expected, &[rev]).await?;
                    }
                    ledger.last_recurrence_bucket = Some(bucket);
                }
                ledger.future_skew_seconds = self.ledger_skew();
                write_ledger(tx, tenant, &id, &ledger, prev).await?;
                Ok(Outcome::RecurrenceRecorded(id))
            }
            RecurrenceAction::Reopen => {
                let mut ledger = read_ledger(tx, tenant, &id).await?.unwrap_or_default();
                let prev = ledger.pending.as_ref().map(|p| p.bucket_end);
                ledger.observations += 1;
                if mandatory {
                    ledger.mandatory_observations += 1;
                }
                let expected = finding.revision;
                let mut revisions = Vec::new();
                if let Some(p) = ledger.pending.take()
                    && let Some(rev) = apply_pending(&mut finding, p, now, self.actor())?
                {
                    revisions.push(rev);
                }
                let (_, reopen) =
                    finding.apply_recurrence_at_by(recurred_at, now, &policy, self.actor());
                revisions.extend(reopen);
                let mut cleared = false;
                if let Some(rev) = finding.clear_disposition(
                    DispositionClearReason::Reopened,
                    Some(format!(
                        "reopened by observation {}",
                        obs.observation_id.as_str()
                    )),
                    self.actor(),
                    now,
                ) {
                    revisions.push(rev.by(self.actor()));
                    cleared = true;
                }
                ledger.note_for_disposition(obs, m.benign_ineligibility(obs));
                let c = self
                    .contribution(tx, tenant, m, obs, Some(&finding), None, &id)
                    .await?;
                c.count_into(&mut ledger);
                if mandatory {
                    ledger.mandatory_capped += u64::from(c.capped());
                    ledger.last_mandatory_bucket = Some(bucket);
                }
                let (severity, confidence) = self.escalations(&m, obs, &finding, &c.citable, true);
                let update = FindingUpdate {
                    severity,
                    confidence,
                    first_observed_at: Some(obs.window.start),
                    last_observed_at: Some(obs.window.end),
                    add_entities: c.entities,
                    add_evidence_refs: c.evidence,
                    add_facts: c.facts,
                    add_hypotheses: c.hypotheses,
                    classification: Some(obs.classification),
                    ..FindingUpdate::default()
                };
                if let Some(rev) = finding.apply_update_by(update, now, self.actor())? {
                    revisions.push(rev);
                }
                if let Some(state) = self
                    .call_hook(tx, tenant, FindingEventKind::Reopened, &finding, obs)
                    .await?
                    && let Some(rev) = finding.set_analysis_state_by(state, now, self.actor())
                {
                    revisions.push(rev);
                }
                ledger.rule = m.key();
                ledger.future_skew_seconds = self.ledger_skew();
                write_ledger(tx, tenant, &id, &ledger, prev).await?;
                if revisions.is_empty() {
                    return Ok(Outcome::Unchanged(id));
                }
                self.write(tx, tenant, &finding, expected, &revisions)
                    .await?;
                if cleared {
                    self.counters
                        .dispositions_cleared
                        .fetch_add(1, Ordering::Relaxed);
                    crate::disposition::audit_disposition(
                        tx,
                        tenant,
                        &finding,
                        &self.config.component,
                        "cleared",
                    )
                    .await?;
                }
                record_attachment(tx, tenant, &obs.observation_id, &id).await?;
                Ok(Outcome::Reopened(id, finding.revision))
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn contribution(
        &self,
        tx: &mut WriteTx,
        tenant: &TenantId,
        m: MatchedRule<'_>,
        obs: &Observation,
        finding: Option<&Finding>,
        pending: Option<&Pending>,
        finding_id: &FindingId,
    ) -> Result<Contribution, FindingsError> {
        let cfg = &self.config;
        let mut known: Vec<&EvidenceId> =
            finding.map_or(Vec::new(), |f| f.evidence_refs.iter().collect());
        known.extend(pending.map_or(&[][..], |p| &p.evidence_refs[..]));
        let mut budget = cfg.max_evidence_refs.saturating_sub(known.len());
        let mut evidence = Vec::new();
        let mut evidence_omitted = 0u64;
        let mut citable = Vec::new();
        let mut seen: BTreeSet<&EvidenceId> = BTreeSet::new();
        for r in &obs.evidence_refs {
            if !seen.insert(r) {
                continue;
            }
            if known.contains(&r) {
                citable.push(r.clone());
            } else if budget > 0 {
                budget -= 1;
                evidence.push(r.clone());
                citable.push(r.clone());
            } else {
                evidence_omitted += 1;
            }
        }
        citable.truncate(cfg.max_claim_evidence);

        let existing_entities = finding.map_or(&[][..], |f| &f.entities[..]);
        let mut wanted: Vec<_> = obs.entities.clone();
        wanted.sort();
        wanted.dedup();
        let mut ebudget = cfg.max_entities.saturating_sub(existing_entities.len());
        let mut entities = Vec::new();
        let mut entities_omitted = 0u64;
        for e in wanted {
            if existing_entities.contains(&e) {
                continue;
            }
            if ebudget > 0 {
                ebudget -= 1;
                entities.push(e);
            } else {
                entities_omitted += 1;
            }
        }

        let mut claims = Vec::new();
        if !citable.is_empty() {
            claims.push(bound_text(&observation_fact(obs), cfg.max_claim_chars));
            for linked in self.linked_findings(tx, tenant, obs, finding_id).await? {
                claims.push(format!(
                    "Includes observations already reported in finding {linked}."
                ));
            }
        }
        let existing_facts = finding.map_or(&[][..], |f| &f.facts[..]);
        let pending_facts = pending.map_or(&[][..], |p| &p.facts[..]);
        let mut fbudget = cfg
            .max_facts
            .saturating_sub(existing_facts.len() + pending_facts.len());
        let mut facts = Vec::new();
        let mut facts_omitted = 0u64;
        for claim in claims {
            if existing_facts.iter().any(|f| f.claim == claim)
                || pending_facts.iter().any(|f| f.claim == claim)
                || facts.iter().any(|f: &Fact| f.claim == claim)
            {
                continue;
            }
            if fbudget > 0 {
                fbudget -= 1;
                facts.push(Fact {
                    claim,
                    evidence_refs: citable.clone(),
                });
            } else {
                facts_omitted += 1;
            }
        }

        let mut hypotheses = Vec::new();
        let mut hypotheses_omitted = 0u64;
        if let Some(t) = &m.spec.hypothesis {
            let claim = t.render(obs, cfg.max_claim_chars);
            let existing = finding.map_or(&[][..], |f| &f.hypotheses[..]);
            let pending_h = pending.map_or(&[][..], |p| &p.hypotheses[..]);
            let known = existing.iter().any(|h| h.claim == claim)
                || pending_h.iter().any(|h| h.claim == claim);
            if !claim.is_empty() && !known {
                if existing.len() + pending_h.len() < cfg.max_hypotheses {
                    hypotheses.push(Hypothesis {
                        claim,
                        status: if m.spec.known_condition {
                            HypothesisStatus::Supported
                        } else {
                            HypothesisStatus::Unconfirmed
                        },
                        evidence_refs: citable.clone(),
                    });
                } else {
                    hypotheses_omitted += 1;
                }
            }
        }

        Ok(Contribution {
            evidence,
            evidence_omitted,
            entities,
            entities_omitted,
            facts,
            facts_omitted,
            hypotheses,
            hypotheses_omitted,
            citable,
        })
    }

    async fn linked_findings(
        &self,
        tx: &mut WriteTx,
        tenant: &TenantId,
        obs: &Observation,
        this: &FindingId,
    ) -> Result<Vec<FindingId>, FindingsError> {
        let mut out = BTreeSet::new();
        for r in obs
            .observation_refs
            .iter()
            .take(self.config.max_composite_inputs_checked)
        {
            if let Some(f) = attached_finding(tx, tenant, r).await?
                && &f != this
            {
                out.insert(f);
                if out.len() >= self.config.max_linked_findings {
                    break;
                }
            }
        }
        Ok(out.into_iter().collect())
    }
}

fn non_empty(s: String, fallback: &str) -> String {
    if s.trim().is_empty() {
        fallback.to_owned()
    } else {
        s
    }
}

fn observation_fact(obs: &Observation) -> String {
    let v = |x: Option<&serde_json::Value>| bound_text(&json_text(x), MAX_VALUE_CHARS);
    let mut parts = Vec::new();
    if obs.observed_value.is_some() {
        parts.push(format!("observed {}", v(obs.observed_value.as_ref())));
    }
    if obs.expected_value.is_some() {
        parts.push(format!("expected {}", v(obs.expected_value.as_ref())));
    }
    if obs.threshold.is_some() {
        parts.push(format!("threshold {}", v(obs.threshold.as_ref())));
    }
    if parts.is_empty() {
        parts.push(format!("score {}", format_number(obs.score, 3)));
    }
    let what = if obs.is_composite() {
        format!(
            "{} correlated {} observations as {}",
            obs.detector_id,
            obs.observation_refs.len(),
            obs.signal_type
        )
    } else {
        format!("{} reported {}", obs.detector_id, obs.signal_type)
    };
    format!(
        "{what} for {} to {}: {}.",
        obs.window
            .start
            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        obs.window
            .end
            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        parts.join(", ")
    )
}

#[async_trait]
impl ObservationConsumer for FindingEngine {
    fn name(&self) -> &str {
        &self.config.component
    }

    async fn consume(
        &self,
        ctx: &ObservationContext<'_>,
        observations: &[Observation],
        tx: &mut WriteTx,
    ) -> Result<(), PluginError> {
        self.process_with_watermark(tx, ctx.tenant, ctx.clock, observations, ctx.low_watermark)
            .await
            .map(|_| ())
            .map_err(PluginError::from)
    }
}
