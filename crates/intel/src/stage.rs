//! [`IntelStage`]: the event processor that hosts detectors, correlators and observation consumers
//! inside the pipeline transaction.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::panic::AssertUnwindSafe;
use std::sync::Arc;
use std::time::Instant;

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use futures::FutureExt;
use serde::{Deserialize, Serialize};
use sfd_contracts::entity::EntityProvenance;
use sfd_contracts::{
    Classification, DedupeKey, DetectorId, Entity, EntityRef, EventId, EventKind, EvidenceId,
    Observation, ObservationId, PackId, SchemaVersion, SignalType, SourceId, TenantId,
};
use sfd_core::{ClassifiedEvent, EventProcessor, ProcessContext, ProcessorError};
use sfd_plugins::{
    Correlator, CorrelatorDescriptor, CorrelatorInput, Detector, DetectorDescriptor, DetectorInput,
    ObservationConsumer, ObservationContext,
};
use sfd_state::{Db, Entities, EvidenceStore, Observations, StateError, WriteTx};
use tokio::sync::Mutex;

use crate::breaker::{Admission, Breaker, BreakerState, BreakerStatus};
use crate::build::{BuiltObservation, FUTURE_WINDOW, build_composite, build_observation};
use crate::classes::{self, Floors};
use crate::config::{IntelConfig, PluginExecution, PluginTiming};
use crate::coverage::{
    self, CorrelatorView, CoverageGap, CoverageReport, DetectorView, PluginKind, record_missed,
};
use crate::cursor::CorrelatorCursor;
use crate::error::RegistrationError;
use crate::isolation::{self, ProducerRule};
use crate::metrics::{IntelMetrics, PluginCounters, inc};
use crate::namespaces::{
    self, OrphanDeletion, OrphanError, OrphanNamespace, correlator_namespace, detector_namespace,
};
use crate::registry;
use crate::scoped::{BoundedLookup, BufferedState, TxCell};

/// Name of the stage as an [`EventProcessor`].
pub const STAGE_NAME: &str = "intel";

pub const MAX_DIAGNOSTICS_BYTES: usize = 16 * 1024;

struct DetectorEntry {
    detector: Arc<dyn Detector>,
    descriptor: DetectorDescriptor,
    last_rejected: std::sync::Mutex<Option<String>>,
    /// Real-time bounds ([`PluginTiming::NONE`] unless out-of-process or opted in).
    timing: PluginTiming,
    /// Untrusted output (W2): every record floored at the plugin's high-water label.
    untrusted: bool,
    pack_id: Option<PackId>,
    kinds: BTreeSet<EventKind>,
    namespace: String,
    counters: Arc<PluginCounters>,
    breaker: Breaker,
}

struct CorrelatorEntry {
    correlator: Arc<dyn Correlator>,
    descriptor: CorrelatorDescriptor,
    last_rejected: std::sync::Mutex<Option<String>>,
    timing: PluginTiming,
    pack_id: Option<PackId>,
    producers: Option<ProducerRule>,
    inputs: BTreeSet<SignalType>,
    namespace: String,
    counters: Arc<PluginCounters>,
    breaker: Breaker,
}

pub struct IntelStageBuilder {
    config: IntelConfig,
    detectors: Vec<(Option<PackId>, Arc<dyn Detector>)>,
    correlators: Vec<CorrelatorRegistration>,
    consumers: Vec<Arc<dyn ObservationConsumer>>,
    out_of_process: BTreeSet<DetectorId>,
    timings: BTreeMap<DetectorId, PluginTiming>,
    /// Detectors whose output is untrusted (W2): out-of-process ones and any opted in.
    untrusted: BTreeSet<DetectorId>,
}

struct CorrelatorRegistration {
    pack_id: Option<PackId>,
    grants: Vec<(SignalType, PackId)>,
    correlator: Arc<dyn Correlator>,
}

impl IntelStageBuilder {
    /// A detector that belongs to no pack.
    pub fn detector(mut self, detector: Arc<dyn Detector>) -> Self {
        self.detectors.push((None, detector));
        self
    }

    pub fn detector_for_pack(mut self, pack_id: PackId, detector: Arc<dyn Detector>) -> Self {
        self.detectors.push((Some(pack_id), detector));
        self
    }

    pub fn detectors(mut self, detectors: impl IntoIterator<Item = Arc<dyn Detector>>) -> Self {
        self.detectors
            .extend(detectors.into_iter().map(|d| (None, d)));
        self
    }

    /// A correlator that belongs to no pack.
    pub fn correlator(mut self, correlator: Arc<dyn Correlator>) -> Self {
        self.correlators.push(CorrelatorRegistration {
            pack_id: None,
            grants: Vec::new(),
            correlator,
        });
        self
    }

    /// A correlator of a pack: its composites carry `pack_id`.
    pub fn correlator_for_pack(self, pack_id: PackId, correlator: Arc<dyn Correlator>) -> Self {
        self.correlator_for_pack_with_grants(pack_id, correlator, [])
    }

    pub fn correlator_for_pack_with_grants(
        mut self,
        pack_id: PackId,
        correlator: Arc<dyn Correlator>,
        grants: impl IntoIterator<Item = (SignalType, PackId)>,
    ) -> Self {
        self.correlators.push(CorrelatorRegistration {
            pack_id: Some(pack_id),
            grants: grants.into_iter().collect(),
            correlator,
        });
        self
    }

    pub fn correlators(
        mut self,
        correlators: impl IntoIterator<Item = Arc<dyn Correlator>>,
    ) -> Self {
        self.correlators.extend(
            correlators
                .into_iter()
                .map(|correlator| CorrelatorRegistration {
                    pack_id: None,
                    grants: Vec::new(),
                    correlator,
                }),
        );
        self
    }

    /// An out-of-process detector (a worker) that belongs to no pack.
    pub fn detector_out_of_process(mut self, detector: Arc<dyn Detector>) -> Self {
        self.out_of_process.insert(detector.descriptor().id.clone());
        self.untrusted.insert(detector.descriptor().id.clone());
        self.detectors.push((None, detector));
        self
    }

    pub fn detector_out_of_process_for_pack(
        mut self,
        pack_id: PackId,
        detector: Arc<dyn Detector>,
    ) -> Self {
        self.out_of_process.insert(detector.descriptor().id.clone());
        self.untrusted.insert(detector.descriptor().id.clone());
        self.detectors.push((Some(pack_id), detector));
        self
    }

    pub fn plugin_timing(mut self, id: DetectorId, timing: PluginTiming) -> Self {
        self.timings.insert(id, timing);
        self
    }

    pub fn plugin_untrusted(mut self, id: DetectorId) -> Self {
        self.untrusted.insert(id);
        self
    }

    /// The `max_future_skew` of one source, as ingest and core apply it.
    pub fn source_future_skew(mut self, source: SourceId, skew: chrono::Duration) -> Self {
        self.config.source_future_skew.insert(source, skew);
        self
    }

    /// The future bound of draft windows: pass the pipeline's `max_future_skew`.
    pub fn max_future_skew(mut self, skew: chrono::Duration) -> Self {
        self.config.max_future_skew = crate::config::MaxFutureSkew(skew);
        self
    }

    /// Consumers run in registration order (the finding engine first).
    pub fn consumer(mut self, consumer: Arc<dyn ObservationConsumer>) -> Self {
        self.consumers.push(consumer);
        self
    }

    pub fn build(self) -> Result<IntelStage, RegistrationError> {
        let l = &self.config.limits;
        if l.max_value_bytes == 0
            || l.max_drafts_per_batch == 0
            || l.max_scan_results == 0
            || l.max_lookup_rows == 0
            || l.max_observation_refs == 0
        {
            return Err(RegistrationError::Config(
                "plugin limits must be positive".into(),
            ));
        }
        if self.config.max_future_skew.0 < Duration::zero() {
            return Err(RegistrationError::Config(
                "max_future_skew must not be negative".into(),
            ));
        }
        if self.config.evidence.source_retention <= Duration::zero() {
            return Err(RegistrationError::Config(
                "evidence source_retention must be positive".into(),
            ));
        }
        let d_desc: Vec<DetectorDescriptor> = self
            .detectors
            .iter()
            .map(|(_, d)| d.descriptor().clone())
            .collect();
        let c_desc: Vec<CorrelatorDescriptor> = self
            .correlators
            .iter()
            .map(|r| r.correlator.descriptor().clone())
            .collect();
        registry::check_descriptors(
            &d_desc.iter().collect::<Vec<_>>(),
            &c_desc.iter().collect::<Vec<_>>(),
        )?;
        let order = registry::correlator_order(&c_desc.iter().collect::<Vec<_>>())?;

        let packs: BTreeSet<PackId> = self
            .detectors
            .iter()
            .filter_map(|(p, _)| p.clone())
            .chain(self.correlators.iter().filter_map(|r| r.pack_id.clone()))
            .collect();
        let outputs = d_desc
            .iter()
            .zip(self.detectors.iter().map(|(p, _)| p))
            .map(|(d, p)| (&d.id, p, &d.signals))
            .chain(
                c_desc
                    .iter()
                    .zip(self.correlators.iter().map(|r| &r.pack_id))
                    .map(|(c, p)| (&c.id, p, &c.output_signals)),
            );
        for (id, pack, signals) in outputs {
            for s in signals {
                if let Some(owner) = isolation::namespace_owner(s, &packs)
                    && pack.as_ref() != Some(owner)
                {
                    return Err(RegistrationError::ForeignNamespace {
                        id: id.clone(),
                        signal: s.clone(),
                        pack: owner.clone(),
                    });
                }
            }
        }
        for (r, c) in self.correlators.iter().zip(&c_desc) {
            if let Some((s, _)) = r.grants.iter().find(|(s, _)| !c.input_signals.contains(s)) {
                return Err(RegistrationError::Config(format!(
                    "correlator {} is granted signal {s}, which is not one of its inputs",
                    c.id
                )));
            }
        }
        let mut names = BTreeSet::new();
        for c in &self.consumers {
            if !names.insert(c.name().to_owned()) {
                return Err(RegistrationError::DuplicateConsumer(c.name().to_owned()));
            }
        }

        let registered: BTreeSet<&DetectorId> = d_desc
            .iter()
            .map(|d| &d.id)
            .chain(c_desc.iter().map(|c| &c.id))
            .collect();
        if let Some(id) = self.timings.keys().find(|id| !registered.contains(id)) {
            return Err(RegistrationError::Config(format!(
                "plugin_timing names {id}, which is not registered"
            )));
        }
        if let Some(id) = self
            .untrusted
            .iter()
            .find(|id| !d_desc.iter().any(|d| &d.id == *id))
        {
            return Err(RegistrationError::Config(format!(
                "plugin_untrusted names {id}, which is not a registered detector"
            )));
        }
        let out_of_process_timing = self.config.out_of_process_timing;
        let timing_of = |id: &DetectorId| -> PluginTiming {
            match self.timings.get(id) {
                Some(t) => *t,
                None if self.out_of_process.contains(id) => out_of_process_timing,
                None => PluginTiming::NONE,
            }
        };
        let detector_timings: Vec<PluginTiming> = d_desc.iter().map(|d| timing_of(&d.id)).collect();
        let correlator_timings: BTreeMap<DetectorId, PluginTiming> = c_desc
            .iter()
            .map(|c| (c.id.clone(), timing_of(&c.id)))
            .collect();
        let metrics = Arc::new(IntelMetrics::new(
            d_desc
                .iter()
                .zip(&self.detectors)
                .map(|(d, (pack, _))| (&d.id, pack.clone())),
            c_desc
                .iter()
                .zip(&self.correlators)
                .map(|(c, r)| (&c.id, r.pack_id.clone())),
        ));
        let detectors = self
            .detectors
            .into_iter()
            .zip(d_desc)
            .zip(detector_timings)
            .map(
                |(((pack_id, detector), descriptor), timing)| DetectorEntry {
                    timing,
                    untrusted: self.untrusted.contains(&descriptor.id),
                    kinds: descriptor
                        .required_kinds
                        .iter()
                        .chain(&descriptor.optional_kinds)
                        .cloned()
                        .collect(),
                    namespace: detector_namespace(&descriptor.id, &descriptor.version),
                    last_rejected: std::sync::Mutex::new(None),
                    pack_id,
                    counters: Arc::clone(&metrics.detectors[&descriptor.id]),
                    breaker: Breaker::default(),
                    detector,
                    descriptor,
                },
            )
            .collect::<Vec<DetectorEntry>>();
        let detectors = round_robin_by_pack(detectors);
        type Slot = (CorrelatorRegistration, CorrelatorDescriptor);
        let mut slots: Vec<Option<Slot>> =
            self.correlators.into_iter().zip(c_desc).map(Some).collect();
        let correlators = order
            .into_iter()
            .filter_map(|i| slots[i].take())
            .map(|(reg, descriptor)| CorrelatorEntry {
                timing: correlator_timings[&descriptor.id],
                inputs: descriptor.input_signals.iter().cloned().collect(),
                namespace: correlator_namespace(&descriptor.id, &descriptor.version),
                last_rejected: std::sync::Mutex::new(None),
                producers: reg.pack_id.clone().map(|own| ProducerRule {
                    own,
                    grants: reg.grants.into_iter().collect(),
                }),
                pack_id: reg.pack_id,
                correlator: reg.correlator,
                counters: Arc::clone(&metrics.correlators[&descriptor.id]),
                breaker: Breaker::default(),
                descriptor,
            })
            .collect();
        Ok(IntelStage {
            config: self.config,
            detectors,
            correlators,
            consumers: self.consumers,
            metrics,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginHealth {
    pub kind: PluginKind,
    pub id: DetectorId,
    pub version: String,
    pub pack_id: Option<PackId>,
    pub namespace: String,
    pub breakers: Vec<BreakerStatus>,
    pub diagnostics: Option<serde_json::Value>,
    pub last_rejected_draft: Option<String>,
    pub timed: bool,
}

/// Health of the stage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntelHealth {
    pub degraded: bool,
    pub plugins: Vec<PluginHealth>,
}

pub struct IntelStage {
    config: IntelConfig,
    detectors: Vec<DetectorEntry>,
    correlators: Vec<CorrelatorEntry>,
    consumers: Vec<Arc<dyn ObservationConsumer>>,
    metrics: Arc<IntelMetrics>,
}

impl std::fmt::Debug for IntelStage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IntelStage")
            .field("detectors", &self.detector_ids())
            .field("correlators", &self.correlator_order())
            .field("consumers", &self.consumers.len())
            .finish_non_exhaustive()
    }
}

#[derive(Default)]
struct BatchRun {
    stored: Vec<Observation>,
    by_id: BTreeMap<ObservationId, usize>,
    evidence_sources: BTreeMap<EvidenceId, SourceId>,
    floors: Floors,
}

pub fn observation_order(a: &Observation, b: &Observation) -> std::cmp::Ordering {
    (a.window.start, a.window.end, &a.observation_id).cmp(&(
        b.window.start,
        b.window.end,
        &b.observation_id,
    ))
}

fn panic_message(p: &(dyn std::any::Any + Send)) -> String {
    p.downcast_ref::<&str>()
        .map(|s| (*s).to_owned())
        .or_else(|| p.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "non-string panic payload".into())
}

fn safe_diagnostics(f: impl FnOnce() -> Option<serde_json::Value>) -> Option<serde_json::Value> {
    match std::panic::catch_unwind(AssertUnwindSafe(f)) {
        Ok(v) => bounded_diagnostics(v),
        Err(p) => Some(serde_json::json!({"error": format!(
            "diagnostics() panicked: {}",
            panic_message(p.as_ref())
        )})),
    }
}

fn bounded_diagnostics(value: Option<serde_json::Value>) -> Option<serde_json::Value> {
    let value = value?;
    let bytes = sfd_contracts::canonical::canonical_json(&value).len();
    if bytes <= MAX_DIAGNOSTICS_BYTES {
        Some(value)
    } else {
        Some(serde_json::json!({"truncated": true, "bytes": bytes}))
    }
}

fn scoped_dedupe_key(id: &DetectorId, key: &DedupeKey) -> Result<Option<DedupeKey>, String> {
    let k = key.as_str();
    let own = k == id.as_str()
        || k.strip_prefix(id.as_str())
            .is_some_and(|rest| rest.starts_with(':'));
    if own {
        return Ok(None);
    }
    DedupeKey::new(format!("{id}:{k}"))
        .map(Some)
        .map_err(|e| format!("dedupe key cannot be scoped to {id}: {e}"))
}

fn round_robin_by_pack(detectors: Vec<DetectorEntry>) -> Vec<DetectorEntry> {
    let mut groups: Vec<(Option<PackId>, std::collections::VecDeque<DetectorEntry>)> = Vec::new();
    for d in detectors {
        match groups.iter_mut().find(|(p, _)| *p == d.pack_id) {
            Some((_, g)) => g.push_back(d),
            None => groups.push((d.pack_id.clone(), std::collections::VecDeque::from([d]))),
        }
    }
    let mut out = Vec::new();
    loop {
        let mut any = false;
        for (_, g) in &mut groups {
            if let Some(d) = g.pop_front() {
                out.push(d);
                any = true;
            }
        }
        if !any {
            return out;
        }
    }
}

fn note_rejected(slot: &std::sync::Mutex<Option<String>>, reason: String) {
    *slot.lock().unwrap_or_else(|p| p.into_inner()) = Some(reason);
}

fn read_rejected(slot: &std::sync::Mutex<Option<String>>) -> Option<String> {
    slot.lock().unwrap_or_else(|p| p.into_inner()).clone()
}

struct StageBudget {
    limit: Option<std::time::Duration>,
    spent_micros: std::sync::atomic::AtomicU64,
}

impl StageBudget {
    fn new(limit: Option<std::time::Duration>) -> Self {
        Self {
            limit,
            spent_micros: std::sync::atomic::AtomicU64::new(0),
        }
    }

    #[allow(clippy::result_unit_err)]
    fn allowance(&self, timing: &PluginTiming) -> Result<Option<std::time::Duration>, ()> {
        if timing.is_none() {
            return Ok(None);
        }
        let Some(limit) = self.limit else {
            return Ok(timing.call_ceiling);
        };
        let spent = std::time::Duration::from_micros(
            self.spent_micros.load(std::sync::atomic::Ordering::Relaxed),
        );
        let left = limit.saturating_sub(spent);
        if left.is_zero() {
            Err(())
        } else {
            Ok(Some(timing.call_ceiling.map_or(left, |c| c.min(left))))
        }
    }

    fn charge(&self, elapsed: std::time::Duration) {
        self.spent_micros.fetch_add(
            u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX),
            std::sync::atomic::Ordering::Relaxed,
        );
    }
}

struct Skipped {
    count: u64,
    first_time: Option<DateTime<Utc>>,
    last_time: Option<DateTime<Utc>>,
    first_input: Option<String>,
    last_input: Option<String>,
    sources: Vec<SourceId>,
}

impl Skipped {
    fn events(events: &[ClassifiedEvent]) -> Self {
        let sources: BTreeSet<SourceId> =
            events.iter().map(|e| e.event.source_id.clone()).collect();
        Self {
            count: events.len() as u64,
            first_time: events.iter().map(|e| e.event.event_time).min(),
            last_time: events.iter().map(|e| e.event.event_time).max(),
            first_input: events.first().map(|e| e.event.event_id.to_string()),
            last_input: events.last().map(|e| e.event.event_id.to_string()),
            sources: sources.into_iter().collect(),
        }
    }

    fn observations(inputs: &[Observation]) -> Self {
        Self {
            count: inputs.len() as u64,
            first_time: inputs.iter().map(|o| o.window.start).min(),
            last_time: inputs.iter().map(|o| o.window.start).max(),
            first_input: inputs.first().map(|o| o.observation_id.to_string()),
            last_input: inputs.last().map(|o| o.observation_id.to_string()),
            sources: Vec::new(),
        }
    }

    fn span(&self) -> Option<(DateTime<Utc>, DateTime<Utc>)> {
        self.first_time.zip(self.last_time)
    }

    fn gap(&self, reason: String) -> Option<CoverageGap> {
        let (first_time, last_time) = self.span()?;
        Some(CoverageGap {
            reason,
            first_time,
            last_time,
            inputs: self.count,
            first_input: self.first_input.clone()?,
            last_input: self.last_input.clone()?,
            sources: self.sources.clone(),
        })
    }
}

fn elapsed_micros(from: DateTime<Utc>, to: DateTime<Utc>) -> u64 {
    u64::try_from((to - from).num_microseconds().unwrap_or(0)).unwrap_or(0)
}

impl IntelStage {
    pub fn builder(config: IntelConfig) -> IntelStageBuilder {
        IntelStageBuilder {
            config,
            detectors: Vec::new(),
            correlators: Vec::new(),
            consumers: Vec::new(),
            out_of_process: BTreeSet::new(),
            timings: BTreeMap::new(),
            untrusted: BTreeSet::new(),
        }
    }

    pub fn config(&self) -> &IntelConfig {
        &self.config
    }

    pub fn metrics(&self) -> &Arc<IntelMetrics> {
        &self.metrics
    }

    pub fn detector_ids(&self) -> Vec<DetectorId> {
        self.detectors
            .iter()
            .map(|d| d.descriptor.id.clone())
            .collect()
    }

    /// Correlator ids in evaluation order.
    pub fn correlator_order(&self) -> Vec<DetectorId> {
        self.correlators
            .iter()
            .map(|c| c.descriptor.id.clone())
            .collect()
    }

    pub fn max_correlator_lookback(&self) -> Option<Duration> {
        self.correlators
            .iter()
            .map(|c| c.descriptor.max_lookback)
            .max()
    }

    pub fn retention_requirements(&self) -> BTreeMap<SignalType, Duration> {
        let mut out: BTreeMap<SignalType, Duration> = BTreeMap::new();
        for c in &self.correlators {
            for s in &c.descriptor.input_signals {
                let e = out.entry(s.clone()).or_insert(c.descriptor.max_lookback);
                *e = (*e).max(c.descriptor.max_lookback);
            }
        }
        out
    }

    /// Breaker state of every plugin, as of `now` (the injected clock).
    pub fn health(&self, now: DateTime<Utc>) -> IntelHealth {
        let mut plugins = Vec::new();
        for d in &self.detectors {
            plugins.push(PluginHealth {
                kind: PluginKind::Detector,
                id: d.descriptor.id.clone(),
                version: d.descriptor.version.clone(),
                pack_id: d.pack_id.clone(),
                namespace: d.namespace.clone(),
                breakers: d.breaker.status(now),
                diagnostics: safe_diagnostics(|| d.detector.diagnostics()),
                last_rejected_draft: read_rejected(&d.last_rejected),
                timed: !d.timing.is_none(),
            });
        }
        for c in &self.correlators {
            plugins.push(PluginHealth {
                kind: PluginKind::Correlator,
                id: c.descriptor.id.clone(),
                version: c.descriptor.version.clone(),
                pack_id: c.pack_id.clone(),
                namespace: c.namespace.clone(),
                breakers: c.breaker.status(now),
                diagnostics: safe_diagnostics(|| c.correlator.diagnostics()),
                last_rejected_draft: read_rejected(&c.last_rejected),
                timed: !c.timing.is_none(),
            });
        }
        let degraded = plugins.iter().any(|p| {
            p.breakers
                .iter()
                .any(|b| b.state != BreakerState::Closed || b.consecutive_failures > 0)
        });
        IntelHealth { degraded, plugins }
    }

    pub async fn coverage_report<D: Db>(
        &self,
        db: &mut D,
        tenant: &TenantId,
        as_of: DateTime<Utc>,
    ) -> Result<CoverageReport, StateError> {
        let ledger = coverage::read_ledger(db, tenant).await?;
        let detectors: Vec<DetectorView<'_>> = self
            .detectors
            .iter()
            .map(|d| DetectorView {
                id: &d.descriptor.id,
                version: &d.descriptor.version,
                pack_id: d.pack_id.as_ref(),
                required: &d.descriptor.required_kinds,
                optional: &d.descriptor.optional_kinds,
                signals: &d.descriptor.signals,
                breaker: d.breaker.state_for(tenant, as_of),
            })
            .collect();
        let correlators: Vec<CorrelatorView<'_>> = self
            .correlators
            .iter()
            .map(|c| CorrelatorView {
                id: &c.descriptor.id,
                version: &c.descriptor.version,
                pack_id: c.pack_id.as_ref(),
                foreign_observations_dropped: c
                    .counters
                    .foreign_observations_dropped
                    .load(std::sync::atomic::Ordering::Relaxed),
                inputs: &c.descriptor.input_signals,
                outputs: &c.descriptor.output_signals,
                breaker: c.breaker.state_for(tenant, as_of),
            })
            .collect();
        Ok(coverage::build_report(
            tenant,
            as_of,
            self.config.coverage_stale_after.0,
            &ledger,
            &detectors,
            &correlators,
        ))
    }

    fn current_namespaces(&self) -> Vec<(PluginKind, &DetectorId, String)> {
        self.detectors
            .iter()
            .map(|d| (PluginKind::Detector, &d.descriptor.id, d.namespace.clone()))
            .chain(self.correlators.iter().map(|c| {
                (
                    PluginKind::Correlator,
                    &c.descriptor.id,
                    c.namespace.clone(),
                )
            }))
            .collect()
    }

    pub async fn orphaned_namespaces<D: Db>(
        &self,
        db: &mut D,
        tenant: &TenantId,
    ) -> Result<Vec<OrphanNamespace>, StateError> {
        namespaces::list_orphans(db, tenant, &self.current_namespaces()).await
    }

    pub async fn delete_orphan_namespace(
        &self,
        tx: &mut WriteTx,
        tenant: &TenantId,
        namespace: &str,
        limit: u32,
    ) -> Result<OrphanDeletion, OrphanError> {
        if self
            .current_namespaces()
            .iter()
            .any(|(_, _, ns)| ns == namespace)
        {
            return Err(OrphanError::InUse(namespace.to_owned()));
        }
        namespaces::delete_orphan(tx, tenant, namespace, limit).await
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_detector(
        &self,
        d: &DetectorEntry,
        ctx: &ProcessContext<'_>,
        events: &[ClassifiedEvent],
        future: &BTreeSet<&EventId>,
        cell: &TxCell<'_>,
        run: &mut BatchRun,
        now: DateTime<Utc>,
        budget: &StageBudget,
    ) -> Result<(), ProcessorError> {
        let c = &d.counters;
        let id = &d.descriptor.id;
        if !future.is_empty() {
            let withheld: Vec<ClassifiedEvent> = ctx
                .events
                .iter()
                .filter(|e| d.kinds.contains(&e.event.kind) && future.contains(&e.event.event_id))
                .cloned()
                .collect();
            if !withheld.is_empty() {
                inc(&c.future_events_withheld, withheld.len() as u64);
                let reason = "future events withheld: dated beyond their source's max_future_skew"
                    .to_owned();
                self.missed(
                    PluginKind::Detector,
                    id,
                    c,
                    ctx,
                    cell,
                    &Skipped::events(&withheld),
                    reason,
                )
                .await?;
            }
        }
        let routed: Cow<'_, [ClassifiedEvent]> =
            if events.iter().all(|e| d.kinds.contains(&e.event.kind)) {
                Cow::Borrowed(events)
            } else {
                Cow::Owned(
                    events
                        .iter()
                        .filter(|e| d.kinds.contains(&e.event.kind))
                        .cloned()
                        .collect(),
                )
            };
        if routed.is_empty() && ctx.gaps.is_empty() {
            return Ok(());
        }
        let skipped = Skipped::events(&routed);
        if self.out_of_time(ctx) {
            return self
                .skip_for_deadline(PluginKind::Detector, id, c, ctx, cell, &skipped)
                .await;
        }
        let admission = d.breaker.admit(ctx.tenant, now);
        if admission == Admission::Skip {
            inc(&c.skipped_batches, 1);
            let reason = "skipped: breaker open".to_owned();
            return self
                .missed(PluginKind::Detector, id, c, ctx, cell, &skipped, reason)
                .await;
        }
        let Ok(allowance) = budget.allowance(&d.timing) else {
            inc(&c.skipped_batches, 1);
            let reason = "skipped: stage time budget spent".to_owned();
            return self
                .missed(PluginKind::Detector, id, c, ctx, cell, &skipped, reason)
                .await;
        };
        inc(&c.batches_run, 1);
        inc(&c.inputs_seen, routed.len() as u64);

        let limits = &self.config.limits;
        let mut state = BufferedState::new(cell, ctx.tenant, &d.namespace, limits, c);
        let input = DetectorInput {
            tenant: ctx.tenant,
            events: &routed,
            gaps: ctx.gaps,
            clock: ctx.clock,
        };
        let started_clock = ctx.clock.now();
        let started = (!d.timing.is_none()).then(Instant::now);
        let call = AssertUnwindSafe(d.detector.evaluate(&input, &mut state)).catch_unwind();
        let result = match allowance {
            Some(t) => tokio::time::timeout(t, call).await.ok(),
            None => Some(call.await),
        };
        let elapsed = started.map(|s| s.elapsed());
        if let Some(e) = elapsed {
            budget.charge(e);
        }
        inc(
            &c.busy_micros,
            elapsed_micros(started_clock, ctx.clock.now()),
        );
        if let Some(e) = state.verdict.storage_error.take() {
            return Err(ProcessorError::State(e));
        }

        let failure: Option<(String, bool)> = match &result {
            None => {
                inc(&c.timeouts, 1);
                Some((
                    format!(
                        "timed out after {} ms",
                        elapsed.unwrap_or_default().as_millis()
                    ),
                    true,
                ))
            }
            Some(Err(p)) => Some((format!("panicked: {}", panic_message(p.as_ref())), true)),
            // A budget overrun wins over the error the plugin returned because of it.
            Some(Ok(r)) => match (state.verdict.budget_exceeded.take(), r) {
                (Some(m), _) => Some((m, false)),
                (None, Err(e)) => Some((format!("returned an error: {e}"), true)),
                (None, Ok(_)) => None,
            },
        };
        if let Some((reason, counts)) = failure {
            drop(state);
            let r = self
                .plugin_failed(
                    PluginKind::Detector,
                    id,
                    &d.breaker,
                    c,
                    ctx,
                    cell,
                    now,
                    admission,
                    &skipped,
                    reason,
                    counts,
                )
                .await;
            if let Some(e) = elapsed {
                self.charge_busy(&d.breaker, &d.timing, ctx, now, e);
            }
            return r;
        }
        let Some(Ok(Ok(mut drafts))) = result else {
            unreachable!("every other outcome is a failure above")
        };
        inc(&c.drafts, drafts.len() as u64);
        // Drafts refused or dropped in this batch: if any, the plugin's state writes for the batch
        // are discarded (C1): its state must never claim an emission that was not stored.
        let refusals = std::sync::atomic::AtomicU64::new(0);
        let reject = |reason: String| {
            inc(&c.invalid_drafts, 1);
            refusals.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if reason.contains(FUTURE_WINDOW) {
                inc(&c.future_drafts_rejected, 1);
            }
            note_rejected(&d.last_rejected, reason);
        };
        if drafts.len() > limits.max_drafts_per_batch {
            let n = drafts.len() - limits.max_drafts_per_batch;
            drafts.truncate(limits.max_drafts_per_batch);
            inc(&c.drafts_dropped, n as u64);
            refusals.fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed);
            note_rejected(
                &d.last_rejected,
                format!(
                    "{n} draft(s) beyond the budget of {} dropped",
                    limits.max_drafts_per_batch
                ),
            );
        }

        // W2: an untrusted plugin's records are all floored at its high-water label.
        let high_water = if d.untrusted {
            let mut tx = cell.lock().await;
            Some(run.floors.high_water(*tx, ctx.tenant, &d.namespace).await?)
        } else {
            None
        };
        let kinds: Vec<EventKind> = d.kinds.iter().cloned().collect();
        let batch_sources: BTreeMap<&EventId, &SourceId> = routed
            .iter()
            .map(|e| (&e.event.event_id, &e.event.source_id))
            .collect();
        let mut built = Vec::with_capacity(drafts.len());
        let mut output_bytes = 0usize;
        for mut draft in drafts {
            match scoped_dedupe_key(id, &draft.dedupe_key) {
                Ok(Some(k)) => {
                    inc(&c.dedupe_keys_scoped, 1);
                    draft.dedupe_key = k;
                }
                Ok(None) => {}
                Err(e) => {
                    reject(e);
                    continue;
                }
            }
            let mut tx = cell.lock().await;
            let routed_sources = run
                .floors
                .routed_sources(*tx, ctx.tenant, &d.namespace)
                .await?;
            let mut refused = None;
            for e in &draft.evidence {
                if !routed_sources.contains(&e.source_id) {
                    refused = Some(format!(
                        "evidence cites source {} which was not routed to this detector",
                        e.source_id
                    ));
                    break;
                }
                if let Some(eid) = &e.event_id {
                    let actual = match batch_sources.get(eid) {
                        Some(s) => Some(s.to_string()),
                        None => run.floors.exception_source(*tx, ctx.tenant, eid).await?,
                    };
                    if let Some(actual) = actual
                        && actual != e.source_id.as_str()
                    {
                        refused = Some(format!(
                            "evidence cites event {eid} under source {}, but it came from {actual}",
                            e.source_id
                        ));
                        break;
                    }
                }
            }
            if let Some(reason) = refused {
                drop(tx);
                reject(reason);
                continue;
            }
            let latest_end = self.bound_end(
                now,
                self.draft_skew(draft.evidence.iter().map(|e| &e.source_id)),
            );
            let mut floors = Vec::with_capacity(draft.evidence.len());
            for e in &draft.evidence {
                let f = match (&e.event_id, &e.time_range) {
                    (Some(eid), _) => run.floors.event(*tx, ctx.tenant, eid, &e.source_id).await?,
                    (None, Some(r)) if r.validate().is_ok() => {
                        run.floors
                            .range(*tx, ctx.tenant, &e.source_id, r, &kinds)
                            .await?
                    }
                    _ => Classification::Unknown,
                };
                floors.push(f);
            }
            let mut observation_floor = if draft.window.validate().is_ok() {
                run.floors
                    .observation(*tx, ctx.tenant, &d.namespace, &draft.window, &kinds)
                    .await?
            } else {
                Classification::Unknown
            };
            drop(tx);
            if let Some(hw) = high_water {
                // Untrusted: no record below the most sensitive data the plugin was given, whatever
                // window or source it names; evidence at the observation's floor.
                observation_floor = observation_floor.join(hw);
                for f in &mut floors {
                    *f = f.join(observation_floor);
                }
            }
            match build_observation(
                ctx.tenant,
                &d.descriptor,
                draft,
                &floors,
                observation_floor,
                now,
                latest_end,
                limits,
                &self.config.evidence,
            ) {
                Ok(b) => {
                    if output_bytes + b.bytes > limits.max_output_bytes_per_batch {
                        inc(&c.drafts_dropped, 1);
                        refusals.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        note_rejected(
                            &d.last_rejected,
                            format!(
                                "draft dropped: output budget of {} bytes spent",
                                limits.max_output_bytes_per_batch
                            ),
                        );
                        continue;
                    }
                    output_bytes += b.bytes;
                    inc(&c.classification_raised, b.raised);
                    built.push(b);
                }
                Err(e) => reject(e),
            }
        }

        self.call_succeeded(&d.breaker, &d.timing, c, ctx, now, admission, elapsed);
        if let Some(e) = elapsed {
            self.charge_busy(&d.breaker, &d.timing, ctx, now, e);
        }
        let refused = refusals.load(std::sync::atomic::Ordering::Relaxed);
        if refused > 0 {
            // C1: discard the batch's state writes rather than keep state that claims emissions
            // that were not stored; the inputs are recorded as a gap.
            drop(state);
            inc(&c.state_discarded, 1);
            let reason = format!(
                "state discarded: {refused} draft(s) refused or dropped (last: {})",
                read_rejected(&d.last_rejected).unwrap_or_default()
            );
            self.missed(PluginKind::Detector, id, c, ctx, cell, &skipped, reason)
                .await?;
        } else {
            let writes = state.apply().await?;
            inc(&c.state_writes, writes);
            if writes > 0 {
                let mut tx = cell.lock().await;
                namespaces::touch(
                    *tx,
                    ctx.tenant,
                    &d.namespace,
                    PluginKind::Detector,
                    id,
                    &d.descriptor.version,
                )
                .await?;
            }
        }
        let mut tx = cell.lock().await;
        for mut b in built {
            b.observation.pack_id = d.pack_id.clone();
            self.store_built(*tx, ctx.tenant, b, c, run).await?;
        }
        Ok(())
    }

    fn source_skew(&self, source: &SourceId) -> chrono::Duration {
        self.config
            .source_future_skew
            .get(source)
            .copied()
            .unwrap_or(self.config.max_future_skew.0)
    }

    fn event_bound(&self, now: DateTime<Utc>, source: &SourceId) -> DateTime<Utc> {
        self.bound_end(now, self.source_skew(source))
    }

    fn draft_skew<'s>(&self, sources: impl Iterator<Item = &'s SourceId>) -> chrono::Duration {
        sources
            .map(|s| self.source_skew(s))
            .min()
            .unwrap_or(self.config.max_future_skew.0)
    }

    fn bound_end(&self, now: DateTime<Utc>, skew: chrono::Duration) -> DateTime<Utc> {
        now.checked_add_signed(skew).unwrap_or(now)
    }

    fn out_of_time(&self, ctx: &ProcessContext<'_>) -> bool {
        ctx.deadline
            .is_some_and(|d| Instant::now() + self.config.deadline_reserve.0 >= d)
    }

    async fn skip_for_deadline(
        &self,
        kind: PluginKind,
        id: &DetectorId,
        c: &PluginCounters,
        ctx: &ProcessContext<'_>,
        cell: &TxCell<'_>,
        skipped: &Skipped,
    ) -> Result<(), ProcessorError> {
        inc(&c.skipped_batches, 1);
        inc(&c.deadline_skips, 1);
        let reason = "skipped: processor deadline".to_owned();
        ctx.report_skipped_unit(&format!("plugin/{id}"), &reason);
        self.missed(kind, id, c, ctx, cell, skipped, reason).await
    }

    fn charge_busy(
        &self,
        breaker: &Breaker,
        timing: &PluginTiming,
        ctx: &ProcessContext<'_>,
        now: DateTime<Utc>,
        elapsed: std::time::Duration,
    ) {
        if let Some(per_minute) = timing.busy_per_minute {
            breaker.busy(ctx.tenant, now, &self.config.breaker, per_minute, elapsed);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn call_succeeded(
        &self,
        breaker: &Breaker,
        timing: &PluginTiming,
        c: &PluginCounters,
        ctx: &ProcessContext<'_>,
        now: DateTime<Utc>,
        admission: Admission,
        elapsed: Option<std::time::Duration>,
    ) {
        match (timing.slow_call, elapsed) {
            (Some(limit), Some(elapsed)) if elapsed > limit => {
                inc(&c.slow_calls, 1);
                breaker.slow(
                    ctx.tenant,
                    now,
                    &self.config.breaker,
                    timing.slow_calls_to_trip,
                    admission == Admission::Trial,
                    format!(
                        "slow: a call took {} ms (limit {} ms)",
                        elapsed.as_millis(),
                        limit.as_millis()
                    ),
                );
            }
            _ => breaker.success(ctx.tenant),
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn plugin_failed(
        &self,
        kind: PluginKind,
        id: &DetectorId,
        breaker: &Breaker,
        c: &PluginCounters,
        ctx: &ProcessContext<'_>,
        cell: &TxCell<'_>,
        now: DateTime<Utc>,
        admission: Admission,
        skipped: &Skipped,
        reason: String,
        counts: bool,
    ) -> Result<(), ProcessorError> {
        inc(&c.failures, 1);
        let opened = counts
            && breaker.failure(
                ctx.tenant,
                now,
                &self.config.breaker,
                admission == Admission::Trial,
                reason.clone(),
            );
        tracing::warn!(
            plugin = %id,
            kind = kind.as_str(),
            tenant = %ctx.tenant,
            inputs = skipped.count,
            breaker_opened = opened,
            reason = %reason,
            "plugin failed for this batch; its state writes were discarded and its inputs are \
             missed (recorded as a coverage gap)"
        );
        self.missed(kind, id, c, ctx, cell, skipped, reason).await
    }

    #[allow(clippy::too_many_arguments)]
    async fn missed(
        &self,
        kind: PluginKind,
        id: &DetectorId,
        c: &PluginCounters,
        ctx: &ProcessContext<'_>,
        cell: &TxCell<'_>,
        skipped: &Skipped,
        reason: String,
    ) -> Result<(), ProcessorError> {
        inc(&c.missed_inputs, skipped.count);
        let mut tx = cell.lock().await;
        record_missed(*tx, ctx.tenant, kind, id, skipped.count, skipped.span()).await?;
        if let Some(gap) = skipped.gap(reason) {
            coverage::record_gap(*tx, ctx.tenant, kind, id, &gap).await?;
        }
        Ok(())
    }

    async fn store_built(
        &self,
        tx: &mut WriteTx,
        tenant: &TenantId,
        built: BuiltObservation,
        counters: &PluginCounters,
        run: &mut BatchRun,
    ) -> Result<(), StateError> {
        for e in &built.evidence {
            if EvidenceStore::insert(tx, tenant, &e.evidence).await? {
                self.metrics
                    .evidence_stored(e.evidence.classification.effective(), e.snapshotted);
            } else {
                inc(&self.metrics.evidence_existing, 1);
            }
            run.evidence_sources
                .insert(e.evidence.evidence_id.clone(), e.evidence.source_id.clone());
        }
        self.store_observation(tx, tenant, built.observation, counters, run)
            .await
    }

    async fn store_observation(
        &self,
        tx: &mut WriteTx,
        tenant: &TenantId,
        observation: Observation,
        counters: &PluginCounters,
        run: &mut BatchRun,
    ) -> Result<(), StateError> {
        if Observations::insert(tx, tenant, &observation).await? {
            inc(&counters.observations_new, 1);
            run.by_id
                .insert(observation.observation_id.clone(), run.stored.len());
            run.stored.push(observation);
        } else {
            inc(&counters.observations_existing, 1);
        }
        Ok(())
    }

    async fn run_correlator(
        &self,
        k: &CorrelatorEntry,
        ctx: &ProcessContext<'_>,
        cell: &TxCell<'_>,
        run: &mut BatchRun,
        now: DateTime<Utc>,
        budget: &StageBudget,
    ) -> Result<(), ProcessorError> {
        let mut foreign = 0u64;
        let mut inputs: Vec<Observation> = run
            .stored
            .iter()
            .filter(|o| k.inputs.contains(&o.signal_type))
            .filter(|o| {
                let ok = k.producers.as_ref().is_none_or(|r| r.allows(o));
                foreign += u64::from(!ok);
                ok
            })
            .cloned()
            .collect();
        if foreign > 0 {
            inc(&k.counters.foreign_observations_dropped, foreign);
            tracing::warn!(
                correlator = %k.descriptor.id,
                dropped = foreign,
                "observations of a producer the correlator may not read were not delivered"
            );
        }
        let cursor = {
            let mut tx = cell.lock().await;
            CorrelatorCursor::load(*tx, ctx.tenant, &k.namespace).await?
        };
        let tick = cursor.advanced(ctx.low_watermark) || ctx.idle_check_at.is_some();
        if inputs.is_empty() && !tick {
            return Ok(());
        }
        inputs.sort_by(observation_order);
        let c = &k.counters;
        let id = &k.descriptor.id;
        let skipped = Skipped::observations(&inputs);
        if self.out_of_time(ctx) {
            return self
                .skip_for_deadline(PluginKind::Correlator, id, c, ctx, cell, &skipped)
                .await;
        }
        let admission = k.breaker.admit(ctx.tenant, now);
        if admission == Admission::Skip {
            inc(&c.skipped_batches, 1);
            let reason = "skipped: breaker open".to_owned();
            return self
                .missed(PluginKind::Correlator, id, c, ctx, cell, &skipped, reason)
                .await;
        }
        let Ok(allowance) = budget.allowance(&k.timing) else {
            inc(&c.skipped_batches, 1);
            let reason = "skipped: stage time budget spent".to_owned();
            return self
                .missed(PluginKind::Correlator, id, c, ctx, cell, &skipped, reason)
                .await;
        };
        inc(&c.batches_run, 1);
        inc(&c.inputs_seen, inputs.len() as u64);
        if inputs.is_empty() {
            inc(&c.empty_calls, 1);
        }

        let region = cursor.region(&inputs, ctx.low_watermark, k.descriptor.max_lookback);
        let limits = &self.config.limits;
        let mut state = BufferedState::new(cell, ctx.tenant, &k.namespace, limits, c);
        let mut lookup = BoundedLookup::new(
            cell,
            ctx.tenant,
            region,
            limits,
            &self.metrics,
            k.producers.as_ref(),
            c,
        );
        let input = CorrelatorInput {
            tenant: ctx.tenant,
            observations: &inputs,
            clock: ctx.clock,
            low_watermark: ctx.low_watermark,
        };
        let started_clock = ctx.clock.now();
        let started = (!k.timing.is_none()).then(Instant::now);
        let call = AssertUnwindSafe(k.correlator.correlate(&input, &mut lookup, &mut state))
            .catch_unwind();
        let result = match allowance {
            Some(t) => tokio::time::timeout(t, call).await.ok(),
            None => Some(call.await),
        };
        let elapsed = started.map(|s| s.elapsed());
        if let Some(e) = elapsed {
            budget.charge(e);
        }
        inc(
            &c.busy_micros,
            elapsed_micros(started_clock, ctx.clock.now()),
        );
        if let Some(e) = state.verdict.storage_error.take() {
            return Err(ProcessorError::State(e));
        }
        if let Some(e) = lookup.verdict.storage_error.take() {
            return Err(ProcessorError::State(e));
        }

        let failure: Option<(String, bool)> = match &result {
            None => {
                inc(&c.timeouts, 1);
                Some((
                    format!(
                        "timed out after {} ms",
                        elapsed.unwrap_or_default().as_millis()
                    ),
                    true,
                ))
            }
            Some(Err(p)) => Some((format!("panicked: {}", panic_message(p.as_ref())), true)),
            Some(Ok(r)) => match (
                state
                    .verdict
                    .budget_exceeded
                    .take()
                    .or_else(|| lookup.verdict.budget_exceeded.take()),
                r,
            ) {
                (Some(m), _) => Some((m, false)),
                (None, Err(e)) => Some((format!("returned an error: {e}"), true)),
                (None, Ok(_)) => None,
            },
        };
        if let Some((reason, counts)) = failure {
            drop(state);
            let r = self
                .plugin_failed(
                    PluginKind::Correlator,
                    id,
                    &k.breaker,
                    c,
                    ctx,
                    cell,
                    now,
                    admission,
                    &skipped,
                    reason,
                    counts,
                )
                .await;
            if let Some(e) = elapsed {
                self.charge_busy(&k.breaker, &k.timing, ctx, now, e);
            }
            return r;
        }
        let Some(Ok(Ok(mut drafts))) = result else {
            unreachable!("every other outcome is a failure above")
        };
        inc(&c.drafts, drafts.len() as u64);
        let mut refused = 0u64;
        if drafts.len() > limits.max_drafts_per_batch {
            let n = drafts.len() - limits.max_drafts_per_batch;
            drafts.truncate(limits.max_drafts_per_batch);
            inc(&c.drafts_dropped, n as u64);
            refused += n as u64;
            note_rejected(
                &k.last_rejected,
                format!(
                    "{n} composite(s) beyond the budget of {} dropped",
                    limits.max_drafts_per_batch
                ),
            );
        }
        let mut built = Vec::with_capacity(drafts.len());
        let mut output_bytes = 0usize;
        for mut draft in drafts {
            match scoped_dedupe_key(id, &draft.dedupe_key) {
                Ok(Some(key)) => {
                    inc(&c.dedupe_keys_scoped, 1);
                    draft.dedupe_key = key;
                }
                Ok(None) => {}
                Err(e) => {
                    inc(&c.invalid_drafts, 1);
                    refused += 1;
                    note_rejected(&k.last_rejected, e);
                    continue;
                }
            }
            match self
                .resolve_and_build(k, ctx.tenant, cell, run, draft, now)
                .await?
            {
                Ok((o, bytes)) => {
                    if output_bytes + bytes > limits.max_output_bytes_per_batch {
                        inc(&c.drafts_dropped, 1);
                        refused += 1;
                        note_rejected(
                            &k.last_rejected,
                            format!(
                                "composite dropped: output budget of {} bytes spent",
                                limits.max_output_bytes_per_batch
                            ),
                        );
                        continue;
                    }
                    output_bytes += bytes;
                    built.push(o);
                }
                Err(e) => {
                    inc(&c.invalid_drafts, 1);
                    refused += 1;
                    if e.contains(FUTURE_WINDOW) {
                        inc(&c.future_drafts_rejected, 1);
                    }
                    note_rejected(&k.last_rejected, e);
                }
            }
        }

        self.call_succeeded(&k.breaker, &k.timing, c, ctx, now, admission, elapsed);
        if let Some(e) = elapsed {
            self.charge_busy(&k.breaker, &k.timing, ctx, now, e);
        }
        if refused > 0 {
            drop(state);
            inc(&c.state_discarded, 1);
            let reason = format!(
                "state discarded: {refused} composite(s) refused or dropped (last: {})",
                read_rejected(&k.last_rejected).unwrap_or_default()
            );
            self.missed(PluginKind::Correlator, id, c, ctx, cell, &skipped, reason)
                .await?;
        } else {
            let writes = state.apply().await?;
            inc(&c.state_writes, writes);
            let mut tx = cell.lock().await;
            let next = cursor.after(&inputs, ctx.low_watermark);
            if next != cursor {
                next.store(*tx, ctx.tenant, &k.namespace).await?;
            }
            if writes > 0 {
                namespaces::touch(
                    *tx,
                    ctx.tenant,
                    &k.namespace,
                    PluginKind::Correlator,
                    id,
                    &k.descriptor.version,
                )
                .await?;
            }
        }
        let mut tx = cell.lock().await;
        for mut o in built {
            o.pack_id = k.pack_id.clone();
            self.store_observation(*tx, ctx.tenant, o, c, run).await?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn resolve_and_build(
        &self,
        k: &CorrelatorEntry,
        tenant: &TenantId,
        cell: &TxCell<'_>,
        run: &BatchRun,
        draft: sfd_plugins::CompositeDraft,
        now: DateTime<Utc>,
    ) -> Result<Result<(Observation, usize), String>, StateError> {
        let limits = &self.config.limits;
        let mut refs: Vec<ObservationId> = Vec::with_capacity(draft.observation_refs.len());
        for r in &draft.observation_refs {
            if !refs.contains(r) {
                refs.push(r.clone());
            }
        }
        if refs.is_empty() {
            return Ok(Err("composite references no observations".into()));
        }
        if refs.len() > limits.max_observation_refs {
            return Ok(Err(format!(
                "{} observation refs, more than the maximum of {}",
                refs.len(),
                limits.max_observation_refs
            )));
        }
        let mut inputs = Vec::with_capacity(refs.len());
        for r in &refs {
            if let Some(&i) = run.by_id.get(r) {
                let o = &run.stored[i];
                if k.producers.as_ref().is_none_or(|p| p.allows(o)) {
                    inputs.push(o.clone());
                    continue;
                }
                inc(&k.counters.foreign_observations_dropped, 1);
                return Ok(Err(format!(
                    "referenced observation {r} does not exist in this tenant or is not readable \
                     by this correlator"
                )));
            }
            let found = {
                let mut tx = cell.lock().await;
                Observations::get(*tx, tenant, r).await?
            };
            match found {
                Some(o)
                    if o.tenant_id == *tenant
                        && k.producers.as_ref().is_none_or(|r| r.allows(&o)) =>
                {
                    inputs.push(o)
                }
                _ => {
                    if found.is_some() {
                        inc(&k.counters.foreign_observations_dropped, 1);
                    }
                    return Ok(Err(format!(
                        "referenced observation {r} does not exist in this tenant or is not \
                         readable by this correlator"
                    )));
                }
            }
        }
        let evidence_ids: Vec<EvidenceId> = inputs
            .iter()
            .flat_map(|o| o.evidence_refs.iter().cloned())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let sources: BTreeSet<SourceId> = if evidence_ids.is_empty() {
            BTreeSet::new()
        } else {
            let mut tx = cell.lock().await;
            EvidenceStore::get_many(*tx, tenant, &evidence_ids)
                .await?
                .records
                .into_iter()
                .map(|e| e.source_id)
                .collect()
        };
        let latest_end = self.bound_end(now, self.draft_skew(sources.iter()));
        Ok(build_composite(
            tenant,
            &k.descriptor,
            draft,
            refs,
            &inputs,
            now,
            latest_end,
            limits,
        ))
    }

    async fn upsert_entities(
        &self,
        tx: &mut WriteTx,
        tenant: &TenantId,
        ordered: &[Observation],
        run: &BatchRun,
    ) -> Result<(), StateError> {
        let mut acc: BTreeMap<EntityRef, Entity> = BTreeMap::new();
        for o in ordered {
            let sources: BTreeSet<&SourceId> = o
                .evidence_refs
                .iter()
                .filter_map(|e| run.evidence_sources.get(e))
                .collect();
            for r in &o.entities {
                let e = acc.entry(r.clone()).or_insert_with(|| Entity {
                    schema_version: SchemaVersion::CURRENT,
                    tenant_id: tenant.clone(),
                    entity_type: r.entity_type.clone(),
                    id: r.id.clone(),
                    aliases: Vec::new(),
                    attributes: Default::default(),
                    relationships: Vec::new(),
                    provenance: Vec::new(),
                    observation_refs: Vec::new(),
                    baselines: Vec::new(),
                    classification: o.classification,
                    first_seen: o.window.start,
                    last_seen: o.window.end,
                });
                e.first_seen = e.first_seen.min(o.window.start);
                e.last_seen = e.last_seen.max(o.window.end);
                e.classification = e.classification.join(o.classification);
                if !e.observation_refs.contains(&o.observation_id) {
                    e.observation_refs.push(o.observation_id.clone());
                }
                for s in &sources {
                    match e.provenance.iter_mut().find(|p| p.source_id == **s) {
                        Some(p) => {
                            p.first_seen = p.first_seen.min(o.window.start);
                            p.last_seen = p.last_seen.max(o.window.end);
                        }
                        None => e.provenance.push(EntityProvenance {
                            source_id: (*s).clone(),
                            first_seen: o.window.start,
                            last_seen: o.window.end,
                        }),
                    }
                }
            }
        }
        for entity in acc.values() {
            if Entities::upsert(tx, tenant, entity).await?.created {
                inc(&self.metrics.entities_created, 1);
            } else {
                inc(&self.metrics.entities_updated, 1);
            }
        }
        Ok(())
    }

    async fn deliver(
        &self,
        ctx: &ProcessContext<'_>,
        tx: &mut WriteTx,
        ordered: &[Observation],
    ) -> Result<(), ProcessorError> {
        if ordered.is_empty() {
            inc(&self.metrics.consumer_ticks, 1);
        }
        let octx =
            ObservationContext::new(ctx.tenant, ctx.clock).with_low_watermark(ctx.low_watermark);
        for consumer in &self.consumers {
            let result = AssertUnwindSafe(consumer.consume(&octx, ordered, &mut *tx))
                .catch_unwind()
                .await;
            let failure = match result {
                Ok(Ok(())) => None,
                Ok(Err(e)) => Some(e.to_string()),
                Err(p) => Some(format!("panicked: {}", panic_message(p.as_ref()))),
            };
            if let Some(reason) = failure {
                inc(&self.metrics.consumer_failures, 1);
                return Err(ProcessorError::Failed(format!(
                    "observation consumer {}: {reason}",
                    consumer.name()
                )));
            }
            inc(&self.metrics.observations_delivered, ordered.len() as u64);
        }
        Ok(())
    }
}

impl IntelStage {
    async fn process_batch(
        &self,
        ctx: &ProcessContext<'_>,
        tx: &mut WriteTx,
    ) -> Result<(), ProcessorError> {
        let now = ctx.clock.now();
        let future: BTreeSet<&EventId> = ctx
            .events
            .iter()
            .filter(|e| e.event.event_time > self.event_bound(now, &e.event.source_id))
            .map(|e| &e.event.event_id)
            .collect();
        let fresh: Cow<'_, [ClassifiedEvent]> = if future.is_empty() {
            Cow::Borrowed(ctx.events)
        } else {
            Cow::Owned(
                ctx.events
                    .iter()
                    .filter(|e| !future.contains(&e.event.event_id))
                    .cloned()
                    .collect(),
            )
        };
        coverage::record_kinds(tx, ctx.tenant, &fresh).await?;
        let routed: Vec<&ClassifiedEvent> = fresh
            .iter()
            .filter(|e| {
                self.detectors
                    .iter()
                    .any(|d| d.kinds.contains(&e.event.kind))
            })
            .collect();
        classes::record(tx, ctx.tenant, &routed).await?;
        for d in &self.detectors {
            let mine: Vec<&ClassifiedEvent> = fresh
                .iter()
                .filter(|e| d.kinds.contains(&e.event.kind))
                .collect();
            let sources: BTreeSet<&SourceId> = mine.iter().map(|e| &e.event.source_id).collect();
            if !sources.is_empty() {
                classes::record_routed(tx, ctx.tenant, &d.namespace, &sources).await?;
                let high = Classification::join_all(mine.iter().map(|e| e.event.classification));
                classes::record_high_water(tx, ctx.tenant, &d.namespace, high).await?;
            }
        }
        if let Some(w) = ctx.low_watermark
            && let Some(before) = w.checked_sub_signed(self.config.evidence.source_retention)
        {
            classes::prune(tx, ctx.tenant, before, 1000).await?;
        }
        let mut run = BatchRun::default();
        {
            let cell: TxCell<'_> = Mutex::new(&mut *tx);
            let budget = StageBudget::new(self.config.timed_stage_budget.0);
            for d in &self.detectors {
                self.run_detector(d, ctx, &fresh, &future, &cell, &mut run, now, &budget)
                    .await?;
            }
            for k in &self.correlators {
                self.run_correlator(k, ctx, &cell, &mut run, now, &budget)
                    .await?;
            }
        }
        let mut ordered = std::mem::take(&mut run.stored);
        ordered.sort_by(observation_order);
        self.upsert_entities(tx, ctx.tenant, &ordered, &run).await?;
        self.deliver(ctx, tx, &ordered).await
    }
}

#[async_trait]
impl EventProcessor for IntelStage {
    fn name(&self) -> &str {
        STAGE_NAME
    }

    async fn process(
        &self,
        ctx: &ProcessContext<'_>,
        tx: &mut WriteTx,
    ) -> Result<(), ProcessorError> {
        inc(&self.metrics.batches, 1);
        let started = ctx.clock.now();
        let multi_thread = tokio::runtime::Handle::try_current()
            .is_ok_and(|h| h.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread);
        let result = if self.config.execution == PluginExecution::BlockInPlace && multi_thread {
            inc(&self.metrics.offloaded_batches, 1);
            let handle = tokio::runtime::Handle::current();
            tokio::task::block_in_place(|| handle.block_on(self.process_batch(ctx, tx)))
        } else {
            self.process_batch(ctx, tx).await
        };
        inc(
            &self.metrics.busy_micros,
            elapsed_micros(started, ctx.clock.now()),
        );
        result
    }
}
