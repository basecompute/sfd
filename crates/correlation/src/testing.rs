use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde_json::Value;
use sfd_contracts::conventions::SchemaVersion;
use sfd_contracts::{
    Attributes, Classification, DedupeKey, DetectorId, EntityId, EntityRef, EntityType,
    ManualClock, Observation, ObservationId, Severity, SignalType, TenantId, TimeRange,
};
use sfd_plugins::{
    CompositeDraft, Correlator, CorrelatorDescriptor, CorrelatorInput, ObservationLookup,
    ObservationQuery, PluginError, ScopedState,
};

use crate::engine::DeclarativeCorrelator;
use crate::error::CorrelationError;
use crate::graph::evaluation_order;
use crate::store::CorrelatorDiagnostics;

/// Parses an RFC 3339 timestamp; panics on bad input (test helper).
pub fn at(rfc3339: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(rfc3339)
        .unwrap_or_else(|e| panic!("bad timestamp {rfc3339}: {e}"))
        .with_timezone(&Utc)
}

/// `base + minutes`.
pub fn plus_min(base: DateTime<Utc>, minutes: i64) -> DateTime<Utc> {
    base + chrono::Duration::minutes(minutes)
}

/// Starts building an observation.
pub fn observation(id: &str) -> ObservationBuilder {
    ObservationBuilder {
        o: Observation {
            schema_version: SchemaVersion::CURRENT,
            observation_id: ObservationId::new(id).expect("valid observation id"),
            tenant_id: TenantId::new("tenant_a").expect("tenant"),
            detector_id: DetectorId::new("test-detector").expect("detector"),
            detector_version: "1".into(),
            window: TimeRange {
                start: DateTime::<Utc>::UNIX_EPOCH,
                end: DateTime::<Utc>::UNIX_EPOCH,
            },
            entities: Vec::new(),
            signal_type: SignalType::new("test.signal").expect("signal"),
            score: 1.0,
            score_calibrated: false,
            evidence_refs: Vec::new(),
            dedupe_key: DedupeKey::new(id).expect("dedupe"),
            created_at: DateTime::<Utc>::UNIX_EPOCH,
            observation_refs: Vec::new(),
            join_confidence: None,
            expected_value: None,
            observed_value: None,
            threshold: None,
            severity: None,
            pack_id: None,
            classification: Classification::Internal,
            attributes: Attributes::new(),
        },
    }
}

#[derive(Debug, Clone)]
pub struct ObservationBuilder {
    o: Observation,
}

impl ObservationBuilder {
    pub fn tenant(mut self, t: &str) -> Self {
        self.o.tenant_id = TenantId::new(t).expect("tenant");
        self
    }
    pub fn detector(mut self, d: &str) -> Self {
        self.o.detector_id = DetectorId::new(d).expect("detector id");
        self
    }
    pub fn signal(mut self, s: &str) -> Self {
        self.o.signal_type = SignalType::new(s).expect("signal type");
        self
    }
    pub fn entity(mut self, entity_type: &str, id: &str) -> Self {
        self.o.entities.push(EntityRef::new(
            EntityType::new(entity_type).expect("entity type"),
            EntityId::new(id).expect("entity id"),
        ));
        self
    }
    /// An instantaneous window at `t`.
    pub fn at(mut self, t: DateTime<Utc>) -> Self {
        self.o.window = TimeRange { start: t, end: t };
        self.o.created_at = t;
        self
    }
    pub fn window(mut self, start: DateTime<Utc>, end: DateTime<Utc>) -> Self {
        self.o.window = TimeRange::new(start, end).expect("window");
        self.o.created_at = end;
        self
    }
    pub fn score(mut self, s: f64) -> Self {
        self.o.score = s;
        self
    }
    pub fn calibrated(mut self, c: bool) -> Self {
        self.o.score_calibrated = c;
        self
    }
    pub fn severity(mut self, s: Severity) -> Self {
        self.o.severity = Some(s);
        self
    }
    pub fn attr(mut self, key: &str, value: Value) -> Self {
        self.o.attributes.insert(key.to_string(), value);
        self
    }
    pub fn build(self) -> Observation {
        self.o
    }
}

#[derive(Debug, Clone)]
pub struct MemoryObservations {
    tenant: TenantId,
    rows: BTreeMap<ObservationId, Observation>,
    queries: Vec<ObservationQuery>,
}

impl MemoryObservations {
    pub fn new(tenant: TenantId) -> Self {
        Self {
            tenant,
            rows: BTreeMap::new(),
            queries: Vec::new(),
        }
    }

    /// Stores (or replaces) an observation.
    pub fn insert(&mut self, o: Observation) {
        self.rows.insert(o.observation_id.clone(), o);
    }

    pub fn get(&self, id: &ObservationId) -> Option<&Observation> {
        self.rows.get(id)
    }

    pub fn len(&self) -> usize {
        self.rows.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    pub fn queries(&self) -> &[ObservationQuery] {
        &self.queries
    }

    pub fn clear_queries(&mut self) {
        self.queries.clear();
    }

    pub fn matches(q: &ObservationQuery, o: &Observation) -> bool {
        let entity_ok = match (&q.entity, &q.entity_type) {
            (Some(e), _) => o.entities.contains(e),
            (None, Some(t)) => o.entities.iter().any(|e| &e.entity_type == t),
            (None, None) => true,
        };
        entity_ok
            && (q.signal_types.is_empty() || q.signal_types.contains(&o.signal_type))
            && q.window.overlaps(&o.window)
    }
}

#[async_trait]
impl ObservationLookup for MemoryObservations {
    async fn find(&mut self, query: &ObservationQuery) -> Result<Vec<Observation>, PluginError> {
        self.queries.push(query.clone());
        let mut out: Vec<Observation> = self
            .rows
            .values()
            .filter(|o| o.tenant_id == self.tenant && Self::matches(query, o))
            .cloned()
            .collect();
        out.sort_by(|a, b| {
            (a.window.start, &a.observation_id).cmp(&(b.window.start, &b.observation_id))
        });
        out.truncate(query.limit);
        Ok(out)
    }
}

/// A [`ScopedState`] over a `BTreeMap`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MemoryState {
    pub entries: BTreeMap<String, Vec<u8>>,
}

impl MemoryState {
    pub fn new() -> Self {
        Self::default()
    }

    /// A readable digest of the state (key and UTF-8 value per line), for comparisons.
    pub fn dump(&self) -> String {
        self.entries
            .iter()
            .map(|(k, v)| format!("{k} = {}\n", String::from_utf8_lossy(v)))
            .collect()
    }
}

#[async_trait]
impl ScopedState for MemoryState {
    async fn get(&mut self, key: &str) -> Result<Option<Vec<u8>>, PluginError> {
        Ok(self.entries.get(key).cloned())
    }

    async fn put(&mut self, key: &str, value: &[u8]) -> Result<(), PluginError> {
        if key.chars().any(char::is_control) {
            return Err(PluginError::State(format!(
                "control character in key {key:?}"
            )));
        }
        self.entries.insert(key.to_string(), value.to_vec());
        Ok(())
    }

    async fn delete(&mut self, key: &str) -> Result<bool, PluginError> {
        Ok(self.entries.remove(key).is_some())
    }

    async fn scan(
        &mut self,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Vec<(String, Vec<u8>)>, PluginError> {
        Ok(self
            .entries
            .range(prefix.to_string()..)
            .take_while(|(k, _)| k.starts_with(prefix))
            .filter(|(k, _)| after.is_none_or(|a| k.as_str() > a))
            .take(limit)
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect())
    }
}

pub fn composite_id(
    tenant: &TenantId,
    desc: &CorrelatorDescriptor,
    draft: &CompositeDraft,
) -> Result<ObservationId, PluginError> {
    ObservationId::derive_composite(
        tenant,
        &desc.id,
        &desc.version,
        &draft.dedupe_key,
        &draft.window,
        &draft.observation_refs,
    )
    .map_err(|e| PluginError::InvalidOutput(format!("composite id: {e}")))
}

/// How the harness sets `CorrelatorInput::low_watermark` for each `ingest`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatermarkPolicy {
    AfterBatch,
    Lag(chrono::Duration),
    Manual,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClockPolicy {
    FollowInputs,
    Manual,
}

pub struct CorrelationHarness {
    tenant: TenantId,
    pub store: MemoryObservations,
    states: BTreeMap<DetectorId, MemoryState>,
    correlators: Vec<Arc<dyn Correlator>>,
    declarative: BTreeMap<DetectorId, DeclarativeCorrelator>,
    pub clock: ManualClock,
    pub clock_policy: ClockPolicy,
    pub watermark_policy: WatermarkPolicy,
    pub low_watermark: Option<DateTime<Utc>>,
    max_end: Option<DateTime<Utc>>,
}

impl CorrelationHarness {
    /// Tenant `tenant_a`, correlators ordered by [`evaluation_order`] (cycles are rejected).
    pub fn new(correlators: Vec<Arc<dyn Correlator>>) -> Result<Self, CorrelationError> {
        Self::for_tenant(TenantId::new("tenant_a").expect("tenant"), correlators)
    }

    pub fn single(c: impl Correlator) -> Result<Self, CorrelationError> {
        Self::new(vec![Arc::new(c)])
    }

    /// Declarative correlators, whose diagnostics are then available through [`Self::stats`].
    pub fn declarative(cs: Vec<DeclarativeCorrelator>) -> Result<Self, CorrelationError> {
        let mut h = Self::new(
            cs.iter()
                .map(|c| Arc::new(c.clone()) as Arc<dyn Correlator>)
                .collect(),
        )?;
        for c in cs {
            h.declarative.insert(c.descriptor().id.clone(), c);
        }
        Ok(h)
    }

    pub fn for_tenant(
        tenant: TenantId,
        correlators: Vec<Arc<dyn Correlator>>,
    ) -> Result<Self, CorrelationError> {
        let descs: Vec<CorrelatorDescriptor> =
            correlators.iter().map(|c| c.descriptor().clone()).collect();
        let order = evaluation_order(&descs)?;
        let mut by_id: BTreeMap<DetectorId, Arc<dyn Correlator>> = correlators
            .into_iter()
            .map(|c| (c.descriptor().id.clone(), c))
            .collect();
        let correlators = order
            .iter()
            .map(|id| by_id.remove(id).expect("ordered id exists"))
            .collect();
        Ok(Self {
            store: MemoryObservations::new(tenant.clone()),
            tenant,
            states: BTreeMap::new(),
            correlators,
            declarative: BTreeMap::new(),
            clock: ManualClock::new(DateTime::<Utc>::UNIX_EPOCH),
            clock_policy: ClockPolicy::FollowInputs,
            watermark_policy: WatermarkPolicy::AfterBatch,
            low_watermark: None,
            max_end: None,
        })
    }

    pub fn state(&mut self, id: &str) -> &mut MemoryState {
        self.states
            .entry(DetectorId::new(id).expect("id"))
            .or_default()
    }

    pub fn states(&self) -> &BTreeMap<DetectorId, MemoryState> {
        &self.states
    }

    /// Diagnostics of a correlator registered with [`Self::declarative`].
    pub fn stats(&self, id: &str) -> CorrelatorDiagnostics {
        self.declarative
            .get(&DetectorId::new(id).expect("id"))
            .expect("correlator registered with CorrelationHarness::declarative")
            .diagnostics()
    }

    pub async fn ingest(
        &mut self,
        batch: Vec<Observation>,
    ) -> Result<Vec<Observation>, PluginError> {
        if self.clock_policy == ClockPolicy::FollowInputs
            && let Some(m) = batch.iter().map(|o| o.window.end).max()
        {
            self.clock.advance_to(m);
        }
        let bound = sfd_contracts::Clock::now(&self.clock)
            + chrono::Duration::seconds(crate::engine::DEFAULT_MAX_FUTURE_SKEW_SECS);
        for o in batch.iter().filter(|o| o.window.end <= bound) {
            self.max_end = Some(self.max_end.map_or(o.window.end, |m| m.max(o.window.end)));
        }
        let proposed = match self.watermark_policy {
            WatermarkPolicy::AfterBatch => {
                self.max_end.map(|m| m + chrono::Duration::microseconds(1))
            }
            WatermarkPolicy::Lag(lag) => self.max_end.map(|m| m - lag),
            WatermarkPolicy::Manual => self.low_watermark,
        };
        // A watermark never moves back.
        self.low_watermark = match (self.low_watermark, proposed) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => b.or(a),
        };
        self.run(batch, true).await
    }

    pub async fn advance_watermark(
        &mut self,
        to: DateTime<Utc>,
    ) -> Result<Vec<Observation>, PluginError> {
        self.low_watermark = Some(self.low_watermark.map_or(to, |w| w.max(to)));
        self.run(Vec::new(), false).await
    }

    async fn run(
        &mut self,
        batch: Vec<Observation>,
        skip_idle: bool,
    ) -> Result<Vec<Observation>, PluginError> {
        let mut new: Vec<Observation> = batch;
        for o in &new {
            self.store.insert(o.clone());
        }
        let mut emitted = Vec::new();
        let correlators = self.correlators.clone();
        for c in correlators {
            let desc = c.descriptor().clone();
            let wanted: BTreeSet<&SignalType> = desc.input_signals.iter().collect();
            let mut inputs: Vec<Observation> = new
                .iter()
                .filter(|o| wanted.contains(&o.signal_type))
                .cloned()
                .collect();
            inputs.sort_by(|a, b| {
                (a.window.start, &a.observation_id).cmp(&(b.window.start, &b.observation_id))
            });
            if inputs.is_empty() && skip_idle && self.watermark_policy == WatermarkPolicy::Manual {
                continue;
            }
            let input = CorrelatorInput {
                tenant: &self.tenant,
                observations: &inputs,
                clock: &self.clock,
                low_watermark: self.low_watermark,
            };
            let state = self.states.entry(desc.id.clone()).or_default();
            let drafts = c.correlate(&input, &mut self.store, state).await?;
            for d in drafts {
                let o = self.materialize(&desc, d)?;
                self.store.insert(o.clone());
                new.push(o.clone());
                emitted.push(o);
            }
        }
        Ok(emitted)
    }

    /// Validates a draft against the contract and turns it into a stored observation.
    pub fn materialize(
        &self,
        desc: &CorrelatorDescriptor,
        d: CompositeDraft,
    ) -> Result<Observation, PluginError> {
        let bad = |m: String| Err(PluginError::InvalidOutput(m));
        if d.observation_refs.is_empty() {
            return bad("composite without observation_refs".into());
        }
        if !(0.0..=1.0).contains(&d.join_confidence) {
            return bad(format!(
                "join_confidence {} out of range",
                d.join_confidence
            ));
        }
        if !desc.output_signals.contains(&d.signal_type) {
            return bad(format!("undeclared output signal {}", d.signal_type));
        }
        if d.window.validate().is_err() || !d.score.is_finite() {
            return bad("invalid window or score".into());
        }
        let mut evidence = BTreeSet::new();
        let mut class = Classification::Public;
        for r in &d.observation_refs {
            let Some(o) = self.store.get(r) else {
                return bad(format!("composite references unknown observation {r}"));
            };
            if o.tenant_id != self.tenant {
                return bad(format!("composite references {r} of another tenant"));
            }
            evidence.extend(o.evidence_refs.iter().cloned());
            class = class.join(o.classification);
        }
        let id = composite_id(&self.tenant, desc, &d)?;
        let o = Observation {
            schema_version: SchemaVersion::CURRENT,
            observation_id: id,
            tenant_id: self.tenant.clone(),
            detector_id: desc.id.clone(),
            detector_version: desc.version.clone(),
            window: d.window,
            entities: d.entities,
            signal_type: d.signal_type,
            score: d.score,
            score_calibrated: false,
            evidence_refs: evidence.into_iter().collect(),
            dedupe_key: d.dedupe_key,
            created_at: sfd_contracts::Clock::now(&self.clock),
            observation_refs: d.observation_refs,
            join_confidence: Some(d.join_confidence),
            expected_value: None,
            observed_value: None,
            threshold: None,
            severity: d.severity,
            pack_id: None,
            classification: class,
            attributes: d.attributes,
        };
        o.validate()
            .map_err(|e| PluginError::InvalidOutput(e.to_string()))?;
        Ok(o)
    }
}
