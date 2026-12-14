//! Execution of a [`CompiledDefinition`] as a [`Correlator`].

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use chrono::{DateTime, Duration, SecondsFormat, Utc};
use serde_json::{Value, json};
use sfd_contracts::{
    Attributes, DedupeKey, EntityId, EntityRef, Observation, ObservationId, Severity, SignalType,
    TenantId, TimeRange,
};
use sfd_plugins::{
    CompositeDraft, Correlator, CorrelatorDescriptor, CorrelatorInput, ObservationLookup,
    ObservationQuery, PluginError, ScopedState,
};

use crate::definition::{
    CVia, CompiledDefinition, CorrelationDefinition, Coverage, DistinctBy, LinkKind, PatternKind,
};
use crate::error::CorrelationError;
use crate::matcher::{Cand, best_co_occurrence, best_sequence};
use crate::store::{
    self, AttrEntry, CorrelatorDiagnostics, Incident, LinkFact, Meta, attr_key, incident_key,
    link_key, load_record, store_record,
};

/// A correlator executing a declarative [`CorrelationDefinition`].
#[derive(Debug, Clone)]
pub struct DeclarativeCorrelator {
    def: Arc<CompiledDefinition>,
    diagnostics: Arc<Mutex<CorrelatorDiagnostics>>,
    max_future_skew: Duration,
}

/// Default future bound, the pipeline's default `max_future_skew`.
pub const DEFAULT_MAX_FUTURE_SKEW_SECS: i64 = 300;

impl DeclarativeCorrelator {
    pub fn new(def: CompiledDefinition) -> Self {
        Self {
            def: Arc::new(def),
            diagnostics: Arc::new(Mutex::new(CorrelatorDiagnostics::default())),
            max_future_skew: Duration::seconds(DEFAULT_MAX_FUTURE_SKEW_SECS),
        }
    }

    pub fn with_max_future_skew(mut self, skew: Duration) -> Self {
        self.max_future_skew = skew.max(Duration::zero());
        self
    }

    pub fn max_future_skew(&self) -> Duration {
        self.max_future_skew
    }

    /// In-process counters since construction (for metrics).
    pub fn diagnostics(&self) -> CorrelatorDiagnostics {
        self.diagnostics
            .lock()
            .map(|d| d.clone())
            .unwrap_or_default()
    }

    pub fn from_definition(def: CorrelationDefinition) -> Result<Self, CorrelationError> {
        Ok(Self::new(def.compile()?))
    }

    pub fn compiled(&self) -> &CompiledDefinition {
        &self.def
    }
}

#[async_trait]
impl Correlator for DeclarativeCorrelator {
    fn descriptor(&self) -> &CorrelatorDescriptor {
        &self.def.descriptor
    }

    async fn correlate(
        &self,
        input: &CorrelatorInput<'_>,
        lookup: &mut dyn ObservationLookup,
        state: &mut dyn ScopedState,
    ) -> Result<Vec<CompositeDraft>, PluginError> {
        let def = &*self.def;
        let mut meta = store::load_meta(state).await?;
        let mut diag = CorrelatorDiagnostics::default();
        let lookback = def.descriptor.max_lookback;
        let retention = lookback + def.within * 2 + def.max_valid_for;
        let limit = input
            .clock
            .now()
            .checked_add_signed(self.max_future_skew)
            .unwrap_or(DateTime::<Utc>::MAX_UTC);

        let ceiling = store::canon_key_ceiling(limit);
        if meta.frontier.is_some_and(|f| f > limit) {
            meta.frontier = Some(limit);
            diag.future_repaired += 1;
        }
        if meta.high_water.as_ref().is_some_and(|hw| *hw > ceiling) {
            meta.high_water = Some(ceiling.clone());
            diag.future_repaired += 1;
        }
        let future_pending = state
            .scan(
                store::PENDING_PREFIX,
                Some(&store::pending_key(&ceiling)),
                store::REPAIR_PER_CALL,
            )
            .await?;
        for (k, _) in future_pending {
            state.delete(&k).await?;
            meta.pending = meta.pending.saturating_sub(1);
            diag.future_repaired += 1;
        }
        let live = store::Live {
            horizon: DateTime::<Utc>::MIN_UTC,
            limit,
        };
        diag.future_repaired +=
            store::repair_future_records(state, &mut meta, live, retention).await?;

        let mut late: Vec<(String, Observation)> = Vec::new();
        for o in input.observations {
            if o.tenant_id != *input.tenant {
                return Err(PluginError::Failed(format!(
                    "input {} belongs to tenant {}, not {}",
                    o.observation_id, o.tenant_id, input.tenant
                )));
            }
            if o.window.start > o.window.end {
                return Err(PluginError::Failed(format!(
                    "input {} has an invalid window",
                    o.observation_id
                )));
            }
            diag.observations += 1;
            if o.window.end > limit {
                diag.future_refused += 1;
                tracing::warn!(
                    correlator = %def.descriptor.id,
                    observation = %o.observation_id,
                    window_end = %o.window.end,
                    %limit,
                    "input ends beyond clock + max_future_skew; refused"
                );
                continue;
            }
            let key = store::canon_key(o);
            if meta.high_water.as_ref().is_some_and(|hw| key <= *hw) {
                late.push((key, o.clone()));
            } else {
                let pk = store::pending_key(&key);
                if state.get(&pk).await?.is_none() {
                    meta.pending += 1;
                }
                state.put(&pk, &store::encode(o)?).await?;
            }
        }
        late.sort_by(|a, b| a.0.cmp(&b.0));
        late.dedup_by(|a, b| a.0 == b.0);

        let mut run = Run {
            def,
            tenant: input.tenant,
            cur: Arc::new(placeholder()),
            cur_key: String::new(),
            late_unprocessed: late.iter().map(|(_, o)| o.observation_id.clone()).collect(),
            lookup,
            state,
            cache: HashMap::new(),
            meta,
            diag,
            out: Vec::new(),
            lookback,
            retention,
            limit,
        };
        for (key, o) in late {
            run.late_unprocessed.remove(&o.observation_id);
            run.diag.late_inputs += 1;
            run.process(Arc::new(o), key).await?;
        }

        if let Some(w) = input.low_watermark {
            'release: loop {
                let entries = run.state.scan(store::PENDING_PREFIX, None, 256).await?;
                if entries.is_empty() {
                    break;
                }
                for (k, v) in entries {
                    let o: Observation = store::decode(&k, &v)?;
                    if o.window.end >= w {
                        break 'release;
                    }
                    run.release(k, o).await?;
                }
            }
        }
        let max_pending = def.limits().max_pending as u64;
        while run.meta.pending > max_pending {
            let entries = run.state.scan(store::PENDING_PREFIX, None, 1).await?;
            let Some((k, v)) = entries.into_iter().next() else {
                run.meta.pending = 0;
                break;
            };
            let o: Observation = store::decode(&k, &v)?;
            run.diag.forced_releases += 1;
            run.release(k, o).await?;
        }

        let Run {
            meta,
            out,
            state,
            mut diag,
            ..
        } = run;
        state.put(store::META_KEY, &store::encode(&meta)?).await?;
        diag.pending = meta.pending;
        self.diagnostics
            .lock()
            .map_err(|_| PluginError::Failed("diagnostics mutex poisoned".into()))?
            .merge(&diag);
        Ok(out)
    }
}

fn placeholder() -> Observation {
    serde_json::from_value(json!({
        "schema_version": "1.0",
        "observation_id": "obs_placeholder",
        "tenant_id": "placeholder",
        "detector_id": "placeholder",
        "detector_version": "0",
        "window": {"start": "1970-01-01T00:00:00Z", "end": "1970-01-01T00:00:00Z"},
        "entities": [],
        "signal_type": "placeholder",
        "score": 0.0,
        "evidence_refs": [],
        "dedupe_key": "placeholder",
        "created_at": "1970-01-01T00:00:00Z"
    }))
    .expect("placeholder observation")
}

fn micros(d: Duration) -> i64 {
    d.num_microseconds().unwrap_or(i64::MAX).max(1)
}

fn align_down(t: DateTime<Utc>, b: Duration) -> DateTime<Utc> {
    let us = t.timestamp_micros();
    let bu = micros(b);
    DateTime::from_timestamp_micros(us.div_euclid(bu) * bu).unwrap_or(t)
}

fn align_after(t: DateTime<Utc>, b: Duration) -> DateTime<Utc> {
    let bu = micros(b);
    let floor = t.timestamp_micros().div_euclid(bu) * bu;
    DateTime::from_timestamp_micros(floor.saturating_add(bu)).unwrap_or(t)
}

fn gap(a: &TimeRange, b: &TimeRange) -> Duration {
    if a.end < b.start {
        b.start - a.end
    } else if b.end < a.start {
        a.start - b.end
    } else {
        Duration::zero()
    }
}

fn round6(x: f64) -> f64 {
    (x * 1_000_000.0).round() / 1_000_000.0
}

fn micro_units(x: f64) -> u64 {
    (x * 1_000_000.0).round() as u64
}

fn lower(s: Severity) -> Severity {
    match s {
        Severity::Critical => Severity::High,
        Severity::High => Severity::Medium,
        Severity::Medium => Severity::Low,
        Severity::Low | Severity::Info => Severity::Info,
    }
}

fn entity_json(e: &EntityRef) -> Value {
    json!({"type": e.entity_type.as_str(), "id": e.id.as_str()})
}

fn ts(t: DateTime<Utc>) -> String {
    t.to_rfc3339_opts(SecondsFormat::AutoSi, true)
}

#[derive(Debug, Clone)]
struct Fact {
    partner: EntityRef,
    rule: usize,
    strength: f64,
    window: TimeRange,
    via: ObservationId,
}

#[derive(Debug, Clone)]
struct CandInfo {
    rows: Arc<Vec<Observation>>,
    idx: usize,
    strength: f64,
    via: Option<Fact>,
}

impl CandInfo {
    fn obs(&self) -> &Observation {
        &self.rows[self.idx]
    }

    fn bucket_entity(&self, subject: &EntityRef) -> EntityRef {
        self.via
            .as_ref()
            .map_or_else(|| subject.clone(), |f| f.partner.clone())
    }
}

type QueryKey = (EntityRef, Vec<SignalType>, DateTime<Utc>, DateTime<Utc>);

struct Run<'a, 'b> {
    def: &'a CompiledDefinition,
    tenant: &'a TenantId,
    cur: Arc<Observation>,
    cur_key: String,
    late_unprocessed: HashSet<ObservationId>,
    lookup: &'b mut dyn ObservationLookup,
    state: &'b mut dyn ScopedState,
    cache: HashMap<QueryKey, Arc<Vec<Observation>>>,
    meta: Meta,
    diag: CorrelatorDiagnostics,
    out: Vec<CompositeDraft>,
    lookback: Duration,
    retention: Duration,
    limit: DateTime<Utc>,
}

impl Run<'_, '_> {
    fn visible(&self, o: &Observation) -> bool {
        let k = store::canon_key(o);
        let limit = match &self.meta.high_water {
            Some(hw) if *hw > self.cur_key => hw.as_str(),
            _ => self.cur_key.as_str(),
        };
        k.as_str() <= limit && !self.late_unprocessed.contains(&o.observation_id)
    }

    async fn release(&mut self, pending_key: String, o: Observation) -> Result<(), PluginError> {
        self.state.delete(&pending_key).await?;
        self.meta.pending = self.meta.pending.saturating_sub(1);
        let key = pending_key
            .strip_prefix(store::PENDING_PREFIX)
            .unwrap_or(&pending_key)
            .to_string();
        if self.meta.high_water.as_ref().is_none_or(|hw| key > *hw) {
            self.meta.high_water = Some(key.clone());
        }
        self.process(Arc::new(o), key).await
    }

    fn horizon(&self) -> store::Live {
        let horizon = self.meta.frontier.map_or(DateTime::<Utc>::MIN_UTC, |f| {
            f.checked_sub_signed(self.retention)
                .unwrap_or(DateTime::<Utc>::MIN_UTC)
        });
        store::Live {
            horizon,
            limit: self.limit,
        }
    }

    fn bounded(&self, start: DateTime<Utc>, end: DateTime<Utc>) -> TimeRange {
        let w = self.cur.window;
        let lo = w.start - self.lookback;
        let hi = w.end + self.lookback;
        let s = start.max(lo);
        let e = end.min(hi).max(s);
        TimeRange { start: s, end: e }
    }

    async fn query(
        &mut self,
        entity: &EntityRef,
        signals: &BTreeSet<SignalType>,
        window: TimeRange,
    ) -> Result<Arc<Vec<Observation>>, PluginError> {
        let sigs: Vec<SignalType> = signals.iter().cloned().collect();
        let key: QueryKey = (entity.clone(), sigs.clone(), window.start, window.end);
        if let Some(hit) = self.cache.get(&key) {
            return Ok(hit.clone());
        }
        let limit = self.def.limits().query_limit;
        let q = ObservationQuery {
            entity: Some(entity.clone()),
            entity_type: Some(entity.entity_type.clone()),
            signal_types: sigs,
            window,
            limit,
        };
        let rows = self.lookup.find(&q).await?;
        if rows.len() >= limit {
            self.diag.queries_truncated += 1;
            tracing::warn!(
                correlator = %self.def.descriptor.id,
                entity = %entity.id,
                limit,
                "correlation lookup hit its limit; candidates may be incomplete"
            );
        }
        let mut kept = Vec::with_capacity(rows.len());
        for o in rows {
            if o.tenant_id != *self.tenant {
                return Err(PluginError::Failed(format!(
                    "observation lookup returned {} of tenant {} while correlating for tenant {}",
                    o.observation_id, o.tenant_id, self.tenant
                )));
            }
            if signals.contains(&o.signal_type)
                && o.entities.contains(entity)
                && o.window.overlaps(&window)
            {
                kept.push(o);
            }
        }
        let rows = Arc::new(kept);
        self.cache.insert(key, rows.clone());
        Ok(rows)
    }

    fn link_strength(&self, rule: usize, o: &Observation) -> f64 {
        let l = &self.def.links[rule];
        let factor = l
            .confidence_attribute
            .as_ref()
            .and_then(|k| o.attributes.get(k))
            .and_then(Value::as_f64)
            .filter(|c| (0.0..=1.0).contains(c))
            .unwrap_or(1.0);
        l.strength * factor
    }

    async fn process(&mut self, o: Arc<Observation>, key: String) -> Result<(), PluginError> {
        self.cur = o.clone();
        self.cur_key = key;
        let end = o.window.end;
        let frontier_before = self.meta.frontier;
        if let Some(f) = frontier_before
            && end + self.lookback < f
        {
            self.diag.late_dropped += 1;
            tracing::debug!(
                correlator = %self.def.descriptor.id,
                observation = %o.observation_id,
                "input older than max_lookback behind the frontier; not correlated"
            );
            return Ok(());
        }
        self.meta.frontier = Some(frontier_before.map_or(end, |f| f.max(end)));

        self.learn_attribute_links().await?;
        let subjects = self.subjects_of().await?;
        for s in &subjects {
            self.evaluate(s).await?;
        }
        let now = self.meta.frontier.expect("set above");
        store::prune(self.state, &mut self.meta, now).await?;
        Ok(())
    }

    async fn learn_attribute_links(&mut self) -> Result<(), PluginError> {
        let o = self.cur.clone();
        for (r, rule) in self.def.links.iter().enumerate() {
            if !rule.signals.contains(&o.signal_type) {
                continue;
            }
            let key = match &rule.via {
                CVia::CoMention => continue,
                CVia::SharedAttribute(k) | CVia::AttributeRef(k) => k,
            };
            let Some(raw) = o.attributes.get(key) else {
                continue;
            };
            let Some(value) = raw.as_str().and_then(|v| EntityId::new(v).ok()) else {
                self.diag.attribute_values_ignored += 1;
                continue;
            };
            let strength = self.link_strength(r, &o);
            match &rule.via {
                CVia::AttributeRef(_) => {
                    let target = EntityRef::new(rule.b.clone(), value);
                    let sources: Vec<EntityRef> = o
                        .entities
                        .iter()
                        .filter(|e| e.entity_type == rule.a && **e != target)
                        .cloned()
                        .collect();
                    for x in sources {
                        self.add_link(&x, &target, r, strength, o.window, &o.observation_id)
                            .await?;
                    }
                }
                CVia::SharedAttribute(_) => {
                    let akey = attr_key(&rule.name, value.as_str());
                    let horizon = self.horizon();
                    let (old_exp, mut entries) =
                        load_record::<AttrEntry>(self.state, &akey, horizon).await?;
                    let named: Vec<EntityRef> = o
                        .entities
                        .iter()
                        .filter(|e| e.entity_type == rule.a || e.entity_type == rule.b)
                        .cloned()
                        .collect();
                    for e in &named {
                        let Some(want) = rule.other(&e.entity_type) else {
                            continue;
                        };
                        let partners: Vec<AttrEntry> = entries
                            .iter()
                            .filter(|f| &f.entity.entity_type == want && f.entity != *e)
                            .cloned()
                            .collect();
                        for f in partners {
                            let w = TimeRange {
                                start: o.window.start.min(f.start),
                                end: o.window.end.max(f.end),
                            };
                            self.add_link(e, &f.entity, r, strength, w, &o.observation_id)
                                .await?;
                        }
                    }
                    for e in named {
                        match entries.iter_mut().find(|f| f.entity == e) {
                            Some(f) => {
                                if o.window.end >= f.end {
                                    f.start = o.window.start;
                                    f.end = o.window.end;
                                    f.via = o.observation_id.clone();
                                }
                            }
                            None => entries.push(AttrEntry {
                                entity: e,
                                start: o.window.start,
                                end: o.window.end,
                                via: o.observation_id.clone(),
                            }),
                        }
                    }
                    let cap = self.def.limits().max_attribute_entities;
                    if entries.len() > cap {
                        entries.sort_by(|a, b| b.end.cmp(&a.end).then(a.entity.cmp(&b.entity)));
                        let dropped = entries.len() - cap;
                        entries.truncate(cap);
                        self.diag.attribute_entities_capped += dropped as u64;
                    }
                    entries.sort_by(|a, b| a.entity.cmp(&b.entity));
                    store_record(
                        self.state,
                        &mut self.meta,
                        &akey,
                        old_exp,
                        entries,
                        self.retention,
                    )
                    .await?;
                }
                CVia::CoMention => {}
            }
        }
        Ok(())
    }

    async fn add_link(
        &mut self,
        x: &EntityRef,
        y: &EntityRef,
        rule: usize,
        strength: f64,
        window: TimeRange,
        via: &ObservationId,
    ) -> Result<(), PluginError> {
        let rule_name = self.def.links[rule].name.clone();
        for (me, partner) in [(x, y), (y, x)] {
            let key = link_key(me);
            let horizon = self.horizon();
            let (old_exp, mut facts) = load_record::<LinkFact>(self.state, &key, horizon).await?;
            match facts
                .iter_mut()
                .find(|f| f.partner == *partner && f.rule == rule_name)
            {
                Some(f) => {
                    if window.end >= f.end {
                        f.start = window.start;
                        f.end = window.end;
                        f.strength = strength;
                        f.via = via.clone();
                    }
                }
                None => facts.push(LinkFact {
                    partner: partner.clone(),
                    rule: rule_name.clone(),
                    strength,
                    start: window.start,
                    end: window.end,
                    via: via.clone(),
                }),
            }
            let cap = self.def.limits().max_links_per_entity * 2;
            if facts.len() > cap {
                facts.sort_by(|a, b| {
                    b.end
                        .cmp(&a.end)
                        .then_with(|| a.partner.cmp(&b.partner))
                        .then_with(|| a.rule.cmp(&b.rule))
                });
                let dropped = facts.len() - cap;
                facts.truncate(cap);
                self.diag.links_capped += dropped as u64;
            }
            facts.sort_by(|a, b| a.partner.cmp(&b.partner).then_with(|| a.rule.cmp(&b.rule)));
            store_record(
                self.state,
                &mut self.meta,
                &key,
                old_exp,
                facts,
                self.retention,
            )
            .await?;
        }
        Ok(())
    }

    async fn facts_of(
        &mut self,
        entity: &EntityRef,
        window: TimeRange,
    ) -> Result<Vec<Fact>, PluginError> {
        let mut facts = Vec::new();
        let rules: Vec<usize> = self
            .def
            .links
            .iter()
            .enumerate()
            .filter(|(_, l)| {
                matches!(l.via, CVia::CoMention) && l.other(&entity.entity_type).is_some()
            })
            .map(|(r, _)| r)
            .collect();
        let signals: BTreeSet<SignalType> = rules
            .iter()
            .flat_map(|&r| self.def.links[r].signals.iter().cloned())
            .collect();
        if !signals.is_empty() {
            let rows = self.query(entity, &signals, window).await?;
            for l in rows.iter() {
                if !self.visible(l) {
                    continue;
                }
                for &r in &rules {
                    let rule = &self.def.links[r];
                    if !rule.signals.contains(&l.signal_type) {
                        continue;
                    }
                    let other = rule.other(&entity.entity_type).expect("filtered");
                    for p in &l.entities {
                        if &p.entity_type == other && p != entity {
                            facts.push(Fact {
                                partner: p.clone(),
                                rule: r,
                                strength: self.link_strength(r, l),
                                window: l.window,
                                via: l.observation_id.clone(),
                            });
                        }
                    }
                }
            }
        }
        let horizon = self.horizon();
        let (_, stored) = load_record::<LinkFact>(self.state, &link_key(entity), horizon).await?;
        for f in stored {
            let Some(r) = self.def.links.iter().position(|l| l.name == f.rule) else {
                continue;
            };
            let w = TimeRange {
                start: f.start,
                end: f.end,
            };
            if w.start <= window.end && w.end >= window.start {
                facts.push(Fact {
                    partner: f.partner,
                    rule: r,
                    strength: f.strength,
                    window: w,
                    via: f.via,
                });
            }
        }
        facts.sort_by(|a, b| {
            a.partner
                .cmp(&b.partner)
                .then(a.rule.cmp(&b.rule))
                .then(a.window.start.cmp(&b.window.start))
                .then(a.via.cmp(&b.via))
        });
        facts.dedup_by(|a, b| a.partner == b.partner && a.rule == b.rule && a.via == b.via);
        Ok(facts)
    }

    async fn subjects_of(&mut self) -> Result<Vec<EntityRef>, PluginError> {
        let o = self.cur.clone();
        let st = self.def.subject_type().clone();
        let direct: BTreeSet<EntityRef> = o
            .entities
            .iter()
            .filter(|e| e.entity_type == st)
            .cloned()
            .collect();
        let mut indirect: BTreeSet<EntityRef> = BTreeSet::new();
        let linkable: BTreeSet<EntityRef> = o
            .entities
            .iter()
            .filter(|e| {
                self.def.links.iter().any(|l| match l.kind {
                    LinkKind::Relationship => {
                        e.entity_type != st && l.other(&st) == Some(&e.entity_type)
                    }
                    LinkKind::Alias => e.entity_type == st,
                })
            })
            .cloned()
            .collect();
        for e in linkable {
            let w = self.bounded(
                align_down(o.window.start - self.def.max_valid_for, self.def.bucket),
                align_after(o.window.end + self.def.max_valid_for, self.def.bucket),
            );
            for f in self.facts_of(&e, w).await? {
                if f.partner.entity_type == st
                    && !direct.contains(&f.partner)
                    && gap(&f.window, &o.window) <= self.def.links[f.rule].valid_for
                {
                    indirect.insert(f.partner);
                }
            }
        }
        let mut all: Vec<EntityRef> = direct.into_iter().chain(indirect).collect();
        let cap = self.def.limits().max_subjects_per_observation;
        if all.len() > cap {
            self.diag.subjects_capped += (all.len() - cap) as u64;
            tracing::warn!(
                correlator = %self.def.descriptor.id,
                observation = %o.observation_id,
                subjects = all.len(),
                cap,
                "observation concerns more subjects than max_subjects_per_observation"
            );
            all.truncate(cap);
        }
        Ok(all)
    }

    async fn evaluate(&mut self, subject: &EntityRef) -> Result<(), PluginError> {
        let def = self.def;
        let o = self.cur.clone();
        let within = def.within;
        let b = def.bucket;
        let q = self.bounded(
            align_down((o.window.end - within).min(o.window.start), b),
            align_after((o.window.start + within).max(o.window.end), b),
        );
        let ql = self.bounded(q.start - def.max_valid_for, q.end + def.max_valid_for);

        let facts = self.facts_of(subject, ql).await?;
        let mut partners: BTreeMap<EntityRef, Vec<Fact>> = BTreeMap::new();
        for f in facts {
            partners.entry(f.partner.clone()).or_default().push(f);
        }
        let cap = def.limits().max_links_per_entity;
        if partners.len() > cap {
            let mut ranked: Vec<(u64, DateTime<Utc>, EntityRef)> = partners
                .iter()
                .map(|(p, fs)| {
                    let s = fs
                        .iter()
                        .map(|f| micro_units(f.strength))
                        .max()
                        .unwrap_or(0);
                    let e = fs.iter().map(|f| f.window.end).max().expect("non-empty");
                    (s, e, p.clone())
                })
                .collect();
            ranked.sort_by(|a, b| b.0.cmp(&a.0).then(b.1.cmp(&a.1)).then(a.2.cmp(&b.2)));
            let dropped = partners.len() - cap;
            for (_, _, p) in ranked.into_iter().skip(cap) {
                partners.remove(&p);
            }
            self.diag.links_capped += dropped as u64;
        }
        let trigger_is_link = partners
            .values()
            .flatten()
            .any(|f| f.via == o.observation_id);

        let mut per_step: Vec<BTreeMap<ObservationId, CandInfo>> = Vec::new();
        for step in &def.steps {
            let mut entities = vec![subject.clone()];
            entities.extend(
                partners
                    .keys()
                    .filter(|p| step.entity_types.contains(&p.entity_type))
                    .cloned(),
            );
            let mut found: BTreeMap<ObservationId, CandInfo> = BTreeMap::new();
            for e in &entities {
                let rows = self.query(e, &step.signals, q).await?;
                for (k, c) in rows.iter().enumerate() {
                    if !self.visible(c) || step.min_score.is_some_and(|m| c.score < m) {
                        continue;
                    }
                    let info = if c.entities.contains(subject) {
                        Some(CandInfo {
                            rows: rows.clone(),
                            idx: k,
                            strength: 1.0,
                            via: None,
                        })
                    } else {
                        partners.get(e).and_then(|fs| {
                            fs.iter()
                                .filter(|f| {
                                    gap(&f.window, &c.window) <= def.links[f.rule].valid_for
                                })
                                .max_by(|a, b| {
                                    micro_units(a.strength)
                                        .cmp(&micro_units(b.strength))
                                        .then(a.window.end.cmp(&b.window.end))
                                        .then(b.via.cmp(&a.via))
                                })
                                .map(|f| CandInfo {
                                    rows: rows.clone(),
                                    idx: k,
                                    strength: f.strength,
                                    via: Some(f.clone()),
                                })
                        })
                    };
                    let Some(info) = info else { continue };
                    let replace = match found.get(&c.observation_id) {
                        None => true,
                        Some(prev) => {
                            let a = (micro_units(info.strength), info.via.is_none());
                            let p = (micro_units(prev.strength), prev.via.is_none());
                            a > p
                        }
                    };
                    if replace {
                        found.insert(c.observation_id.clone(), info);
                    }
                }
            }
            per_step.push(self.cap_candidates(found, subject, &o));
        }

        let trigger_is_candidate = per_step.iter().any(|m| m.contains_key(&o.observation_id));
        let is_context = def
            .context
            .iter()
            .any(|c| c.signals.contains(&o.signal_type));
        if !(trigger_is_candidate || trigger_is_link || is_context) {
            self.diag.evaluations_skipped += 1;
            return Ok(());
        }
        self.diag.evaluations += 1;

        let mut arena: Vec<(DateTime<Utc>, ObservationId)> = per_step
            .iter()
            .flat_map(|m| {
                m.values()
                    .map(|c| (c.obs().window.start, c.obs().observation_id.clone()))
            })
            .collect();
        arena.sort();
        arena.dedup();
        let mut cands: Vec<Cand> = Vec::new();
        let mut infos: Vec<&CandInfo> = Vec::new();
        for (j, m) in per_step.iter().enumerate() {
            for c in m.values() {
                let idx = arena
                    .binary_search(&(c.obs().window.start, c.obs().observation_id.clone()))
                    .expect("in arena");
                let key = match &def.distinct_by {
                    DistinctBy::None => format!("o:{}", c.obs().observation_id),
                    DistinctBy::Detector => format!("d:{}", c.obs().detector_id),
                    DistinctBy::Attribute(k) => {
                        match c.obs().attributes.get(k).and_then(Value::as_str) {
                            Some(v) => format!("a:{v}"),
                            None => format!("d:{}", c.obs().detector_id),
                        }
                    }
                };
                cands.push(Cand {
                    obs: idx,
                    step: j,
                    start: c.obs().window.start,
                    end: c.obs().window.end,
                    strength: c.strength,
                    key,
                });
                infos.push(c);
            }
        }
        if cands.is_empty() {
            return Ok(());
        }
        let found = match def.kind {
            PatternKind::Sequence => best_sequence(&def.steps, &cands, within, def.partial),
            PatternKind::CoOccurrence => best_co_occurrence(&def.steps, &cands, within),
        };
        let Some(m) = found else { return Ok(()) };
        let required_total = def.steps.iter().filter(|s| s.required).count();
        let complete = m.required_matched() == required_total
            && match def.kind {
                PatternKind::Sequence => true,
                PatternKind::CoOccurrence => m.matched() >= def.min_matches,
            };
        if !complete && !(def.partial && m.matched() >= def.min_emit_steps()) {
            return Ok(());
        }
        let members: Vec<(usize, &CandInfo)> = m
            .members
            .iter()
            .map(|&ci| (cands[ci].step, infos[ci]))
            .collect();
        let start = members
            .iter()
            .map(|(_, c)| c.obs().window.start)
            .min()
            .expect("non-empty");
        let end = members
            .iter()
            .map(|(_, c)| c.obs().window.end)
            .max()
            .expect("non-empty");

        let mut via_min: BTreeMap<EntityRef, f64> = BTreeMap::new();
        for (_, c) in &members {
            if let Some(f) = &c.via {
                let e = via_min.entry(f.partner.clone()).or_insert(1.0);
                *e = e.min(c.strength);
            }
        }
        let identity: f64 = via_min.values().product();
        let span = end - start;
        let mut looseness = span.num_milliseconds() as f64 / within.num_milliseconds() as f64;
        if def.kind == PatternKind::Sequence {
            for w in members.windows(2) {
                let (i0, a) = (w[0].0, w[0].1);
                let (i1, bb) = (w[1].0, w[1].1);
                let budget: Option<Duration> = def.steps[i0 + 1..=i1]
                    .iter()
                    .try_fold(Duration::zero(), |acc, s| s.max_gap.map(|g| acc + g));
                if let Some(bud) = budget {
                    let g = (bb.obs().window.start - a.obs().window.end).max(Duration::zero());
                    let r = if bud.is_zero() {
                        0.0
                    } else {
                        g.num_milliseconds() as f64 / bud.num_milliseconds() as f64
                    };
                    looseness = looseness.max(r);
                }
            }
        }
        let looseness = looseness.clamp(0.0, 1.0);
        let temporal = 1.0 - def.source.confidence.temporal_weight * looseness;
        let join_confidence = round6((identity * temporal).clamp(0.0, 1.0));
        if join_confidence < def.source.confidence.min_join_confidence {
            self.diag.below_confidence += 1;
            return Ok(());
        }

        let mut used: BTreeSet<EntityRef> = BTreeSet::new();
        used.insert(subject.clone());
        for (_, c) in &members {
            if let Some(f) = &c.via {
                used.insert(f.partner.clone());
            }
        }
        let mut ctx: BTreeMap<(DateTime<Utc>, ObservationId), (String, Observation)> =
            BTreeMap::new();
        if !def.context.is_empty() {
            let signals: BTreeSet<SignalType> = def
                .context
                .iter()
                .flat_map(|c| c.signals.iter().cloned())
                .collect();
            // One extra bucket on each side so that context windows ending or starting exactly at a
            // bound are still found by the half-open overlap of the lookup.
            let w = self.bounded(
                start - def.max_margin - def.bucket,
                end + def.max_margin + def.bucket,
            );
            for e in &used {
                let rows = self.query(e, &signals, w).await?;
                for c in rows.iter() {
                    if !self.visible(c) {
                        continue;
                    }
                    for rule in &def.context {
                        if !rule.signals.contains(&c.signal_type) {
                            continue;
                        }
                        // Half-open windows: [cs, ce) must contain [start, end) (or the instant
                        // `start` when the match is an instant) or overlap it.
                        let widened = TimeRange {
                            start: c.window.start - rule.margin,
                            end: c.window.end + rule.margin,
                        };
                        let matched = TimeRange { start, end };
                        let covers = match rule.coverage {
                            Coverage::Contains if matched.is_instant() => widened.contains(start),
                            Coverage::Contains => widened.start <= start && end <= widened.end,
                            Coverage::Overlaps => widened.overlaps(&matched),
                        };
                        if covers {
                            ctx.entry((c.window.start, c.observation_id.clone()))
                                .or_insert_with(|| (rule.name.clone(), c.clone()));
                            break;
                        }
                    }
                }
            }
        }
        let explained = !ctx.is_empty();

        let rank = (complete, m.required_matched(), m.matched());
        let ikey = incident_key(subject);
        let horizon = self.horizon();
        let (old_exp, mut incidents) = load_record::<Incident>(self.state, &ikey, horizon).await?;
        let found_inc = incidents
            .iter()
            .position(|inc| start <= inc.end + within && end >= inc.start - within);
        let (reason, anchor) = match found_inc {
            None => {
                let cap = def.limits().max_incidents_per_subject;
                if incidents.len() >= cap {
                    let (k, _) = incidents
                        .iter()
                        .enumerate()
                        .min_by(|a, b| a.1.end.cmp(&b.1.end).then(a.1.anchor.cmp(&b.1.anchor)))
                        .expect("non-empty");
                    incidents.remove(k);
                    self.diag.incidents_evicted += 1;
                }
                incidents.push(Incident {
                    anchor: start,
                    start,
                    end,
                    rank,
                    explained,
                    emitted_end: end,
                });
                ("first", start)
            }
            Some(k) => {
                let inc = &mut incidents[k];
                let reason = if rank > inc.rank {
                    "grew"
                } else if rank == inc.rank && explained != inc.explained {
                    "context_changed"
                } else if rank == inc.rank && end > inc.emitted_end + def.refresh_after {
                    "recurred"
                } else {
                    return Ok(());
                };
                inc.start = inc.start.min(start);
                inc.end = inc.end.max(end);
                inc.rank = rank;
                inc.explained = explained;
                inc.emitted_end = inc.emitted_end.max(end);
                (reason, inc.anchor)
            }
        };
        incidents.sort_by_key(|a| a.anchor);
        store_record(
            self.state,
            &mut self.meta,
            &ikey,
            old_exp,
            incidents,
            self.retention,
        )
        .await?;

        let total_w: f64 = def.steps.iter().map(|s| s.weight).sum();
        let matched_w: f64 = members.iter().map(|(j, _)| def.steps[*j].weight).sum();
        let coverage = matched_w / total_w;
        let sc = &def.source.score;
        let mut raw = sc.base * coverage;
        if !complete {
            raw *= def.partial_score_factor;
        }
        let calibrated: Vec<f64> = members
            .iter()
            .filter(|(_, c)| c.obs().score_calibrated)
            .map(|(_, c)| c.obs().score.clamp(0.0, 1.0))
            .collect();
        let mean_cal = if calibrated.is_empty() {
            0.0
        } else {
            calibrated.iter().sum::<f64>() / calibrated.len() as f64
        };
        let mut score = (raw * (1.0 + sc.input_boost * mean_cal)).min(sc.max);
        if explained {
            score *= def.context_score_factor;
        }
        let score = round6(score);
        let severity = def.source.severity.as_ref().map(|sv| {
            let ceiling = sv.max.unwrap_or(sv.base);
            let mut s = sv.base;
            if sv.raise_from_inputs
                && let Some(top) = members.iter().filter_map(|(_, c)| c.obs().severity).max()
            {
                s = s.max(top);
            }
            s = s.min(ceiling);
            if !complete {
                s = lower(s);
            }
            if explained {
                s = s.min(def.context_max_severity);
            }
            s
        });

        let mut refs: Vec<ObservationId> = members
            .iter()
            .map(|(_, c)| c.obs().observation_id.clone())
            .collect();
        for (_, c) in ctx.values() {
            if !refs.contains(&c.observation_id) {
                refs.push(c.observation_id.clone());
            }
        }
        let dedupe_key = DedupeKey::new(format!(
            "{}:{}:{}:{}",
            def.descriptor.id,
            subject.entity_type,
            subject.id,
            ts(anchor)
        ))
        .map_err(|e| PluginError::InvalidOutput(format!("dedupe key: {e}")))?;
        let matched_steps: BTreeSet<usize> = members.iter().map(|(j, _)| *j).collect();
        let missing: Vec<&str> = def
            .steps
            .iter()
            .enumerate()
            .filter(|(j, _)| !matched_steps.contains(j))
            .map(|(_, s)| s.name.as_str())
            .collect();
        let steps_json: Vec<Value> = members
            .iter()
            .map(|(j, c)| {
                let (entity, how) = match &c.via {
                    None => (subject.clone(), "exact"),
                    Some(f) => (
                        f.partner.clone(),
                        match def.links[f.rule].kind {
                            LinkKind::Relationship => "relationship",
                            LinkKind::Alias => "alias",
                        },
                    ),
                };
                json!({
                    "step": def.steps[*j].name,
                    "observation_id": c.obs().observation_id.as_str(),
                    "signal_type": c.obs().signal_type.as_str(),
                    "detector_id": c.obs().detector_id.as_str(),
                    "entity": entity_json(&entity),
                    "match": how,
                    "strength": round6(c.strength),
                })
            })
            .collect();
        let mut links_json: BTreeMap<(EntityRef, usize), (f64, BTreeSet<String>)> = BTreeMap::new();
        for (_, c) in &members {
            if let Some(f) = &c.via {
                let e = links_json
                    .entry((f.partner.clone(), f.rule))
                    .or_insert((f.strength, BTreeSet::new()));
                e.0 = e.0.min(f.strength);
                e.1.insert(f.via.as_str().to_string());
            }
        }
        let links_json: Vec<Value> = links_json
            .into_iter()
            .map(|((p, r), (s, via))| {
                json!({
                    "entity": entity_json(&p),
                    "rule": def.links[r].name,
                    "kind": match def.links[r].kind {
                        LinkKind::Relationship => "relationship",
                        LinkKind::Alias => "alias",
                    },
                    "strength": round6(s),
                    "via": via.into_iter().collect::<Vec<_>>(),
                })
            })
            .collect();
        let ctx_json: Vec<Value> = ctx
            .values()
            .map(|(rule, c)| {
                json!({
                    "rule": rule,
                    "observation_id": c.observation_id.as_str(),
                    "signal_type": c.signal_type.as_str(),
                    "window": {"start": ts(c.window.start), "end": ts(c.window.end)},
                })
            })
            .collect();
        let mut entities: Vec<EntityRef> = vec![subject.clone()];
        entities.extend(used.into_iter().filter(|e| e != subject));
        let correlation = json!({
            "definition": def.descriptor.id.as_str(),
            "version": def.descriptor.version,
            "pattern": match def.kind {
                PatternKind::Sequence => "sequence",
                PatternKind::CoOccurrence => "co_occurrence",
            },
            "subject": entity_json(subject),
            "incident": {"anchor": ts(anchor), "reason": reason},
            "complete": complete,
            "matched": m.matched(),
            "total": def.steps.len(),
            "required_matched": m.required_matched(),
            "required_total": required_total,
            "steps": steps_json,
            "missing_steps": missing,
            "links": links_json,
            "join_confidence": {
                "value": join_confidence,
                "identity": round6(identity),
                "temporal": round6(temporal),
                "span_seconds": span.num_seconds(),
            },
            "score": {
                "base": sc.base,
                "coverage": round6(coverage),
                "partial": !complete,
                "calibrated_input_mean": round6(mean_cal),
            },
            "context": {"explained": explained, "matches": ctx_json},
        });
        let mut attributes = Attributes::new();
        attributes.insert("correlation".into(), correlation);

        self.diag.composites += 1;
        if !complete {
            self.diag.composites_partial += 1;
        }
        if explained {
            self.diag.composites_explained += 1;
        }
        self.out.push(CompositeDraft {
            observation_refs: refs,
            join_confidence,
            window: TimeRange { start, end },
            entities,
            signal_type: def.descriptor.output_signals[0].clone(),
            score,
            dedupe_key,
            severity,
            attributes,
        });
        Ok(())
    }

    fn cap_candidates(
        &mut self,
        found: BTreeMap<ObservationId, CandInfo>,
        subject: &EntityRef,
        trigger: &Observation,
    ) -> BTreeMap<ObservationId, CandInfo> {
        let lim = self.def.limits();
        let b = micros(self.def.bucket);
        let mut buckets: BTreeMap<(EntityRef, i64), Vec<CandInfo>> = BTreeMap::new();
        for (_, c) in found {
            let k = (
                c.bucket_entity(subject),
                c.obs().window.start.timestamp_micros().div_euclid(b),
            );
            buckets.entry(k).or_default().push(c);
        }
        let mut dropped = 0u64;
        let mut kept: Vec<CandInfo> = Vec::new();
        for (_, mut v) in buckets {
            v.sort_by(|a, b| {
                (a.obs().window.start, &a.obs().observation_id)
                    .cmp(&(b.obs().window.start, &b.obs().observation_id))
            });
            if v.len() > lim.max_candidates_per_bucket {
                dropped += (v.len() - lim.max_candidates_per_bucket) as u64;
                v.truncate(lim.max_candidates_per_bucket);
            }
            kept.extend(v);
        }
        if kept.len() > lim.max_candidates_per_step {
            let t = trigger.window.start;
            kept.sort_by(|a, b| {
                let da = (a.obs().window.start - t).abs();
                let db = (b.obs().window.start - t).abs();
                da.cmp(&db).then_with(|| {
                    (a.obs().window.start, &a.obs().observation_id)
                        .cmp(&(b.obs().window.start, &b.obs().observation_id))
                })
            });
            dropped += (kept.len() - lim.max_candidates_per_step) as u64;
            kept.truncate(lim.max_candidates_per_step);
        }
        if dropped > 0 {
            self.diag.candidates_capped += dropped;
            tracing::debug!(
                correlator = %self.def.descriptor.id,
                subject = %subject.id,
                dropped,
                "correlation candidates capped"
            );
        }
        kept.into_iter()
            .map(|c| (c.obs().observation_id.clone(), c))
            .collect()
    }
}
