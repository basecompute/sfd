//! Toy plugins and helpers for the intelligence stage tests.
#![allow(dead_code)]

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use chrono::{DateTime, Duration, TimeZone, Utc};
use serde_json::json;
use sfd_contracts::canonical::canonical_json;
use sfd_contracts::{
    Classification, DedupeKey, DetectorId, EntityId, EntityRef, EntityType, Event, EventId,
    EventIdBasis, EventKind, Evidence, ManualClock, Observation, ObservationId, SchemaVersion,
    SharedClock, SignalType, SourceId, TenantId, TimeRange,
};
use sfd_core::{
    ClassifiedEvent, DataGap, EventProcessor, ProcessContext, ProcessorError, Timeliness,
};
use sfd_intel::{IntelStage, correlator_namespace, detector_namespace};
use sfd_plugins::{
    CompositeDraft, Correlator, CorrelatorDescriptor, CorrelatorInput, Detector,
    DetectorDescriptor, DetectorInput, EvidenceDraft, ObservationConsumer, ObservationContext,
    ObservationDraft, ObservationLookup, ObservationQuery, PluginError, ScopedState,
};
use sfd_state::{EvidenceStore, KvExpect, KvState, Observations, Store, WriteTx};

pub const CONSUMER_NS: &str = "sfd.test.consumer";

pub fn t0() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 12, 6, 0, 0).unwrap()
}

pub fn at(secs: i64) -> DateTime<Utc> {
    t0() + Duration::seconds(secs)
}

pub fn tenant() -> TenantId {
    TenantId::new("tenant_a").unwrap()
}

pub fn tenant_b() -> TenantId {
    TenantId::new("tenant_b").unwrap()
}

pub fn did(s: &str) -> DetectorId {
    DetectorId::new(s).unwrap()
}

pub fn kind(s: &str) -> EventKind {
    EventKind::new(s).unwrap()
}

pub fn sig(s: &str) -> SignalType {
    SignalType::new(s).unwrap()
}

pub fn host(id: &str) -> EntityRef {
    EntityRef::new(EntityType::new("host").unwrap(), EntityId::new(id).unwrap())
}

pub fn clock() -> (ManualClock, SharedClock) {
    let c = ManualClock::new(at(10_000));
    let shared: SharedClock = Arc::new(c.clone());
    (c, shared)
}

pub async fn store(clock: &SharedClock) -> Store {
    Store::open_temporary(clock.clone()).await.unwrap()
}

pub fn event_for(
    t: &TenantId,
    n: u64,
    secs: i64,
    kind_name: &str,
    host_id: &str,
    class: Classification,
) -> Event {
    let source = SourceId::new("zeek-office").unwrap();
    Event {
        schema_version: SchemaVersion::CURRENT,
        event_id: EventId::derive(
            t,
            &source,
            EventIdBasis::Offset {
                partition: "p0",
                offset: n,
            },
        )
        .unwrap(),
        tenant_id: t.clone(),
        source_id: source,
        kind: kind(kind_name),
        event_time: at(secs),
        ingest_time: at(secs),
        entities: vec![host(host_id)],
        attributes: json!({"n": n}).as_object().unwrap().clone(),
        payload: None,
        payload_ref: None,
        classification: class,
        corrects: None,
    }
}

pub fn classified(e: Event, seq: u64) -> ClassifiedEvent {
    ClassifiedEvent {
        event: e,
        timeliness: Timeliness::OnTime,
        watermark: None,
        stream_sequence: seq,
    }
}

pub fn ev(n: u64, secs: i64, kind_name: &str, host_id: &str) -> ClassifiedEvent {
    classified(
        event_for(
            &tenant(),
            n,
            secs,
            kind_name,
            host_id,
            Classification::Internal,
        ),
        n,
    )
}

pub async fn run_batch(
    stage: &IntelStage,
    store: &Store,
    t: &TenantId,
    events: &[ClassifiedEvent],
    clock: &SharedClock,
) -> Result<(), ProcessorError> {
    run_batch_with_gaps(stage, store, t, events, &[], clock).await
}

pub async fn run_batch_wm(
    stage: &IntelStage,
    store: &Store,
    t: &TenantId,
    events: &[ClassifiedEvent],
    low_watermark: Option<DateTime<Utc>>,
    clock: &SharedClock,
) -> Result<(), ProcessorError> {
    let mut tx = store.begin_write_as("intel-test").await.unwrap();
    let ctx = ProcessContext::new(t, "intel-test", events, &[], clock.as_ref())
        .with_low_watermark(low_watermark);
    match stage.process(&ctx, &mut tx).await {
        Ok(()) => {
            tx.commit().await.unwrap();
            Ok(())
        }
        Err(e) => {
            tx.rollback().await.unwrap();
            Err(e)
        }
    }
}

pub async fn run_batch_with_gaps(
    stage: &IntelStage,
    store: &Store,
    t: &TenantId,
    events: &[ClassifiedEvent],
    gaps: &[DataGap],
    clock: &SharedClock,
) -> Result<(), ProcessorError> {
    let mut tx = store.begin_write_as("intel-test").await.unwrap();
    let ctx = ProcessContext::new(t, "intel-test", events, gaps, clock.as_ref());
    match stage.process(&ctx, &mut tx).await {
        Ok(()) => {
            tx.commit().await.unwrap();
            Ok(())
        }
        Err(e) => {
            tx.rollback().await.unwrap();
            Err(e)
        }
    }
}

pub async fn all_observations(store: &Store, t: &TenantId) -> Vec<Observation> {
    let mut conn = store.read().await.unwrap();
    let mut out = Vec::new();
    let mut before = None;
    loop {
        let page = Observations::list(
            &mut conn,
            t,
            at(-1_000_000),
            at(1_000_000),
            before.as_ref(),
            500,
        )
        .await
        .unwrap();
        out.extend(page.items);
        match page.next {
            Some(n) => before = Some(n),
            None => break,
        }
    }
    out.sort_by(|a, b| a.observation_id.cmp(&b.observation_id));
    out
}

pub async fn all_evidence(store: &Store, t: &TenantId) -> Vec<Evidence> {
    let obs = all_observations(store, t).await;
    let ids: BTreeSet<_> = obs.iter().flat_map(|o| o.evidence_refs.clone()).collect();
    let ids: Vec<_> = ids.into_iter().collect();
    let mut conn = store.read().await.unwrap();
    let set = EvidenceStore::get_many(&mut conn, t, &ids).await.unwrap();
    assert!(
        set.missing.is_empty(),
        "dangling evidence refs {:?}",
        set.missing
    );
    set.records
}

pub fn canonical<T: serde::Serialize>(v: &T) -> String {
    canonical_json(&serde_json::to_value(v).unwrap())
}

pub async fn digest(store: &Store, t: &TenantId, ns: &str) -> String {
    let mut conn = store.read().await.unwrap();
    KvState::digest(&mut conn, t, ns).await.unwrap()
}

pub async fn kv_keys(store: &Store, t: &TenantId, ns: &str) -> Vec<String> {
    let mut conn = store.read().await.unwrap();
    KvState::scan(&mut conn, t, ns, "", None, 1000)
        .await
        .unwrap()
        .entries
        .into_iter()
        .map(|e| e.key)
        .collect()
}

pub async fn kv_get(store: &Store, t: &TenantId, ns: &str, key: &str) -> Option<Vec<u8>> {
    let mut conn = store.read().await.unwrap();
    KvState::get(&mut conn, t, ns, key)
        .await
        .unwrap()
        .map(|e| e.value)
}

pub fn dns(id: &str) -> String {
    detector_namespace(&did(id), "1.0")
}

pub fn cns(id: &str) -> String {
    correlator_namespace(&did(id), "1.0")
}

pub struct Counting {
    pub desc: DetectorDescriptor,
    pub threshold: u64,
    pub fail_on_host: Option<String>,
    pub panic_on_host: Option<String>,
    pub calls: AtomicU32,
    pub seen_gaps: Mutex<usize>,
    pub diagnostics: Mutex<Option<serde_json::Value>>,
}

impl Counting {
    pub fn new(id: &str, kinds: &[&str], signal: &str, threshold: u64) -> Self {
        Self {
            desc: DetectorDescriptor {
                id: did(id),
                version: "1.0".into(),
                required_kinds: kinds.iter().map(|k| kind(k)).collect(),
                optional_kinds: vec![],
                signals: vec![sig(signal)],
            },
            threshold,
            fail_on_host: None,
            panic_on_host: None,
            calls: AtomicU32::new(0),
            seen_gaps: Mutex::new(0),
            diagnostics: Mutex::new(None),
        }
    }

    pub fn with_version(mut self, version: &str) -> Self {
        self.desc.version = version.into();
        self
    }

    pub fn with_optional(mut self, kinds: &[&str]) -> Self {
        self.desc.optional_kinds = kinds.iter().map(|k| kind(k)).collect();
        self
    }
}

#[async_trait]
impl Detector for Counting {
    fn descriptor(&self) -> &DetectorDescriptor {
        &self.desc
    }

    fn diagnostics(&self) -> Option<serde_json::Value> {
        self.diagnostics.lock().unwrap().clone()
    }

    async fn evaluate(
        &self,
        input: &DetectorInput<'_>,
        state: &mut dyn ScopedState,
    ) -> Result<Vec<ObservationDraft>, PluginError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        *self.seen_gaps.lock().unwrap() += input.gaps.len();
        let mut drafts = Vec::new();
        for ce in input.events {
            let e = &ce.event;
            let h = &e.entities[0];
            if self.panic_on_host.as_deref() == Some(h.id.as_str()) {
                panic!("toy detector panic");
            }
            let key = format!("count/{}", h.id);
            let (n, first) = match state.get(&key).await? {
                Some(v) => {
                    let s = String::from_utf8(v).unwrap();
                    let (n, first) = s.split_once('|').unwrap();
                    (
                        n.parse::<u64>().unwrap(),
                        DateTime::from_timestamp_nanos(first.parse().unwrap()),
                    )
                }
                None => (0, e.event_time),
            };
            let n = n + 1;
            let first = first.min(e.event_time);
            state
                .put(
                    &key,
                    format!("{n}|{}", first.timestamp_nanos_opt().unwrap()).as_bytes(),
                )
                .await?;
            if self.fail_on_host.as_deref() == Some(h.id.as_str()) {
                return Err(PluginError::Failed("toy detector failure".into()));
            }
            if n == self.threshold {
                drafts.push(ObservationDraft {
                    window: TimeRange {
                        start: first,
                        end: e.event_time,
                    },
                    entities: vec![h.clone()],
                    signal_type: self.desc.signals[0].clone(),
                    score: n as f64,
                    score_calibrated: false,
                    dedupe_key: DedupeKey::new(format!("{}:{}", self.desc.id, h.id)).unwrap(),
                    expected_value: None,
                    observed_value: Some(json!(n)),
                    threshold: Some(json!(self.threshold)),
                    severity: None,
                    classification: Classification::Public,
                    evidence: vec![EvidenceDraft {
                        source_id: e.source_id.clone(),
                        event_id: Some(e.event_id.clone()),
                        time_range: None,
                        excerpt: Some(serde_json::Value::Object(e.attributes.clone())),
                        classification: e.classification,
                    }],
                    attributes: Default::default(),
                });
            }
        }
        Ok(drafts)
    }
}

pub struct PairJoin {
    pub desc: CorrelatorDescriptor,
    pub a: SignalType,
    pub b: SignalType,
    pub calls: AtomicU32,
    pub inputs_seen: Mutex<Vec<Vec<ObservationId>>>,
}

impl PairJoin {
    pub fn new(id: &str, a: &str, b: &str, out: &str, lookback_secs: i64) -> Self {
        Self {
            desc: CorrelatorDescriptor {
                id: did(id),
                version: "1.0".into(),
                input_signals: vec![sig(a), sig(b)],
                output_signals: vec![sig(out)],
                max_lookback: Duration::seconds(lookback_secs),
            },
            a: sig(a),
            b: sig(b),
            calls: AtomicU32::new(0),
            inputs_seen: Mutex::new(Vec::new()),
        }
    }
}

#[async_trait]
impl Correlator for PairJoin {
    fn descriptor(&self) -> &CorrelatorDescriptor {
        &self.desc
    }

    async fn correlate(
        &self,
        input: &CorrelatorInput<'_>,
        lookup: &mut dyn ObservationLookup,
        state: &mut dyn ScopedState,
    ) -> Result<Vec<CompositeDraft>, PluginError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.inputs_seen.lock().unwrap().push(
            input
                .observations
                .iter()
                .map(|o| o.observation_id.clone())
                .collect(),
        );
        let lb = self.desc.max_lookback;
        let mut emitted: BTreeSet<Vec<ObservationId>> = BTreeSet::new();
        let mut drafts = Vec::new();
        for o in input.observations {
            let other = if o.signal_type == self.a {
                &self.b
            } else {
                &self.a
            };
            for ent in &o.entities {
                let q = ObservationQuery {
                    entity: Some(ent.clone()),
                    entity_type: None,
                    signal_types: vec![other.clone()],
                    window: TimeRange {
                        start: o.window.start - lb,
                        end: o.window.end + lb,
                    },
                    limit: 10,
                };
                for p in lookup.find(&q).await? {
                    let mut refs = vec![o.observation_id.clone(), p.observation_id.clone()];
                    refs.sort();
                    if !emitted.insert(refs.clone()) {
                        continue;
                    }
                    drafts.push(CompositeDraft {
                        observation_refs: refs,
                        join_confidence: 0.9,
                        window: TimeRange {
                            start: o.window.start.min(p.window.start),
                            end: o.window.end.max(p.window.end),
                        },
                        entities: vec![ent.clone()],
                        signal_type: self.desc.output_signals[0].clone(),
                        score: 1.0,
                        dedupe_key: DedupeKey::new(format!("{}:{}", self.desc.id, ent.id)).unwrap(),
                        severity: None,
                        attributes: Default::default(),
                    });
                }
            }
            state
                .put(&format!("seen/{}", o.observation_id), b"1")
                .await?;
        }
        Ok(drafts)
    }
}

pub struct Wrap {
    pub desc: CorrelatorDescriptor,
    pub calls: AtomicU32,
}

impl Wrap {
    pub fn new(id: &str, input: &str, out: &str) -> Self {
        Self {
            desc: CorrelatorDescriptor {
                id: did(id),
                version: "1.0".into(),
                input_signals: vec![sig(input)],
                output_signals: vec![sig(out)],
                max_lookback: Duration::seconds(60),
            },
            calls: AtomicU32::new(0),
        }
    }
}

#[async_trait]
impl Correlator for Wrap {
    fn descriptor(&self) -> &CorrelatorDescriptor {
        &self.desc
    }

    async fn correlate(
        &self,
        input: &CorrelatorInput<'_>,
        _lookup: &mut dyn ObservationLookup,
        _state: &mut dyn ScopedState,
    ) -> Result<Vec<CompositeDraft>, PluginError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(input
            .observations
            .iter()
            .map(|o| CompositeDraft {
                observation_refs: vec![o.observation_id.clone()],
                join_confidence: 1.0,
                window: o.window,
                entities: o.entities.clone(),
                signal_type: self.desc.output_signals[0].clone(),
                score: o.score,
                dedupe_key: DedupeKey::new(format!("{}:{}", self.desc.id, o.dedupe_key)).unwrap(),
                severity: None,
                attributes: Default::default(),
            })
            .collect())
    }
}

pub struct Greedy {
    pub desc: CorrelatorDescriptor,
    pub seen: Mutex<Vec<ObservationId>>,
    pub lookups: usize,
    pub bogus_ref: Option<ObservationId>,
}

impl Greedy {
    pub fn new(id: &str, input: &str, lookback_secs: i64) -> Self {
        Self {
            desc: CorrelatorDescriptor {
                id: did(id),
                version: "1.0".into(),
                input_signals: vec![sig(input)],
                output_signals: vec![sig("greedy.out")],
                max_lookback: Duration::seconds(lookback_secs),
            },
            seen: Mutex::new(Vec::new()),
            lookups: 1,
            bogus_ref: None,
        }
    }
}

#[async_trait]
impl Correlator for Greedy {
    fn descriptor(&self) -> &CorrelatorDescriptor {
        &self.desc
    }

    async fn correlate(
        &self,
        input: &CorrelatorInput<'_>,
        lookup: &mut dyn ObservationLookup,
        _state: &mut dyn ScopedState,
    ) -> Result<Vec<CompositeDraft>, PluginError> {
        let q = ObservationQuery {
            entity: None,
            entity_type: None,
            signal_types: vec![],
            window: TimeRange {
                start: at(-900_000),
                end: at(900_000),
            },
            limit: 1_000_000,
        };
        for _ in 0..self.lookups {
            let rows = lookup.find(&q).await?;
            let mut seen = self.seen.lock().unwrap();
            seen.clear();
            seen.extend(rows.into_iter().map(|o| o.observation_id));
        }
        Ok(match &self.bogus_ref {
            Some(r) => vec![CompositeDraft {
                observation_refs: vec![r.clone()],
                join_confidence: 0.5,
                window: input.observations[0].window,
                entities: vec![],
                signal_type: sig("greedy.out"),
                score: 1.0,
                dedupe_key: DedupeKey::new("greedy").unwrap(),
                severity: None,
                attributes: Default::default(),
            }],
            None => vec![],
        })
    }
}

#[derive(Default)]
pub struct Recording {
    pub name: String,
    pub calls: Mutex<Vec<Vec<ObservationId>>>,
    pub lows: Mutex<Vec<Option<DateTime<Utc>>>>,
    pub fail: AtomicBool,
}

impl Recording {
    pub fn named(name: &str) -> Self {
        Self {
            name: name.into(),
            ..Self::default()
        }
    }

    pub fn all(&self) -> Vec<ObservationId> {
        self.calls
            .lock()
            .unwrap()
            .iter()
            .flatten()
            .cloned()
            .collect()
    }
}

#[async_trait]
impl ObservationConsumer for Recording {
    fn name(&self) -> &str {
        &self.name
    }

    async fn consume(
        &self,
        ctx: &ObservationContext<'_>,
        observations: &[Observation],
        tx: &mut WriteTx,
    ) -> Result<(), PluginError> {
        self.calls.lock().unwrap().push(
            observations
                .iter()
                .map(|o| o.observation_id.clone())
                .collect(),
        );
        self.lows.lock().unwrap().push(ctx.low_watermark);
        for o in observations {
            KvState::put(
                tx,
                ctx.tenant,
                CONSUMER_NS,
                o.observation_id.as_str(),
                b"1",
                KvExpect::Any,
            )
            .await
            .map_err(|e| PluginError::State(e.to_string()))?;
        }
        if self.fail.load(Ordering::SeqCst) {
            return Err(PluginError::Failed("consumer failure".into()));
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub enum Mode {
    BigValue(usize),
    ManyWrites(usize),
    SwallowWrites(usize),
    ManyDrafts(usize),
    Scan {
        puts: usize,
        limit: usize,
    },
    NanScore,
    Entities(usize),
    Evidence(usize),
    BigAttributes(usize),
    UndeclaredSignal,
    InvertedWindow,
    InvertedEvidenceRange,
    Isolation(&'static str),
    Evidence1 {
        class: Classification,
        excerpt_bytes: usize,
    },
}

pub struct Misbehave {
    pub desc: DetectorDescriptor,
    pub mode: Mode,
    pub observed: Mutex<Vec<String>>,
}

impl Misbehave {
    pub fn new(id: &str, mode: Mode) -> Self {
        Self {
            desc: DetectorDescriptor {
                id: did(id),
                version: "1.0".into(),
                required_kinds: vec![kind("auth.login")],
                optional_kinds: vec![],
                signals: vec![sig("misc.signal")],
            },
            mode,
            observed: Mutex::new(Vec::new()),
        }
    }

    fn draft(&self, e: &ClassifiedEvent, i: usize) -> ObservationDraft {
        ObservationDraft {
            window: TimeRange {
                start: e.event.event_time,
                end: e.event.event_time,
            },
            entities: vec![host("h1")],
            signal_type: sig("misc.signal"),
            score: 1.0,
            score_calibrated: false,
            dedupe_key: DedupeKey::new(format!("{}:{i}", self.desc.id)).unwrap(),
            expected_value: None,
            observed_value: None,
            threshold: None,
            severity: None,
            classification: Classification::Public,
            evidence: vec![],
            attributes: Default::default(),
        }
    }
}

#[async_trait]
impl Detector for Misbehave {
    fn descriptor(&self) -> &DetectorDescriptor {
        &self.desc
    }

    async fn evaluate(
        &self,
        input: &DetectorInput<'_>,
        state: &mut dyn ScopedState,
    ) -> Result<Vec<ObservationDraft>, PluginError> {
        let e = &input.events[0];
        state.put("touched", b"1").await?;
        let mut d = self.draft(e, 0);
        match &self.mode {
            Mode::BigValue(n) => {
                state.put("big", &vec![0u8; *n]).await?;
            }
            Mode::ManyWrites(n) => {
                for i in 0..*n {
                    state.put(&format!("k{i}"), b"v").await?;
                }
            }
            Mode::SwallowWrites(n) => {
                for i in 0..*n {
                    let _ = state.put(&format!("k{i}"), b"v").await;
                }
            }
            Mode::ManyDrafts(n) => {
                return Ok((0..*n).map(|i| self.draft(e, i)).collect());
            }
            Mode::Scan { puts, limit } => {
                for i in 0..*puts {
                    state.put(&format!("s/{i:04}"), b"v").await?;
                }
                let rows = state.scan("s/", None, *limit).await?;
                self.observed.lock().unwrap().push(rows.len().to_string());
            }
            Mode::NanScore => d.score = f64::NAN,
            Mode::Entities(n) => {
                d.entities = (0..*n).map(|i| host(&format!("h{i}"))).collect();
            }
            Mode::Evidence(n) => {
                d.evidence = (0..*n)
                    .map(|i| EvidenceDraft {
                        source_id: e.event.source_id.clone(),
                        event_id: None,
                        time_range: Some(TimeRange {
                            start: at(i as i64),
                            end: at(i as i64 + 1),
                        }),
                        excerpt: None,
                        classification: Classification::Public,
                    })
                    .collect();
            }
            Mode::BigAttributes(n) => {
                d.attributes.insert("blob".into(), json!("x".repeat(*n)));
            }
            Mode::UndeclaredSignal => d.signal_type = sig("not.declared"),
            Mode::InvertedWindow => {
                d.window = TimeRange {
                    start: e.event.event_time,
                    end: e.event.event_time - Duration::seconds(1),
                };
            }
            Mode::InvertedEvidenceRange => {
                d.evidence = vec![EvidenceDraft {
                    source_id: e.event.source_id.clone(),
                    event_id: None,
                    time_range: Some(TimeRange {
                        start: at(10),
                        end: at(5),
                    }),
                    excerpt: None,
                    classification: Classification::Public,
                }];
            }
            Mode::Isolation(value) => {
                let mine = state.get("mine").await?;
                self.observed.lock().unwrap().push(format!(
                    "{}:{:?}",
                    value,
                    mine.map(|v| String::from_utf8(v).unwrap())
                ));
                state.put("mine", value.as_bytes()).await?;
                let all = state.scan("", None, 100).await?;
                self.observed.lock().unwrap().push(
                    all.iter()
                        .map(|(k, _)| k.as_str())
                        .collect::<Vec<_>>()
                        .join(","),
                );
                return Ok(vec![]);
            }
            Mode::Evidence1 {
                class,
                excerpt_bytes,
            } => {
                d.evidence = vec![EvidenceDraft {
                    source_id: e.event.source_id.clone(),
                    event_id: Some(e.event.event_id.clone()),
                    time_range: None,
                    excerpt: Some(json!({"blob": "y".repeat(*excerpt_bytes)})),
                    classification: *class,
                }];
            }
        }
        Ok(vec![d])
    }
}

pub fn arc<T>(t: T) -> Arc<T> {
    Arc::new(t)
}

pub struct Episode {
    pub desc: DetectorDescriptor,
}

impl Default for Episode {
    fn default() -> Self {
        Self::new()
    }
}

impl Default for Tracker {
    fn default() -> Self {
        Self::new()
    }
}

impl Episode {
    pub fn new() -> Self {
        Self {
            desc: DetectorDescriptor {
                id: did("episode"),
                version: "1.0".into(),
                required_kinds: vec![kind("metric.high")],
                optional_kinds: vec![],
                signals: vec![sig("episode.dev")],
            },
        }
    }
}

#[async_trait]
impl Detector for Episode {
    fn descriptor(&self) -> &DetectorDescriptor {
        &self.desc
    }

    async fn evaluate(
        &self,
        input: &DetectorInput<'_>,
        state: &mut dyn ScopedState,
    ) -> Result<Vec<ObservationDraft>, PluginError> {
        let mut drafts = Vec::new();
        for ce in input.events {
            let e = &ce.event;
            let h = &e.entities[0];
            let key = format!("start/{}", h.id);
            let start = match state.get(&key).await? {
                Some(v) => {
                    DateTime::from_timestamp_nanos(String::from_utf8(v).unwrap().parse().unwrap())
                }
                None => {
                    state
                        .put(
                            &key,
                            e.event_time
                                .timestamp_nanos_opt()
                                .unwrap()
                                .to_string()
                                .as_bytes(),
                        )
                        .await?;
                    e.event_time
                }
            };
            drafts.push(ObservationDraft {
                window: TimeRange {
                    start,
                    end: e.event_time,
                },
                entities: vec![h.clone()],
                signal_type: sig("episode.dev"),
                score: 1.0,
                score_calibrated: false,
                dedupe_key: DedupeKey::new(format!("episode:{}", h.id)).unwrap(),
                expected_value: None,
                observed_value: None,
                threshold: None,
                severity: None,
                classification: Classification::Public,
                evidence: vec![],
                attributes: Default::default(),
            });
        }
        Ok(drafts)
    }
}

pub struct Tracker {
    pub desc: CorrelatorDescriptor,
    pub inputs_seen: Mutex<Vec<ObservationId>>,
}

impl Tracker {
    pub fn new() -> Self {
        Self {
            desc: CorrelatorDescriptor {
                id: did("tracker"),
                version: "1.0".into(),
                input_signals: vec![sig("episode.dev")],
                output_signals: vec![sig("episode.progress")],
                max_lookback: Duration::hours(1),
            },
            inputs_seen: Mutex::new(Vec::new()),
        }
    }
}

#[async_trait]
impl Correlator for Tracker {
    fn descriptor(&self) -> &CorrelatorDescriptor {
        &self.desc
    }

    async fn correlate(
        &self,
        input: &CorrelatorInput<'_>,
        _lookup: &mut dyn ObservationLookup,
        state: &mut dyn ScopedState,
    ) -> Result<Vec<CompositeDraft>, PluginError> {
        let mut out = Vec::new();
        for o in input.observations {
            self.inputs_seen
                .lock()
                .unwrap()
                .push(o.observation_id.clone());
            let ent = &o.entities[0];
            let key = format!("last/{}", ent.id);
            let last = state
                .get(&key)
                .await?
                .map(|v| String::from_utf8(v).unwrap().parse::<i64>().unwrap());
            let end = o.window.end.timestamp_nanos_opt().unwrap();
            if last.is_some_and(|l| end <= l) {
                continue;
            }
            state.put(&key, end.to_string().as_bytes()).await?;
            out.push(CompositeDraft {
                observation_refs: vec![o.observation_id.clone()],
                join_confidence: 1.0,
                window: o.window,
                entities: vec![ent.clone()],
                signal_type: sig("episode.progress"),
                score: 1.0,
                dedupe_key: DedupeKey::new(format!("progress:{}", ent.id)).unwrap(),
                severity: None,
                attributes: Default::default(),
            });
        }
        Ok(out)
    }
}

pub struct Pager {
    pub desc: CorrelatorDescriptor,
    pub limit: usize,
    pub pages: Mutex<Vec<Vec<ObservationId>>>,
}

impl Pager {
    pub fn new(limit: usize) -> Self {
        Self {
            desc: CorrelatorDescriptor {
                id: did("pager"),
                version: "1.0".into(),
                input_signals: vec![sig("probe.sig")],
                output_signals: vec![sig("pager.out")],
                max_lookback: Duration::hours(1),
            },
            limit,
            pages: Mutex::new(Vec::new()),
        }
    }
}

#[async_trait]
impl Correlator for Pager {
    fn descriptor(&self) -> &CorrelatorDescriptor {
        &self.desc
    }

    async fn correlate(
        &self,
        input: &CorrelatorInput<'_>,
        lookup: &mut dyn ObservationLookup,
        _state: &mut dyn ScopedState,
    ) -> Result<Vec<CompositeDraft>, PluginError> {
        for o in input.observations {
            let rows = lookup
                .find(&ObservationQuery {
                    entity: None,
                    entity_type: None,
                    signal_types: vec![sig("episode.dev")],
                    window: TimeRange {
                        start: o.window.start - Duration::minutes(30),
                        end: o.window.end,
                    },
                    limit: self.limit,
                })
                .await?;
            self.pages
                .lock()
                .unwrap()
                .push(rows.into_iter().map(|r| r.observation_id).collect());
        }
        Ok(vec![])
    }
}

pub struct PerEvent {
    pub desc: DetectorDescriptor,
}

impl PerEvent {
    pub fn new(id: &str, kind_name: &str, signal: &str) -> Self {
        Self {
            desc: DetectorDescriptor {
                id: did(id),
                version: "1.0".into(),
                required_kinds: vec![kind(kind_name)],
                optional_kinds: vec![],
                signals: vec![sig(signal)],
            },
        }
    }
}

#[async_trait]
impl Detector for PerEvent {
    fn descriptor(&self) -> &DetectorDescriptor {
        &self.desc
    }

    async fn evaluate(
        &self,
        input: &DetectorInput<'_>,
        _state: &mut dyn ScopedState,
    ) -> Result<Vec<ObservationDraft>, PluginError> {
        Ok(input
            .events
            .iter()
            .map(|ce| {
                let e = &ce.event;
                ObservationDraft {
                    window: TimeRange {
                        start: e.event_time,
                        end: e.event_time,
                    },
                    entities: e.entities.clone(),
                    signal_type: self.desc.signals[0].clone(),
                    score: 1.0,
                    score_calibrated: false,
                    dedupe_key: DedupeKey::new(format!("{}:{}", self.desc.id, e.event_id)).unwrap(),
                    expected_value: None,
                    observed_value: None,
                    threshold: None,
                    severity: None,
                    classification: Classification::Public,
                    evidence: vec![EvidenceDraft {
                        source_id: e.source_id.clone(),
                        event_id: Some(e.event_id.clone()),
                        time_range: None,
                        excerpt: Some(serde_json::Value::Object(e.attributes.clone())),
                        classification: e.classification,
                    }],
                    attributes: Default::default(),
                }
            })
            .collect())
    }
}

pub struct Held {
    pub desc: CorrelatorDescriptor,
    pub a: SignalType,
    pub b: SignalType,
    pub calls: AtomicU32,
    pub fail: AtomicBool,
}

impl Held {
    pub fn new(id: &str, a: &str, b: &str, out: &str, lookback_secs: i64) -> Self {
        Self {
            desc: CorrelatorDescriptor {
                id: did(id),
                version: "1.0".into(),
                input_signals: vec![sig(a), sig(b)],
                output_signals: vec![sig(out)],
                max_lookback: Duration::seconds(lookback_secs),
            },
            a: sig(a),
            b: sig(b),
            calls: AtomicU32::new(0),
            fail: AtomicBool::new(false),
        }
    }

    pub fn pending_key(o: &Observation) -> String {
        format!(
            "pending/{:020}/{:020}/{}",
            o.window.end.timestamp_nanos_opt().unwrap(),
            o.window.start.timestamp_nanos_opt().unwrap(),
            o.observation_id
        )
    }
}

#[async_trait]
impl Correlator for Held {
    fn descriptor(&self) -> &CorrelatorDescriptor {
        &self.desc
    }

    async fn correlate(
        &self,
        input: &CorrelatorInput<'_>,
        lookup: &mut dyn ObservationLookup,
        state: &mut dyn ScopedState,
    ) -> Result<Vec<CompositeDraft>, PluginError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        for o in input.observations {
            state
                .put(&Self::pending_key(o), &serde_json::to_vec(o).unwrap())
                .await?;
        }
        let mut drafts = Vec::new();
        if let Some(w) = input.low_watermark {
            'release: loop {
                let page = state.scan("pending/", None, 100).await?;
                if page.is_empty() {
                    break;
                }
                for (k, v) in page {
                    let o: Observation = serde_json::from_slice(&v).unwrap();
                    if o.window.end >= w {
                        break 'release;
                    }
                    state.delete(&k).await?;
                    let other = if o.signal_type == self.a {
                        &self.b
                    } else {
                        &self.a
                    };
                    let lb = self.desc.max_lookback;
                    for ent in &o.entities {
                        let rows = lookup
                            .find(&ObservationQuery {
                                entity: Some(ent.clone()),
                                entity_type: None,
                                signal_types: vec![other.clone()],
                                window: TimeRange {
                                    start: o.window.start - lb,
                                    end: o.window.end + lb,
                                },
                                limit: 50,
                            })
                            .await?;
                        for p in rows {
                            let mut refs = vec![o.observation_id.clone(), p.observation_id.clone()];
                            refs.sort();
                            let key = format!("pair/{}/{}", refs[0], refs[1]);
                            if state.get(&key).await?.is_some() {
                                continue;
                            }
                            state.put(&key, b"1").await?;
                            drafts.push(CompositeDraft {
                                observation_refs: refs,
                                join_confidence: 0.8,
                                window: TimeRange {
                                    start: o.window.start.min(p.window.start),
                                    end: o.window.end.max(p.window.end),
                                },
                                entities: vec![ent.clone()],
                                signal_type: self.desc.output_signals[0].clone(),
                                score: 1.0,
                                dedupe_key: DedupeKey::new(format!("{}:{}", self.desc.id, ent.id))
                                    .unwrap(),
                                severity: None,
                                attributes: Default::default(),
                            });
                        }
                    }
                }
            }
        }
        if self.fail.load(Ordering::SeqCst) {
            return Err(PluginError::Failed("held correlator failure".into()));
        }
        Ok(drafts)
    }
}
