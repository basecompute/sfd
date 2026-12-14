mod common;

use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, Duration, TimeZone, Utc};
use common::*;
use sfd_contracts::{
    Classification, DedupeKey, EntityId, EntityRef, EntityType, Event, EventId, EventIdBasis,
    EventKind, Observation, SchemaVersion, SourceId, TimeRange,
};
use sfd_correlation::{CorrelationDefinition, DeclarativeCorrelator};
use sfd_intel::{IntelConfig, IntelStage};
use sfd_plugins::{
    CompositeDraft, Correlator, CorrelatorDescriptor, CorrelatorInput, Detector,
    DetectorDescriptor, DetectorInput, ObservationDraft, ObservationLookup, ObservationQuery,
    PluginError, ScopedState,
};

const HOST_DEGRADATION: &str =
    include_str!("../../../packs/compute-infrastructure/correlations/host-degradation.yaml");

fn base() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 1, 0, 0, 0).unwrap()
}

fn minute(m: i64) -> DateTime<Utc> {
    base() + Duration::minutes(m)
}

struct Scripted {
    desc: DetectorDescriptor,
}

impl Scripted {
    fn new(id: &str, kind_name: &str, signal: &str) -> Self {
        Self {
            desc: DetectorDescriptor {
                id: did(id),
                version: "1".into(),
                required_kinds: vec![kind(kind_name)],
                optional_kinds: vec![],
                signals: vec![sig(signal)],
            },
        }
    }
}

#[async_trait]
impl Detector for Scripted {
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
                let a = &ce.event.attributes;
                ObservationDraft {
                    window: TimeRange {
                        start: minute(a["start"].as_i64().unwrap()),
                        end: minute(a["end"].as_i64().unwrap()),
                    },
                    entities: ce.event.entities.clone(),
                    signal_type: self.desc.signals[0].clone(),
                    score: 1.0,
                    score_calibrated: false,
                    dedupe_key: DedupeKey::new(format!("{}:node-1", self.desc.id)).unwrap(),
                    expected_value: None,
                    observed_value: None,
                    threshold: None,
                    severity: None,
                    classification: Classification::Internal,
                    evidence: vec![],
                    attributes: Default::default(),
                }
            })
            .collect())
    }
}

type Spec = (&'static str, &'static str, i64, i64);

const T1: Spec = ("T1", "script.throughput", 300, 315);
const TH1: Spec = ("Th1", "script.thermal", 310, 320);
const T2: Spec = ("T2", "script.throughput", 315, 330);
const TH2: Spec = ("Th2", "script.thermal", 320, 330);
const TH3: Spec = ("Th3", "script.thermal", 330, 340);
const TH4: Spec = ("Th4", "script.thermal", 340, 350);
const T3: Spec = ("T3", "script.throughput", 330, 345);
const T4: Spec = ("T4", "script.throughput", 345, 360);
const ALL: [Spec; 8] = [T1, TH1, T2, TH2, TH3, TH4, T3, T4];

const CLEAN: &[&[Spec]] = &[&[T1, TH1, T2, TH2], &[TH3, TH4, T3], &[T4]];
const CRASH_WITH_TICKS: &[&[Spec]] = &[
    &[T1, TH1],
    &[],
    &[T2, TH2],
    &[],
    &[TH3],
    &[],
    &[TH4, T3],
    &[],
    &[T4],
    &[],
];

fn event_of(spec: Spec) -> sfd_core::ClassifiedEvent {
    let (label, k, start, end) = spec;
    let t = tenant();
    let source = SourceId::new("script").unwrap();
    let e = Event {
        schema_version: SchemaVersion::CURRENT,
        event_id: EventId::derive(&t, &source, EventIdBasis::NativeRecordId(label)).unwrap(),
        tenant_id: t,
        source_id: source,
        kind: EventKind::new(k).unwrap(),
        event_time: minute(end),
        ingest_time: minute(end),
        entities: vec![EntityRef::new(
            EntityType::new("inference_node").unwrap(),
            EntityId::new("node-1").unwrap(),
        )],
        attributes: serde_json::json!({"start": start, "end": end})
            .as_object()
            .unwrap()
            .clone(),
        payload: None,
        payload_ref: None,
        classification: Classification::Internal,
        corrects: None,
    };
    classified(e, 0)
}

fn stage_with(correlator: Arc<dyn Correlator>) -> IntelStage {
    IntelStage::builder(IntelConfig::default())
        .detector(Arc::new(Scripted::new(
            "throughput",
            "script.throughput",
            "compute-infrastructure.inference-throughput-degradation",
        )))
        .detector(Arc::new(Scripted::new(
            "thermal",
            "script.thermal",
            "compute-infrastructure.gpu-thermal",
        )))
        .correlator(correlator)
        .build()
        .unwrap()
}

fn engine() -> DeclarativeCorrelator {
    let def = CorrelationDefinition::from_yaml_str(HOST_DEGRADATION).unwrap();
    DeclarativeCorrelator::new(def.compile().unwrap())
}

type Composite = (i64, i64, Vec<&'static str>);

async fn run(
    correlator: Arc<dyn Correlator>,
    groups: &[&[Spec]],
    wms: &[Option<i64>],
) -> Vec<Composite> {
    assert_eq!(groups.len(), wms.len());
    let (_c, shared) = clock();
    let s = store(&shared).await;
    let stage = stage_with(correlator);
    for (g, w) in groups.iter().zip(wms) {
        let events: Vec<_> = g.iter().map(|s| event_of(*s)).collect();
        run_batch_wm(&stage, &s, &tenant(), &events, w.map(minute), &shared)
            .await
            .unwrap();
    }
    run_batch_wm(&stage, &s, &tenant(), &[], Some(minute(478)), &shared)
        .await
        .unwrap();
    let all = all_observations(&s, &tenant()).await;
    let label = |o: &Observation| -> &'static str {
        ALL.iter()
            .find(|s| {
                o.window.start == minute(s.2)
                    && o.window.end == minute(s.3)
                    && o.signal_type
                        .as_str()
                        .contains(if s.1.ends_with("thermal") {
                            "thermal"
                        } else {
                            "throughput"
                        })
            })
            .map_or("?", |s| s.0)
    };
    let by_id: BTreeMap<_, _> = all.iter().map(|o| (o.observation_id.clone(), o)).collect();
    let mut out: Vec<Composite> = all
        .iter()
        .filter(|o| o.is_composite())
        .map(|o| {
            let mut refs: Vec<_> = o.observation_refs.iter().map(|r| label(by_id[r])).collect();
            refs.sort();
            (
                (o.window.start - base()).num_minutes(),
                (o.window.end - base()).num_minutes(),
                refs,
            )
        })
        .collect();
    out.sort();
    out
}

fn crash_watermarks(tick: i64) -> Vec<Option<i64>> {
    let mut prefix: Vec<Spec> = Vec::new();
    let mut out = Vec::new();
    for g in CRASH_WITH_TICKS {
        prefix.extend(g.iter().copied());
        let max_end = |k: &str| prefix.iter().filter(|s| s.1 == k).map(|s| s.3).max();
        let w = max_end("script.throughput")
            .zip(max_end("script.thermal"))
            .map(|(a, b)| a.min(b));
        out.push(if g.is_empty() { w.map(|w| w + tick) } else { w });
    }
    out
}

const CRASH_ONE_TICK: &[&[Spec]] = &[&[T1, TH1], &[], &[T2, TH2], &[TH3], &[TH4, T3], &[T4]];
const CRASH_ONE_TICK_WM: &[Option<i64>] = &[
    Some(315),
    Some(325),
    Some(335),
    Some(340),
    Some(350),
    Some(360),
];

fn expected() -> Vec<Composite> {
    vec![(300, 320, vec!["T1", "Th1"])]
}

#[tokio::test]
async fn host_degradation_does_not_depend_on_the_transaction_grouping() {
    let clean = run(
        Arc::new(engine()),
        CLEAN,
        &[Some(330), Some(345), Some(360)],
    )
    .await;
    assert_eq!(clean, expected(), "clean grouping");
    for tick in [1, 5, 10, 14] {
        let wms = crash_watermarks(tick);
        let crash = run(Arc::new(engine()), CRASH_WITH_TICKS, &wms).await;
        assert_eq!(crash, clean, "crash grouping, ticks +{tick} min: {wms:?}");
    }
    let crash = run(Arc::new(engine()), CRASH_ONE_TICK, CRASH_ONE_TICK_WM).await;
    assert_eq!(crash, clean, "crash grouping, one tick");
}

struct FormerBound(DeclarativeCorrelator);

struct ClampLookup<'a> {
    inner: &'a mut dyn ObservationLookup,
    region: Option<TimeRange>,
}

#[async_trait]
impl ObservationLookup for ClampLookup<'_> {
    async fn find(&mut self, q: &ObservationQuery) -> Result<Vec<Observation>, PluginError> {
        let Some(r) = self.region else {
            return Ok(Vec::new());
        };
        let start = q.window.start.max(r.start);
        let end = q.window.end.min(r.end);
        if start > end {
            return Ok(Vec::new());
        }
        let mut q = q.clone();
        q.window = TimeRange { start, end };
        self.inner.find(&q).await
    }
}

#[async_trait]
impl Correlator for FormerBound {
    fn descriptor(&self) -> &CorrelatorDescriptor {
        self.0.descriptor()
    }

    async fn correlate(
        &self,
        input: &CorrelatorInput<'_>,
        lookup: &mut dyn ObservationLookup,
        state: &mut dyn ScopedState,
    ) -> Result<Vec<CompositeDraft>, PluginError> {
        let lb = self.0.descriptor().max_lookback;
        let start = input.observations.iter().map(|o| o.window.start).min();
        let end = input.observations.iter().map(|o| o.window.end).max();
        let region = start.zip(end).map(|(s, e)| TimeRange {
            start: s - lb,
            end: e + lb,
        });
        let mut clamp = ClampLookup {
            inner: lookup,
            region,
        };
        self.0.correlate(input, &mut clamp, state).await
    }
}

#[tokio::test]
async fn the_former_lookup_bound_reproduces_the_crash_composite() {
    let former = run(
        Arc::new(FormerBound(engine())),
        CRASH_ONE_TICK,
        CRASH_ONE_TICK_WM,
    )
    .await;
    assert_eq!(former, [(310, 330, vec!["T2", "Th1"])]);
    let current = run(Arc::new(engine()), CRASH_ONE_TICK, CRASH_ONE_TICK_WM).await;
    assert_eq!(current, expected());
}
