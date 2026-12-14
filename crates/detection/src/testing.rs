//! Deterministic test harness for detectors (spec 7 "fixture-based contract tests", 17.1).

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, TimeZone, Utc};
use sfd_contracts::common::EntityRef;
use sfd_contracts::{
    Classification, EntityId, EntityType, Event, EventId, EventIdBasis, EventKind, ManualClock,
    SchemaVersion, SourceId, TenantId,
};
use sfd_core::processor::{ClassifiedEvent, DataGap};
use sfd_core::watermark::{LatenessPolicy, WatermarkConfig, WatermarkTracker};
use sfd_plugins::{Detector, DetectorInput, ObservationDraft, PluginError, ScopedState};

/// In-memory [`ScopedState`]: a `BTreeMap`, so iteration and snapshots are ordered.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MemoryState {
    map: BTreeMap<String, Vec<u8>>,
}

impl MemoryState {
    pub fn new() -> Self {
        Self::default()
    }

    /// Every entry, in key order.
    pub fn snapshot(&self) -> &BTreeMap<String, Vec<u8>> {
        &self.map
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// Total bytes of keys and values.
    pub fn total_bytes(&self) -> usize {
        self.map.iter().map(|(k, v)| k.len() + v.len()).sum()
    }

    pub fn count_prefix(&self, prefix: &str) -> usize {
        self.map.keys().filter(|k| k.starts_with(prefix)).count()
    }

    /// Largest value stored under `prefix`, in bytes.
    pub fn max_value_len(&self, prefix: &str) -> usize {
        self.map
            .iter()
            .filter(|(k, _)| k.starts_with(prefix))
            .map(|(_, v)| v.len())
            .max()
            .unwrap_or(0)
    }
}

#[async_trait]
impl ScopedState for MemoryState {
    async fn get(&mut self, key: &str) -> Result<Option<Vec<u8>>, PluginError> {
        Ok(self.map.get(key).cloned())
    }

    async fn put(&mut self, key: &str, value: &[u8]) -> Result<(), PluginError> {
        if key.chars().any(char::is_control) {
            return Err(PluginError::State(format!("invalid key {key:?}")));
        }
        self.map.insert(key.to_string(), value.to_vec());
        Ok(())
    }

    async fn delete(&mut self, key: &str) -> Result<bool, PluginError> {
        Ok(self.map.remove(key).is_some())
    }

    async fn scan(
        &mut self,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Vec<(String, Vec<u8>)>, PluginError> {
        let iter = self.map.range(prefix.to_string()..);
        Ok(iter
            .take_while(|(k, _)| k.starts_with(prefix))
            .filter(|(k, _)| after.is_none_or(|a| k.as_str() > a))
            .take(limit)
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect())
    }
}

/// Monday 2026-01-05T00:00:00Z: the harness's time origin.
pub fn origin() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 1, 5, 0, 0, 0)
        .single()
        .expect("valid date")
}

/// `origin() + secs`.
pub fn t(secs: i64) -> DateTime<Utc> {
    origin() + chrono::Duration::seconds(secs)
}

/// `origin() + ms`.
pub fn t_ms(ms: i64) -> DateTime<Utc> {
    origin() + chrono::Duration::milliseconds(ms)
}

pub fn tenant() -> TenantId {
    TenantId::new("tenant_test").expect("valid tenant")
}

#[derive(Debug, Clone)]
pub struct EventBuilder {
    ev: Event,
}

/// Starts an event: `record` is the source-native record id.
pub fn event(
    record: impl std::fmt::Display,
    source: &str,
    kind: &str,
    at: DateTime<Utc>,
) -> EventBuilder {
    let tenant = tenant();
    let source = SourceId::new(source).expect("valid source id");
    let id = EventId::derive(
        &tenant,
        &source,
        EventIdBasis::NativeRecordId(&record.to_string()),
    )
    .expect("valid record id");
    EventBuilder {
        ev: Event {
            schema_version: SchemaVersion::CURRENT,
            event_id: id,
            tenant_id: tenant,
            source_id: source,
            kind: EventKind::new(kind).expect("valid kind"),
            event_time: at,
            ingest_time: at,
            entities: Vec::new(),
            attributes: Default::default(),
            payload: None,
            payload_ref: None,
            classification: Classification::Internal,
            corrects: None,
        },
    }
}

impl EventBuilder {
    pub fn entity(mut self, entity_type: &str, id: &str) -> Self {
        self.ev.entities.push(EntityRef::new(
            EntityType::new(entity_type).expect("valid entity type"),
            EntityId::new(id).expect("valid entity id"),
        ));
        self
    }

    pub fn attr(mut self, key: &str, value: impl Into<serde_json::Value>) -> Self {
        self.ev.attributes.insert(key.to_string(), value.into());
        self
    }

    pub fn classification(mut self, c: Classification) -> Self {
        self.ev.classification = c;
        self
    }

    pub fn ingest(mut self, at: DateTime<Utc>) -> Self {
        self.ev.ingest_time = at;
        self
    }

    pub fn corrects(mut self, id: &EventId) -> Self {
        self.ev.corrects = Some(id.clone());
        self
    }

    pub fn payload(mut self, v: serde_json::Value) -> Self {
        self.ev.payload = Some(v);
        self
    }

    pub fn build(self) -> Event {
        self.ev
    }
}

/// One step of a feed: the data gaps produced at this point, then (usually) an event.
#[derive(Debug, Clone, PartialEq)]
pub struct FeedItem {
    pub gaps: Vec<DataGap>,
    pub event: Option<ClassifiedEvent>,
}

/// A classified stream, in processing order.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Feed {
    pub items: Vec<FeedItem>,
}

impl Feed {
    pub fn from_events(
        events: impl IntoIterator<Item = Event>,
        allowed_lateness: Duration,
    ) -> Self {
        let mut c = Classifier::new(allowed_lateness, None);
        let mut f = Feed::default();
        for e in events {
            f.items.push(c.push(e));
        }
        f
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    pub fn events(&self) -> impl Iterator<Item = &ClassifiedEvent> {
        self.items.iter().filter_map(|i| i.event.as_ref())
    }

    pub fn extend(&mut self, other: Feed) {
        self.items.extend(other.items);
    }
}

/// Classifies events against per-source watermarks exactly as the pipeline does.
pub struct Classifier {
    tracker: WatermarkTracker,
    seq: u64,
}

impl Classifier {
    pub fn new(allowed_lateness: Duration, idle_timeout: Option<Duration>) -> Self {
        Self::with_config(WatermarkConfig {
            default: LatenessPolicy {
                allowed_lateness,
                idle_timeout,
            },
            per_source: BTreeMap::new(),
        })
    }

    pub fn with_config(cfg: WatermarkConfig) -> Self {
        Self {
            tracker: WatermarkTracker::new(Arc::new(cfg), "sfd.testing"),
            seq: 0,
        }
    }

    /// Classifies one event (and reports gaps it caused).
    pub fn push(&mut self, event: Event) -> FeedItem {
        let o = self.tracker.observe(&event);
        self.seq += 1;
        FeedItem {
            gaps: o.gaps,
            event: Some(ClassifiedEvent {
                event,
                timeliness: o.timeliness,
                watermark: o.watermark,
                stream_sequence: self.seq,
            }),
        }
    }

    /// Clock-driven idle check (as the pipeline runs it when caught up).
    pub fn idle_check(&mut self, now: DateTime<Utc>) -> FeedItem {
        FeedItem {
            gaps: self.tracker.check_idle(now),
            event: None,
        }
    }

    pub fn feed(&mut self, events: impl IntoIterator<Item = Event>) -> Feed {
        Feed {
            items: events.into_iter().map(|e| self.push(e)).collect(),
        }
    }
}

/// How a feed is cut into batches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Split {
    Whole,
    Each,
    Chunks(usize),
    At(Vec<usize>),
}

impl Split {
    /// Whole, each, a few chunk sizes and two seeded random cuttings.
    pub fn standard(len: usize, seed: u64) -> Vec<Split> {
        let mut out = vec![
            Split::Whole,
            Split::Each,
            Split::Chunks(2),
            Split::Chunks(7),
            Split::Chunks(64),
        ];
        let mut rng = Rng::new(seed);
        for _ in 0..2 {
            let mut cuts: Vec<usize> = (0..(len / 5).max(1))
                .map(|_| rng.below(len.max(1) as u64) as usize)
                .collect();
            cuts.sort();
            cuts.dedup();
            out.push(Split::At(cuts));
        }
        out
    }

    fn batches<'f>(&self, feed: &'f Feed) -> Vec<&'f [FeedItem]> {
        let items = &feed.items[..];
        let n = items.len();
        let mut bounds: Vec<usize> = match self {
            Split::Whole => vec![],
            Split::Each => (1..n).collect(),
            Split::Chunks(k) => (1..n).filter(|i| i % (*k).max(1) == 0).collect(),
            Split::At(v) => v.iter().copied().filter(|i| *i > 0 && *i < n).collect(),
        };
        bounds.extend((1..n).filter(|i| items[*i].event.is_none()));
        bounds.extend((1..n).filter(|i| items[*i - 1].event.is_none()));
        bounds.sort_unstable();
        bounds.dedup();
        let mut out = Vec::new();
        let mut start = 0;
        for b in bounds {
            if b > start {
                out.push(&items[start..b]);
                start = b;
            }
        }
        out.push(&items[start..]);
        out
    }
}

/// Drafts and final state of a run.
#[derive(Debug, Clone)]
pub struct RunOutput {
    pub drafts: Vec<ObservationDraft>,
    pub state: MemoryState,
}

pub fn harness_now() -> DateTime<Utc> {
    origin() + chrono::Duration::days(365)
}

/// [`run_into`] with an explicit clock reading for every batch.
pub async fn run_into_at(
    detector: &dyn Detector,
    feed: &Feed,
    split: &Split,
    state: &mut MemoryState,
    now: DateTime<Utc>,
) -> Result<Vec<ObservationDraft>, PluginError> {
    let tenant = tenant();
    let clock = ManualClock::new(now);
    let mut drafts = Vec::new();
    for batch in split.batches(feed) {
        let events: Vec<ClassifiedEvent> = batch.iter().filter_map(|i| i.event.clone()).collect();
        let gaps: Vec<DataGap> = batch.iter().flat_map(|i| i.gaps.iter().cloned()).collect();
        let input = DetectorInput {
            tenant: &tenant,
            events: &events,
            gaps: &gaps,
            clock: &clock,
        };
        drafts.extend(detector.evaluate(&input, state).await?);
    }
    Ok(drafts)
}

/// Feeds `feed` into `detector` starting from `state`, cut by `split`; returns the drafts.
pub async fn run_into(
    detector: &dyn Detector,
    feed: &Feed,
    split: &Split,
    state: &mut MemoryState,
) -> Result<Vec<ObservationDraft>, PluginError> {
    run_into_at(detector, feed, split, state, harness_now()).await
}

/// Runs a feed from empty state.
pub async fn run(
    detector: &dyn Detector,
    feed: &Feed,
    split: &Split,
) -> Result<RunOutput, PluginError> {
    let mut state = MemoryState::new();
    let drafts = run_into(detector, feed, split, &mut state).await?;
    Ok(RunOutput { drafts, state })
}

/// Runs the feed under every split and asserts identical drafts and byte-identical state.
pub async fn assert_split_invariant(
    detector: &dyn Detector,
    feed: &Feed,
    splits: &[Split],
) -> RunOutput {
    let mut first: Option<(Split, RunOutput)> = None;
    for s in splits {
        let out = run(detector, feed, s).await.expect("detector run failed");
        match &first {
            None => first = Some((s.clone(), out)),
            Some((s0, o0)) => {
                assert_eq!(
                    o0.drafts.len(),
                    out.drafts.len(),
                    "draft count differs between {s0:?} and {s:?}"
                );
                for (i, (a, b)) in o0.drafts.iter().zip(&out.drafts).enumerate() {
                    assert_eq!(a, b, "draft {i} differs between {s0:?} and {s:?}");
                }
                if o0.state != out.state {
                    let ka: Vec<&String> = o0.state.snapshot().keys().collect();
                    let kb: Vec<&String> = out.state.snapshot().keys().collect();
                    let diff: Vec<&String> = o0
                        .state
                        .snapshot()
                        .iter()
                        .filter(|(k, v)| out.state.snapshot().get(*k) != Some(*v))
                        .map(|(k, _)| k)
                        .collect();
                    panic!(
                        "state differs between {s0:?} and {s:?}: {} vs {} keys; differing: {diff:?}",
                        ka.len(),
                        kb.len()
                    );
                }
            }
        }
    }
    first.expect("at least one split").1
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Crash {
    pub split: Split,
    pub crash_at: usize,
    pub redeliver: Split,
}

/// Runs `feed` with a simulated crash; returns the committed drafts and the final state.
pub async fn run_with_crash(
    detector: &dyn Detector,
    feed: &Feed,
    crash: &Crash,
) -> Result<RunOutput, PluginError> {
    let batches = crash.split.batches(feed);
    let mut state = MemoryState::new();
    let mut drafts = Vec::new();
    let mut offset = 0;
    for (i, batch) in batches.iter().enumerate() {
        if i == crash.crash_at {
            let committed = state.clone();
            let one = Feed {
                items: batch.to_vec(),
            };
            let _lost = run_into(detector, &one, &Split::Whole, &mut state).await?;
            state = committed;
            let rest = Feed {
                items: feed.items[offset..].to_vec(),
            };
            drafts.extend(run_into(detector, &rest, &crash.redeliver, &mut state).await?);
            return Ok(RunOutput { drafts, state });
        }
        let one = Feed {
            items: batch.to_vec(),
        };
        drafts.extend(run_into(detector, &one, &Split::Whole, &mut state).await?);
        offset += batch.len();
    }
    Ok(RunOutput { drafts, state })
}

pub async fn assert_crash_invariant(
    detector: &dyn Detector,
    feed: &Feed,
    crashes: &[Crash],
) -> RunOutput {
    let clean = run(detector, feed, &Split::Whole)
        .await
        .expect("detector run failed");
    for c in crashes {
        let out = run_with_crash(detector, feed, c)
            .await
            .expect("detector run failed");
        assert_eq!(
            clean.drafts.len(),
            out.drafts.len(),
            "draft count differs after {c:?}"
        );
        for (i, (a, b)) in clean.drafts.iter().zip(&out.drafts).enumerate() {
            assert_eq!(a, b, "draft {i} differs after {c:?}");
        }
        assert!(clean.state == out.state, "state bytes differ after {c:?}");
    }
    clean
}

pub fn standard_crashes(len: usize) -> Vec<Crash> {
    let mut out = Vec::new();
    for split in [Split::Chunks(7), Split::Chunks(64), Split::Each] {
        let n = match &split {
            Split::Chunks(k) => len.div_ceil(*k),
            _ => len,
        };
        for at in [0, n / 3, n / 2, n.saturating_sub(1)] {
            for redeliver in [Split::Whole, Split::Each, Split::Chunks(7)] {
                out.push(Crash {
                    split: split.clone(),
                    crash_at: at,
                    redeliver,
                });
            }
        }
    }
    out
}

/// SplitMix64: a small, seeded, platform-independent generator for tests.
#[derive(Debug, Clone)]
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Self(seed)
    }

    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// Uniform in `[0, 1)`.
    pub fn f64(&mut self) -> f64 {
        (self.next_u64() >> 11) as f64 / (1u64 << 53) as f64
    }

    /// Uniform in `[0, n)`.
    pub fn below(&mut self, n: u64) -> u64 {
        if n == 0 { 0 } else { self.next_u64() % n }
    }

    /// Standard normal (Box-Muller).
    pub fn normal(&mut self) -> f64 {
        let u1 = self.f64().max(f64::MIN_POSITIVE);
        let u2 = self.f64();
        (-2.0 * u1.ln()).sqrt() * (2.0 * std::f64::consts::PI * u2).cos()
    }

    /// Exponential with the given mean.
    pub fn exp(&mut self, mean: f64) -> f64 {
        -mean * (1.0 - self.f64()).max(f64::MIN_POSITIVE).ln()
    }
}
