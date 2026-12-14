//! `EventTap`: a live, ephemeral view of committed events for the dashboard ("watch the logs go
//! by"), built so that it can never harm the pipeline.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sfd_contracts::{
    Classification, EffectiveClassification, EntityRef, EventId, EventKind, SourceId,
};
use tokio::sync::mpsc;

use crate::processor::{ClassifiedEvent, CommitObserver, CommittedBatch};
use crate::watermark::Timeliness;

/// Event attribute holding the ingest loop guard's flag (`{"status": ..., ...}`).
pub const ORIGIN_ATTRIBUTE: &str = "sfd.origin";
/// Appended to a rendering that was cut at `render_max_bytes`.
pub const TRUNCATION_MARKER: &str = "…[truncated]";

const MAX_FILTER_SOURCES: usize = 64;
const MAX_FILTER_KINDS: usize = 16;
const MAX_FILTER_TEXT_BYTES: usize = 256;
const MAX_KINDS_PER_SOURCE: usize = 32;
const MAX_ORIGIN_BYTES: usize = 32;
const MAX_RENDER_DEPTH: usize = 16;
const STATS_BUCKETS: usize = 64;
const ITEM_OVERHEAD_BYTES: usize = 512;
const ENTITY_BYTES: usize = 128 + 256 + 64;

/// Configuration of an [`EventTap`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TapConfig {
    pub enabled: bool,
    pub ring_per_source: usize,
    pub ring_total: usize,
    /// Sources given rings and statistics; further sources are only counted in an overflow entry.
    pub max_sources: usize,
    pub render_max_bytes: usize,
    pub string_max_bytes: usize,
    pub max_entities: usize,
    pub max_subscribers: usize,
    pub subscriber_buffer: usize,
    pub max_rate_per_subscriber: u32,
    pub sample_above_per_second: u32,
    /// Sources never tapped (only counted in the statistics).
    pub excluded_sources: BTreeSet<SourceId>,
    pub max_content_classification: EffectiveClassification,
}

impl Default for TapConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            ring_per_source: 200,
            ring_total: 2000,
            max_sources: 512,
            render_max_bytes: 2048,
            string_max_bytes: 256,
            max_entities: 16,
            max_subscribers: 16,
            subscriber_buffer: 256,
            max_rate_per_subscriber: 200,
            sample_above_per_second: 1000,
            excluded_sources: BTreeSet::new(),
            max_content_classification: EffectiveClassification::Confidential,
        }
    }
}

impl TapConfig {
    /// Upper bound of one item's accounted size.
    pub fn max_item_bytes(&self) -> usize {
        ITEM_OVERHEAD_BYTES
            + self.render_max_bytes
            + TRUNCATION_MARKER.len()
            + self.max_entities * ENTITY_BYTES
    }

    /// Upper bound of the memory held in items (rings plus subscriber channels), in bytes.
    pub fn memory_bound_bytes(&self) -> usize {
        let items = self.ring_total.min(self.ring_per_source * self.max_sources)
            + self.max_subscribers * self.subscriber_buffer;
        items * self.max_item_bytes()
    }

    fn rings_enabled(&self) -> bool {
        self.ring_per_source > 0 && self.ring_total > 0
    }
}

/// How an event related to its watermark, as one value for filtering and display.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TapClass {
    OnTime,
    Late,
    Correction,
}

/// Why an item carries metadata only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WithheldReason {
    Classification,
}

/// One tapped event: a bounded, display-only rendering.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct TapEvent {
    pub seq: u64,
    pub event_id: EventId,
    pub source_id: SourceId,
    pub kind: EventKind,
    pub event_time: DateTime<Utc>,
    pub ingest_time: DateTime<Utc>,
    pub stream_sequence: u64,
    pub class: TapClass,
    pub timeliness: Timeliness,
    pub correction_of: Option<EventId>,
    pub watermark: Option<DateTime<Utc>>,
    pub classification: Classification,
    pub content_withheld: Option<WithheldReason>,
    pub entities: Vec<EntityRef>,
    pub entities_total: usize,
    pub rendering: Option<String>,
    pub rendering_truncated: bool,
    pub encoded_size: usize,
    pub origin: Option<String>,
}

impl TapEvent {
    /// Accounted size (bounded by [`TapConfig::max_item_bytes`]).
    pub fn approx_bytes(&self) -> usize {
        ITEM_OVERHEAD_BYTES
            + self.rendering.as_ref().map_or(0, String::len)
            + self.entities.len() * ENTITY_BYTES
    }
}

/// One live delivery.
#[derive(Debug, Clone)]
pub struct TapDelivery {
    pub event: Arc<TapEvent>,
    pub dropped_before: u64,
    pub sample_one_in: u64,
}

/// A subscriber's filter.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TapFilter {
    pub sources: Vec<SourceId>,
    pub kinds: Vec<String>,
    pub entity_type: Option<String>,
    pub entity_id: Option<String>,
    pub classes: Vec<TapClass>,
    pub text: Option<String>,
    pub max_classification: Option<EffectiveClassification>,
}

struct CompiledFilter {
    sources: BTreeSet<SourceId>,
    exact_kinds: Vec<String>,
    prefix_kinds: Vec<String>,
    entity_type: Option<String>,
    entity_id: Option<String>,
    classes: Vec<TapClass>,
    text: Option<String>,
    max_classification: Option<EffectiveClassification>,
}

impl CompiledFilter {
    fn compile(f: &TapFilter) -> Result<Self, TapError> {
        if f.sources.len() > MAX_FILTER_SOURCES {
            return Err(TapError::InvalidFilter(format!(
                "at most {MAX_FILTER_SOURCES} sources"
            )));
        }
        if f.kinds.len() > MAX_FILTER_KINDS {
            return Err(TapError::InvalidFilter(format!(
                "at most {MAX_FILTER_KINDS} kinds"
            )));
        }
        if f.text
            .as_ref()
            .is_some_and(|t| t.len() > MAX_FILTER_TEXT_BYTES)
        {
            return Err(TapError::InvalidFilter(format!(
                "text is limited to {MAX_FILTER_TEXT_BYTES} bytes"
            )));
        }
        if f.entity_id.is_some() && f.entity_type.is_none() {
            return Err(TapError::InvalidFilter(
                "entity_id needs entity_type".into(),
            ));
        }
        let mut exact_kinds = Vec::new();
        let mut prefix_kinds = Vec::new();
        for k in &f.kinds {
            match k.strip_suffix('*') {
                Some(prefix) => prefix_kinds.push(prefix.to_owned()),
                None => exact_kinds.push(k.clone()),
            }
        }
        Ok(Self {
            sources: f.sources.iter().cloned().collect(),
            exact_kinds,
            prefix_kinds,
            entity_type: f.entity_type.clone(),
            entity_id: f.entity_id.clone(),
            classes: f.classes.clone(),
            text: f
                .text
                .as_ref()
                .filter(|t| !t.is_empty())
                .map(|t| t.to_lowercase()),
            max_classification: f.max_classification,
        })
    }

    fn matches(&self, e: &TapEvent, lower: &mut Option<Option<String>>) -> bool {
        // Clearance first: an event above it must not be matched by any content condition, so no
        // filter can probe what it contains.
        if let Some(max) = self.max_classification
            && !e.classification.permits(max)
        {
            return false;
        }
        if !self.sources.is_empty() && !self.sources.contains(&e.source_id) {
            return false;
        }
        if !self.exact_kinds.is_empty() || !self.prefix_kinds.is_empty() {
            let kind = e.kind.as_str();
            let hit = self.exact_kinds.iter().any(|k| k == kind)
                || self
                    .prefix_kinds
                    .iter()
                    .any(|p| kind.starts_with(p.as_str()));
            if !hit {
                return false;
            }
        }
        if !self.classes.is_empty() && !self.classes.contains(&e.class) {
            return false;
        }
        if let Some(ty) = &self.entity_type {
            let hit = e.entities.iter().any(|en| {
                en.entity_type.as_str() == ty
                    && self
                        .entity_id
                        .as_ref()
                        .is_none_or(|id| en.id.as_str() == id)
            });
            if !hit {
                return false;
            }
        }
        if let Some(text) = &self.text {
            let lowered =
                lower.get_or_insert_with(|| e.rendering.as_ref().map(|r| r.to_lowercase()));
            match lowered {
                Some(r) if r.contains(text.as_str()) => {}
                _ => return false,
            }
        }
        true
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SubscribeRequest {
    pub filter: TapFilter,
    pub max_rate_per_second: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TapError {
    #[error("the event tap is disabled")]
    Disabled,
    #[error("too many live-view subscribers (at most {max})")]
    TooManySubscribers { max: usize },
    #[error("invalid live-view filter: {0}")]
    InvalidFilter(String),
}

/// Counters of one subscription, readable at any time without touching the pipeline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
pub struct SubscriptionStats {
    pub delivered: u64,
    pub dropped: u64,
    pub dropped_since_last_delivery: u64,
    pub sample_one_in: u64,
}

#[derive(Debug, Default)]
struct SubShared {
    delivered: AtomicU64,
    dropped: AtomicU64,
    dropped_since: AtomicU64,
    sample_one_in: AtomicU64,
    closed: AtomicBool,
}

/// A live subscription.
#[derive(Debug)]
pub struct TapSubscription {
    id: u64,
    rx: mpsc::Receiver<TapDelivery>,
    shared: Arc<SubShared>,
    active: Arc<AtomicUsize>,
}

impl TapSubscription {
    pub fn id(&self) -> u64 {
        self.id
    }

    /// The next delivery; `None` once the tap is gone.
    pub async fn recv(&mut self) -> Option<TapDelivery> {
        self.rx.recv().await
    }

    /// A delivery if one is queued.
    pub fn try_recv(&mut self) -> Option<TapDelivery> {
        self.rx.try_recv().ok()
    }

    pub fn stats(&self) -> SubscriptionStats {
        SubscriptionStats {
            delivered: self.shared.delivered.load(Ordering::Relaxed),
            dropped: self.shared.dropped.load(Ordering::Relaxed),
            dropped_since_last_delivery: self.shared.dropped_since.load(Ordering::Relaxed),
            sample_one_in: self.shared.sample_one_in.load(Ordering::Relaxed),
        }
    }
}

impl Drop for TapSubscription {
    fn drop(&mut self) {
        if !self.shared.closed.swap(true, Ordering::SeqCst) {
            self.active.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

struct SubSlot {
    filter: CompiledFilter,
    tx: mpsc::Sender<TapDelivery>,
    shared: Arc<SubShared>,
    rate: f64,
    burst: f64,
    tokens: f64,
    last_refill: Option<DateTime<Utc>>,
}

impl SubSlot {
    fn refill(&mut self, now: DateTime<Utc>) {
        if let Some(last) = self.last_refill {
            let elapsed = (now - last).num_microseconds().unwrap_or(i64::MAX).max(0) as f64 / 1e6;
            self.tokens = (self.tokens + elapsed * self.rate).min(self.burst);
        }
        self.last_refill = Some(now);
    }

    fn drop_one(&self) {
        self.shared.dropped.fetch_add(1, Ordering::Relaxed);
        self.shared.dropped_since.fetch_add(1, Ordering::Relaxed);
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SourceLiveStats {
    /// `None` for the overflow entry aggregating sources beyond `max_sources`.
    pub source_id: Option<SourceId>,
    pub events_total: u64,
    pub late_total: u64,
    pub corrections_total: u64,
    pub events_per_second_10s: f64,
    pub events_per_second_60s: f64,
    pub late_per_second_60s: f64,
    pub corrections_per_second_60s: f64,
    pub by_kind: BTreeMap<String, u64>,
    pub other_kinds: u64,
    pub last_event_time: Option<DateTime<Utc>>,
    pub last_ingest_time: Option<DateTime<Utc>>,
    pub last_committed_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Copy, Default)]
struct Bucket {
    second: i64,
    events: u32,
    late: u32,
    corrections: u32,
}

#[derive(Debug, Clone)]
struct SourceStats {
    buckets: [Bucket; STATS_BUCKETS],
    events_total: u64,
    late_total: u64,
    corrections_total: u64,
    by_kind: BTreeMap<String, u64>,
    other_kinds: u64,
    last_event_time: Option<DateTime<Utc>>,
    last_ingest_time: Option<DateTime<Utc>>,
    last_committed_at: Option<DateTime<Utc>>,
}

impl Default for SourceStats {
    fn default() -> Self {
        Self {
            buckets: [Bucket {
                second: i64::MIN,
                ..Bucket::default()
            }; STATS_BUCKETS],
            events_total: 0,
            late_total: 0,
            corrections_total: 0,
            by_kind: BTreeMap::new(),
            other_kinds: 0,
            last_event_time: None,
            last_ingest_time: None,
            last_committed_at: None,
        }
    }
}

impl SourceStats {
    fn record(&mut self, ce: &ClassifiedEvent, second: i64, at: DateTime<Utc>) {
        let b = &mut self.buckets[second.rem_euclid(STATS_BUCKETS as i64) as usize];
        if b.second != second {
            *b = Bucket {
                second,
                ..Bucket::default()
            };
        }
        b.events = b.events.saturating_add(1);
        self.events_total += 1;
        if ce.is_late() {
            b.late = b.late.saturating_add(1);
            self.late_total += 1;
        }
        if ce.is_correction() {
            b.corrections = b.corrections.saturating_add(1);
            self.corrections_total += 1;
        }
        let kind = ce.event.kind.as_str();
        if let Some(c) = self.by_kind.get_mut(kind) {
            *c += 1;
        } else if self.by_kind.len() < MAX_KINDS_PER_SOURCE {
            self.by_kind.insert(kind.to_owned(), 1);
        } else {
            self.other_kinds += 1;
        }
        let e = &ce.event;
        self.last_event_time = Some(
            self.last_event_time
                .map_or(e.event_time, |t| t.max(e.event_time)),
        );
        self.last_ingest_time = Some(
            self.last_ingest_time
                .map_or(e.ingest_time, |t| t.max(e.ingest_time)),
        );
        self.last_committed_at = Some(at);
    }

    fn view(&self, source_id: Option<SourceId>, now_second: i64) -> SourceLiveStats {
        let window = |w: i64, f: fn(&Bucket) -> u32| -> f64 {
            let sum: u64 = self
                .buckets
                .iter()
                .filter(|b| b.second > now_second - w && b.second <= now_second)
                .map(|b| u64::from(f(b)))
                .sum();
            sum as f64 / w as f64
        };
        SourceLiveStats {
            source_id,
            events_total: self.events_total,
            late_total: self.late_total,
            corrections_total: self.corrections_total,
            events_per_second_10s: window(10, |b| b.events),
            events_per_second_60s: window(60, |b| b.events),
            late_per_second_60s: window(60, |b| b.late),
            corrections_per_second_60s: window(60, |b| b.corrections),
            by_kind: self.by_kind.clone(),
            other_kinds: self.other_kinds,
            last_event_time: self.last_event_time,
            last_ingest_time: self.last_ingest_time,
            last_committed_at: self.last_committed_at,
        }
    }
}

/// The tap's own accounting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TapStatus {
    pub enabled: bool,
    pub subscribers: usize,
    pub ring_items: usize,
    pub ring_bytes: usize,
    pub queued_items: usize,
    pub memory_bound_bytes: usize,
    pub sources_tracked: usize,
    pub overflow_events: u64,
    pub events_seen: u64,
    pub events_picked: u64,
    pub sampled_out: u64,
    /// Events skipped because the per-second cap was reached.
    pub over_budget: u64,
    pub sample_one_in: u64,
}

struct Sampler {
    second: i64,
    seen: u64,
    picked: u64,
    stride: u64,
}

struct HubState {
    next_seq: u64,
    rings: HashMap<SourceId, VecDeque<Arc<TapEvent>>>,
    ring_items: usize,
    ring_bytes: usize,
    subscribers: Vec<SubSlot>,
    next_subscriber_id: u64,
    sampler: Sampler,
    events_seen: u64,
    events_picked: u64,
    sampled_out: u64,
    over_budget: u64,
    stats: HashMap<SourceId, SourceStats>,
    overflow: SourceStats,
    overflow_events: u64,
}

/// The live event tap: a [`CommitObserver`] plus the hub viewers subscribe to.
pub struct EventTap {
    config: TapConfig,
    active: Arc<AtomicUsize>,
    state: Mutex<HubState>,
}

impl std::fmt::Debug for EventTap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EventTap")
            .field("enabled", &self.config.enabled)
            .field("subscribers", &self.active.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl EventTap {
    pub fn new(config: TapConfig) -> Arc<Self> {
        Arc::new(Self {
            config,
            active: Arc::new(AtomicUsize::new(0)),
            state: Mutex::new(HubState {
                next_seq: 1,
                rings: HashMap::new(),
                ring_items: 0,
                ring_bytes: 0,
                subscribers: Vec::new(),
                next_subscriber_id: 1,
                sampler: Sampler {
                    second: i64::MIN,
                    seen: 0,
                    picked: 0,
                    stride: 1,
                },
                events_seen: 0,
                events_picked: 0,
                sampled_out: 0,
                over_budget: 0,
                stats: HashMap::new(),
                overflow: SourceStats::default(),
                overflow_events: 0,
            }),
        })
    }

    pub fn config(&self) -> &TapConfig {
        &self.config
    }

    fn lock(&self) -> MutexGuard<'_, HubState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Opens a live subscription.
    pub fn subscribe(&self, request: SubscribeRequest) -> Result<TapSubscription, TapError> {
        if !self.config.enabled {
            return Err(TapError::Disabled);
        }
        let filter = CompiledFilter::compile(&request.filter)?;
        let max = self.config.max_subscribers;
        self.active
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
                (n < max).then_some(n + 1)
            })
            .map_err(|_| TapError::TooManySubscribers { max })?;
        let max_rate = self.config.max_rate_per_subscriber.max(1);
        let rate = match request.max_rate_per_second {
            0 => max_rate,
            r => r.min(max_rate),
        };
        let burst = (f64::from(rate) / 10.0).max(1.0);
        let (tx, rx) = mpsc::channel(self.config.subscriber_buffer.max(1));
        let shared = Arc::new(SubShared {
            sample_one_in: AtomicU64::new(1),
            ..SubShared::default()
        });
        let mut st = self.lock();
        st.subscribers
            .retain(|s| !s.shared.closed.load(Ordering::SeqCst));
        let id = st.next_subscriber_id;
        st.next_subscriber_id += 1;
        st.subscribers.push(SubSlot {
            filter,
            tx,
            shared: Arc::clone(&shared),
            rate: f64::from(rate),
            burst,
            tokens: burst,
            last_refill: None,
        });
        Ok(TapSubscription {
            id,
            rx,
            shared,
            active: Arc::clone(&self.active),
        })
    }

    /// The most recent ring items matching `filter`, oldest first, at most `limit`.
    pub fn recent(&self, filter: &TapFilter, limit: usize) -> Result<Vec<Arc<TapEvent>>, TapError> {
        let filter = CompiledFilter::compile(filter)?;
        let st = self.lock();
        let mut out: Vec<Arc<TapEvent>> = st
            .rings
            .values()
            .flat_map(|r| r.iter())
            .filter(|e| filter.matches(e, &mut None))
            .cloned()
            .collect();
        drop(st);
        out.sort_by_key(|e| e.seq);
        let skip = out.len().saturating_sub(limit);
        Ok(out.split_off(skip))
    }

    pub fn source_stats(&self, now: DateTime<Utc>) -> Vec<SourceLiveStats> {
        let second = now.timestamp();
        let st = self.lock();
        let mut out: Vec<SourceLiveStats> = st
            .stats
            .iter()
            .map(|(s, v)| v.view(Some(s.clone()), second))
            .collect();
        out.sort_by(|a, b| a.source_id.cmp(&b.source_id));
        if st.overflow_events > 0 {
            out.push(st.overflow.view(None, second));
        }
        out
    }

    pub fn status(&self) -> TapStatus {
        let st = self.lock();
        let queued_items = st
            .subscribers
            .iter()
            .filter(|s| !s.shared.closed.load(Ordering::Relaxed))
            .map(|s| s.tx.max_capacity() - s.tx.capacity())
            .sum();
        TapStatus {
            enabled: self.config.enabled,
            subscribers: self.active.load(Ordering::SeqCst),
            ring_items: st.ring_items,
            ring_bytes: st.ring_bytes,
            queued_items,
            memory_bound_bytes: self.config.memory_bound_bytes(),
            sources_tracked: st.stats.len(),
            overflow_events: st.overflow_events,
            events_seen: st.events_seen,
            events_picked: st.events_picked,
            sampled_out: st.sampled_out,
            over_budget: st.over_budget,
            sample_one_in: st.sampler.stride,
        }
    }

    fn publish(&self, batch: &CommittedBatch<'_>) {
        if !self.config.enabled || batch.events.is_empty() {
            return;
        }
        let at = batch.committed_at;
        let second = at.timestamp();
        let mut guard = self.lock();
        let st: &mut HubState = &mut guard;

        let max_sources = self.config.max_sources;
        for ce in batch.events {
            let src = &ce.event.source_id;
            if let Some(s) = st.stats.get_mut(src) {
                s.record(ce, second, at);
            } else if st.stats.len() < max_sources {
                st.stats
                    .entry(src.clone())
                    .or_default()
                    .record(ce, second, at);
            } else {
                st.overflow.record(ce, second, at);
                st.overflow_events += 1;
            }
        }

        let live = self.active.load(Ordering::SeqCst) > 0;
        let rings = self.config.rings_enabled();
        if !live && !rings {
            return;
        }
        if live {
            st.subscribers
                .retain(|s| !s.shared.closed.load(Ordering::SeqCst));
        }
        for (i, ce) in batch.events.iter().enumerate() {
            let src = &ce.event.source_id;
            if self.config.excluded_sources.contains(src) {
                continue;
            }
            st.events_seen += 1;
            let Some(sample_one_in) = self.pick(
                &mut st.sampler,
                second,
                &mut st.sampled_out,
                &mut st.over_budget,
            ) else {
                continue;
            };
            st.events_picked += 1;
            let seq = st.next_seq;
            st.next_seq += 1;
            let size = batch.encoded_sizes.get(i).copied().unwrap_or(0);
            let item = Arc::new(build_item(&self.config, ce, seq, size));
            if rings && (st.rings.contains_key(src) || st.stats.contains_key(src)) {
                self.push_ring(st, Arc::clone(&item));
            }
            if live {
                fan_out(&mut st.subscribers, &item, at, sample_one_in);
            }
        }
    }

    fn pick(
        &self,
        s: &mut Sampler,
        second: i64,
        sampled_out: &mut u64,
        over_budget: &mut u64,
    ) -> Option<u64> {
        let budget = u64::from(self.config.sample_above_per_second.max(1));
        if second != s.second {
            let previous = if second == s.second.wrapping_add(1) {
                s.seen
            } else {
                0
            };
            s.second = second;
            s.seen = 0;
            s.picked = 0;
            s.stride = previous.div_ceil(budget).max(1);
        }
        let i = s.seen;
        s.seen += 1;
        if !i.is_multiple_of(s.stride) {
            *sampled_out += 1;
            return None;
        }
        if s.picked >= budget {
            *over_budget += 1;
            return None;
        }
        s.picked += 1;
        Some(s.stride.max(s.seen.div_ceil(s.picked)))
    }

    fn push_ring(&self, st: &mut HubState, item: Arc<TapEvent>) {
        let bytes = item.approx_bytes();
        let ring = st.rings.entry(item.source_id.clone()).or_default();
        ring.push_back(item);
        st.ring_items += 1;
        st.ring_bytes += bytes;
        if ring.len() > self.config.ring_per_source
            && let Some(old) = ring.pop_front()
        {
            st.ring_items -= 1;
            st.ring_bytes -= old.approx_bytes();
        }
        while st.ring_items > self.config.ring_total {
            let Some(largest) = st
                .rings
                .iter()
                .max_by_key(|(_, r)| r.len())
                .map(|(s, _)| s.clone())
            else {
                break;
            };
            let ring = st.rings.get_mut(&largest).expect("present");
            if let Some(old) = ring.pop_front() {
                st.ring_items -= 1;
                st.ring_bytes -= old.approx_bytes();
            }
        }
    }
}

fn fan_out(
    subscribers: &mut [SubSlot],
    item: &Arc<TapEvent>,
    at: DateTime<Utc>,
    sample_one_in: u64,
) {
    let mut lower: Option<Option<String>> = None;
    for s in subscribers.iter_mut() {
        if s.shared.closed.load(Ordering::Relaxed) || !s.filter.matches(item, &mut lower) {
            continue;
        }
        s.shared
            .sample_one_in
            .store(sample_one_in, Ordering::Relaxed);
        s.refill(at);
        if s.tokens < 1.0 {
            s.drop_one();
            continue;
        }
        let delivery = TapDelivery {
            event: Arc::clone(item),
            dropped_before: s.shared.dropped_since.load(Ordering::Relaxed),
            sample_one_in,
        };
        match s.tx.try_send(delivery) {
            Ok(()) => {
                s.tokens -= 1.0;
                s.shared.delivered.fetch_add(1, Ordering::Relaxed);
                s.shared.dropped_since.store(0, Ordering::Relaxed);
            }
            Err(mpsc::error::TrySendError::Full(_)) => s.drop_one(),
            Err(mpsc::error::TrySendError::Closed(_)) => {
                s.shared.closed.store(true, Ordering::SeqCst);
            }
        }
    }
}

impl CommitObserver for EventTap {
    fn committed(&self, batch: &CommittedBatch<'_>) {
        self.publish(batch);
    }
}

fn build_item(config: &TapConfig, ce: &ClassifiedEvent, seq: u64, encoded_size: usize) -> TapEvent {
    let e = &ce.event;
    let class = if ce.is_correction() {
        TapClass::Correction
    } else if ce.is_late() {
        TapClass::Late
    } else {
        TapClass::OnTime
    };
    let origin = e.attributes.get(ORIGIN_ATTRIBUTE).map(|v| {
        let status = v.get("status").and_then(Value::as_str).unwrap_or("present");
        cut(status, MAX_ORIGIN_BYTES).to_owned()
    });
    let withheld = (!e.classification.permits(config.max_content_classification))
        .then_some(WithheldReason::Classification);
    let (entities, rendering, truncated) = if withheld.is_some() {
        (Vec::new(), None, false)
    } else {
        let entities = e
            .entities
            .iter()
            .take(config.max_entities)
            .cloned()
            .collect();
        let (r, t) = render(
            &e.attributes,
            e.payload.as_ref(),
            config.render_max_bytes,
            config.string_max_bytes,
        );
        (entities, Some(r), t)
    };
    TapEvent {
        seq,
        event_id: e.event_id.clone(),
        source_id: e.source_id.clone(),
        kind: e.kind.clone(),
        event_time: e.event_time,
        ingest_time: e.ingest_time,
        stream_sequence: ce.stream_sequence,
        class,
        timeliness: ce.timeliness,
        correction_of: e.corrects.clone(),
        watermark: ce.watermark,
        classification: e.classification,
        content_withheld: withheld,
        entities,
        entities_total: e.entities.len(),
        rendering,
        rendering_truncated: truncated,
        encoded_size,
        origin,
    }
}

fn cut(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Bounded rendering of `{"attributes":...,"payload":...}`.
pub fn render(
    attributes: &Map<String, Value>,
    payload: Option<&Value>,
    max: usize,
    string_max: usize,
) -> (String, bool) {
    let mut w = Renderer {
        out: String::with_capacity(max.min(4096)),
        max,
        string_max,
        full: false,
    };
    let _ = w.token("{\"attributes\":")
        && w.object(attributes, 1)
        && match payload {
            Some(p) => w.token(",\"payload\":") && w.value(p, 1),
            None => true,
        }
        && w.token("}");
    let truncated = w.full;
    let mut out = w.out;
    if truncated {
        out.push_str(TRUNCATION_MARKER);
    }
    (out, truncated)
}

struct Renderer {
    out: String,
    max: usize,
    string_max: usize,
    full: bool,
}

impl Renderer {
    fn token(&mut self, t: &str) -> bool {
        if self.full || self.out.len() + t.len() > self.max {
            self.full = true;
            return false;
        }
        self.out.push_str(t);
        true
    }

    fn string(&mut self, s: &str) -> bool {
        let shown = cut(s, self.string_max);
        let text = if shown.len() < s.len() {
            format!("{shown}…(+{} bytes)", s.len() - shown.len())
        } else {
            shown.to_owned()
        };
        let quoted = serde_json::to_string(&text).unwrap_or_default();
        self.token(&quoted)
    }

    fn object(&mut self, map: &Map<String, Value>, depth: usize) -> bool {
        if !self.token("{") {
            return false;
        }
        for (i, (k, v)) in map.iter().enumerate() {
            if (i > 0 && !self.token(",")) || !self.string(k) || !self.token(":") {
                return false;
            }
            if !self.value(v, depth + 1) {
                return false;
            }
        }
        self.token("}")
    }

    fn value(&mut self, v: &Value, depth: usize) -> bool {
        if depth > MAX_RENDER_DEPTH && matches!(v, Value::Array(_) | Value::Object(_)) {
            return self.token("\"…(nested)\"");
        }
        match v {
            Value::Null => self.token("null"),
            Value::Bool(b) => self.token(if *b { "true" } else { "false" }),
            Value::Number(n) => self.token(&n.to_string()),
            Value::String(s) => self.string(s),
            Value::Array(items) => {
                if !self.token("[") {
                    return false;
                }
                for (i, item) in items.iter().enumerate() {
                    if (i > 0 && !self.token(",")) || !self.value(item, depth + 1) {
                        return false;
                    }
                }
                self.token("]")
            }
            Value::Object(map) => self.object(map, depth),
        }
    }
}
