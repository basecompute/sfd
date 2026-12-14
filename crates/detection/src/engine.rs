//! The windowing engine: event-time windows keyed per entity, closed on the watermark, with
//! bounded, deterministic state in [`ScopedState`].

use std::collections::BTreeMap;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sfd_contracts::common::{EntityRef, TimeRange};
use sfd_contracts::{
    Classification, DedupeKey, DetectorId, EntityId, EntityType, Event, EventId, EventKind,
    SignalType, SourceId,
};
use sfd_core::processor::{ClassifiedEvent, DataGap};
use sfd_plugins::{
    Detector, DetectorDescriptor, DetectorInput, EvidenceDraft, ObservationDraft, PluginError,
    ScopedState,
};

use crate::codec::{
    Codec, DecodeError, Reader, Writer, decode_opt_class, encode_opt_class, join_opt,
};
use crate::config::{ConfigError, DurationSpec, Filter, KeyInstance, KeySpec, Predicate};
use crate::window::WindowSpec;

const FORMAT: u8 = 2;
const META_FORMAT: u8 = 3;
const MAX_KEY_SOURCES: usize = 8;
const MAX_WINDOW_SOURCES: usize = 4;
const MAX_TRACKED_SOURCES: usize = 256;
const MAX_GAPS_PER_SOURCE: usize = 16;
const SCAN_PAGE: usize = 128;

/// How corrections are treated (see the module docs).
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Default,
    serde::Deserialize,
    serde::Serialize,
    schemars::JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum CorrectionPolicy {
    /// Applied to history and counted, never added to a window.
    #[default]
    Ignore,
    /// An on-time correction joins its window like any event.
    Include,
}

/// Engine settings shared by every windowed detector.
#[derive(Debug, Clone, PartialEq)]
pub struct EngineConfig {
    pub kinds: Vec<EventKind>,
    pub key: KeySpec,
    pub window: WindowSpec,
    pub filter: Filter,
    pub predicates: Vec<Predicate>,
    pub key_ttl_ms: i64,
    pub max_keys: u64,
    pub source_skew_ms: i64,
    pub max_future_skew_ms: i64,
    pub fill_empty_ms: Option<i64>,
    pub max_open_windows: usize,
    pub evidence_samples: usize,
    pub corrections: CorrectionPolicy,
}

impl EngineConfig {
    pub const DEFAULT_MAX_KEYS: u64 = 100_000;
    pub const DEFAULT_SOURCE_SKEW: DurationSpec = DurationSpec::hours(1);
    pub const DEFAULT_MAX_FUTURE_SKEW: DurationSpec = DurationSpec::mins(15);
    pub const DEFAULT_EVIDENCE_SAMPLES: usize = 3;

    pub fn default_max_future_skew(source_skew_ms: i64) -> i64 {
        Self::DEFAULT_MAX_FUTURE_SKEW
            .as_millis()
            .min(source_skew_ms / 2)
            .max(1)
    }

    /// Default key TTL: the larger of 7 days and 4 windows.
    pub fn default_ttl(window: &WindowSpec) -> i64 {
        (DurationSpec::days(7).as_millis()).max(window.size_ms * 4)
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.kinds.is_empty() {
            return Err(ConfigError::new(
                "kinds",
                "at least one input event kind is required (`kinds` or `signal`)",
            ));
        }
        self.key.validate("key")?;
        let min_ttl = 2 * self.window.size_ms + self.fill_empty_ms.unwrap_or(0);
        if self.key_ttl_ms < min_ttl {
            return Err(ConfigError::new(
                "key_ttl",
                format!(
                    "must be at least twice the window plus fill_empty_windows ({}ms)",
                    min_ttl
                ),
            ));
        }
        if self.max_keys == 0 {
            return Err(ConfigError::new("max_keys", "must be at least 1"));
        }
        if self.source_skew_ms < 0 {
            return Err(ConfigError::new("source_skew", "must not be negative"));
        }
        if self.max_future_skew_ms <= 0 {
            return Err(ConfigError::new("max_future_skew", "must be positive"));
        }
        if self.source_skew_ms > 0 && self.max_future_skew_ms >= self.source_skew_ms {
            return Err(ConfigError::new(
                "max_future_skew",
                "must be smaller than source_skew, so that a source at the future bound cannot \
                 release a current one",
            ));
        }
        if self.evidence_samples > 16 {
            return Err(ConfigError::new("evidence_samples", "must be at most 16"));
        }
        if let Some(f) = self.fill_empty_ms
            && f <= 0
        {
            return Err(ConfigError::new("fill_empty_windows", "must be positive"));
        }
        let overlap = (self.window.size_ms / self.window.hop_ms) as usize;
        if self.max_open_windows < overlap {
            return Err(ConfigError::new(
                "max_open_windows",
                "must allow the windows of one event",
            ));
        }
        Ok(())
    }

    fn evict_bucket_ms(&self) -> i64 {
        (self.key_ttl_ms / 64).max(1000)
    }
}

/// What a detector does with windows.
pub trait WindowLogic: Send + Sync + 'static {
    type Item: Clone + Send + Sync;
    type Acc: Codec + Default + Clone + Send + Sync;
    type State: Codec + Clone + Send + Sync;

    fn new_state(&self) -> Self::State;

    /// The event's contribution, or `None` if it has none (e.g. the field is missing).
    fn extract(&self, event: &Event) -> Option<Self::Item>;

    /// Minimal excerpt of an event for evidence (only the fields that support the claim).
    fn excerpt(&self, item: &Self::Item) -> serde_json::Value;

    fn accumulate(&self, acc: &mut Self::Acc, item: &Self::Item, event_time_ms: i64);

    /// A late event or an ignored correction: apply to history if the detector supports it.
    fn on_history(&self, _state: &mut Self::State, _item: &Self::Item, _event_time_ms: i64) {}

    /// A window closed.
    fn on_close(
        &self,
        cx: &CloseContext<'_>,
        state: &mut Self::State,
        acc: Self::Acc,
    ) -> Vec<ObservationDraft>;

    /// Whether the engine should materialise empty windows (`fill_empty_ms`).
    fn fills_empty(&self) -> bool {
        false
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Sample {
    pub event_time_ms: i64,
    pub event_id: EventId,
    pub source_id: SourceId,
    pub classification: Classification,
    pub excerpt: String,
}

/// Everything the logic knows about a closing window.
pub struct CloseContext<'a> {
    pub detector_id: &'a DetectorId,
    pub key: &'a str,
    pub entities: &'a [EntityRef],
    pub start_ms: i64,
    pub end_ms: i64,
    pub events: u64,
    pub classification: Option<Classification>,
    pub samples: &'a [Sample],
    pub window_sources: &'a [SourceId],
    pub key_sources: &'a [SourceId],
    pub incomplete: Option<String>,
    pub late_events: u32,
    pub corrections: u32,
    pub watermark_ms: i64,
    pub population: &'a std::cell::RefCell<crate::population::Population>,
}

pub fn to_time(ms: i64) -> DateTime<Utc> {
    DateTime::from_timestamp_millis(ms).unwrap_or(DateTime::<Utc>::MIN_UTC)
}

impl CloseContext<'_> {
    pub fn time_range(&self) -> TimeRange {
        TimeRange {
            start: to_time(self.start_ms),
            end: to_time(self.end_ms),
        }
    }

    pub fn time_range_from(&self, start_ms: i64) -> TimeRange {
        TimeRange {
            start: to_time(start_ms.min(self.end_ms)),
            end: to_time(self.end_ms),
        }
    }

    /// One evidence draft per sample event.
    pub fn sample_evidence(&self) -> Vec<EvidenceDraft> {
        self.samples
            .iter()
            .map(|s| EvidenceDraft {
                source_id: s.source_id.clone(),
                event_id: Some(s.event_id.clone()),
                time_range: None,
                excerpt: serde_json::from_str(&s.excerpt).ok(),
                classification: s.classification,
            })
            .collect()
    }

    pub fn aggregate_evidence(
        &self,
        range: Option<TimeRange>,
        excerpt: serde_json::Value,
        classification: Classification,
    ) -> Vec<EvidenceDraft> {
        let sources: &[SourceId] = if self.window_sources.is_empty() {
            self.key_sources
        } else {
            self.window_sources
        };
        sources
            .iter()
            .take(MAX_WINDOW_SOURCES)
            .map(|s| EvidenceDraft {
                source_id: s.clone(),
                event_id: None,
                time_range: Some(range.unwrap_or_else(|| self.time_range())),
                excerpt: Some(excerpt.clone()),
                classification,
            })
            .collect()
    }

    /// Standard attributes every built-in observation carries.
    pub fn base_attributes(&self) -> sfd_contracts::Attributes {
        let mut a = sfd_contracts::Attributes::new();
        a.insert("key".into(), self.key.into());
        a.insert("window_events".into(), self.events.into());
        if self.late_events > 0 {
            a.insert("late_events".into(), self.late_events.into());
        }
        if self.corrections > 0 {
            a.insert("corrections".into(), self.corrections.into());
        }
        a
    }

    /// A dedupe key `<detector>:<key>:<suffix>`, hashed if it would exceed the limit.
    pub fn dedupe_key(&self, suffix: &str) -> DedupeKey {
        dedupe_key(self.detector_id, self.key, suffix)
    }
}

pub fn dedupe_key(detector: &DetectorId, key: &str, suffix: &str) -> DedupeKey {
    let plain = |s: &str| !s.chars().any(char::is_control) && s.trim() == s;
    let readable = format!("{detector}:{key}:{suffix}");
    if readable.len() <= 400
        && !key.is_empty()
        && !suffix.is_empty()
        && !key.starts_with('#')
        && !suffix.contains(':')
        && plain(key)
        && plain(suffix)
        && let Ok(k) = DedupeKey::new(readable)
    {
        return k;
    }
    let mut encoded = Vec::new();
    for part in [
        "sfd.detection.dedupe_key.v2",
        detector.as_str(),
        key,
        suffix,
    ] {
        encoded.extend_from_slice(&(part.len() as u64).to_be_bytes());
        encoded.extend_from_slice(part.as_bytes());
    }
    let hash = sfd_contracts::canonical::sha256_hex(&encoded);
    let hint = !suffix.is_empty() && suffix.len() <= 64 && !suffix.contains(':') && plain(suffix);
    let text = if hint {
        format!("{detector}:#{hash}:{suffix}")
    } else {
        format!("{detector}:#{hash}")
    };
    DedupeKey::new(text).expect("detector id, hex and a plain suffix form a valid dedupe key")
}

/// Engine counters (part of the meta record).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Counters {
    pub events: u64,
    pub late: u64,
    pub corrections: u64,
    pub filtered: u64,
    pub unkeyed: u64,
    pub no_value: u64,
    pub window_overflow: u64,
    pub windows_closed: u64,
    pub incomplete_windows: u64,
    pub evicted_ttl: u64,
    pub evicted_cap: u64,
    pub key_collisions: u64,
    pub future_rejected: u64,
    pub implausible_watermarks: u64,
}

impl Counters {
    fn fields(&self) -> [u64; 14] {
        [
            self.events,
            self.late,
            self.corrections,
            self.filtered,
            self.unkeyed,
            self.no_value,
            self.window_overflow,
            self.windows_closed,
            self.incomplete_windows,
            self.evicted_ttl,
            self.evicted_cap,
            self.key_collisions,
            self.future_rejected,
            self.implausible_watermarks,
        ]
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct GapInterval {
    id: i64,
    start: i64,
    end: Option<i64>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct SourceMeta {
    wm: Option<i64>,
    max_t: Option<i64>,
    gaps: Vec<GapInterval>,
    lag: Option<i64>,
}

/// The engine's per-detector record.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Meta {
    pub watermark: Option<i64>,
    sources: BTreeMap<SourceId, SourceMeta>,
    pub key_count: u64,
    next_close: Option<i64>,
    next_evict: Option<i64>,
    pub counters: Counters,
}

impl Codec for Meta {
    fn encode(&self, w: &mut Writer) {
        w.u8(META_FORMAT);
        w.opt_i64(self.watermark);
        w.usize(self.sources.len());
        for (s, m) in &self.sources {
            w.str(s.as_str());
            w.opt_i64(m.wm);
            w.opt_i64(m.max_t);
            w.usize(m.gaps.len());
            for g in &m.gaps {
                w.i64(g.id);
                w.i64(g.start);
                w.opt_i64(g.end);
            }
            w.opt_i64(m.lag);
        }
        w.u64(self.key_count);
        w.opt_i64(self.next_close);
        w.opt_i64(self.next_evict);
        for c in self.counters.fields() {
            w.u64(c);
        }
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let format = check_format(r, &[2, META_FORMAT])?;
        let watermark = r.opt_i64()?;
        let n = r.len()?;
        let mut sources = BTreeMap::new();
        for _ in 0..n {
            let s = source_id(r.str()?)?;
            let wm = r.opt_i64()?;
            let max_t = r.opt_i64()?;
            let g = r.len()?;
            let mut gaps = Vec::with_capacity(g);
            for _ in 0..g {
                gaps.push(GapInterval {
                    id: r.i64()?,
                    start: r.i64()?,
                    end: r.opt_i64()?,
                });
            }
            let lag = if format >= 3 { r.opt_i64()? } else { None };
            sources.insert(
                s,
                SourceMeta {
                    wm,
                    max_t,
                    gaps,
                    lag,
                },
            );
        }
        let key_count = r.u64()?;
        let next_close = r.opt_i64()?;
        let next_evict = r.opt_i64()?;
        let mut f = [0u64; 14];
        let n = if format >= 3 { 14 } else { 12 };
        for x in f.iter_mut().take(n) {
            *x = r.u64()?;
        }
        let counters = Counters {
            events: f[0],
            late: f[1],
            corrections: f[2],
            filtered: f[3],
            unkeyed: f[4],
            no_value: f[5],
            window_overflow: f[6],
            windows_closed: f[7],
            incomplete_windows: f[8],
            evicted_ttl: f[9],
            evicted_cap: f[10],
            key_collisions: f[11],
            future_rejected: f[12],
            implausible_watermarks: f[13],
        };
        Ok(Self {
            watermark,
            sources,
            key_count,
            next_close,
            next_evict,
            counters,
        })
    }
}

fn check_format(r: &mut Reader<'_>, accepted: &[u8]) -> Result<u8, DecodeError> {
    let f = r.u8()?;
    if !accepted.contains(&f) {
        return Err(DecodeError::new(format!("unsupported state format {f}")));
    }
    Ok(f)
}

fn source_id(s: String) -> Result<SourceId, DecodeError> {
    SourceId::new(s).map_err(|e| DecodeError::new(e.to_string()))
}

pub(crate) fn encode_entity(w: &mut Writer, e: &EntityRef) {
    w.str(e.entity_type.as_str());
    w.str(e.id.as_str());
}

pub(crate) fn decode_entity(r: &mut Reader<'_>) -> Result<EntityRef, DecodeError> {
    let t = EntityType::new(r.str()?).map_err(|e| DecodeError::new(e.to_string()))?;
    let id = EntityId::new(r.str()?).map_err(|e| DecodeError::new(e.to_string()))?;
    Ok(EntityRef::new(t, id))
}

impl Codec for Sample {
    fn encode(&self, w: &mut Writer) {
        w.i64(self.event_time_ms);
        w.str(self.event_id.as_str());
        w.str(self.source_id.as_str());
        w.class(self.classification);
        w.str(&self.excerpt);
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            event_time_ms: r.i64()?,
            event_id: EventId::new(r.str()?).map_err(|e| DecodeError::new(e.to_string()))?,
            source_id: source_id(r.str()?)?,
            classification: r.class()?,
            excerpt: r.str()?,
        })
    }
}

#[derive(Debug, Clone, PartialEq)]
struct OpenWindow<A> {
    start: i64,
    events: u64,
    class: Option<Classification>,
    sources: Vec<SourceId>,
    samples: Vec<Sample>,
    acc: A,
}

#[derive(Debug, Clone, PartialEq)]
struct KeyRecord<S, A> {
    key: String,
    entities: Vec<EntityRef>,
    first_seen: i64,
    last_seen: i64,
    sources: Vec<SourceId>,
    late: u32,
    corrections: u32,
    closed_upto: Option<i64>,
    windows: Vec<OpenWindow<A>>,
    state: S,
}

impl<S: Codec, A: Codec> Codec for KeyRecord<S, A> {
    fn encode(&self, w: &mut Writer) {
        w.u8(FORMAT);
        w.str(&self.key);
        w.usize(self.entities.len());
        for e in &self.entities {
            encode_entity(w, e);
        }
        w.i64(self.first_seen);
        w.i64(self.last_seen);
        w.usize(self.sources.len());
        for s in &self.sources {
            w.str(s.as_str());
        }
        w.u32(self.late);
        w.u32(self.corrections);
        w.opt_i64(self.closed_upto);
        w.usize(self.windows.len());
        for win in &self.windows {
            w.i64(win.start);
            w.u64(win.events);
            encode_opt_class(w, win.class);
            w.usize(win.sources.len());
            for s in &win.sources {
                w.str(s.as_str());
            }
            w.usize(win.samples.len());
            for s in &win.samples {
                s.encode(w);
            }
            win.acc.encode(w);
        }
        self.state.encode(w);
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        check_format(r, &[FORMAT])?;
        let key = r.str()?;
        let n = r.len()?;
        let mut entities = Vec::with_capacity(n);
        for _ in 0..n {
            entities.push(decode_entity(r)?);
        }
        let first_seen = r.i64()?;
        let last_seen = r.i64()?;
        let n = r.len()?;
        let mut sources = Vec::with_capacity(n);
        for _ in 0..n {
            sources.push(source_id(r.str()?)?);
        }
        let late = r.u32()?;
        let corrections = r.u32()?;
        let closed_upto = r.opt_i64()?;
        let n = r.len()?;
        let mut windows = Vec::with_capacity(n);
        for _ in 0..n {
            let start = r.i64()?;
            let events = r.u64()?;
            let class = decode_opt_class(r)?;
            let m = r.len()?;
            let mut ws = Vec::with_capacity(m);
            for _ in 0..m {
                ws.push(source_id(r.str()?)?);
            }
            let m = r.len()?;
            let mut samples = Vec::with_capacity(m);
            for _ in 0..m {
                samples.push(Sample::decode(r)?);
            }
            let acc = A::decode(r)?;
            windows.push(OpenWindow {
                start,
                events,
                class,
                sources: ws,
                samples,
                acc,
            });
        }
        let state = S::decode(r)?;
        Ok(Self {
            key,
            entities,
            first_seen,
            last_seen,
            sources,
            late,
            corrections,
            closed_upto,
            windows,
            state,
        })
    }
}

fn insert_sorted_capped<T: Ord + Clone>(v: &mut Vec<T>, x: &T, cap: usize) {
    if let Err(pos) = v.binary_search(x) {
        if v.len() < cap {
            v.insert(pos, x.clone());
        } else if pos < v.len() {
            v.insert(pos, x.clone());
            v.pop();
        }
    }
}

fn ts_hex(ms: i64) -> String {
    format!("{:016x}", (ms as u64) ^ (1u64 << 63))
}

fn parse_ts_hex(s: &str) -> Option<i64> {
    u64::from_str_radix(s, 16)
        .ok()
        .map(|u| (u ^ (1u64 << 63)) as i64)
}

fn record_key(hash: u64) -> String {
    format!("k/{hash:016x}")
}

fn close_key(end: i64, hash: u64) -> String {
    format!("c/{}/{hash:016x}", ts_hex(end))
}

fn evict_key(bucket: i64, hash: u64) -> String {
    format!("e/{}/{hash:016x}", ts_hex(bucket))
}

fn parse_index_key(k: &str) -> Option<(i64, u64)> {
    let mut parts = k.splitn(3, '/');
    let _prefix = parts.next()?;
    let ts = parse_ts_hex(parts.next()?)?;
    let hash = u64::from_str_radix(parts.next()?, 16).ok()?;
    Some((ts, hash))
}

pub(crate) fn ms(t: DateTime<Utc>) -> i64 {
    t.timestamp_millis()
}

fn corrupt(e: DecodeError) -> PluginError {
    PluginError::State(e.to_string())
}

/// A [`Detector`] built from an [`EngineConfig`] and a [`WindowLogic`].
pub struct WindowedDetector<L: WindowLogic> {
    descriptor: DetectorDescriptor,
    cfg: EngineConfig,
    logic: L,
}

impl<L: WindowLogic> WindowedDetector<L> {
    pub fn new(
        id: DetectorId,
        version: impl Into<String>,
        signals: Vec<SignalType>,
        cfg: EngineConfig,
        logic: L,
    ) -> Result<Self, ConfigError> {
        cfg.validate()?;
        Ok(Self {
            descriptor: DetectorDescriptor {
                id,
                version: version.into(),
                required_kinds: cfg.kinds.clone(),
                optional_kinds: Vec::new(),
                signals,
            },
            cfg,
            logic,
        })
    }

    pub fn engine_config(&self) -> &EngineConfig {
        &self.cfg
    }

    pub fn logic(&self) -> &L {
        &self.logic
    }

    /// Reads the population sample (and the learning counters) from a state handle.
    pub async fn population(
        state: &mut dyn ScopedState,
    ) -> Result<crate::population::Population, PluginError> {
        match state.get("p").await? {
            None => Ok(crate::population::Population::default()),
            Some(b) => crate::population::Population::from_bytes(&b).map_err(corrupt),
        }
    }

    /// Reads the meta record (watermark, key count, counters) from a state handle.
    pub async fn meta(state: &mut dyn ScopedState) -> Result<Meta, PluginError> {
        load_meta(state).await
    }
}

async fn load_meta(state: &mut dyn ScopedState) -> Result<Meta, PluginError> {
    match state.get("m").await? {
        None => Ok(Meta::default()),
        Some(b) => Meta::from_bytes(&b).map_err(corrupt),
    }
}

#[async_trait]
impl<L: WindowLogic> Detector for WindowedDetector<L> {
    fn descriptor(&self) -> &DetectorDescriptor {
        &self.descriptor
    }

    async fn evaluate(
        &self,
        input: &DetectorInput<'_>,
        state: &mut dyn ScopedState,
    ) -> Result<Vec<ObservationDraft>, PluginError> {
        let meta = load_meta(state).await?;
        let population = match state.get("p").await? {
            None => crate::population::Population::default(),
            Some(b) => crate::population::Population::from_bytes(&b).map_err(corrupt)?,
        };
        let mut run = Run {
            population: std::cell::RefCell::new(population),
            det: self,
            state,
            meta,
            cache: BTreeMap::new(),
            drafts: Vec::new(),
            scheduled: None,
            horizon: ms(input.clock.now()).saturating_add(self.cfg.max_future_skew_ms),
        };
        let (at_start, at_event) = position_gaps(input.events, input.gaps);
        for gap in at_start {
            run.on_gap(gap, None, false).await?;
        }
        for (i, ev) in input.events.iter().enumerate() {
            if let Some(gaps) = at_event.get(&i) {
                let resumed = ms(ev.event.event_time);
                for (j, gap) in gaps.iter().enumerate() {
                    let data_driven = gap.resumed_at.is_none()
                        && gaps.get(j + 1).is_some_and(|c| {
                            c.resumed_at.is_some()
                                && c.source_id == gap.source_id
                                && c.last_ingest_time == gap.last_ingest_time
                        });
                    run.on_gap(gap, Some(resumed), data_driven).await?;
                }
            }
            run.event(ev).await?;
        }
        run.flush().await?;
        Ok(run.drafts)
    }
}

fn position_gaps<'g>(
    events: &[ClassifiedEvent],
    gaps: &'g [DataGap],
) -> (Vec<&'g DataGap>, BTreeMap<usize, Vec<&'g DataGap>>) {
    let resume_idx = |g: &DataGap| -> Option<usize> {
        let r = g.resumed_at?;
        events
            .iter()
            .position(|e| e.event.source_id == g.source_id && e.event.ingest_time == r)
    };
    let mut at_start = Vec::new();
    let mut at_event: BTreeMap<usize, Vec<&DataGap>> = BTreeMap::new();
    for (i, g) in gaps.iter().enumerate() {
        let idx = if g.resumed_at.is_some() {
            resume_idx(g)
        } else {
            gaps.get(i + 1)
                .filter(|c| {
                    c.resumed_at.is_some()
                        && c.source_id == g.source_id
                        && c.last_ingest_time == g.last_ingest_time
                })
                .and_then(resume_idx)
        };
        match idx {
            Some(i) => at_event.entry(i).or_default().push(g),
            None => at_start.push(g),
        }
    }
    (at_start, at_event)
}

struct Slot<S, A> {
    rec: Option<KeyRecord<S, A>>,
    dirty: bool,
}

type Rec<L> = KeyRecord<<L as WindowLogic>::State, <L as WindowLogic>::Acc>;

struct Run<'a, 's, L: WindowLogic> {
    det: &'a WindowedDetector<L>,
    state: &'s mut dyn ScopedState,
    meta: Meta,
    cache: BTreeMap<u64, Slot<L::State, L::Acc>>,
    drafts: Vec<ObservationDraft>,
    scheduled: Option<i64>,
    horizon: i64,
    population: std::cell::RefCell<crate::population::Population>,
}

impl<L: WindowLogic> Run<'_, '_, L> {
    fn cfg(&self) -> &EngineConfig {
        &self.det.cfg
    }

    fn source_entry(&mut self, s: &SourceId) -> &mut SourceMeta {
        if !self.meta.sources.contains_key(s) && self.meta.sources.len() >= MAX_TRACKED_SOURCES {
            let victim = self
                .meta
                .sources
                .iter()
                .min_by(|a, b| a.1.wm.cmp(&b.1.wm).then(a.0.cmp(b.0)))
                .map(|(k, _)| k.clone());
            if let Some(v) = victim {
                self.meta.sources.remove(&v);
            }
        }
        self.meta.sources.entry(s.clone()).or_default()
    }

    fn is_idle(sm: &SourceMeta) -> bool {
        sm.gaps.iter().any(|g| g.end.is_none())
    }

    fn max_watermark(&self) -> Option<i64> {
        self.meta.sources.values().filter_map(|s| s.wm).max()
    }

    fn released(&self, sm: &SourceMeta) -> bool {
        if Self::is_idle(sm) {
            return true;
        }
        match (sm.wm, self.max_watermark()) {
            (Some(w), Some(max)) => w < max.saturating_sub(self.cfg().source_skew_ms),
            _ => false,
        }
    }

    fn key_released(&self, sources: &[SourceId]) -> bool {
        let mut any_idle = false;
        for s in sources {
            match self.meta.sources.get(s) {
                Some(sm) if self.released(sm) => any_idle |= Self::is_idle(sm),
                _ => return false,
            }
        }
        any_idle
    }

    async fn on_gap(
        &mut self,
        gap: &DataGap,
        resumed_ms: Option<i64>,
        data_driven: bool,
    ) -> Result<(), PluginError> {
        // Gaps of sources that never delivered an event of our kinds are irrelevant.
        if !self.meta.sources.contains_key(&gap.source_id) {
            return Ok(());
        }
        self.apply_gap(gap, resumed_ms);
        if gap.resumed_at.is_some() || data_driven {
            return Ok(());
        }
        let w = ms(gap.watermark_after);
        if w > self.horizon {
            self.meta.counters.implausible_watermarks += 1;
        } else if let Some(sm) = self.meta.sources.get_mut(&gap.source_id) {
            sm.wm = Some(sm.wm.map_or(w, |x| x.max(w)));
        }
        self.advance().await?;
        self.close_released(&gap.source_id).await
    }

    async fn close_released(&mut self, source: &SourceId) -> Result<(), PluginError> {
        let wm = self.meta.watermark;
        let mut after: Option<String> = None;
        loop {
            let page = self.state.scan("c/", after.as_deref(), SCAN_PAGE).await?;
            if page.is_empty() {
                return Ok(());
            }
            for (k, _) in page {
                after = Some(k.clone());
                let Some((end, hash)) = parse_index_key(&k) else {
                    continue;
                };
                self.ensure_loaded(hash).await?;
                let release = match self.cache.get(&hash).and_then(|s| s.rec.as_ref()) {
                    Some(rec) => rec.sources.contains(source) && self.key_released(&rec.sources),
                    None => false,
                };
                if release {
                    self.state.delete(&k).await?;
                    self.close_one(hash, end, wm.unwrap_or(end).max(end), true)
                        .await?;
                }
            }
        }
    }

    fn apply_gap(&mut self, gap: &DataGap, resumed_ms: Option<i64>) {
        let id = ms(gap.last_ingest_time);
        let start = ms(gap.last_event_time);
        let idle_ms = (ms(gap.idle_deadline) - id).max(0);
        let end = gap.resumed_at.map(|r| match resumed_ms {
            Some(t) => t.max(start),
            None => start.saturating_add((ms(r) - id).max(0)),
        });
        let delay_only = end.is_some_and(|e| e - start < idle_ms);
        let sm = self.source_entry(&gap.source_id);
        if delay_only {
            sm.gaps.retain(|g| g.id != id);
            return;
        }
        match sm.gaps.iter_mut().find(|g| g.id == id) {
            Some(g) => {
                if end.is_some() {
                    g.end = end;
                }
            }
            None => {
                sm.gaps.push(GapInterval { id, start, end });
                sm.gaps.sort_by_key(|g| (g.start, g.id));
                while sm.gaps.len() > MAX_GAPS_PER_SOURCE {
                    let b = sm.gaps.remove(1);
                    let a = &mut sm.gaps[0];
                    a.end = match (a.end, b.end) {
                        (Some(x), Some(y)) => Some(x.max(y)),
                        _ => None,
                    };
                }
            }
        }
    }

    fn candidate_watermark(&self) -> Option<i64> {
        self.meta
            .sources
            .values()
            .filter(|sm| !self.released(sm))
            .filter_map(|s| s.wm)
            .min()
    }

    fn incompleteness(&self, sources: &[SourceId], start: i64, end: i64) -> Option<String> {
        for s in sources {
            let Some(sm) = self.meta.sources.get(s) else {
                continue;
            };
            let covered = sm.wm.max(sm.max_t);
            if covered.is_none_or(|c| c < end) {
                return Some(format!("source {s} has not reported up to the window end"));
            }
            for g in &sm.gaps {
                if g.start < end && g.end.is_none_or(|e| e > start) {
                    return Some(format!("data gap in source {s}"));
                }
            }
        }
        None
    }

    async fn event(&mut self, ce: &ClassifiedEvent) -> Result<(), PluginError> {
        let ev = &ce.event;
        if !self.cfg().kinds.contains(&ev.kind) {
            return Ok(());
        }
        let t = ms(ev.event_time);
        if t > self.horizon {
            self.meta.counters.future_rejected += 1;
            return Ok(());
        }
        // Watermark first: windows that close at the watermark applied to this event cannot contain
        // it.
        let horizon = self.horizon;
        let mut implausible = false;
        let source_late = {
            let sm = self.source_entry(&ev.source_id);
            match ce.watermark.map(ms) {
                None => false,
                Some(w) if w <= horizon => {
                    if let Some(m) = sm.max_t {
                        sm.lag = Some((m - w).max(0));
                    }
                    sm.wm = Some(sm.wm.map_or(w, |x| x.max(w)));
                    ce.is_late()
                }
                Some(_) => {
                    implausible = true;
                    let own = sm.max_t.map(|m| m - sm.lag.unwrap_or(0));
                    if let Some(w) = own {
                        sm.wm = Some(sm.wm.map_or(w, |x| x.max(w)));
                    }
                    own.is_some_and(|w| t < w)
                }
            }
        };
        if implausible {
            self.meta.counters.implausible_watermarks += 1;
        }
        self.advance().await?;

        {
            let sm = self.source_entry(&ev.source_id);
            sm.max_t = Some(sm.max_t.map_or(t, |x| x.max(t)));
            for g in sm.gaps.iter_mut().filter(|g| g.end.is_none()) {
                g.end = Some(t.max(g.start));
            }
        }
        self.meta.counters.events += 1;
        if !self.cfg().filter.matches(ev) || !self.cfg().predicates.iter().all(|p| p.matches(ev)) {
            self.meta.counters.filtered += 1;
            return Ok(());
        }
        let keys = self.cfg().key.keys(ev);
        if keys.is_empty() {
            self.meta.counters.unkeyed += 1;
            return Ok(());
        }
        let Some(item) = self.det.logic.extract(ev) else {
            self.meta.counters.no_value += 1;
            return Ok(());
        };
        let late = source_late || self.meta.watermark.is_some_and(|w| t < w);
        let correction_to_history =
            ce.is_correction() && self.cfg().corrections == CorrectionPolicy::Ignore;
        if correction_to_history {
            self.meta.counters.corrections += 1;
        } else if late {
            self.meta.counters.late += 1;
        }
        for key in keys {
            self.apply(&key, ce, &item, t, late, correction_to_history)
                .await?;
        }
        Ok(())
    }

    async fn advance(&mut self) -> Result<(), PluginError> {
        let Some(cand) = self.candidate_watermark() else {
            return Ok(());
        };
        if self.meta.watermark.is_some_and(|w| cand <= w) {
            return Ok(());
        }
        self.meta.watermark = Some(cand);
        self.close_due(cand).await?;
        self.evict_due(cand).await?;
        let horizon = cand - self.cfg().window.size_ms;
        for sm in self.meta.sources.values_mut() {
            sm.gaps.retain(|g| g.end.is_none_or(|e| e > horizon));
        }
        Ok(())
    }

    async fn ensure_loaded(&mut self, hash: u64) -> Result<(), PluginError> {
        if self.cache.contains_key(&hash) {
            return Ok(());
        }
        let rec = match self.state.get(&record_key(hash)).await? {
            None => None,
            Some(b) => Some(Rec::<L>::from_bytes(&b).map_err(corrupt)?),
        };
        self.cache.insert(hash, Slot { rec, dirty: false });
        Ok(())
    }

    async fn apply(
        &mut self,
        key: &KeyInstance,
        ce: &ClassifiedEvent,
        item: &L::Item,
        t: i64,
        late: bool,
        correction_to_history: bool,
    ) -> Result<(), PluginError> {
        let hash = key.hash();
        self.ensure_loaded(hash).await?;
        let exists = self.cache.get(&hash).is_some_and(|s| s.rec.is_some());
        if !exists {
            if self.meta.key_count >= self.cfg().max_keys {
                self.evict_lru(hash).await?;
            }
            let rec = KeyRecord {
                key: key.text.clone(),
                entities: key.entities.clone(),
                first_seen: t,
                last_seen: t,
                sources: Vec::new(),
                late: 0,
                corrections: 0,
                closed_upto: None,
                windows: Vec::new(),
                state: self.det.logic.new_state(),
            };
            self.cache.insert(
                hash,
                Slot {
                    rec: Some(rec),
                    dirty: true,
                },
            );
            self.meta.key_count += 1;
            let b = self.bucket(t);
            self.put_evict_index(b, hash).await?;
        }
        let bucket_ms = self.cfg().evict_bucket_ms();
        let cfg_window = self.cfg().window;
        let max_open = self.cfg().max_open_windows;
        let samples_cap = self.cfg().evidence_samples;
        let ev = &ce.event;
        let logic = &self.det.logic;
        let Some(slot) = self.cache.get_mut(&hash) else {
            return Ok(());
        };
        let Some(rec) = slot.rec.as_mut() else {
            return Ok(());
        };
        if rec.key != key.text {
            self.meta.counters.key_collisions += 1;
            return Ok(());
        }
        slot.dirty = true;
        let late = if !late && !correction_to_history && rec.closed_upto.is_some_and(|c| t < c) {
            self.meta.counters.late += 1;
            true
        } else {
            late
        };
        let old_bucket = rec.last_seen.div_euclid(bucket_ms) * bucket_ms;
        rec.last_seen = rec.last_seen.max(t);
        rec.first_seen = rec.first_seen.min(t);
        let new_bucket = rec.last_seen.div_euclid(bucket_ms) * bucket_ms;
        insert_sorted_capped(&mut rec.sources, &ev.source_id, MAX_KEY_SOURCES);

        let mut new_windows: Vec<i64> = Vec::new();
        let mut overflow = 0u64;
        if correction_to_history {
            rec.corrections = rec.corrections.saturating_add(1);
            logic.on_history(&mut rec.state, item, t);
        } else if late {
            rec.late = rec.late.saturating_add(1);
            logic.on_history(&mut rec.state, item, t);
        } else {
            let excerpt = if samples_cap > 0 {
                let mut x = serde_json::Map::new();
                x.insert(
                    "event_time".into(),
                    ev.event_time
                        .to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true)
                        .into(),
                );
                if let serde_json::Value::Object(m) = logic.excerpt(item) {
                    x.extend(m);
                }
                Some(sfd_contracts::canonical::canonical_json(
                    &serde_json::Value::Object(x),
                ))
            } else {
                None
            };
            for start in cfg_window.starts_for(t) {
                let idx = match rec.windows.binary_search_by_key(&start, |w| w.start) {
                    Ok(i) => i,
                    Err(pos) => {
                        if rec.windows.len() >= max_open {
                            overflow += 1;
                            continue;
                        }
                        rec.windows.insert(
                            pos,
                            OpenWindow {
                                start,
                                events: 0,
                                class: None,
                                sources: Vec::new(),
                                samples: Vec::new(),
                                acc: L::Acc::default(),
                            },
                        );
                        new_windows.push(start + cfg_window.size_ms);
                        pos
                    }
                };
                let w = &mut rec.windows[idx];
                w.events += 1;
                w.class = join_opt(w.class, ev.classification);
                insert_sorted_capped(&mut w.sources, &ev.source_id, MAX_WINDOW_SOURCES);
                logic.accumulate(&mut w.acc, item, t);
                if let Some(ex) = &excerpt {
                    let s = Sample {
                        event_time_ms: t,
                        event_id: ev.event_id.clone(),
                        source_id: ev.source_id.clone(),
                        classification: ev.classification,
                        excerpt: ex.clone(),
                    };
                    let pos = w.samples.binary_search_by(|x| {
                        (x.event_time_ms, x.event_id.as_str())
                            .cmp(&(s.event_time_ms, s.event_id.as_str()))
                    });
                    if let Err(pos) = pos
                        && pos < samples_cap
                    {
                        w.samples.insert(pos, s);
                        w.samples.truncate(samples_cap);
                    }
                }
            }
        }
        self.meta.counters.window_overflow += overflow;
        for end in new_windows {
            self.put_close_index(end, hash).await?;
        }
        if new_bucket != old_bucket {
            self.state.delete(&evict_key(old_bucket, hash)).await?;
            self.put_evict_index(new_bucket, hash).await?;
        }
        Ok(())
    }

    fn bucket(&self, t: i64) -> i64 {
        let b = self.cfg().evict_bucket_ms();
        t.div_euclid(b) * b
    }

    async fn put_close_index(&mut self, end: i64, hash: u64) -> Result<(), PluginError> {
        self.meta.next_close = Some(self.meta.next_close.map_or(end, |n| n.min(end)));
        self.scheduled = Some(self.scheduled.map_or(end, |n| n.min(end)));
        self.state.put(&close_key(end, hash), &[]).await
    }

    async fn put_evict_index(&mut self, bucket: i64, hash: u64) -> Result<(), PluginError> {
        self.meta.next_evict = Some(self.meta.next_evict.map_or(bucket, |n| n.min(bucket)));
        self.state.put(&evict_key(bucket, hash), &[]).await
    }

    async fn close_due(&mut self, wm: i64) -> Result<(), PluginError> {
        if self.meta.next_close.is_none_or(|n| n > wm) {
            return Ok(());
        }
        'scan: loop {
            self.scheduled = None;
            let page = self.state.scan("c/", None, SCAN_PAGE).await?;
            if page.is_empty() {
                self.meta.next_close = None;
                return Ok(());
            }
            for (k, _) in page {
                let Some((end, hash)) = parse_index_key(&k) else {
                    self.state.delete(&k).await?;
                    continue;
                };
                if end > wm {
                    let floor = self.scheduled.map_or(end, |s| s.min(end));
                    if floor <= wm {
                        continue 'scan;
                    }
                    self.meta.next_close = Some(floor);
                    return Ok(());
                }
                self.state.delete(&k).await?;
                self.close_one(hash, end, wm, false).await?;
            }
        }
    }

    async fn close_one(
        &mut self,
        hash: u64,
        end: i64,
        wm: i64,
        at_gap_open: bool,
    ) -> Result<(), PluginError> {
        self.ensure_loaded(hash).await?;
        let size = self.cfg().window.size_ms;
        let hop = self.cfg().window.hop_ms;
        let start = end - size;
        let fill = if self.det.logic.fills_empty() {
            self.cfg().fill_empty_ms
        } else {
            None
        };
        let Some(rec) = self.cache.get(&hash).and_then(|s| s.rec.as_ref()) else {
            return Ok(());
        };
        let Some(idx) = rec.windows.iter().position(|w| w.start == start) else {
            return Ok(());
        };
        let incomplete = self.incompleteness(&rec.sources, start, end).map(|r| {
            if at_gap_open {
                format!("{r}; closed when the source went idle")
            } else {
                r
            }
        });
        let fill = fill.filter(|_| !self.key_released(&rec.sources));
        let det = self.det;
        let (drafts, schedule) = {
            let population = &self.population;
            let Some(slot) = self.cache.get_mut(&hash) else {
                return Ok(());
            };
            slot.dirty = true;
            let Some(rec) = slot.rec.as_mut() else {
                return Ok(());
            };
            let win = rec.windows.remove(idx);
            rec.closed_upto = Some(rec.closed_upto.map_or(end, |c| c.max(end)));
            let cx = CloseContext {
                detector_id: &det.descriptor.id,
                key: &rec.key,
                entities: &rec.entities,
                start_ms: start,
                end_ms: end,
                events: win.events,
                classification: win.class,
                samples: &win.samples,
                window_sources: &win.sources,
                key_sources: &rec.sources,
                incomplete: incomplete.clone(),
                late_events: rec.late,
                corrections: rec.corrections,
                watermark_ms: wm,
                population,
            };
            let drafts = det.logic.on_close(&cx, &mut rec.state, win.acc);
            if !drafts.is_empty() {
                rec.late = 0;
                rec.corrections = 0;
            }
            let mut schedule = None;
            if let Some(h) = fill {
                let next = start + hop;
                if !rec.windows.iter().any(|w| w.start == next)
                    && next < rec.last_seen.saturating_add(h)
                {
                    let pos = rec.windows.partition_point(|w| w.start < next);
                    rec.windows.insert(
                        pos,
                        OpenWindow {
                            start: next,
                            events: 0,
                            class: None,
                            sources: Vec::new(),
                            samples: Vec::new(),
                            acc: L::Acc::default(),
                        },
                    );
                    schedule = Some(next + size);
                }
            }
            (drafts, schedule)
        };
        self.drafts.extend(drafts);
        self.meta.counters.windows_closed += 1;
        if incomplete.is_some() {
            self.meta.counters.incomplete_windows += 1;
        }
        if let Some(e) = schedule {
            self.put_close_index(e, hash).await?;
        }
        Ok(())
    }

    async fn evict_due(&mut self, wm: i64) -> Result<(), PluginError> {
        let ttl = self.cfg().key_ttl_ms;
        let bucket_ms = self.cfg().evict_bucket_ms();
        let due = |b: i64| b.saturating_add(bucket_ms).saturating_add(ttl) <= wm;
        if self.meta.next_evict.is_none_or(|b| !due(b)) {
            return Ok(());
        }
        let mut after: Option<String> = None;
        let mut kept: Option<i64> = None;
        loop {
            let page = self.state.scan("e/", after.as_deref(), SCAN_PAGE).await?;
            if page.is_empty() {
                self.meta.next_evict = kept;
                return Ok(());
            }
            for (k, _) in page {
                let Some((bucket, hash)) = parse_index_key(&k) else {
                    self.state.delete(&k).await?;
                    continue;
                };
                if !due(bucket) {
                    self.meta.next_evict = Some(kept.map_or(bucket, |k| k.min(bucket)));
                    return Ok(());
                }
                after = Some(k.clone());
                self.ensure_loaded(hash).await?;
                let open = self
                    .cache
                    .get(&hash)
                    .and_then(|s| s.rec.as_ref())
                    .map(|r| !r.windows.is_empty());
                match open {
                    Some(true) => {
                        kept = Some(kept.map_or(bucket, |k| k.min(bucket)));
                        continue;
                    }
                    Some(false) => {
                        self.evict(hash, &k).await?;
                        self.meta.counters.evicted_ttl += 1;
                    }
                    None => {
                        self.state.delete(&k).await?;
                    }
                }
            }
        }
    }

    async fn evict(&mut self, hash: u64, index_key: &str) -> Result<(), PluginError> {
        self.state.delete(index_key).await?;
        let size = self.cfg().window.size_ms;
        if let Some(slot) = self.cache.get_mut(&hash) {
            if let Some(rec) = slot.rec.take() {
                for w in &rec.windows {
                    self.state.delete(&close_key(w.start + size, hash)).await?;
                }
                self.meta.key_count = self.meta.key_count.saturating_sub(1);
            }
            slot.dirty = true;
        }
        Ok(())
    }

    async fn evict_lru(&mut self, except: u64) -> Result<(), PluginError> {
        let mut after: Option<String> = None;
        loop {
            let page = self.state.scan("e/", after.as_deref(), 8).await?;
            if page.is_empty() {
                return Ok(());
            }
            for (k, _) in page {
                after = Some(k.clone());
                let Some((_, hash)) = parse_index_key(&k) else {
                    continue;
                };
                if hash == except {
                    continue;
                }
                self.ensure_loaded(hash).await?;
                self.evict(hash, &k).await?;
                self.meta.counters.evicted_cap += 1;
                return Ok(());
            }
        }
    }

    async fn flush(&mut self) -> Result<(), PluginError> {
        let cache = std::mem::take(&mut self.cache);
        for (hash, slot) in cache {
            if !slot.dirty {
                continue;
            }
            match slot.rec {
                Some(rec) => self.state.put(&record_key(hash), &rec.to_bytes()).await?,
                None => {
                    self.state.delete(&record_key(hash)).await?;
                }
            }
        }
        let bytes = self.meta.to_bytes();
        self.state.put("m", &bytes).await?;
        let dirty = self.population.get_mut().take_dirty();
        if dirty {
            let bytes = self.population.borrow().to_bytes();
            self.state.put("p", &bytes).await?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ts_hex_orders_like_time() {
        let mut v = [-5_000i64, -1, 0, 1, 1_700_000_000_000, i64::MIN, i64::MAX];
        let mut hex: Vec<String> = v.iter().map(|t| ts_hex(*t)).collect();
        v.sort();
        hex.sort();
        let back: Vec<i64> = hex.iter().map(|h| parse_ts_hex(h).unwrap()).collect();
        assert_eq!(back, v.to_vec());
    }
}
