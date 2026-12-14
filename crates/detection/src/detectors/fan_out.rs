//! `fan-out`: one key spreads over many values, or hammers a few (a host scanning addresses or
//! ports, flooding a destination, or retrying one unreachable peer).

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use sfd_contracts::common::EntityRef;
use sfd_contracts::{Classification, DetectorId, EntityId};
use sfd_plugins::ObservationDraft;

use super::common::{finite, signal, windowed_config};
use super::novelty::ValueSpec;
use crate::codec::{
    Codec, DecodeError, Reader, Writer, decode_opt_class, encode_opt_class, join_opt,
};
use crate::config::{ConfigError, DurationSpec, FieldPath};
use crate::engine::{CloseContext, WindowLogic, WindowedDetector};
use crate::sketch::{DistinctSketch, stable_hash};

pub const TYPE_NAME: &str = "fan-out";
pub const VERSION: &str = "1";
pub const DEFAULT_SIGNAL: &str = "anomaly.fan_out";

const TAG_FAN_OUT: u8 = 1;
const TAG_VOLUME: u8 = 2;
const MAX_EXAMPLES: usize = 5;
const VOLUME_ENTITY_SHARE: u64 = 4;

fn d_sketch() -> u32 {
    1024
}
fn d_tracked() -> u32 {
    128
}
fn d_gap() -> DurationSpec {
    DurationSpec::hours(1)
}
fn d_repeat_values() -> u32 {
    4
}

/// See the module docs, "Repeat".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RepeatConfig {
    /// Events on one value per window.
    pub min_events: u32,
    /// Consecutive windows before the run is reported.
    pub sustained_windows: u32,
    /// Suspend when more values than this qualify in one window. Default 4.
    #[serde(default = "d_repeat_values")]
    pub max_values: u32,
}

windowed_config! {
    /// Configuration of `fan-out`. At least one of `min_distinct`, `min_spread`, `min_events`
    /// and `repeat` must be set.
    pub struct FanOutConfig {
        /// The value counted per key (e.g. the destination entity).
        pub value: ValueSpec,
        /// A second field; distinct (value, field) pairs are counted (e.g. the port).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub spread_field: Option<FieldPath>,
        /// Mode `distinct`: distinct values per window.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub min_distinct: Option<u32>,
        /// Mode `spread`: distinct pairs beyond distinct values per window.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub min_spread: Option<u32>,
        /// Mode `volume`: events per window.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub min_events: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub repeat: Option<RepeatConfig>,
        /// A breach this soon after the episode's last one continues it. Default 1h.
        #[serde(default = "d_gap")]
        pub episode_gap: DurationSpec,
        /// Hashes per distinct sketch (64..=4096). Default 1024.
        #[serde(default = "d_sketch")]
        pub sketch_size: u32,
        /// Values counted exactly per window (8..=1024). Default 128.
        #[serde(default = "d_tracked")]
        pub max_tracked_values: u32,
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct FanOutItem {
    values: Vec<(u64, String)>,
    spread: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
struct Tracked {
    hash: u64,
    text: String,
    events: u64,
}

/// One window: event count, the two sketches and the tracked values (ascending by hash).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct FanOutAcc {
    events: u64,
    values: Option<DistinctSketch>,
    pairs: Option<DistinctSketch>,
    tracked: Vec<Tracked>,
    overflow: bool,
}

fn encode_sketch(w: &mut Writer, s: &Option<DistinctSketch>) {
    match s {
        None => w.u8(0),
        Some(s) => {
            w.u8(1);
            s.encode(w);
        }
    }
}

fn decode_sketch(r: &mut Reader<'_>) -> Result<Option<DistinctSketch>, DecodeError> {
    match r.u8()? {
        0 => Ok(None),
        1 => Ok(Some(DistinctSketch::decode(r)?)),
        t => Err(DecodeError::new(format!("sketch tag {t}"))),
    }
}

fn estimate(s: &Option<DistinctSketch>) -> f64 {
    s.as_ref().map_or(0.0, DistinctSketch::estimate)
}

fn exact(s: &Option<DistinctSketch>) -> bool {
    s.as_ref().is_none_or(DistinctSketch::is_exact)
}

fn merge(into: &mut Option<DistinctSketch>, from: &Option<DistinctSketch>) {
    match (into.as_mut(), from) {
        (Some(a), Some(b)) => a.merge(b),
        (None, Some(b)) => *into = Some(b.clone()),
        _ => {}
    }
}

impl Codec for FanOutAcc {
    fn encode(&self, w: &mut Writer) {
        w.u64(self.events);
        encode_sketch(w, &self.values);
        encode_sketch(w, &self.pairs);
        w.bool(self.overflow);
        w.usize(self.tracked.len());
        for t in &self.tracked {
            w.u64(t.hash);
            w.str(&t.text);
            w.u64(t.events);
        }
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let events = r.u64()?;
        let values = decode_sketch(r)?;
        let pairs = decode_sketch(r)?;
        let overflow = r.bool()?;
        let n = r.len()?;
        let mut tracked = Vec::with_capacity(n);
        for _ in 0..n {
            tracked.push(Tracked {
                hash: r.u64()?,
                text: r.str()?,
                events: r.u64()?,
            });
        }
        Ok(Self {
            events,
            values,
            pairs,
            tracked,
            overflow,
        })
    }
}

#[derive(Debug, Clone, PartialEq)]
struct Episode {
    tag: u8,
    start: i64,
    last_end: i64,
    windows: u32,
    events: u64,
    values: Option<DistinctSketch>,
    pairs: Option<DistinctSketch>,
}

#[derive(Debug, Clone, PartialEq)]
struct Repeat {
    hash: u64,
    text: String,
    first_start: i64,
    last_start: i64,
    windows: u32,
    events: u64,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct FanOutState {
    episode: Option<Episode>,
    repeats: Vec<Repeat>,
    classification: Option<Classification>,
}

impl FanOutState {
    pub fn repeat_runs(&self) -> usize {
        self.repeats.len()
    }
}

impl Codec for FanOutState {
    fn encode(&self, w: &mut Writer) {
        match &self.episode {
            None => w.u8(0),
            Some(e) => {
                w.u8(1);
                w.u8(e.tag);
                w.i64(e.start);
                w.i64(e.last_end);
                w.u32(e.windows);
                w.u64(e.events);
                encode_sketch(w, &e.values);
                encode_sketch(w, &e.pairs);
            }
        }
        w.usize(self.repeats.len());
        for r in &self.repeats {
            w.u64(r.hash);
            w.str(&r.text);
            w.i64(r.first_start);
            w.i64(r.last_start);
            w.u32(r.windows);
            w.u64(r.events);
        }
        encode_opt_class(w, self.classification);
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let episode = match r.u8()? {
            0 => None,
            1 => Some(Episode {
                tag: r.u8()?,
                start: r.i64()?,
                last_end: r.i64()?,
                windows: r.u32()?,
                events: r.u64()?,
                values: decode_sketch(r)?,
                pairs: decode_sketch(r)?,
            }),
            t => return Err(DecodeError::new(format!("episode tag {t}"))),
        };
        let n = r.len()?;
        let mut repeats = Vec::with_capacity(n);
        for _ in 0..n {
            repeats.push(Repeat {
                hash: r.u64()?,
                text: r.str()?,
                first_start: r.i64()?,
                last_start: r.i64()?,
                windows: r.u32()?,
                events: r.u64()?,
            });
        }
        Ok(Self {
            episode,
            repeats,
            classification: decode_opt_class(r)?,
        })
    }
}

pub struct FanOutLogic {
    value: ValueSpec,
    spread_field: Option<FieldPath>,
    min_distinct: Option<f64>,
    min_spread: Option<f64>,
    min_events: Option<u64>,
    repeat: Option<RepeatConfig>,
    episode_gap_ms: i64,
    sketch_size: u32,
    max_tracked: usize,
    hop_ms: i64,
    signal: sfd_contracts::SignalType,
}

impl FanOutLogic {
    fn value_name(&self) -> String {
        match (&self.value.entity, &self.value.field) {
            (Some(t), _) => t.as_str().to_string(),
            (None, Some(f)) => f.as_str().to_string(),
            _ => "value".into(),
        }
    }

    fn value_entity(&self, text: &str) -> Option<EntityRef> {
        let t = self.value.entity.clone()?;
        EntityId::new(text).ok().map(|id| EntityRef::new(t, id))
    }

    fn threshold_json(&self) -> serde_json::Value {
        let mut m = serde_json::Map::new();
        if let Some(v) = self.min_distinct {
            m.insert("min_distinct".into(), v.into());
        }
        if let Some(v) = self.min_spread {
            m.insert("min_spread".into(), v.into());
        }
        if let Some(v) = self.min_events {
            m.insert("min_events".into(), v.into());
        }
        if let Some(r) = &self.repeat {
            m.insert(
                "repeat".into(),
                serde_json::json!({
                    "min_events": r.min_events,
                    "sustained_windows": r.sustained_windows,
                    "max_values": r.max_values,
                }),
            );
        }
        serde_json::Value::Object(m)
    }

    fn examples(acc: &FanOutAcc) -> serde_json::Value {
        let mut top: Vec<&Tracked> = acc.tracked.iter().collect();
        top.sort_by(|a, b| b.events.cmp(&a.events).then_with(|| a.text.cmp(&b.text)));
        top.iter()
            .take(MAX_EXAMPLES)
            .map(|t| serde_json::json!({"value": t.text, "events": t.events}))
            .collect::<Vec<_>>()
            .into()
    }

    fn mode(&self, acc: &FanOutAcc) -> Option<(&'static str, u8)> {
        let d = estimate(&acc.values);
        let p = estimate(&acc.pairs);
        if self.min_distinct.is_some_and(|m| d >= m) {
            Some(("distinct", TAG_FAN_OUT))
        } else if self.min_spread.is_some_and(|m| p - d >= m) {
            Some(("spread", TAG_FAN_OUT))
        } else if self.min_events.is_some_and(|m| acc.events >= m) {
            Some(("volume", TAG_VOLUME))
        } else {
            None
        }
    }

    fn coverage(cx: &CloseContext<'_>) -> serde_json::Value {
        match &cx.incomplete {
            Some(r) => serde_json::json!({"status": "incomplete_window", "reason": r}),
            None => serde_json::json!({"status": "sufficient"}),
        }
    }

    fn episode_draft(
        &self,
        cx: &CloseContext<'_>,
        st: &FanOutState,
        acc: &FanOutAcc,
        mode: &'static str,
    ) -> Option<ObservationDraft> {
        let ep = st.episode.as_ref()?;
        let values = estimate(&ep.values);
        let pairs = estimate(&ep.pairs);
        let score = match mode {
            "distinct" => values,
            "spread" => (pairs - values).max(0.0),
            _ => ep.events as f64,
        };
        let class = st
            .classification
            .or(cx.classification)
            .unwrap_or(Classification::Unknown);
        let mut entities = cx.entities.to_vec();
        if ep.tag == TAG_VOLUME {
            let mut texts: Vec<&str> = acc
                .tracked
                .iter()
                .filter(|t| t.events.saturating_mul(VOLUME_ENTITY_SHARE) >= acc.events)
                .map(|t| t.text.as_str())
                .collect();
            texts.sort_unstable();
            for v in texts.into_iter().filter_map(|t| self.value_entity(t)) {
                if !entities.contains(&v) {
                    entities.push(v);
                }
            }
        }
        let window = serde_json::json!({
            "events": acc.events,
            "distinct_values": finite(estimate(&acc.values)),
            "distinct_pairs": finite(estimate(&acc.pairs)),
        });
        let mut attrs = cx.base_attributes();
        attrs.insert("mode".into(), mode.into());
        attrs.insert("value_type".into(), self.value_name().into());
        attrs.insert("episode_start_ms".into(), ep.start.into());
        attrs.insert("episode_windows".into(), ep.windows.into());
        attrs.insert("episode_events".into(), ep.events.into());
        attrs.insert("episode_values".into(), finite(values.round()).into());
        if self.spread_field.is_some() {
            attrs.insert("episode_pairs".into(), finite(pairs.round()).into());
        }
        attrs.insert(
            "estimated".into(),
            (!(exact(&ep.values) && exact(&ep.pairs))).into(),
        );
        attrs.insert("examples".into(), Self::examples(acc));
        attrs.insert("coverage".into(), Self::coverage(cx));
        let mut evidence = cx.aggregate_evidence(
            None,
            serde_json::json!({"key": cx.key, "mode": mode, "window": window}),
            cx.classification.unwrap_or(Classification::Unknown),
        );
        evidence.extend(cx.sample_evidence());
        Some(ObservationDraft {
            window: cx.time_range_from(ep.start),
            entities,
            signal_type: self.signal.clone(),
            score: finite(score),
            score_calibrated: false,
            dedupe_key: cx.dedupe_key(if ep.tag == TAG_VOLUME {
                "volume"
            } else {
                "fan-out"
            }),
            expected_value: None,
            observed_value: Some(window),
            threshold: Some(self.threshold_json()),
            severity: None,
            classification: class,
            evidence,
            attributes: attrs,
        })
    }

    fn repeat_drafts(
        &self,
        cx: &CloseContext<'_>,
        st: &mut FanOutState,
        acc: &FanOutAcc,
        rc: &RepeatConfig,
        fanned_out: bool,
    ) -> Vec<ObservationDraft> {
        let qualifying: Vec<&Tracked> = acc
            .tracked
            .iter()
            .filter(|t| t.events >= u64::from(rc.min_events))
            .collect();
        if fanned_out || acc.overflow || qualifying.len() > rc.max_values as usize {
            st.repeats.clear();
            return Vec::new();
        }
        let continues = |r: &Repeat| r.last_start + self.hop_ms == cx.start_ms;
        let mut next: Vec<Repeat> = Vec::new();
        let mut advanced: Vec<(u64, u64)> = Vec::new();
        for t in &qualifying {
            let run = match st.repeats.iter().find(|r| r.hash == t.hash && continues(r)) {
                Some(p) => Repeat {
                    last_start: cx.start_ms,
                    windows: p.windows.saturating_add(1),
                    events: p.events.saturating_add(t.events),
                    ..p.clone()
                },
                None => Repeat {
                    hash: t.hash,
                    text: t.text.clone(),
                    first_start: cx.start_ms,
                    last_start: cx.start_ms,
                    windows: 1,
                    events: t.events,
                },
            };
            advanced.push((t.hash, t.events));
            next.push(run);
        }
        if cx.incomplete.is_some() {
            for r in &st.repeats {
                if continues(r) && !next.iter().any(|n| n.hash == r.hash) {
                    next.push(Repeat {
                        last_start: cx.start_ms,
                        ..r.clone()
                    });
                }
            }
        }
        next.sort_by_key(|r| r.hash);
        next.truncate(self.max_tracked);
        st.repeats = next;
        let class = st
            .classification
            .or(cx.classification)
            .unwrap_or(Classification::Unknown);
        let mut out = Vec::new();
        for r in &st.repeats {
            let Some((_, window_events)) = advanced.iter().find(|(h, _)| *h == r.hash) else {
                continue;
            };
            if r.windows < rc.sustained_windows {
                continue;
            }
            let seconds = (cx.end_ms - r.first_start) as f64 / 1000.0;
            let mut entities = cx.entities.to_vec();
            if let Some(v) = self.value_entity(&r.text)
                && !entities.contains(&v)
            {
                entities.push(v);
            }
            let mut attrs = cx.base_attributes();
            attrs.insert("mode".into(), "repeat".into());
            attrs.insert("value_type".into(), self.value_name().into());
            attrs.insert("value".into(), r.text.clone().into());
            attrs.insert("episode_start_ms".into(), r.first_start.into());
            attrs.insert("episode_windows".into(), r.windows.into());
            attrs.insert("episode_events".into(), r.events.into());
            attrs.insert("sustained_seconds".into(), finite(seconds).into());
            attrs.insert("window_value_events".into(), (*window_events).into());
            attrs.insert("coverage".into(), Self::coverage(cx));
            let mut evidence = cx.aggregate_evidence(
                None,
                serde_json::json!({
                    "key": cx.key,
                    "mode": "repeat",
                    "value": r.text,
                    "events": r.events,
                    "windows": r.windows,
                }),
                cx.classification.unwrap_or(Classification::Unknown),
            );
            evidence.extend(cx.sample_evidence());
            out.push(ObservationDraft {
                window: cx.time_range_from(r.first_start),
                entities,
                signal_type: self.signal.clone(),
                score: finite(seconds),
                score_calibrated: false,
                dedupe_key: cx.dedupe_key(&format!("repeat={}", r.text)),
                expected_value: None,
                observed_value: Some(serde_json::json!({
                    "events": r.events,
                    "windows": r.windows,
                })),
                threshold: Some(self.threshold_json()),
                severity: None,
                classification: class,
                evidence,
                attributes: attrs,
            });
        }
        out
    }
}

impl WindowLogic for FanOutLogic {
    type Item = FanOutItem;
    type Acc = FanOutAcc;
    type State = FanOutState;

    fn new_state(&self) -> FanOutState {
        FanOutState::default()
    }

    fn extract(&self, event: &sfd_contracts::Event) -> Option<FanOutItem> {
        let mut values: Vec<(u64, String)> = match (&self.value.entity, &self.value.field) {
            (Some(t), _) => event
                .entities
                .iter()
                .filter(|e| &e.entity_type == t)
                .map(|e| e.id.as_str().to_string())
                .collect::<Vec<_>>(),
            (None, Some(f)) => f.scalar_text(event).into_iter().collect(),
            _ => Vec::new(),
        }
        .into_iter()
        .map(|s| (stable_hash(s.as_bytes()), s))
        .collect();
        values.sort();
        values.dedup();
        values.truncate(16);
        if values.is_empty() {
            return None;
        }
        Some(FanOutItem {
            values,
            spread: self
                .spread_field
                .as_ref()
                .and_then(|f| f.scalar_text(event)),
        })
    }

    fn excerpt(&self, item: &FanOutItem) -> serde_json::Value {
        let vals: Vec<&str> = item.values.iter().map(|(_, s)| s.as_str()).collect();
        let mut m = serde_json::Map::new();
        m.insert(self.value_name(), vals.into());
        if let (Some(f), Some(s)) = (&self.spread_field, &item.spread) {
            m.insert(f.as_str().to_string(), s.clone().into());
        }
        serde_json::Value::Object(m)
    }

    fn accumulate(&self, acc: &mut FanOutAcc, item: &FanOutItem, _t: i64) {
        acc.events += 1;
        let size = self.sketch_size;
        for (h, text) in &item.values {
            acc.values
                .get_or_insert_with(|| DistinctSketch::new(size))
                .insert_hash(*h);
            if self.spread_field.is_some() {
                let pair = format!("{text}\u{1f}{}", item.spread.as_deref().unwrap_or(""));
                acc.pairs
                    .get_or_insert_with(|| DistinctSketch::new(size))
                    .insert(pair.as_bytes());
            }
            match acc.tracked.binary_search_by_key(h, |t| t.hash) {
                Ok(i) => acc.tracked[i].events += 1,
                Err(pos) => {
                    let full = acc.tracked.len() >= self.max_tracked;
                    acc.overflow |= full;
                    if !full || pos < acc.tracked.len() {
                        acc.tracked.insert(
                            pos,
                            Tracked {
                                hash: *h,
                                text: text.clone(),
                                events: 1,
                            },
                        );
                        acc.tracked.truncate(self.max_tracked);
                    }
                }
            }
        }
    }

    fn on_close(
        &self,
        cx: &CloseContext<'_>,
        st: &mut FanOutState,
        acc: FanOutAcc,
    ) -> Vec<ObservationDraft> {
        if let Some(c) = cx.classification {
            st.classification = join_opt(st.classification, c);
        }
        let mut out = Vec::new();
        let mode = self.mode(&acc);
        if let Some((name, tag)) = mode {
            let continues = st.episode.as_ref().is_some_and(|e| {
                e.tag == tag && cx.start_ms.saturating_sub(e.last_end) <= self.episode_gap_ms
            });
            if !continues {
                st.episode = Some(Episode {
                    tag,
                    start: cx.start_ms,
                    last_end: cx.end_ms,
                    windows: 0,
                    events: 0,
                    values: None,
                    pairs: None,
                });
            }
            if let Some(e) = st.episode.as_mut() {
                e.last_end = e.last_end.max(cx.end_ms);
                e.windows = e.windows.saturating_add(1);
                e.events = e.events.saturating_add(acc.events);
                merge(&mut e.values, &acc.values);
                merge(&mut e.pairs, &acc.pairs);
            }
            out.extend(self.episode_draft(cx, st, &acc, name));
        } else if st
            .episode
            .as_ref()
            .is_some_and(|e| cx.start_ms.saturating_sub(e.last_end) > self.episode_gap_ms)
        {
            st.episode = None;
        }
        if let Some(rc) = &self.repeat {
            let fanned_out = mode.is_some_and(|(_, tag)| tag == TAG_FAN_OUT);
            out.extend(self.repeat_drafts(cx, st, &acc, rc, fanned_out));
        }
        out
    }
}

impl FanOutConfig {
    pub fn normalized(&self) -> Result<Self, ConfigError> {
        let mut n = self.clone();
        n.normalize_common(None, None, DEFAULT_SIGNAL)?;
        Ok(n)
    }

    /// Builds the detector.
    pub fn build(&self, id: DetectorId) -> Result<WindowedDetector<FanOutLogic>, ConfigError> {
        let n = self.normalized()?;
        let version = crate::version::versioned(VERSION, &n);
        n.build_normalized(id, version)
    }

    fn build_normalized(
        &self,
        id: DetectorId,
        version: String,
    ) -> Result<WindowedDetector<FanOutLogic>, ConfigError> {
        let engine = self.engine_config(None, None)?;
        match (&self.value.entity, &self.value.field) {
            (Some(_), None) | (None, Some(_)) => {}
            _ => {
                return Err(ConfigError::new(
                    "value",
                    "exactly one of `entity` or `field` must be set",
                ));
            }
        }
        if self.min_distinct.is_none()
            && self.min_spread.is_none()
            && self.min_events.is_none()
            && self.repeat.is_none()
        {
            return Err(ConfigError::new(
                "min_distinct",
                "set `min_distinct`, `min_spread`, `min_events` and/or `repeat`",
            ));
        }
        if self.min_distinct == Some(0) {
            return Err(ConfigError::new("min_distinct", "must be at least 1"));
        }
        if self.min_spread == Some(0) {
            return Err(ConfigError::new("min_spread", "must be at least 1"));
        }
        if self.min_events == Some(0) {
            return Err(ConfigError::new("min_events", "must be at least 1"));
        }
        if self.min_spread.is_some() && self.spread_field.is_none() {
            return Err(ConfigError::new(
                "spread_field",
                "required for `min_spread`",
            ));
        }
        if !(64..=4096).contains(&self.sketch_size) {
            return Err(ConfigError::new("sketch_size", "must be within 64..=4096"));
        }
        if !(8..=1024).contains(&self.max_tracked_values) {
            return Err(ConfigError::new(
                "max_tracked_values",
                "must be within 8..=1024",
            ));
        }
        for (name, v) in [
            ("min_distinct", self.min_distinct),
            ("min_spread", self.min_spread),
        ] {
            if v.is_some_and(|v| v > self.sketch_size) {
                return Err(ConfigError::new(name, "must not exceed `sketch_size`"));
            }
        }
        if self.episode_gap.as_millis() < 0 {
            return Err(ConfigError::new("episode_gap", "must not be negative"));
        }
        if let Some(r) = &self.repeat {
            if r.min_events == 0 {
                return Err(ConfigError::new("repeat.min_events", "must be at least 1"));
            }
            if r.sustained_windows == 0 {
                return Err(ConfigError::new(
                    "repeat.sustained_windows",
                    "must be at least 1",
                ));
            }
            if r.max_values == 0 || r.max_values > self.max_tracked_values {
                return Err(ConfigError::new(
                    "repeat.max_values",
                    "must be within 1..=max_tracked_values",
                ));
            }
        }
        let sig = self
            .emit_signal
            .clone()
            .unwrap_or_else(|| signal(DEFAULT_SIGNAL));
        let logic = FanOutLogic {
            value: self.value.clone(),
            spread_field: self.spread_field.clone(),
            min_distinct: self.min_distinct.map(f64::from),
            min_spread: self.min_spread.map(f64::from),
            min_events: self.min_events,
            repeat: self.repeat,
            episode_gap_ms: self.episode_gap.as_millis(),
            sketch_size: self.sketch_size,
            max_tracked: self.max_tracked_values as usize,
            hop_ms: engine.window.hop_ms,
            signal: sig.clone(),
        };
        WindowedDetector::new(id, version, vec![sig], engine, logic)
    }
}
