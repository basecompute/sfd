//! `novelty`: the first time a value is seen for a key (a new destination for a host, a new device
//! for an account).

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use sfd_contracts::common::EntityRef;
use sfd_contracts::{Classification, DetectorId, EntityId, EntityType, EventId, SourceId};
use sfd_plugins::{EvidenceDraft, ObservationDraft};

use super::common::{signal, windowed_config};
use crate::codec::{
    Codec, DecodeError, Reader, Writer, decode_opt_class, encode_opt_class, join_opt,
};
use crate::config::{ConfigError, DurationSpec, FieldPath};
use crate::engine::{CloseContext, WindowLogic, WindowedDetector};
use crate::sketch::stable_hash;

pub const TYPE_NAME: &str = "novelty";
pub const VERSION: &str = "2";
pub const DEFAULT_SIGNAL: &str = "anomaly.novelty";

/// Where the value comes from: exactly one of `entity` (ids of entities of that type) or
/// `field` (a scalar field).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ValueSpec {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub entity: Option<EntityType>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field: Option<FieldPath>,
}

fn d_learning() -> DurationSpec {
    DurationSpec::days(7)
}
fn d_max_values() -> u32 {
    1024
}
fn d_value_ttl() -> Option<DurationSpec> {
    Some(DurationSpec::days(30))
}
fn d_max_window_values() -> u32 {
    512
}
fn d_max_alerts() -> u32 {
    16
}

/// See the module docs, "Alert budget".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AlertBudget {
    /// Single-value observations per key within `per` (1..=64).
    pub count: u32,
    pub per: DurationSpec,
}

windowed_config! {
    /// Configuration of `novelty`.
    pub struct NoveltyConfig {
        /// The value whose novelty is tracked per key.
        pub value: ValueSpec,
        /// Nothing fires for a key until this long after its earliest event. Default 7d.
        #[serde(default = "d_learning")]
        pub learning_period: DurationSpec,
        /// Seen-set bound per key (16..=65536). Default 1024.
        #[serde(default = "d_max_values")]
        pub max_values_per_key: u32,
        /// Forget values not seen for this long. Default 30d; `null` keeps them until evicted.
        #[serde(default = "d_value_ttl")]
        pub value_ttl: Option<DurationSpec>,
        /// Distinct values examined per key and window (8..=4096). Default 512.
        #[serde(default = "d_max_window_values")]
        pub max_values_per_window: u32,
        /// Observations per key and window before summarising. Default 16.
        #[serde(default = "d_max_alerts")]
        pub max_alerts_per_window: u32,
        /// Single-value observations per key over a longer span; the rest are summarised.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub alert_budget: Option<AlertBudget>,
    }
}

/// One event's values plus what evidence needs.
#[derive(Debug, Clone, PartialEq)]
pub struct NoveltyItem {
    pub values: Vec<(u64, String)>,
    pub event_id: EventId,
    pub source_id: SourceId,
    pub classification: Classification,
}

#[derive(Debug, Clone, PartialEq)]
struct Entry {
    hash: u64,
    text: String,
    first_t: i64,
    event_id: EventId,
    source_id: SourceId,
    class: Classification,
}

/// Values seen in a window: per value, the earliest `(time, event id)` carrying it.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct NoveltyAcc {
    entries: Vec<Entry>,
    dropped: bool,
    cap: u32,
}

impl Codec for NoveltyAcc {
    fn encode(&self, w: &mut Writer) {
        w.u32(self.cap);
        w.bool(self.dropped);
        w.usize(self.entries.len());
        for e in &self.entries {
            w.u64(e.hash);
            w.str(&e.text);
            w.i64(e.first_t);
            w.str(e.event_id.as_str());
            w.str(e.source_id.as_str());
            w.class(e.class);
        }
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let cap = r.u32()?;
        let dropped = r.bool()?;
        let n = r.len()?;
        let mut entries = Vec::with_capacity(n);
        for _ in 0..n {
            entries.push(Entry {
                hash: r.u64()?,
                text: r.str()?,
                first_t: r.i64()?,
                event_id: EventId::new(r.str()?).map_err(|e| DecodeError::new(e.to_string()))?,
                source_id: SourceId::new(r.str()?).map_err(|e| DecodeError::new(e.to_string()))?,
                class: r.class()?,
            });
        }
        Ok(Self {
            entries,
            dropped,
            cap,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct NoveltyState {
    pub first_t: Option<i64>,
    seen: Vec<(u64, i64)>,
    pub forgotten: u64,
    pub dropped_windows: u64,
    pub classification: Option<Classification>,
    budget_used: Vec<i64>,
    /// Values summarised instead of reported since the budget was last free.
    pub rolled_up: u64,
}

impl NoveltyState {
    pub fn seen_len(&self) -> usize {
        self.seen.len()
    }
}

impl Codec for NoveltyState {
    fn encode(&self, w: &mut Writer) {
        w.opt_i64(self.first_t);
        w.usize(self.seen.len());
        let mut prev = 0u64;
        for (h, t) in &self.seen {
            w.u64(h - prev);
            prev = *h;
            w.i64(*t);
        }
        w.u64(self.forgotten);
        w.u64(self.dropped_windows);
        encode_opt_class(w, self.classification);
        w.usize(self.budget_used.len());
        for t in &self.budget_used {
            w.i64(*t);
        }
        w.u64(self.rolled_up);
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let first_t = r.opt_i64()?;
        let n = r.len()?;
        let mut seen = Vec::with_capacity(n);
        let mut prev = 0u64;
        for _ in 0..n {
            prev = prev
                .checked_add(r.u64()?)
                .ok_or_else(|| DecodeError::new("hash overflow"))?;
            seen.push((prev, r.i64()?));
        }
        let forgotten = r.u64()?;
        let dropped_windows = r.u64()?;
        let classification = decode_opt_class(r)?;
        let (budget_used, rolled_up) = if r.is_empty() {
            (Vec::new(), 0)
        } else {
            let n = r.len()?;
            let mut used = Vec::with_capacity(n);
            for _ in 0..n {
                used.push(r.i64()?);
            }
            (used, r.u64()?)
        };
        Ok(Self {
            first_t,
            seen,
            forgotten,
            dropped_windows,
            classification,
            budget_used,
            rolled_up,
        })
    }
}

pub struct NoveltyLogic {
    value: ValueSpec,
    learning_ms: i64,
    max_values: usize,
    value_ttl_ms: Option<i64>,
    max_window_values: u32,
    max_alerts: usize,
    budget: Option<(usize, i64)>,
    signal: sfd_contracts::SignalType,
    learning_text: String,
}

impl NoveltyLogic {
    fn remember(&self, st: &mut NoveltyState, hash: u64, t: i64) {
        match st.seen.binary_search_by_key(&hash, |(h, _)| *h) {
            Ok(i) => st.seen[i].1 = st.seen[i].1.max(t),
            Err(pos) => {
                st.seen.insert(pos, (hash, t));
                while st.seen.len() > self.max_values {
                    let victim = st
                        .seen
                        .iter()
                        .enumerate()
                        .min_by_key(|(_, (h, t))| (*t, *h))
                        .map(|(i, _)| i)
                        .unwrap_or(0);
                    st.seen.remove(victim);
                    st.forgotten += 1;
                }
            }
        }
    }

    fn known(&self, st: &NoveltyState, hash: u64, at: i64) -> bool {
        match st.seen.binary_search_by_key(&hash, |(h, _)| *h) {
            Ok(i) => self
                .value_ttl_ms
                .is_none_or(|ttl| st.seen[i].1.saturating_add(ttl) >= at),
            Err(_) => false,
        }
    }

    fn value_entity(&self, text: &str) -> Option<EntityRef> {
        let t = self.value.entity.clone()?;
        EntityId::new(text).ok().map(|id| EntityRef::new(t, id))
    }
}

impl WindowLogic for NoveltyLogic {
    type Item = NoveltyItem;
    type Acc = NoveltyAcc;
    type State = NoveltyState;

    fn new_state(&self) -> NoveltyState {
        NoveltyState::default()
    }

    fn extract(&self, event: &sfd_contracts::Event) -> Option<NoveltyItem> {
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
        Some(NoveltyItem {
            values,
            event_id: event.event_id.clone(),
            source_id: event.source_id.clone(),
            classification: event.classification,
        })
    }

    fn excerpt(&self, item: &NoveltyItem) -> serde_json::Value {
        let name = match (&self.value.entity, &self.value.field) {
            (Some(t), _) => t.as_str().to_string(),
            (None, Some(f)) => f.as_str().to_string(),
            _ => "value".into(),
        };
        let vals: Vec<&str> = item.values.iter().map(|(_, s)| s.as_str()).collect();
        serde_json::json!({ name: vals })
    }

    fn accumulate(&self, acc: &mut NoveltyAcc, item: &NoveltyItem, t: i64) {
        acc.cap = self.max_window_values;
        for (h, text) in &item.values {
            let candidate = Entry {
                hash: *h,
                text: text.clone(),
                first_t: t,
                event_id: item.event_id.clone(),
                source_id: item.source_id.clone(),
                class: item.classification,
            };
            match acc.entries.binary_search_by_key(h, |e| e.hash) {
                Ok(i) => {
                    let e = &mut acc.entries[i];
                    if (t, item.event_id.as_str()) < (e.first_t, e.event_id.as_str()) {
                        *e = candidate;
                    }
                }
                Err(pos) => {
                    if acc.entries.len() < self.max_window_values as usize {
                        acc.entries.insert(pos, candidate);
                    } else {
                        acc.dropped = true;
                        if pos < acc.entries.len() {
                            acc.entries.insert(pos, candidate);
                            acc.entries.pop();
                        }
                    }
                }
            }
        }
    }

    fn on_history(&self, st: &mut NoveltyState, item: &NoveltyItem, t: i64) {
        st.first_t = Some(st.first_t.map_or(t, |f| f.min(t)));
        for (h, _) in &item.values {
            self.remember(st, *h, t);
        }
        st.classification = join_opt(st.classification, item.classification);
    }

    fn on_close(
        &self,
        cx: &CloseContext<'_>,
        st: &mut NoveltyState,
        acc: NoveltyAcc,
    ) -> Vec<ObservationDraft> {
        let window_first = acc.entries.iter().map(|e| e.first_t).min();
        if let Some(f) = window_first {
            st.first_t = Some(st.first_t.map_or(f, |x| x.min(f)));
        }
        let Some(first) = st.first_t else {
            return Vec::new();
        };
        let learning_end = first.saturating_add(self.learning_ms);
        let mut novel: Vec<&Entry> = acc
            .entries
            .iter()
            .filter(|e| e.first_t >= learning_end && !self.known(st, e.hash, e.first_t))
            .collect();
        novel.sort_by(|a, b| (a.first_t, &a.text).cmp(&(b.first_t, &b.text)));
        let known_values = st.seen.len();
        let history_class = st.classification;
        let mut out = Vec::new();
        let mut coverage = serde_json::json!({"status": "sufficient"});
        if let Some(r) = &cx.incomplete {
            coverage = serde_json::json!({"status": "incomplete_window", "reason": r});
        }
        let mut single: Vec<&Entry> = Vec::new();
        let mut rest: Vec<&Entry> = Vec::new();
        for e in novel {
            let mut allowed = single.len() < self.max_alerts;
            if let Some((count, per)) = self.budget {
                st.budget_used.retain(|t| t.saturating_add(per) > e.first_t);
                if st.budget_used.is_empty() {
                    st.rolled_up = 0;
                }
                allowed &= st.budget_used.len() < count;
                if allowed {
                    st.budget_used.push(e.first_t);
                }
            }
            if allowed {
                single.push(e);
            } else {
                rest.push(e);
            }
        }
        for e in single {
            let class = match history_class {
                Some(h) => e.class.join(h),
                None => e.class,
            };
            let mut entities = cx.entities.to_vec();
            if let Some(v) = self.value_entity(&e.text)
                && !entities.contains(&v)
            {
                entities.push(v);
            }
            let mut attrs = cx.base_attributes();
            attrs.insert("value".into(), e.text.clone().into());
            attrs.insert("first_seen_ms".into(), e.first_t.into());
            attrs.insert("known_values".into(), known_values.into());
            attrs.insert("learning_complete_ms".into(), learning_end.into());
            attrs.insert("forgotten_values".into(), st.forgotten.into());
            attrs.insert("coverage".into(), coverage.clone());
            out.push(ObservationDraft {
                window: cx.time_range(),
                entities,
                signal_type: self.signal.clone(),
                score: 1.0,
                score_calibrated: false,
                dedupe_key: cx.dedupe_key(&e.text),
                expected_value: Some(serde_json::json!({"known_values": known_values})),
                observed_value: Some(e.text.clone().into()),
                threshold: Some(serde_json::json!({"learning_period": self.learning_text})),
                severity: None,
                classification: class,
                evidence: vec![EvidenceDraft {
                    source_id: e.source_id.clone(),
                    event_id: Some(e.event_id.clone()),
                    time_range: None,
                    excerpt: Some(serde_json::json!({"key": cx.key, "value": e.text})),
                    classification: e.class,
                }],
                attributes: attrs,
            });
        }
        if !rest.is_empty() {
            st.rolled_up = st.rolled_up.saturating_add(rest.len() as u64);
            let class = rest
                .iter()
                .fold(history_class, |c, e| join_opt(c, e.class))
                .unwrap_or(Classification::Unknown);
            let mut attrs = cx.base_attributes();
            attrs.insert("novel_values".into(), rest.len().into());
            attrs.insert("summary".into(), true.into());
            if self.budget.is_some() {
                attrs.insert("rolled_up".into(), st.rolled_up.into());
            }
            attrs.insert(
                "examples".into(),
                rest.iter()
                    .take(8)
                    .map(|e| serde_json::Value::from(e.text.clone()))
                    .collect::<Vec<_>>()
                    .into(),
            );
            attrs.insert("coverage".into(), coverage.clone());
            out.push(ObservationDraft {
                window: cx.time_range(),
                entities: cx.entities.to_vec(),
                signal_type: self.signal.clone(),
                score: rest.len() as f64,
                score_calibrated: false,
                dedupe_key: cx.dedupe_key("novel-burst"),
                expected_value: Some(serde_json::json!({"known_values": known_values})),
                observed_value: Some(rest.len().into()),
                threshold: Some(match self.budget {
                    Some((count, per)) => serde_json::json!({
                        "max_alerts_per_window": self.max_alerts,
                        "alert_budget": {"count": count, "per": DurationSpec::millis(per).to_string()},
                    }),
                    None => serde_json::json!({"max_alerts_per_window": self.max_alerts}),
                }),
                severity: None,
                classification: class,
                evidence: rest
                    .iter()
                    .take(4)
                    .map(|e| EvidenceDraft {
                        source_id: e.source_id.clone(),
                        event_id: Some(e.event_id.clone()),
                        time_range: None,
                        excerpt: Some(serde_json::json!({"key": cx.key, "value": e.text})),
                        classification: e.class,
                    })
                    .collect(),
                attributes: attrs,
            });
        }
        for e in &acc.entries {
            self.remember(st, e.hash, e.first_t);
            st.classification = join_opt(st.classification, e.class);
        }
        if acc.dropped {
            st.dropped_windows += 1;
        }
        out
    }
}

impl NoveltyConfig {
    pub fn normalized(&self) -> Result<Self, ConfigError> {
        let mut n = self.clone();
        n.normalize_common(Some(DurationSpec::mins(1)), None, DEFAULT_SIGNAL)?;
        if self.key_ttl.is_none() {
            let keep = self.value_ttl.unwrap_or(DurationSpec::days(30));
            n.key_ttl = n.key_ttl.max(Some(keep));
        }
        Ok(n)
    }

    /// Builds the detector.
    pub fn build(&self, id: DetectorId) -> Result<WindowedDetector<NoveltyLogic>, ConfigError> {
        let n = self.normalized()?;
        let version = crate::version::versioned(VERSION, &n);
        n.build_normalized(id, version)
    }

    fn build_normalized(
        &self,
        id: DetectorId,
        version: String,
    ) -> Result<WindowedDetector<NoveltyLogic>, ConfigError> {
        let mut engine = self.engine_config(Some(DurationSpec::mins(1)), None)?;
        if self.key_ttl.is_none() {
            let keep = self.value_ttl.unwrap_or(DurationSpec::days(30)).as_millis();
            engine.key_ttl_ms = engine.key_ttl_ms.max(keep);
        }
        match (&self.value.entity, &self.value.field) {
            (Some(_), None) | (None, Some(_)) => {}
            _ => {
                return Err(ConfigError::new(
                    "value",
                    "exactly one of `entity` or `field` must be set",
                ));
            }
        }
        if self.learning_period.as_millis() < 0 {
            return Err(ConfigError::new("learning_period", "must not be negative"));
        }
        if !(16..=65_536).contains(&self.max_values_per_key) {
            return Err(ConfigError::new(
                "max_values_per_key",
                "must be within 16..=65536",
            ));
        }
        if !(8..=4096).contains(&self.max_values_per_window) {
            return Err(ConfigError::new(
                "max_values_per_window",
                "must be within 8..=4096",
            ));
        }
        if self.max_alerts_per_window == 0 {
            return Err(ConfigError::new(
                "max_alerts_per_window",
                "must be at least 1",
            ));
        }
        if let Some(t) = self.value_ttl
            && t.as_millis() <= 0
        {
            return Err(ConfigError::new("value_ttl", "must be positive"));
        }
        if let Some(b) = self.alert_budget {
            if !(1..=64).contains(&b.count) {
                return Err(ConfigError::new(
                    "alert_budget.count",
                    "must be within 1..=64",
                ));
            }
            if b.per.as_millis() < engine.window.size_ms {
                return Err(ConfigError::new(
                    "alert_budget.per",
                    "must be at least the window",
                ));
            }
        }
        let sig = self
            .emit_signal
            .clone()
            .unwrap_or_else(|| signal(DEFAULT_SIGNAL));
        let logic = NoveltyLogic {
            value: self.value.clone(),
            learning_ms: self.learning_period.as_millis(),
            max_values: self.max_values_per_key as usize,
            value_ttl_ms: self.value_ttl.map(|d| d.as_millis()),
            max_window_values: self.max_values_per_window,
            max_alerts: self.max_alerts_per_window as usize,
            budget: self
                .alert_budget
                .map(|b| (b.count as usize, b.per.as_millis())),
            signal: sig.clone(),
            learning_text: self.learning_period.to_string(),
        };
        WindowedDetector::new(id, version, vec![sig], engine, logic)
    }
}
