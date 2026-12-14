use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use sfd_contracts::{Classification, SignalType};
use sfd_plugins::ObservationDraft;

use crate::baseline::{Baseline, BaselineConfig, Coverage, Expectation};
use crate::codec::{
    Codec, DecodeError, Reader, Writer, decode_opt_class, encode_opt_class, join_opt,
};
use crate::config::{ConfigError, DurationSpec, FieldPath};
use crate::engine::CloseContext;
use crate::sketch::stable_hash;
use crate::window::{Aggregate, NumericAcc, NumericItem};

/// Signal type of coverage observations ("insufficient historical coverage", spec 9.2).
pub const COVERAGE_SIGNAL: &str = "detection.insufficient_coverage";

pub(crate) fn signal(s: &str) -> SignalType {
    SignalType::new(s).expect("built-in signal names are valid")
}

macro_rules! windowed_config {
    (
        $(#[$meta:meta])*
        pub struct $name:ident {
            $(
                $(#[$fmeta:meta])*
                pub $field:ident : $ty:ty,
            )*
        }
    ) => {
        $(#[$meta])*
        #[derive(Debug, Clone, PartialEq, serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
        #[serde(deny_unknown_fields)]
        pub struct $name {
            /// Input event kinds (routed to the detector by the host).
            #[serde(default, skip_serializing_if = "Vec::is_empty")]
            #[schemars(with = "Vec<String>")]
            pub kinds: Vec<sfd_contracts::EventKind>,
            /// Shorthand for one input kind, as in monitor definitions (`signal: inference.throughput`).
            #[serde(default, skip_serializing_if = "Option::is_none")]
            #[schemars(with = "Option<String>")]
            pub signal: Option<sfd_contracts::EventKind>,
            /// What state is kept per (entity type, optional dimension).
            pub key: crate::config::KeySpec,
            /// Window size, e.g. `15m`.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub window: Option<crate::config::DurationSpec>,
            /// Hop for sliding windows (a divisor of `window`); default tumbling.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub hop: Option<crate::config::DurationSpec>,
            /// Field equality filter, e.g. `{"outcome": "failure"}`.
            #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
            pub filter: std::collections::BTreeMap<String, serde_json::Value>,
            /// Clauses an event must all satisfy (set membership, numeric comparison,
            /// negation), e.g. `[{field: conn_state, in: [S0, REJ]}]`.
            #[serde(default, rename = "where", skip_serializing_if = "Vec::is_empty")]
            pub predicates: Vec<crate::config::Predicate>,
            /// Evict a key not seen for this long (event time). Default max(7d, 4 windows).
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub key_ttl: Option<crate::config::DurationSpec>,
            /// Maximum keys kept; the least recently seen is evicted beyond. Default 100000.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub max_keys: Option<u64>,
            /// Sources whose watermark trails the most advanced by more than this stop holding
            /// windows open. Default 1h.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub source_skew: Option<crate::config::DurationSpec>,
            /// Event times more than this ahead of the clock are rejected, and carried
            /// watermarks beyond it ignored. Must be smaller than
            /// `source_skew`. Default 15m, or half of `source_skew` when that is smaller.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub max_future_skew: Option<crate::config::DurationSpec>,
            /// Sample events kept per window as evidence (0..=16). Default 3.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub evidence_samples: Option<usize>,
            /// How correction events are treated. Default `ignore`.
            #[serde(default)]
            pub corrections: crate::engine::CorrectionPolicy,
            /// Signal type of the observations this detector emits.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            #[schemars(with = "Option<String>")]
            pub emit_signal: Option<sfd_contracts::SignalType>,
            $(
                $(#[$fmeta])*
                pub $field : $ty,
            )*
        }

        impl $name {
            pub(crate) fn normalize_common(
                &mut self,
                default_window: Option<crate::config::DurationSpec>,
                fill_empty: Option<crate::config::DurationSpec>,
                default_signal: &str,
            ) -> Result<(), crate::config::ConfigError> {
                use crate::config::DurationSpec as D;
                let e = self.engine_config(default_window, fill_empty)?;
                self.kinds = e.kinds;
                self.signal = None;
                self.window = Some(D::millis(e.window.size_ms));
                self.hop = Some(D::millis(e.window.hop_ms));
                self.key_ttl = Some(D::millis(e.key_ttl_ms));
                self.max_keys = Some(e.max_keys);
                self.source_skew = Some(D::millis(e.source_skew_ms));
                self.max_future_skew = Some(D::millis(e.max_future_skew_ms)).filter(|d| {
                    d.as_millis()
                        != crate::engine::EngineConfig::default_max_future_skew(e.source_skew_ms)
                });
                self.evidence_samples = Some(e.evidence_samples);
                if self.emit_signal.is_none() {
                    self.emit_signal = Some(crate::detectors::common::signal(default_signal));
                }
                Ok(())
            }

            pub(crate) fn engine_config(
                &self,
                default_window: Option<crate::config::DurationSpec>,
                fill_empty: Option<crate::config::DurationSpec>,
            ) -> Result<crate::engine::EngineConfig, crate::config::ConfigError> {
                let mut kinds = self.kinds.clone();
                if let Some(s) = &self.signal {
                    kinds.push(s.clone());
                }
                kinds.sort();
                kinds.dedup();
                let size = self.window.or(default_window).ok_or_else(|| {
                    crate::config::ConfigError::new("window", "required")
                })?;
                let window = crate::window::WindowSpec::new(size, self.hop, "window")?;
                let filter = crate::config::Filter::from_map(&self.filter, "filter")?;
                crate::config::Predicate::validate_all(&self.predicates, "where")?;
                let fill_ms = fill_empty.map(|d| d.as_millis());
                let ttl = self.key_ttl.map(|d| d.as_millis()).unwrap_or_else(|| {
                    crate::engine::EngineConfig::default_ttl(&window)
                        .max(2 * window.size_ms + fill_ms.unwrap_or(0))
                });
                let overlap = (window.size_ms / window.hop_ms) as usize;
                let cfg = crate::engine::EngineConfig {
                    kinds,
                    key: self.key.clone(),
                    window,
                    filter,
                    predicates: self.predicates.clone(),
                    key_ttl_ms: ttl,
                    max_keys: self.max_keys.unwrap_or(crate::engine::EngineConfig::DEFAULT_MAX_KEYS),
                    source_skew_ms: self
                        .source_skew
                        .unwrap_or(crate::engine::EngineConfig::DEFAULT_SOURCE_SKEW)
                        .as_millis(),
                    max_future_skew_ms: self.max_future_skew.map_or_else(
                        || {
                            crate::engine::EngineConfig::default_max_future_skew(
                                self.source_skew
                                    .unwrap_or(crate::engine::EngineConfig::DEFAULT_SOURCE_SKEW)
                                    .as_millis(),
                            )
                        },
                        |d| d.as_millis(),
                    ),
                    fill_empty_ms: fill_ms,
                    max_open_windows: (overlap * 4).max(64),
                    evidence_samples: self
                        .evidence_samples
                        .unwrap_or(crate::engine::EngineConfig::DEFAULT_EVIDENCE_SAMPLES),
                    corrections: self.corrections,
                };
                cfg.validate()?;
                Ok(cfg)
            }
        }
    };
}
pub(crate) use windowed_config;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sustain {
    pub windows: u32,
    pub duration_ms: i64,
}

impl Sustain {
    pub fn from_config(
        windows: Option<u32>,
        duration: Option<DurationSpec>,
    ) -> Result<Self, ConfigError> {
        if windows == Some(0) {
            return Err(ConfigError::new("sustained_windows", "must be at least 1"));
        }
        if let Some(d) = duration
            && d.as_millis() < 0
        {
            return Err(ConfigError::new("sustained_for", "must not be negative"));
        }
        Ok(Self {
            windows: windows.unwrap_or(1),
            duration_ms: duration.map_or(0, |d| d.as_millis()),
        })
    }
}

/// Writes out the default sustain (1 window, 0 duration).
pub(crate) fn normalize_sustain(windows: &mut Option<u32>, duration: &mut Option<DurationSpec>) {
    *windows = Some(windows.unwrap_or(1));
    *duration = Some(duration.unwrap_or(DurationSpec::millis(0)));
}

/// The aggregate in effect: as configured, else `mean` with a field, `count` without.
pub(crate) fn effective_aggregate(
    aggregate: Option<Aggregate>,
    field: &Option<FieldPath>,
) -> Aggregate {
    aggregate.unwrap_or(if field.is_some() {
        Aggregate::Mean
    } else {
        Aggregate::Count
    })
}

/// A run of consecutive breaching windows for one key.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Streak {
    pub start: Option<i64>,
    pub last_start: i64,
    pub windows: u32,
    pub tag: u8,
    pub classification: Option<Classification>,
    pub episode: Option<i64>,
    pub fired: u32,
}

impl Streak {
    /// Records a breach; returns true if the sustain requirement is met.
    pub fn breach(
        &mut self,
        tag: u8,
        start: i64,
        end: i64,
        hop: i64,
        class: Option<Classification>,
        sustain: &Sustain,
    ) -> bool {
        let continues = self.start.is_some() && self.tag == tag && start == self.last_start + hop;
        if !continues {
            *self = Streak {
                start: Some(start),
                tag,
                ..Default::default()
            };
        }
        self.last_start = start;
        self.windows += 1;
        if let Some(c) = class {
            self.classification = join_opt(self.classification, c);
        }
        let span = end - self.start.unwrap_or(start);
        let met = self.windows >= sustain.windows && span >= sustain.duration_ms;
        if met && self.episode.is_none() {
            self.episode = self.start;
        }
        met
    }

    pub fn hold(&mut self, start: i64) {
        if self.start.is_some() {
            self.last_start = start;
        }
    }

    pub fn clear(&mut self) {
        *self = Streak::default();
    }
}

impl Codec for Streak {
    fn encode(&self, w: &mut Writer) {
        w.opt_i64(self.start);
        w.i64(self.last_start);
        w.u32(self.windows);
        w.u8(self.tag);
        encode_opt_class(w, self.classification);
        w.opt_i64(self.episode);
        w.u32(self.fired);
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            start: r.opt_i64()?,
            last_start: r.i64()?,
            windows: r.u32()?,
            tag: r.u8()?,
            classification: decode_opt_class(r)?,
            episode: r.opt_i64()?,
            fired: r.u32()?,
        })
    }
}

/// Which aggregate over which field.
#[derive(Debug, Clone, PartialEq)]
pub struct NumericInput {
    pub aggregate: Aggregate,
    pub field: Option<FieldPath>,
}

impl NumericInput {
    pub fn new(aggregate: Aggregate, field: Option<FieldPath>) -> Result<Self, ConfigError> {
        if aggregate.needs_field() && field.is_none() {
            return Err(ConfigError::new(
                "field",
                format!("required for aggregate `{}`", aggregate.as_str()),
            ));
        }
        Ok(Self { aggregate, field })
    }

    pub fn extract(&self, event: &sfd_contracts::Event) -> Option<NumericItem> {
        match self.aggregate {
            Aggregate::Count => match &self.field {
                Some(f) => f
                    .lookup(event)
                    .filter(|v| !v.is_null())
                    .map(|_| NumericItem::Unit),
                None => Some(NumericItem::Unit),
            },
            Aggregate::Distinct => {
                let f = self.field.as_ref()?;
                f.scalar_text(event)
                    .map(|t| NumericItem::Hash(stable_hash(t.as_bytes())))
            }
            _ => self.field.as_ref()?.number(event).map(NumericItem::Value),
        }
    }

    pub fn excerpt(&self, item: &NumericItem) -> serde_json::Value {
        let name = self.field.as_ref().map_or("count", |f| f.as_str());
        match item {
            NumericItem::Value(v) => serde_json::json!({ name: v }),
            NumericItem::Unit => serde_json::json!({}),
            NumericItem::Hash(h) => {
                serde_json::json!({ format!("{name}_hash"): format!("{h:016x}") })
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    Drop,
    Rise,
    #[default]
    Both,
}

impl Direction {
    fn allows(self, tag: u8) -> bool {
        matches!(
            (self, tag),
            (Direction::Both, _) | (Direction::Rise, TAG_RISE) | (Direction::Drop, TAG_DROP)
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Combine {
    /// Every configured test must pass.
    #[default]
    All,
    /// Any configured test suffices.
    Any,
}

pub(crate) const TAG_RISE: u8 = 1;
pub(crate) const TAG_DROP: u8 = 2;

fn tag_name(tag: u8) -> &'static str {
    match tag {
        TAG_RISE => "rise",
        TAG_DROP => "drop",
        _ => "none",
    }
}

/// The compiled firing rule of a numeric detector.
#[derive(Debug, Clone, PartialEq)]
pub struct NumericRule {
    pub input: NumericInput,
    pub direction: Direction,
    pub above: Option<f64>,
    pub below: Option<f64>,
    pub relative: Option<f64>,
    pub z: Option<f64>,
    pub ratio: Option<f64>,
    pub min_value: Option<f64>,
    pub combine: Combine,
    pub min_spread: f64,
    pub min_relative_spread: f64,
    pub baseline: Option<BaselineConfig>,
    pub sustain: Sustain,
    pub hop_ms: i64,
    pub report_coverage: bool,
    pub signal: SignalType,
    pub fills_empty: bool,
}

/// Per-key state of a numeric rule.
#[derive(Debug, Clone, PartialEq)]
pub struct NumericState {
    pub baseline: Option<Baseline>,
    pub streak: Streak,
    pub coverage_reported: bool,
}

impl Codec for NumericState {
    fn encode(&self, w: &mut Writer) {
        match &self.baseline {
            None => w.u8(0),
            Some(b) => {
                w.u8(1);
                b.encode(w);
            }
        }
        self.streak.encode(w);
        w.bool(self.coverage_reported);
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let baseline = match r.u8()? {
            0 => None,
            1 => Some(Baseline::decode(r)?),
            t => return Err(DecodeError::new(format!("baseline tag {t}"))),
        };
        Ok(Self {
            baseline,
            streak: Streak::decode(r)?,
            coverage_reported: r.bool()?,
        })
    }
}

struct Verdict {
    tag: u8,
    score: f64,
    z: Option<f64>,
    relative: Option<f64>,
}

pub(crate) fn subset_bound(agg: Aggregate, acc: &NumericAcc) -> Option<bool> {
    match agg {
        Aggregate::Sum if acc.min.is_some_and(|m| m >= 0.0) => Some(true),
        Aggregate::Sum if acc.max.is_some_and(|m| m <= 0.0) => Some(false),
        a => a.subset_bound(),
    }
}

pub(crate) fn spread_floor(exp: &Expectation, min_spread: f64, min_rel: f64) -> f64 {
    exp.spread
        .max(min_spread)
        .max(min_rel * exp.center.abs())
        .max(1e-12)
}

impl NumericRule {
    pub fn new_state(&self) -> NumericState {
        NumericState {
            baseline: self.baseline.as_ref().map(Baseline::new),
            streak: Streak::default(),
            coverage_reported: false,
        }
    }

    pub fn threshold_json(&self) -> serde_json::Value {
        let mut m = serde_json::Map::new();
        let mut put = |k: &str, v: Option<f64>| {
            if let Some(v) = v {
                m.insert(k.into(), v.into());
            }
        };
        put("above", self.above);
        put("below", self.below);
        put("relative_change", self.relative);
        put("z_score", self.z);
        put("ratio", self.ratio);
        put("min_value", self.min_value);
        if self.relative.is_some() as u8 + self.z.is_some() as u8 + self.ratio.is_some() as u8 > 1 {
            m.insert(
                "combine".into(),
                serde_json::to_value(self.combine).unwrap_or_default(),
            );
        }
        serde_json::Value::Object(m)
    }

    fn static_verdict(&self, v: f64) -> Option<Verdict> {
        if let Some(a) = self.above
            && v > a
        {
            return Some(Verdict {
                tag: TAG_RISE,
                score: if a.abs() > 0.0 { v / a.abs() } else { v },
                z: None,
                relative: None,
            });
        }
        if let Some(b) = self.below
            && v < b
        {
            return Some(Verdict {
                tag: TAG_DROP,
                score: if v.abs() > 0.0 {
                    b / v.abs()
                } else {
                    b.abs().max(1.0)
                },
                z: None,
                relative: None,
            });
        }
        None
    }

    fn baseline_verdict(&self, v: f64, exp: &Expectation) -> Option<Verdict> {
        if self.relative.is_none() && self.z.is_none() && self.ratio.is_none() {
            return None;
        }
        let spread = spread_floor(exp, self.min_spread, self.min_relative_spread);
        let z = (v - exp.center) / spread;
        let rel = (v - exp.center) / exp.center.abs().max(1e-12);
        let check = |tag: u8| -> bool {
            if !self.direction.allows(tag) {
                return false;
            }
            let sign = if tag == TAG_RISE { 1.0 } else { -1.0 };
            let mut tests: Vec<bool> = Vec::new();
            if let Some(zt) = self.z {
                tests.push(sign * z >= zt);
            }
            if let Some(r) = self.relative {
                tests.push(sign * rel >= r);
            }
            if let Some(ratio) = self.ratio
                && tag == TAG_RISE
            {
                tests.push(v >= ratio * exp.center);
            }
            if tests.is_empty() {
                return false;
            }
            let pass = match self.combine {
                Combine::All => tests.iter().all(|t| *t),
                Combine::Any => tests.iter().any(|t| *t),
            };
            let floor_ok = tag != TAG_RISE || self.min_value.is_none_or(|m| v >= m);
            pass && floor_ok
        };
        let tag = if check(TAG_RISE) {
            TAG_RISE
        } else if check(TAG_DROP) {
            TAG_DROP
        } else {
            return None;
        };
        Some(Verdict {
            tag,
            score: z.abs(),
            z: Some(z),
            relative: Some(rel),
        })
    }

    /// The numeric rule for one closed window.
    pub fn on_close(
        &self,
        cx: &CloseContext<'_>,
        st: &mut NumericState,
        acc: &NumericAcc,
    ) -> Vec<ObservationDraft> {
        let mut out = Vec::new();
        let Some(value) = acc.value(self.input.aggregate) else {
            st.streak.hold(cx.start_ms);
            return out;
        };
        let incomplete = cx.incomplete.is_some();
        let mut coverage = Coverage::Sufficient;
        let mut expectation = None;
        let mut verdict = self.static_verdict(value);
        if let (Some(bcfg), Some(b)) = (&self.baseline, &st.baseline) {
            match b.expect(bcfg, cx.start_ms) {
                Ok(exp) => {
                    if verdict.is_none() {
                        verdict = self.baseline_verdict(value, &exp);
                    }
                    expectation = Some(exp);
                }
                Err(c) => coverage = c,
            }
        }
        let learning = matches!(coverage, Coverage::Learning { .. });
        let mut population_info = None;
        if learning
            && verdict.is_none()
            && self.direction.allows(TAG_RISE)
            && let Some(l) = self.baseline.as_ref().and_then(|b| b.learning())
            && let Some(factor) = l.population_factor
        {
            let pop = cx.population.borrow();
            if let Some((median, floor)) = pop.floor(factor, l.min_population) {
                population_info = Some(serde_json::json!({
                    "median": finite(median),
                    "floor": finite(floor),
                    "factor": factor,
                    "samples": pop.len(),
                }));
                if value > floor && self.min_value.is_none_or(|m| value >= m) {
                    verdict = Some(Verdict {
                        tag: TAG_RISE,
                        score: value / floor,
                        z: None,
                        relative: Some(value / median.max(1e-12) - 1.0),
                    });
                    expectation = Some(Expectation {
                        center: median,
                        spread: 0.0,
                        samples: pop.len() as u64,
                        bucket: None,
                        fallback_bucket: None,
                    });
                }
            }
        }
        if let Some(reason) = &cx.incomplete {
            coverage = Coverage::IncompleteWindow {
                reason: reason.clone(),
            };
            let keep = match (&verdict, subset_bound(self.input.aggregate, acc)) {
                (Some(v), Some(true)) => v.tag == TAG_RISE,
                (Some(v), Some(false)) => v.tag == TAG_DROP,
                _ => false,
            };
            if !keep {
                verdict = None;
            }
        }

        let mut drift = None;
        if let (Some(bcfg), Some(b)) = (&self.baseline, st.baseline.as_mut()) {
            if incomplete {
                b.skip_incomplete();
            } else {
                let anomalous = verdict.is_some();
                let o = b.fold(
                    bcfg,
                    value,
                    cx.start_ms,
                    cx.end_ms,
                    anomalous,
                    cx.classification,
                );
                drift = o.drift;
            }
        }
        if self
            .baseline
            .as_ref()
            .is_some_and(|b| b.learning().is_some())
            && !incomplete
        {
            let mut pop = cx.population.borrow_mut();
            if learning {
                pop.note_learning(verdict.is_some());
            }
            if verdict.is_none() {
                pop.push(value);
            }
        }

        match &verdict {
            Some(v) => {
                let met = st.streak.breach(
                    v.tag,
                    cx.start_ms,
                    cx.end_ms,
                    self.hop_ms,
                    cx.classification,
                    &self.sustain,
                );
                if met {
                    st.streak.fired += 1;
                    let mut d =
                        self.breach_draft(cx, st, value, v, expectation.as_ref(), &coverage);
                    if let Some(p) = &population_info {
                        d.attributes.insert("population".into(), p.clone());
                        d.attributes.remove("baseline");
                        d.attributes.remove("expected_spread");
                    }
                    out.push(d);
                }
            }
            None => {
                if incomplete
                    || (!coverage.is_sufficient() && self.above.is_none() && self.below.is_none())
                {
                    // Cannot be judged: neither extends nor ends the run.
                    st.streak.hold(cx.start_ms);
                } else {
                    st.streak.clear();
                }
            }
        }

        if let Some((from, to)) = drift {
            out.push(self.drift_draft(cx, st, from, to));
        }

        if self.report_coverage {
            match &coverage {
                Coverage::Sufficient => st.coverage_reported = false,
                c if verdict.is_none() && !st.coverage_reported => {
                    st.coverage_reported = true;
                    out.push(coverage_draft(
                        cx,
                        c,
                        st.baseline.as_ref().and_then(|b| b.classification),
                    ));
                }
                _ => {}
            }
        }
        out
    }

    fn breach_draft(
        &self,
        cx: &CloseContext<'_>,
        st: &NumericState,
        value: f64,
        v: &Verdict,
        exp: Option<&Expectation>,
        coverage: &Coverage,
    ) -> ObservationDraft {
        let streak = &st.streak;
        let span_start = streak.start.unwrap_or(cx.start_ms);
        let mut class = streak
            .classification
            .or(cx.classification)
            .unwrap_or(Classification::Unknown);
        if exp.is_some()
            && let Some(bc) = st.baseline.as_ref().and_then(|b| b.classification)
        {
            class = class.join(bc);
        }
        let mut attrs = cx.base_attributes();
        attrs.insert("direction".into(), tag_name(v.tag).into());
        attrs.insert("aggregate".into(), self.input.aggregate.as_str().into());
        if let Some(f) = &self.input.field {
            attrs.insert("field".into(), f.as_str().into());
        }
        attrs.insert("coverage".into(), coverage.to_json());
        attrs.insert("streak_windows".into(), streak.windows.into());
        attrs.insert(
            "episode_start_ms".into(),
            streak.episode.unwrap_or(span_start).into(),
        );
        attrs.insert("window_start_ms".into(), cx.start_ms.into());
        attrs.insert("window_end_ms".into(), cx.end_ms.into());
        if let Some(z) = v.z {
            attrs.insert("z_score".into(), finite(z).into());
        }
        if let Some(r) = v.relative {
            attrs.insert("relative_change".into(), finite(r).into());
        }
        if let (Some(e), Some(bcfg), Some(b)) = (exp, &self.baseline, &st.baseline) {
            attrs.insert("expected_spread".into(), finite(e.spread).into());
            if let Some(bucket) = e.bucket {
                attrs.insert("seasonal_bucket".into(), bucket.into());
            }
            if let Some(bucket) = e.fallback_bucket {
                attrs.insert("seasonal_fallback".into(), true.into());
                attrs.insert("seasonal_bucket_cold".into(), bucket.into());
            }
            attrs.insert("baseline".into(), b.summary(bcfg));
        }
        let excerpt = serde_json::json!({
            "key": cx.key,
            "aggregate": self.input.aggregate.as_str(),
            "value": finite(value),
            "events": cx.events,
            "expected": exp.map(|e| finite(e.center)),
        });
        let mut evidence = cx.aggregate_evidence(
            None,
            excerpt,
            cx.classification.unwrap_or(Classification::Unknown),
        );
        evidence.extend(cx.sample_evidence());
        ObservationDraft {
            window: cx.time_range_from(span_start),
            entities: cx.entities.to_vec(),
            signal_type: self.signal.clone(),
            score: finite(v.score),
            score_calibrated: false,
            dedupe_key: cx.dedupe_key(tag_name(v.tag)),
            expected_value: exp.map(|e| finite(e.center).into()),
            observed_value: Some(finite(value).into()),
            threshold: Some(self.threshold_json()),
            severity: None,
            classification: class,
            evidence,
            attributes: attrs,
        }
    }

    fn drift_draft(
        &self,
        cx: &CloseContext<'_>,
        st: &NumericState,
        from: f64,
        to: f64,
    ) -> ObservationDraft {
        let class = st
            .baseline
            .as_ref()
            .and_then(|b| b.classification)
            .unwrap_or(Classification::Unknown);
        let mut attrs = cx.base_attributes();
        attrs.insert("drift".into(), true.into());
        if let (Some(bcfg), Some(b)) = (&self.baseline, &st.baseline) {
            attrs.insert("baseline".into(), b.summary(bcfg));
        }
        let rel = (to - from) / from.abs().max(1e-12);
        let mut evidence = cx.aggregate_evidence(None, serde_json::json!({"key": cx.key, "baseline_from": finite(from), "baseline_to": finite(to)}), class);
        evidence.truncate(1);
        ObservationDraft {
            window: cx.time_range(),
            entities: cx.entities.to_vec(),
            signal_type: signal_suffixed(&self.signal, "baseline_drift"),
            score: finite(rel.abs()),
            score_calibrated: false,
            dedupe_key: cx.dedupe_key("baseline-drift"),
            expected_value: Some(finite(from).into()),
            observed_value: Some(finite(to).into()),
            threshold: self
                .baseline
                .as_ref()
                .and_then(|b| b.poisoning.drift_alarm)
                .map(|a| serde_json::json!({"relative_drift": a})),
            severity: None,
            classification: class,
            evidence,
            attributes: attrs,
        }
    }
}

/// `<signal>.<suffix>`, falling back to the signal itself if the result is not a valid name.
pub fn signal_suffixed(s: &SignalType, suffix: &str) -> SignalType {
    SignalType::new(format!("{s}.{suffix}")).unwrap_or_else(|_| s.clone())
}

pub(crate) fn finite(x: f64) -> f64 {
    if x.is_finite() { x } else { 0.0 }
}

pub(crate) fn coverage_draft(
    cx: &CloseContext<'_>,
    coverage: &Coverage,
    history_class: Option<Classification>,
) -> ObservationDraft {
    let mut attrs = cx.base_attributes();
    attrs.insert("coverage".into(), coverage.to_json());
    let class = match (cx.classification, history_class) {
        (Some(a), Some(b)) => a.join(b),
        (a, b) => a.or(b).unwrap_or(Classification::Unknown),
    };
    let mut evidence = cx.aggregate_evidence(
        None,
        serde_json::json!({"key": cx.key, "coverage": coverage.label()}),
        class,
    );
    evidence.truncate(1);
    ObservationDraft {
        window: cx.time_range(),
        entities: cx.entities.to_vec(),
        signal_type: signal(COVERAGE_SIGNAL),
        score: 0.0,
        score_calibrated: false,
        dedupe_key: cx.dedupe_key("coverage"),
        expected_value: None,
        observed_value: None,
        threshold: None,
        severity: None,
        classification: class,
        evidence,
        attributes: attrs,
    }
}

/// [`crate::engine::WindowLogic`] for the numeric rule.
pub struct NumericLogic {
    pub rule: NumericRule,
}

impl crate::engine::WindowLogic for NumericLogic {
    type Item = NumericItem;
    type Acc = NumericAcc;
    type State = NumericState;

    fn new_state(&self) -> NumericState {
        self.rule.new_state()
    }

    fn extract(&self, event: &sfd_contracts::Event) -> Option<NumericItem> {
        self.rule.input.extract(event)
    }

    fn excerpt(&self, item: &NumericItem) -> serde_json::Value {
        self.rule.input.excerpt(item)
    }

    fn accumulate(&self, acc: &mut NumericAcc, item: &NumericItem, _t: i64) {
        acc.add(*item);
    }

    fn on_close(
        &self,
        cx: &CloseContext<'_>,
        state: &mut NumericState,
        acc: NumericAcc,
    ) -> Vec<ObservationDraft> {
        self.rule.on_close(cx, state, &acc)
    }

    fn fills_empty(&self) -> bool {
        self.rule.fills_empty
    }
}
