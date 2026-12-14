//! `periodicity`: regular recurring events between a pair of entities (beaconing).

use sfd_contracts::{Classification, DetectorId};
use sfd_plugins::ObservationDraft;

use super::common::{Streak, Sustain, finite, normalize_sustain, signal, windowed_config};
use crate::baseline::median;
use crate::codec::{Codec, DecodeError, Reader, Writer};
use crate::config::{ConfigError, DurationSpec};
use crate::engine::{CloseContext, WindowLogic, WindowedDetector};

pub const TYPE_NAME: &str = "periodicity";
pub const VERSION: &str = "2";
pub const DEFAULT_SIGNAL: &str = "anomaly.periodicity";

fn d_min_occ() -> u32 {
    6
}
fn d_max_cv() -> f64 {
    0.15
}
fn d_jitter() -> f64 {
    0.2
}
fn d_match() -> f64 {
    0.8
}
fn d_missing() -> f64 {
    0.5
}
fn d_min_period() -> DurationSpec {
    DurationSpec::secs(1)
}
fn d_merge() -> DurationSpec {
    DurationSpec::secs(1)
}
fn d_max_events() -> u32 {
    512
}

windowed_config! {
    /// Configuration of `periodicity`. `window` defaults to 1h and must span at least
    /// `min_occurrences × max_period`.
    pub struct PeriodicityConfig {
        /// Minimum beats in a window. Default 6.
        #[serde(default = "d_min_occ")]
        pub min_occurrences: u32,
        /// Maximum coefficient of variation of matched intervals. Default 0.15.
        #[serde(default = "d_max_cv")]
        pub max_cv: f64,
        /// Relative tolerance for an interval to match the period. Default 0.2.
        #[serde(default = "d_jitter")]
        pub jitter_tolerance: f64,
        /// Fraction of intervals that must match. Default 0.8.
        #[serde(default = "d_match")]
        pub min_match_ratio: f64,
        /// Maximum fraction of missed beats. Default 0.5.
        #[serde(default = "d_missing")]
        pub max_missing_ratio: f64,
        /// Default 1s.
        #[serde(default = "d_min_period")]
        pub min_period: DurationSpec,
        /// Default window / min_occurrences.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub max_period: Option<DurationSpec>,
        /// Events closer than this are one beat. Default 1s.
        #[serde(default = "d_merge")]
        pub merge_within: DurationSpec,
        /// Event times kept per window (16..=4096). Default 512.
        #[serde(default = "d_max_events")]
        pub max_events_per_window: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub sustained_for: Option<DurationSpec>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub sustained_windows: Option<u32>,
    }
}

/// Event times of a window: ascending, unique, at most `cap` (the earliest).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct TimesAcc {
    times: Vec<i64>,
    events: u64,
    truncated: bool,
}

impl Codec for TimesAcc {
    fn encode(&self, w: &mut Writer) {
        w.u64(self.events);
        w.bool(self.truncated);
        w.usize(self.times.len());
        let mut prev = self.times.first().copied().unwrap_or(0);
        if let Some(f) = self.times.first() {
            w.i64(*f);
        }
        for t in self.times.iter().skip(1) {
            w.u64((t - prev) as u64);
            prev = *t;
        }
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let events = r.u64()?;
        let truncated = r.bool()?;
        let n = r.len()?;
        let mut times = Vec::with_capacity(n);
        if n > 0 {
            let mut prev = r.i64()?;
            times.push(prev);
            for _ in 1..n {
                prev = prev
                    .checked_add(i64::try_from(r.u64()?).map_err(|_| DecodeError::new("delta"))?)
                    .ok_or_else(|| DecodeError::new("time overflow"))?;
                times.push(prev);
            }
        }
        Ok(Self {
            times,
            events,
            truncated,
        })
    }
}

/// Result of the periodicity test on one window.
#[derive(Debug, Clone, PartialEq)]
pub struct PeriodicityStats {
    pub beats: usize,
    pub period_ms: f64,
    pub cv: f64,
    pub match_ratio: f64,
    pub missing_ratio: f64,
}

pub struct PeriodicityLogic {
    min_occ: usize,
    max_cv: f64,
    jitter: f64,
    min_match: f64,
    max_missing: f64,
    min_period_ms: f64,
    max_period_ms: f64,
    merge_ms: i64,
    max_events: usize,
    sustain: Sustain,
    hop_ms: i64,
    signal: sfd_contracts::SignalType,
}

impl PeriodicityLogic {
    /// Computes the statistics of a sorted, unique series of event times.
    pub fn stats(&self, times: &[i64]) -> Option<PeriodicityStats> {
        let mut beats: Vec<i64> = Vec::new();
        for t in times {
            match beats.last() {
                Some(l) if t - l < self.merge_ms => {}
                _ => beats.push(*t),
            }
        }
        if beats.len() < self.min_occ.max(3) {
            return None;
        }
        let d: Vec<f64> = beats.windows(2).map(|w| (w[1] - w[0]) as f64).collect();
        let p0 = median(&d)?;
        if p0 <= 0.0 {
            return None;
        }
        let m: Vec<f64> = d.iter().map(|x| (x / p0).round().max(1.0)).collect();
        let sum_d: f64 = d.iter().sum();
        let sum_m: f64 = m.iter().sum();
        let p = sum_d / sum_m;
        let matched: Vec<f64> = d
            .iter()
            .zip(&m)
            .filter(|(di, mi)| (*di - *mi * p).abs() <= self.jitter * p)
            .map(|(di, mi)| di / mi)
            .collect();
        let match_ratio = matched.len() as f64 / d.len() as f64;
        let missing_ratio = (sum_m - d.len() as f64) / sum_m;
        let cv = if matched.len() >= 2 {
            let mut w = crate::baseline::Welford::default();
            for x in &matched {
                w.push(*x);
            }
            w.std() / w.mean.max(1e-12)
        } else {
            f64::INFINITY
        };
        Some(PeriodicityStats {
            beats: beats.len(),
            period_ms: p,
            cv,
            match_ratio,
            missing_ratio,
        })
    }

    pub fn is_periodic(&self, s: &PeriodicityStats) -> bool {
        s.beats >= self.min_occ
            && s.period_ms >= self.min_period_ms
            && s.period_ms <= self.max_period_ms
            && s.match_ratio >= self.min_match
            && s.missing_ratio <= self.max_missing
            && s.cv <= self.max_cv
    }
}

impl WindowLogic for PeriodicityLogic {
    type Item = ();
    type Acc = TimesAcc;
    type State = Streak;

    fn new_state(&self) -> Streak {
        Streak::default()
    }

    fn extract(&self, _event: &sfd_contracts::Event) -> Option<()> {
        Some(())
    }

    fn excerpt(&self, _item: &()) -> serde_json::Value {
        serde_json::json!({})
    }

    fn accumulate(&self, acc: &mut TimesAcc, _item: &(), t: i64) {
        acc.events += 1;
        if let Err(pos) = acc.times.binary_search(&t) {
            if acc.times.len() < self.max_events {
                acc.times.insert(pos, t);
            } else {
                acc.truncated = true;
                if pos < acc.times.len() {
                    acc.times.insert(pos, t);
                    acc.times.pop();
                }
            }
        }
    }

    fn on_close(
        &self,
        cx: &CloseContext<'_>,
        st: &mut Streak,
        acc: TimesAcc,
    ) -> Vec<ObservationDraft> {
        let stats = self.stats(&acc.times);
        let periodic = stats.as_ref().is_some_and(|s| self.is_periodic(s));
        if !periodic {
            if cx.incomplete.is_some() {
                st.hold(cx.start_ms);
            } else {
                st.clear();
            }
            return Vec::new();
        }
        let Some(s) = stats else {
            return Vec::new();
        };
        if !st.breach(
            1,
            cx.start_ms,
            cx.end_ms,
            self.hop_ms,
            cx.classification,
            &self.sustain,
        ) {
            return Vec::new();
        }
        st.fired += 1;
        let span_start = st.start.unwrap_or(cx.start_ms);
        let class = st
            .classification
            .or(cx.classification)
            .unwrap_or(Classification::Unknown);
        let mut attrs = cx.base_attributes();
        attrs.insert("period_ms".into(), finite(s.period_ms).into());
        attrs.insert("streak_windows".into(), st.windows.into());
        attrs.insert(
            "episode_start_ms".into(),
            st.episode.unwrap_or(span_start).into(),
        );
        attrs.insert("events_truncated".into(), acc.truncated.into());
        if let Some(r) = &cx.incomplete {
            attrs.insert(
                "coverage".into(),
                serde_json::json!({"status": "incomplete_window", "reason": r}),
            );
        } else {
            attrs.insert(
                "coverage".into(),
                serde_json::json!({"status": "sufficient"}),
            );
        }
        let observed = serde_json::json!({
            "cv": finite(s.cv),
            "beats": s.beats,
            "match_ratio": finite(s.match_ratio),
            "missing_ratio": finite(s.missing_ratio),
        });
        let mut evidence = cx.aggregate_evidence(
            None,
            serde_json::json!({"key": cx.key, "beats": s.beats, "period_s": finite(s.period_ms / 1000.0), "cv": finite(s.cv)}),
            cx.classification.unwrap_or(Classification::Unknown),
        );
        evidence.extend(cx.sample_evidence());
        vec![ObservationDraft {
            window: cx.time_range_from(span_start),
            entities: cx.entities.to_vec(),
            signal_type: self.signal.clone(),
            score: finite((1.0 - s.cv).clamp(0.0, 1.0)),
            score_calibrated: false,
            dedupe_key: cx.dedupe_key("periodic"),
            expected_value: Some(finite(s.period_ms / 1000.0).into()),
            observed_value: Some(observed),
            threshold: Some(serde_json::json!({
                "max_cv": self.max_cv,
                "min_occurrences": self.min_occ,
                "min_match_ratio": self.min_match,
                "max_missing_ratio": self.max_missing,
            })),
            severity: None,
            classification: class,
            evidence,
            attributes: attrs,
        }]
    }
}

impl PeriodicityConfig {
    pub fn normalized(&self) -> Result<Self, ConfigError> {
        let mut n = self.clone();
        n.normalize_common(Some(DurationSpec::hours(1)), None, DEFAULT_SIGNAL)?;
        if n.max_period.is_none() && self.min_occurrences > 0 {
            let w = n.window.map_or(0, DurationSpec::as_millis);
            n.max_period = Some(DurationSpec::millis(w / i64::from(self.min_occurrences)));
        }
        normalize_sustain(&mut n.sustained_windows, &mut n.sustained_for);
        Ok(n)
    }

    /// Builds the detector.
    pub fn build(&self, id: DetectorId) -> Result<WindowedDetector<PeriodicityLogic>, ConfigError> {
        let n = self.normalized()?;
        let version = crate::version::versioned(VERSION, &n);
        n.build_normalized(id, version)
    }

    fn build_normalized(
        &self,
        id: DetectorId,
        version: String,
    ) -> Result<WindowedDetector<PeriodicityLogic>, ConfigError> {
        let engine = self.engine_config(Some(DurationSpec::hours(1)), None)?;
        if self.min_occurrences < 3 {
            return Err(ConfigError::new("min_occurrences", "must be at least 3"));
        }
        for (name, v, lo, hi) in [
            ("max_cv", self.max_cv, 0.0, 1.0),
            ("jitter_tolerance", self.jitter_tolerance, 0.0, 0.5),
            ("min_match_ratio", self.min_match_ratio, 0.0, 1.0),
            ("max_missing_ratio", self.max_missing_ratio, 0.0, 0.95),
        ] {
            if !(v.is_finite() && v > lo && v <= hi) {
                return Err(ConfigError::new(
                    name,
                    format!("must be within ({lo}, {hi}]"),
                ));
            }
        }
        if !(16..=4096).contains(&self.max_events_per_window) {
            return Err(ConfigError::new(
                "max_events_per_window",
                "must be within 16..=4096",
            ));
        }
        if self.merge_within.as_millis() < 0 {
            return Err(ConfigError::new("merge_within", "must not be negative"));
        }
        let max_period = self.max_period.map_or(
            engine.window.size_ms / i64::from(self.min_occurrences),
            |d| d.as_millis(),
        );
        if max_period * i64::from(self.min_occurrences - 1) > engine.window.size_ms {
            return Err(ConfigError::new(
                "max_period",
                "window must span (min_occurrences - 1) × max_period",
            ));
        }
        if self.min_period.as_millis() <= 0 || self.min_period.as_millis() > max_period {
            return Err(ConfigError::new(
                "min_period",
                "must be positive and at most max_period",
            ));
        }
        let sustain = Sustain::from_config(self.sustained_windows, self.sustained_for)?;
        let sig = self
            .emit_signal
            .clone()
            .unwrap_or_else(|| signal(DEFAULT_SIGNAL));
        let logic = PeriodicityLogic {
            min_occ: self.min_occurrences as usize,
            max_cv: self.max_cv,
            jitter: self.jitter_tolerance,
            min_match: self.min_match_ratio,
            max_missing: self.max_missing_ratio,
            min_period_ms: self.min_period.as_millis() as f64,
            max_period_ms: max_period as f64,
            merge_ms: self.merge_within.as_millis(),
            max_events: self.max_events_per_window as usize,
            sustain,
            hop_ms: engine.window.hop_ms,
            signal: sig.clone(),
        };
        WindowedDetector::new(id, version, vec![sig], engine, logic)
    }
}
