//! `change-point`: a sustained level shift in a key's series (two-sided CUSUM), as opposed to a
//! single-window spike.

use sfd_contracts::{Classification, DetectorId};
use sfd_plugins::ObservationDraft;

use super::baseline_deviation::check_fraction;
use super::common::{
    Direction, NumericInput, coverage_draft, effective_aggregate, finite, signal, spread_floor,
    windowed_config,
};
use crate::baseline::{Baseline, BaselineConfig, Coverage};
use crate::codec::{
    Codec, DecodeError, Reader, Writer, decode_opt_class, encode_opt_class, join_opt,
};
use crate::config::{ConfigError, FieldPath};
use crate::engine::{CloseContext, WindowLogic, WindowedDetector};
use crate::window::{Aggregate, NumericAcc, NumericItem};

pub const TYPE_NAME: &str = "change-point";
pub const VERSION: &str = "2";
pub const DEFAULT_SIGNAL: &str = "anomaly.change_point";

windowed_config! {
    /// Configuration of `change-point`.
    pub struct ChangePointConfig {
        /// Default `mean` when `field` is set, else `count`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub aggregate: Option<Aggregate>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub field: Option<FieldPath>,
        /// Default `both`.
        #[serde(default)]
        pub direction: Direction,
        /// CUSUM slack `k` in standard deviations. Default 0.5.
        #[serde(default = "d_k")]
        pub drift_allowance: f64,
        /// CUSUM decision threshold `h`. Default 12.
        #[serde(default = "d_h")]
        pub decision_threshold: f64,
        /// Per-window clip of the standardised value. Default 3.
        #[serde(default = "d_clip")]
        pub z_clip: f64,
        /// Restart the baseline's warm-up on the new level after a change. Default true.
        #[serde(default = "d_true")]
        pub relearn_after_change: bool,
        #[serde(default)]
        pub min_spread: f64,
        #[serde(default = "d_min_rel")]
        pub min_relative_spread: f64,
        #[serde(default)]
        pub baseline: BaselineConfig,
        #[serde(default)]
        pub report_insufficient_coverage: bool,
    }
}

fn d_k() -> f64 {
    0.5
}
fn d_h() -> f64 {
    12.0
}
fn d_clip() -> f64 {
    3.0
}
fn d_true() -> bool {
    true
}
fn d_min_rel() -> f64 {
    0.01
}

pub struct ChangePointLogic {
    input: NumericInput,
    direction: Direction,
    k: f64,
    h: f64,
    clip: f64,
    relearn: bool,
    min_spread: f64,
    min_rel: f64,
    baseline: BaselineConfig,
    report_coverage: bool,
    signal: sfd_contracts::SignalType,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ChangePointState {
    pub baseline: Baseline,
    pub s_pos: f64,
    pub s_neg: f64,
    pub pos_start: Option<i64>,
    pub pos_class: Option<Classification>,
    pub neg_start: Option<i64>,
    pub neg_class: Option<Classification>,
    pub coverage_reported: bool,
}

impl Codec for ChangePointState {
    fn encode(&self, w: &mut Writer) {
        self.baseline.encode(w);
        w.f64(self.s_pos);
        w.f64(self.s_neg);
        w.opt_i64(self.pos_start);
        encode_opt_class(w, self.pos_class);
        w.opt_i64(self.neg_start);
        encode_opt_class(w, self.neg_class);
        w.bool(self.coverage_reported);
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            baseline: Baseline::decode(r)?,
            s_pos: r.f64()?,
            s_neg: r.f64()?,
            pos_start: r.opt_i64()?,
            pos_class: decode_opt_class(r)?,
            neg_start: r.opt_i64()?,
            neg_class: decode_opt_class(r)?,
            coverage_reported: r.bool()?,
        })
    }
}

impl WindowLogic for ChangePointLogic {
    type Item = NumericItem;
    type Acc = NumericAcc;
    type State = ChangePointState;

    fn new_state(&self) -> ChangePointState {
        ChangePointState {
            baseline: Baseline::new(&self.baseline),
            s_pos: 0.0,
            s_neg: 0.0,
            pos_start: None,
            pos_class: None,
            neg_start: None,
            neg_class: None,
            coverage_reported: false,
        }
    }

    fn extract(&self, event: &sfd_contracts::Event) -> Option<NumericItem> {
        self.input.extract(event)
    }

    fn excerpt(&self, item: &NumericItem) -> serde_json::Value {
        self.input.excerpt(item)
    }

    fn accumulate(&self, acc: &mut NumericAcc, item: &NumericItem, _t: i64) {
        acc.add(*item);
    }

    fn on_close(
        &self,
        cx: &CloseContext<'_>,
        st: &mut ChangePointState,
        acc: NumericAcc,
    ) -> Vec<ObservationDraft> {
        let mut out = Vec::new();
        let Some(value) = acc.value(self.input.aggregate) else {
            return out;
        };
        if let Some(reason) = &cx.incomplete {
            st.baseline.skip_incomplete();
            if self.report_coverage && !st.coverage_reported {
                st.coverage_reported = true;
                out.push(coverage_draft(
                    cx,
                    &Coverage::IncompleteWindow {
                        reason: reason.clone(),
                    },
                    st.baseline.classification,
                ));
            }
            return out;
        }
        let class = cx.classification.unwrap_or(Classification::Unknown);
        let exp = match st.baseline.expect(&self.baseline, cx.start_ms) {
            Ok(e) => e,
            Err(c) => {
                st.baseline.fold(
                    &self.baseline,
                    value,
                    cx.start_ms,
                    cx.end_ms,
                    false,
                    cx.classification,
                );
                if self.report_coverage && !st.coverage_reported {
                    st.coverage_reported = true;
                    out.push(coverage_draft(cx, &c, st.baseline.classification));
                }
                return out;
            }
        };
        st.coverage_reported = false;
        let spread = spread_floor(&exp, self.min_spread, self.min_rel);
        let raw_z = (value - exp.center) / spread;
        let z = raw_z.clamp(-self.clip, self.clip);
        st.s_pos = (st.s_pos + z - self.k).max(0.0);
        st.s_neg = (st.s_neg - z - self.k).max(0.0);
        track(
            st.s_pos,
            &mut st.pos_start,
            &mut st.pos_class,
            cx.start_ms,
            class,
        );
        track(
            st.s_neg,
            &mut st.neg_start,
            &mut st.neg_class,
            cx.start_ms,
            class,
        );
        // Only outliers beyond the clip are quarantined from the baseline; ordinary noise that
        // feeds the sums must be learned, or the spread collapses.
        let outlier = raw_z.abs() > self.clip;
        let rise = st.s_pos > self.h && matches!(self.direction, Direction::Rise | Direction::Both);
        let drop = st.s_neg > self.h && matches!(self.direction, Direction::Drop | Direction::Both);
        if rise || drop {
            let stat = if rise { st.s_pos } else { st.s_neg };
            let dir = if rise { "rise" } else { "drop" };
            let (run_start, run_class) = if rise {
                (st.pos_start, st.pos_class)
            } else {
                (st.neg_start, st.neg_class)
            };
            let run_start = run_start.unwrap_or(cx.start_ms);
            let draft_class = run_class
                .unwrap_or(class)
                .join(st.baseline.classification.unwrap_or(class));
            let mut attrs = cx.base_attributes();
            attrs.insert("direction".into(), dir.into());
            attrs.insert("aggregate".into(), self.input.aggregate.as_str().into());
            attrs.insert("change_started_ms".into(), run_start.into());
            attrs.insert("expected_spread".into(), finite(exp.spread).into());
            attrs.insert("baseline".into(), st.baseline.summary(&self.baseline));
            attrs.insert("coverage".into(), Coverage::Sufficient.to_json());
            let excerpt = serde_json::json!({
                "key": cx.key,
                "aggregate": self.input.aggregate.as_str(),
                "value": finite(value),
                "expected": finite(exp.center),
                "cusum": finite(stat),
            });
            let mut evidence =
                cx.aggregate_evidence(Some(cx.time_range_from(run_start)), excerpt, draft_class);
            evidence.extend(cx.sample_evidence());
            out.push(ObservationDraft {
                window: cx.time_range_from(run_start),
                entities: cx.entities.to_vec(),
                signal_type: self.signal.clone(),
                score: finite(stat),
                score_calibrated: false,
                dedupe_key: cx.dedupe_key(&format!("change-{dir}")),
                expected_value: Some(finite(exp.center).into()),
                observed_value: Some(finite(value).into()),
                threshold: Some(serde_json::json!({"decision_threshold": self.h, "drift_allowance": self.k, "z_clip": self.clip})),
                severity: None,
                classification: draft_class,
                evidence,
                attributes: attrs,
            });
            st.s_pos = 0.0;
            st.s_neg = 0.0;
            st.pos_start = None;
            st.pos_class = None;
            st.neg_start = None;
            st.neg_class = None;
            if self.relearn {
                st.baseline.reset(&self.baseline);
                st.baseline.fold(
                    &self.baseline,
                    value,
                    cx.start_ms,
                    cx.end_ms,
                    false,
                    cx.classification,
                );
            } else {
                st.baseline.fold(
                    &self.baseline,
                    value,
                    cx.start_ms,
                    cx.end_ms,
                    true,
                    cx.classification,
                );
            }
            return out;
        }
        st.baseline.fold(
            &self.baseline,
            value,
            cx.start_ms,
            cx.end_ms,
            outlier,
            cx.classification,
        );
        out
    }
}

fn track(
    sum: f64,
    start: &mut Option<i64>,
    class: &mut Option<Classification>,
    at: i64,
    c: Classification,
) {
    if sum == 0.0 {
        *start = None;
        *class = None;
    } else {
        if start.is_none() {
            *start = Some(at);
        }
        *class = join_opt(*class, c);
    }
}

impl ChangePointConfig {
    pub fn normalized(&self) -> Result<Self, ConfigError> {
        let mut n = self.clone();
        n.normalize_common(None, None, DEFAULT_SIGNAL)?;
        n.aggregate = Some(effective_aggregate(self.aggregate, &self.field));
        n.baseline = self.baseline.normalized();
        Ok(n)
    }

    /// Builds the detector.
    pub fn build(&self, id: DetectorId) -> Result<WindowedDetector<ChangePointLogic>, ConfigError> {
        let n = self.normalized()?;
        let version = crate::version::versioned(VERSION, &n);
        n.build_normalized(id, version)
    }

    fn build_normalized(
        &self,
        id: DetectorId,
        version: String,
    ) -> Result<WindowedDetector<ChangePointLogic>, ConfigError> {
        let engine = self.engine_config(None, None)?;
        let aggregate = self.aggregate.unwrap_or(if self.field.is_some() {
            Aggregate::Mean
        } else {
            Aggregate::Count
        });
        let input = NumericInput::new(aggregate, self.field.clone())?;
        check_fraction("drift_allowance", Some(self.drift_allowance))?;
        check_fraction("decision_threshold", Some(self.decision_threshold))?;
        check_fraction("z_clip", Some(self.z_clip))?;
        if self.z_clip <= self.drift_allowance {
            return Err(ConfigError::new("z_clip", "must exceed drift_allowance"));
        }
        if self.z_clip - self.drift_allowance >= self.decision_threshold {
            return Err(ConfigError::new(
                "decision_threshold",
                "must exceed z_clip - drift_allowance, otherwise a single window could fire",
            ));
        }
        if !(self.min_spread >= 0.0 && self.min_spread.is_finite()) {
            return Err(ConfigError::new(
                "min_spread",
                "must be a non-negative number",
            ));
        }
        if !(self.min_relative_spread >= 0.0 && self.min_relative_spread.is_finite()) {
            return Err(ConfigError::new(
                "min_relative_spread",
                "must be a non-negative number",
            ));
        }
        self.baseline.validate("baseline")?;
        let sig = self
            .emit_signal
            .clone()
            .unwrap_or_else(|| signal(DEFAULT_SIGNAL));
        let mut signals = vec![sig.clone()];
        if self.report_insufficient_coverage {
            signals.push(signal(super::common::COVERAGE_SIGNAL));
        }
        let logic = ChangePointLogic {
            input,
            direction: self.direction,
            k: self.drift_allowance,
            h: self.decision_threshold,
            clip: self.z_clip,
            relearn: self.relearn_after_change,
            min_spread: self.min_spread,
            min_rel: self.min_relative_spread,
            baseline: self.baseline.clone(),
            report_coverage: self.report_insufficient_coverage,
            signal: sig,
        };
        WindowedDetector::new(id, version, signals, engine, logic)
    }
}
