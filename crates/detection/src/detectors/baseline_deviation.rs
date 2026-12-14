//! `baseline-deviation`: a window value deviates from the key's own baseline.

use sfd_contracts::DetectorId;

use super::common::{
    Combine, Direction, NumericInput, NumericLogic, NumericRule, Sustain, effective_aggregate,
    normalize_sustain, signal, signal_suffixed, windowed_config,
};
use crate::baseline::BaselineConfig;
use crate::config::{ConfigError, DurationSpec, FieldPath};
use crate::engine::WindowedDetector;
use crate::window::Aggregate;

pub const TYPE_NAME: &str = "baseline-deviation";
pub const VERSION: &str = "2";
pub const DEFAULT_SIGNAL: &str = "anomaly.baseline_deviation";

windowed_config! {
    /// Configuration of `baseline-deviation`.
    pub struct BaselineDeviationConfig {
        /// Aggregate over the window. Default `mean` when `field` is set, else `count`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub aggregate: Option<Aggregate>,
        /// Numeric field (for sum/mean/min/max) or value field (distinct).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub field: Option<FieldPath>,
        /// Which deviations count. Default `both` (or implied by `relative_drop` / `relative_rise`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub direction: Option<Direction>,
        /// Fire on a drop of at least this fraction of the baseline (e.g. 0.30).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub relative_drop: Option<f64>,
        /// Fire on a rise of at least this fraction of the baseline.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub relative_rise: Option<f64>,
        /// Relative change in the configured `direction`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub relative_change: Option<f64>,
        /// Robust z-score threshold (|value - median| / (1.4826 MAD)).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub z_threshold: Option<f64>,
        /// How the relative and z tests combine when both are set. Default `all`.
        #[serde(default)]
        pub combine: Combine,
        /// Minimum span of consecutive breaching windows before firing.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub sustained_for: Option<DurationSpec>,
        /// Minimum number of consecutive breaching windows. Default 1.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub sustained_windows: Option<u32>,
        /// Absolute floor of the spread used in z-scores. Default 0.
        #[serde(default)]
        pub min_spread: f64,
        /// Floor of the spread relative to |centre|. Default 0.01.
        #[serde(default = "d_min_rel_spread")]
        pub min_relative_spread: f64,
        /// A rise is reported only when the window value is at least this (an absolute floor
        /// under the relative tests, and under the learning phase's population floor).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub min_value: Option<f64>,
        #[serde(default)]
        pub baseline: BaselineConfig,
        /// Materialise empty windows (value 0 for count/sum/distinct) up to this long after a
        /// key's last event, so a key that goes quiet can show a drop. Default off.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub fill_empty_windows: Option<DurationSpec>,
        /// Emit a `detection.insufficient_coverage` observation once per key while it cannot
        /// be judged (warm-up, incomplete window). Default false.
        #[serde(default)]
        pub report_insufficient_coverage: bool,
    }
}

fn d_min_rel_spread() -> f64 {
    0.01
}

pub(crate) fn check_fraction(field: &str, v: Option<f64>) -> Result<(), ConfigError> {
    if let Some(x) = v
        && !(x.is_finite() && x > 0.0)
    {
        return Err(ConfigError::new(field, "must be a positive number"));
    }
    Ok(())
}

impl BaselineDeviationConfig {
    pub fn normalized(&self) -> Result<Self, ConfigError> {
        let mut n = self.clone();
        n.normalize_common(None, self.fill_empty_windows, DEFAULT_SIGNAL)?;
        n.aggregate = Some(effective_aggregate(self.aggregate, &self.field));
        check_fraction("relative_drop", self.relative_drop)?;
        check_fraction("relative_rise", self.relative_rise)?;
        check_fraction("relative_change", self.relative_change)?;
        let set = [self.relative_drop, self.relative_rise, self.relative_change]
            .iter()
            .filter(|b| b.is_some())
            .count();
        if set > 1 {
            return Err(ConfigError::new(
                "relative_change",
                "set at most one of relative_drop, relative_rise, relative_change",
            ));
        }
        let (direction, relative) = match (self.relative_drop, self.relative_rise, self.direction) {
            (Some(_), _, Some(d)) if d != Direction::Drop => {
                return Err(ConfigError::new(
                    "direction",
                    "conflicts with relative_drop",
                ));
            }
            (_, Some(_), Some(d)) if d != Direction::Rise => {
                return Err(ConfigError::new(
                    "direction",
                    "conflicts with relative_rise",
                ));
            }
            (Some(r), _, _) => (Direction::Drop, Some(r)),
            (_, Some(r), _) => (Direction::Rise, Some(r)),
            (None, None, d) => (d.unwrap_or_default(), self.relative_change),
        };
        n.direction = Some(direction);
        n.relative_change = relative;
        n.relative_drop = None;
        n.relative_rise = None;
        normalize_sustain(&mut n.sustained_windows, &mut n.sustained_for);
        let mut baseline = self.baseline.clone();
        // Volume-type baselines learn a key's normal shape first (module docs of `crate::baseline`,
        // "Learning"): on unless configured.
        if baseline.learning.is_none() {
            baseline.learning = Some(crate::baseline::LearningConfig::enabled_default());
        }
        n.baseline = baseline.normalized();
        Ok(n)
    }

    /// Builds the detector.
    pub fn build(&self, id: DetectorId) -> Result<WindowedDetector<NumericLogic>, ConfigError> {
        let n = self.normalized()?;
        let version = crate::version::versioned(VERSION, &n);
        n.build_normalized(id, version)
    }

    fn build_normalized(
        &self,
        id: DetectorId,
        version: String,
    ) -> Result<WindowedDetector<NumericLogic>, ConfigError> {
        let engine = self.engine_config(None, self.fill_empty_windows)?;
        let aggregate = self.aggregate.unwrap_or(if self.field.is_some() {
            Aggregate::Mean
        } else {
            Aggregate::Count
        });
        let input = NumericInput::new(aggregate, self.field.clone())?;
        check_fraction("relative_drop", self.relative_drop)?;
        check_fraction("relative_rise", self.relative_rise)?;
        check_fraction("relative_change", self.relative_change)?;
        check_fraction("z_threshold", self.z_threshold)?;
        let set = [
            self.relative_drop.is_some(),
            self.relative_rise.is_some(),
            self.relative_change.is_some(),
        ]
        .iter()
        .filter(|b| **b)
        .count();
        if set > 1 {
            return Err(ConfigError::new(
                "relative_change",
                "set at most one of relative_drop, relative_rise, relative_change",
            ));
        }
        let (direction, relative) = match (self.relative_drop, self.relative_rise, self.direction) {
            (Some(_), _, Some(d)) if d != Direction::Drop => {
                return Err(ConfigError::new(
                    "direction",
                    "conflicts with relative_drop",
                ));
            }
            (_, Some(_), Some(d)) if d != Direction::Rise => {
                return Err(ConfigError::new(
                    "direction",
                    "conflicts with relative_rise",
                ));
            }
            (Some(r), _, _) => (Direction::Drop, Some(r)),
            (_, Some(r), _) => (Direction::Rise, Some(r)),
            (None, None, d) => (d.unwrap_or_default(), self.relative_change),
        };
        if relative.is_none() && self.z_threshold.is_none() {
            return Err(ConfigError::new(
                "z_threshold",
                "set z_threshold and/or one of relative_drop, relative_rise, relative_change",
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
        if self.min_value.is_some_and(|m| !m.is_finite()) {
            return Err(ConfigError::new("min_value", "must be a finite number"));
        }
        self.baseline.validate("baseline")?;
        let sustain = Sustain::from_config(self.sustained_windows, self.sustained_for)?;
        let sig = self
            .emit_signal
            .clone()
            .unwrap_or_else(|| signal(DEFAULT_SIGNAL));
        let rule = NumericRule {
            input,
            direction,
            above: None,
            below: None,
            relative,
            z: self.z_threshold,
            ratio: None,
            min_value: self.min_value,
            combine: self.combine,
            min_spread: self.min_spread,
            min_relative_spread: self.min_relative_spread,
            baseline: Some(self.baseline.clone()),
            sustain,
            hop_ms: engine.window.hop_ms,
            report_coverage: self.report_insufficient_coverage,
            signal: sig.clone(),
            fills_empty: self.fill_empty_windows.is_some(),
        };
        let mut signals = vec![sig.clone(), signal_suffixed(&sig, "baseline_drift")];
        if self.report_insufficient_coverage {
            signals.push(signal(super::common::COVERAGE_SIGNAL));
        }
        WindowedDetector::new(id, version, signals, engine, NumericLogic { rule })
    }
}
