//! `rate`: events per window per key against a static ceiling and/or the key's baseline (repeated
//! tool calls, authentication failures, file modification bursts).

use sfd_contracts::DetectorId;

use super::baseline_deviation::check_fraction;
use super::common::{
    Combine, Direction, NumericInput, NumericLogic, NumericRule, Sustain, normalize_sustain,
    signal, windowed_config,
};
use crate::baseline::BaselineConfig;
use crate::config::{ConfigError, DurationSpec, FieldPath};
use crate::engine::WindowedDetector;
use crate::window::Aggregate;

pub const TYPE_NAME: &str = "rate";
pub const VERSION: &str = "2";
pub const DEFAULT_SIGNAL: &str = "anomaly.rate";

windowed_config! {
    /// Configuration of `rate`.
    pub struct RateConfig {
        /// Count distinct values of this field instead of events.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub distinct_field: Option<FieldPath>,
        /// Static ceiling: fire when the count is strictly greater.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub above: Option<f64>,
        /// Fire when the count is at least `ratio` × the baseline centre.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub ratio: Option<f64>,
        /// Fire when the robust z-score is at least this.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub z_threshold: Option<f64>,
        /// How `ratio` and `z_threshold` combine. Default `all`.
        #[serde(default)]
        pub combine: Combine,
        /// Baseline-relative firing also requires at least this count. Default 5.
        #[serde(default = "d_min_count")]
        pub min_count: f64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub sustained_for: Option<DurationSpec>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub sustained_windows: Option<u32>,
        /// Absolute floor of the spread used in z-scores. Default 1.
        #[serde(default = "d_min_spread")]
        pub min_spread: f64,
        #[serde(default)]
        pub baseline: BaselineConfig,
        /// Learn quiet windows as zero up to this long after a key's last event.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub fill_empty_windows: Option<DurationSpec>,
        #[serde(default)]
        pub report_insufficient_coverage: bool,
    }
}

fn d_min_count() -> f64 {
    5.0
}
fn d_min_spread() -> f64 {
    1.0
}

impl RateConfig {
    pub fn normalized(&self) -> Result<Self, ConfigError> {
        let mut n = self.clone();
        n.normalize_common(None, self.fill_empty_windows, DEFAULT_SIGNAL)?;
        normalize_sustain(&mut n.sustained_windows, &mut n.sustained_for);
        let mut baseline = self.baseline.clone();
        // A baseline rate learns a key's normal shape first (module docs of `crate::baseline`,
        // "Learning"): on unless configured.
        if (self.ratio.is_some() || self.z_threshold.is_some()) && baseline.learning.is_none() {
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
        let (aggregate, field) = match &self.distinct_field {
            Some(f) => (Aggregate::Distinct, Some(f.clone())),
            None => (Aggregate::Count, None),
        };
        let input = NumericInput::new(aggregate, field)?;
        check_fraction("ratio", self.ratio)?;
        check_fraction("z_threshold", self.z_threshold)?;
        if let Some(a) = self.above
            && !(a.is_finite() && a >= 0.0)
        {
            return Err(ConfigError::new("above", "must be a non-negative number"));
        }
        if self.above.is_none() && self.ratio.is_none() && self.z_threshold.is_none() {
            return Err(ConfigError::new(
                "above",
                "set `above`, `ratio` and/or `z_threshold`",
            ));
        }
        if !(self.min_count.is_finite() && self.min_count >= 0.0) {
            return Err(ConfigError::new(
                "min_count",
                "must be a non-negative number",
            ));
        }
        if !(self.min_spread.is_finite() && self.min_spread >= 0.0) {
            return Err(ConfigError::new(
                "min_spread",
                "must be a non-negative number",
            ));
        }
        let uses_baseline = self.ratio.is_some() || self.z_threshold.is_some();
        if uses_baseline {
            self.baseline.validate("baseline")?;
        }
        let sustain = Sustain::from_config(self.sustained_windows, self.sustained_for)?;
        let sig = self
            .emit_signal
            .clone()
            .unwrap_or_else(|| signal(DEFAULT_SIGNAL));
        let rule = NumericRule {
            input,
            direction: Direction::Rise,
            above: self.above,
            below: None,
            relative: None,
            z: self.z_threshold,
            ratio: self.ratio,
            min_value: Some(self.min_count),
            combine: self.combine,
            min_spread: self.min_spread,
            min_relative_spread: 0.0,
            baseline: uses_baseline.then(|| self.baseline.clone()),
            sustain,
            hop_ms: engine.window.hop_ms,
            report_coverage: self.report_insufficient_coverage && uses_baseline,
            signal: sig.clone(),
            fills_empty: self.fill_empty_windows.is_some(),
        };
        let mut signals = vec![sig.clone()];
        if uses_baseline {
            signals.push(super::common::signal_suffixed(&sig, "baseline_drift"));
        }
        if rule.report_coverage {
            signals.push(signal(super::common::COVERAGE_SIGNAL));
        }
        WindowedDetector::new(id, version, signals, engine, NumericLogic { rule })
    }
}
