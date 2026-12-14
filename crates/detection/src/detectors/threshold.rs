//! `threshold`: a windowed aggregate crosses a static bound.

use sfd_contracts::DetectorId;

use super::common::{
    Combine, Direction, NumericInput, NumericLogic, NumericRule, Sustain, effective_aggregate,
    normalize_sustain, signal, windowed_config,
};
use crate::config::{ConfigError, DurationSpec, FieldPath};
use crate::engine::WindowedDetector;
use crate::window::Aggregate;

pub const TYPE_NAME: &str = "threshold";
pub const VERSION: &str = "2";
pub const DEFAULT_SIGNAL: &str = "anomaly.threshold";

windowed_config! {
    /// Configuration of `threshold`.
    pub struct ThresholdConfig {
        /// Default `mean` when `field` is set, else `count`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub aggregate: Option<Aggregate>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub field: Option<FieldPath>,
        /// Fire when the window value is strictly greater.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub above: Option<f64>,
        /// Fire when the window value is strictly less.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub below: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub sustained_for: Option<DurationSpec>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub sustained_windows: Option<u32>,
        /// Materialise empty windows (count 0) up to this long after a key's last event.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub fill_empty_windows: Option<DurationSpec>,
    }
}

impl ThresholdConfig {
    pub fn normalized(&self) -> Result<Self, ConfigError> {
        let mut n = self.clone();
        n.normalize_common(None, self.fill_empty_windows, DEFAULT_SIGNAL)?;
        n.aggregate = Some(effective_aggregate(self.aggregate, &self.field));
        normalize_sustain(&mut n.sustained_windows, &mut n.sustained_for);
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
        if self.above.is_none() && self.below.is_none() {
            return Err(ConfigError::new("above", "set `above` and/or `below`"));
        }
        for (name, v) in [("above", self.above), ("below", self.below)] {
            if let Some(x) = v
                && !x.is_finite()
            {
                return Err(ConfigError::new(name, "must be a finite number"));
            }
        }
        if let (Some(a), Some(b)) = (self.above, self.below)
            && b > a
        {
            return Err(ConfigError::new("below", "must not exceed `above`"));
        }
        let sustain = Sustain::from_config(self.sustained_windows, self.sustained_for)?;
        let sig = self
            .emit_signal
            .clone()
            .unwrap_or_else(|| signal(DEFAULT_SIGNAL));
        let rule = NumericRule {
            input,
            direction: Direction::Both,
            above: self.above,
            below: self.below,
            relative: None,
            z: None,
            ratio: None,
            min_value: None,
            combine: Combine::All,
            min_spread: 0.0,
            min_relative_spread: 0.0,
            baseline: None,
            sustain,
            hop_ms: engine.window.hop_ms,
            report_coverage: false,
            signal: sig.clone(),
            fills_empty: self.fill_empty_windows.is_some(),
        };
        WindowedDetector::new(id, version, vec![sig], engine, NumericLogic { rule })
    }
}
