//! Built-in statistical detectors (tier L1 of spec 9.1).

pub mod baseline_deviation;
pub mod change_point;
pub mod common;
pub mod fan_out;
pub mod novelty;
pub mod periodicity;
pub mod rate;
pub mod stability;
pub mod threshold;

pub use baseline_deviation::BaselineDeviationConfig;
pub use change_point::ChangePointConfig;
pub use common::{COVERAGE_SIGNAL, Combine, Direction};
pub use fan_out::{FanOutConfig, RepeatConfig};
pub use novelty::{AlertBudget, NoveltyConfig, ValueSpec};
pub use periodicity::PeriodicityConfig;
pub use rate::RateConfig;
pub use stability::{ConditionState, EmitMode, Reference, StabilityConfig};
pub use threshold::ThresholdConfig;
