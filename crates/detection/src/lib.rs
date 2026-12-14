//! Detector building blocks and built-in statistical detectors (tier L1 of spec 9.1).

pub mod baseline;
pub mod codec;
pub mod condition;
pub mod config;
pub mod detectors;
pub mod engine;
pub mod population;
pub mod registry;
pub mod sketch;
pub mod testing;
pub mod version;
pub mod window;

pub use config::{ConfigError, DurationSpec, FieldPath, KeySpec, Predicate};
pub use engine::{CorrectionPolicy, EngineConfig, WindowLogic, WindowedDetector};
pub use registry::{DetectorType, DetectorTypeInfo, Registry, ResolvedConfig};
