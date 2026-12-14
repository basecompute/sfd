//! Correlators (spec sections 7, 9.2, 11): detectors over the observation stream that join
//! observations about the same subject across sources and time and emit composite observations.

pub mod definition;
pub mod duration;
pub mod engine;
pub mod error;
pub mod graph;
mod matcher;
pub mod registry;
pub mod store;
pub mod testing;

pub use definition::{
    CompiledDefinition, ConfidenceSpec, ContextRule, ContextSpec, CorrelationDefinition, Coverage,
    DistinctBy, EmitMode, EmitSpec, Limits, LinkKind, LinkRule, LinkVia, Pattern, ScoreSpec,
    SequenceStep, SeveritySpec, Slot, SubjectSpec,
};
pub use duration::Span;
pub use engine::{DEFAULT_MAX_FUTURE_SKEW_SECS, DeclarativeCorrelator};
pub use error::CorrelationError;
pub use graph::evaluation_order;
pub use registry::{
    BuildOptions, CorrelatorFactory, CorrelatorRegistry, DECLARATIVE, build_correlator,
    build_correlator_with,
};
pub use store::CorrelatorDiagnostics;
