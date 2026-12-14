//! Deterministic rule detection: tier L0 of spec 9.1.

pub mod detector;
pub mod diagnostics;
pub mod engine;
pub mod error;
pub mod field;
pub mod functions;
pub mod limits;
pub mod registry;
pub mod rule;
pub mod sigma;

pub use detector::{DEFAULT_STATE_RETENTION, RuleDetector};
pub use diagnostics::{Diagnostics, DiagnosticsSnapshot, EvalError, EvalErrorKind, RuleCounters};
pub use error::{LoadError, Location, RuleError};
pub use limits::Limits;
pub use registry::{
    CEL_RULES_TYPE, DETECTOR_TYPES, RegistryError, RuleDetectorConfig, build_rule_detector,
    create_detector, factory,
};
pub use rule::{
    CompiledRule, EvidenceSpec, RuleCoverage, RuleDef, RuleOrigin, RuleSet, ThresholdSpec,
};
pub use sigma::{
    AcceptedSigma, LogsourceMapping, RejectReason, RejectedSigma, SigmaMapping, SigmaReport,
};
