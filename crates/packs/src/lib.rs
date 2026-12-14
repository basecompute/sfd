//! Intelligence packs and monitor definitions.

// `PackError` is a rich diagnostic (file, field path, line, column) returned on cold load paths;
// boxing it would only complicate every caller.
#![allow(clippy::result_large_err)]

pub mod cascade;
pub mod components;
pub mod coverage;
pub mod error;
pub mod evaluate;
pub mod files;
pub mod fixture;
pub mod ids;
pub mod investigators;
pub mod manifest;
pub mod monitor;
pub mod monitor_join;
pub mod pack;
pub mod plan;
pub mod policy;
pub mod schema;
pub mod set;
pub mod triage;
mod yaml;

pub use coverage::{
    ComponentCoverage, CoverageReport, CoverageStatus, OtlpKinds, OtlpSourceFit, PackCoverage,
    otlp_mapping_kinds,
};
pub use error::{ErrorKind, PackError, PackErrors};
pub use evaluate::{
    Delivered, EvalOptions, EvaluationResult, FixtureRun, FixtureSandbox, MonitorOutcome,
    ObservationWindow, check, evaluate_pack, run_fixture, run_fixture_in, run_fixture_kept,
    run_fixtures_in, run_fixtures_kept,
};
pub use files::{LoadLimits, PackFiles, ReadScope};
pub use manifest::{Manifest, RUNTIME_CONTRACT_VERSION};
pub use monitor_join::{MonitorJoin, MonitorJoinConfig};
pub use pack::LoadedPack;
pub use plan::{MonitorPlan, PackPlan, PluginSpec};
pub use set::{
    CompileOptions, CompiledSet, CrossPackGrants, CrossPackSignal, DeploymentPolicy, DirLoad,
    FutureSkewPolicy, MandatoryRuleDisposition, PackRouteMode, PackSet, RouteDecision,
    RouteOutcome,
};
