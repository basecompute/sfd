pub mod breaker;
pub mod build;
pub mod classes;
pub mod config;
pub mod coverage;
pub mod cursor;
pub mod error;
pub mod isolation;
pub mod metrics;
pub mod namespaces;
mod registry;
mod scoped;
pub mod stage;

pub use breaker::{BreakerState, BreakerStatus};
pub use config::{
    BreakerConfig, CoverageStaleAfter, DeadlineReserve, EvidencePolicy, IntelConfig, MaxFutureSkew,
    PluginExecution, PluginLimits, PluginTiming, TimedStageBudget,
};
pub use coverage::{
    COVERAGE_NAMESPACE, CorrelatorCoverage, CoverageGap, CoverageReport, CoverageStatus,
    DetectorCoverage, KindCoverage, KindState, MissedCoverage, PluginKind, SignalCoverage,
};
pub use error::RegistrationError;
pub use metrics::{
    EvidenceCounts, IntelMetrics, IntelMetricsSnapshot, PluginCounters, PluginCountersSnapshot,
};
pub use namespaces::{
    MAX_UNRECORDED_SCAN_ROWS, OrphanDeletion, OrphanError, OrphanNamespace, REGISTRY_NAMESPACE,
    correlator_namespace, detector_namespace, parse_plugin_namespace, plugin_namespace,
};
pub use stage::{
    IntelHealth, IntelStage, IntelStageBuilder, MAX_DIAGNOSTICS_BYTES, PluginHealth, STAGE_NAME,
    observation_order,
};
