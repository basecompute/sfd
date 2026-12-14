//! Replay harness (spec 5 "Replay", 17.1): runs historical or synthetic telemetry through the same
//! pipeline code as live ingestion, in an isolated sandbox with a virtual clock.

pub mod archive;
pub mod delivery;
pub mod error;
pub mod evaluation;
pub mod guard;
pub mod host;
mod input;
pub mod manifest;
pub mod recorder;
pub mod report;
pub mod run;
pub mod sandbox;

pub use archive::{ArchiveCommit, ArchiveLine, ArchiveRecorder, read_archive};
pub use delivery::RecordingSink;
pub use error::ReplayError;
pub use evaluation::{
    DetectorLatency, EvaluationSection, FindingRecord, LatencyStats, RecordedDelivery,
};
pub use guard::{LoopGuardSpec, RecordedRefMatch};
pub use host::{
    RecordingDeliveryWorker, SandboxComponents, SandboxContext, SandboxWorker, WorkerReport,
    WorkerStep,
};
pub use manifest::{
    CaptureInput, CaptureSourceConfig, ClockPolicy, DuplicateSuppressionSpec, InputLimitsSpec,
    LatenessSpec, MANIFEST_FORMAT, MAX_MANIFEST_BYTES, OtlpJsonInput, PinnedFile,
    PipelinePolicySpec, PipelineSpec, PolicySpec, ProcessorBudgetsSpec, ProcessorPin,
    RawFixtureInput, RecordedClock, RecordedEventsInput, ReplayInput, ReplayManifest, RunEnd,
    file_sha256, file_sha256_lines,
};
pub use recorder::{EventRecorder, HoldoutBoundary, Period, Recording};
pub use report::{
    Counts, InputReport, LoopGuardReport, MetricsReport, Pace, PeriodCounts, PeriodSplit,
    REPORT_VERSION, RejectionReport, ReplayReport, ReturnedReport, RunInfo, VirtualTimeSpan,
};
pub use run::{
    ReplayOptions, ReplayRun, run_replay, run_replay_with, start_replay, start_replay_hosting,
};
pub use sandbox::ReplaySandbox;
