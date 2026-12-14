//! Engine core: the ingestion contracts and the durable event pipeline (spec 6.1, 7, 13.2, 13.3,
//! 17.1, 24.1).

pub mod codec;
pub mod coverage;
pub mod dedupe;
pub mod entity_activity;
pub mod metrics;
pub mod ops_context;
pub mod pipeline;
pub mod processor;
pub mod sink;
pub mod source;
pub mod tap;
pub mod watchdog;
pub mod watermark;

pub use coverage::{CoverageGapRecord, CoverageGaps};
pub use dedupe::PositionDedupe;
pub use entity_activity::{EntityActivity, EntityActivityRecord, ExpirePass, TypeCounts};
pub use metrics::{
    CoverageGapEvent, CoverageGapSummary, CoverageHealth, FetchHealth, HeldSource, OrderHealth,
    PipelineMetrics, PipelineMetricsSnapshot, ProcessorTiming, RecoveryState, RejectedRecord,
    SourceWatermarkState, StuckProcessor, WaitingOn, WatermarkHealth,
};
pub use ops_context::{
    MAX_CHANGE_WINDOW, OperationalContext, OperationalContextCounters, OperationalContextMetrics,
};
pub use pipeline::{
    Backoff, DuplicateSuppression, EventPipeline, PipelineConfig, PipelineError, StepReport,
    namespace_digest,
};
pub use processor::{
    ClassifiedEvent, CommitObserver, CommittedBatch, EventProcessor, ProcessContext, ProcessorError,
};
pub use sink::{StreamEventSink, load_resume_positions, map_stream_error, source_checkpoint_name};
pub use tap::{
    EventTap, SourceLiveStats, SubscribeRequest, SubscriptionStats, TapClass, TapConfig,
    TapDelivery, TapError, TapEvent, TapFilter, TapStatus, TapSubscription, WithheldReason,
};
pub use watchdog::HardCeilingAction;
pub use watermark::{
    DataGap, LatenessPolicy, PartitionWatermark, Timeliness, WatermarkConfig, WatermarkTracker,
};
