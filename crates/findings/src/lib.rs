//! Finding engine and delivery worker.

pub mod admin;
pub mod backoff;
pub mod disposition;
pub mod engine;
pub mod error;
pub mod lifecycle;
pub mod pending;
pub mod policy;
pub mod record;
pub mod routing;
pub mod synthetic;
pub mod template;
pub mod update;
pub mod worker;

pub use admin::{
    DeliveryAdmin, RetryOutcome, TestDeliveryOutcome, send_test_delivery, synthetic_test_finding,
};
pub use backoff::{BackoffPolicy, Breaker, BreakerConfig, BreakerState};
pub use disposition::{DISPOSITION_REFUSED_ERROR, DispositionAction};
pub use engine::{
    AnalysisPlanner, EngineConfig, EngineMetrics, FindingEngine, FindingEvent, FindingEventKind,
    FindingHook, HOOK_ERROR, NoAnalysis, Outcome, PlannerHook, bucket_of,
};
pub use error::{FindingsError, LifecycleError};
pub use lifecycle::{
    ExternalAction, ExternalReport, ExternalSubject, FindingOps, LifecycleActor,
    OPERATOR_REQUIRED_ERROR, OperatorAction, ReconcileOutcome, UNAUTHENTICATED_ERROR,
    VerifiedOrigin, requires_operator_to_close, set_analysis_state_in,
};
pub use pending::{
    FindingLedger, FindingNotes, LEDGER_NAMESPACE, Pending, attached_finding, finding_notes,
    read_ledger, repair_observed_times,
};
pub use policy::{BenignEligibility, FindingPolicy, PolicyError, PolicySet};
pub use record::{OutboxPayload, delivery_event_id, delivery_idempotency_key};
pub use routing::{RoutingPolicy, SinkRoute, StrictSinkRoute};
pub use synthetic::{
    SYNTHETIC_CHECK_ACTOR, SYNTHETIC_DEADLINE, SYNTHETIC_FINDING_TYPE, SYNTHETIC_PACK_ID,
    SyntheticCheckCapability, is_synthetic, resolve_due_synthetic_in,
};
pub use template::Template;
pub use update::{
    MATERIAL_FIELDS, MAX_CLAIM_CHARS, MAX_SUMMARY_CHARS, MAX_TITLE_CHARS, SEVERITY_FLOOR_ERROR,
    SeverityFloorOverride, UpdateOptions, apply_update_in, apply_update_in_with, is_material,
    neutralise_update, rule_severity,
};
pub use worker::{
    DeliveryCounters, DeliveryOutcome, DeliveryWorker, RoundReport, SinkHealth, Timer, TokioTimer,
    WorkerConfig, WorkerHealth,
};
