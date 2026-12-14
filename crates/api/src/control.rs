//! The runtime seam: what the API needs from the daemon that is not plain storage.

use std::collections::BTreeMap;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use utoipa::ToSchema;

/// The daemon side of the API.
#[async_trait]
pub trait ControlPlane: Send + Sync + 'static {
    async fn health(&self) -> HealthReport;

    async fn coverage(&self) -> Result<Option<CoverageView>, ControlError>;

    /// Installed packs, enabled or not, with their monitors and redacted configuration.
    async fn packs(&self) -> Result<Vec<PackView>, ControlError>;

    /// Monitors (pack-defined and manually authored) with their compiled plans and status.
    async fn monitors(&self) -> Result<Vec<MonitorView>, ControlError>;

    /// Configured sources with live status and redacted configuration.
    async fn sources(&self) -> Result<Vec<SourceView>, ControlError>;

    async fn outputs(&self) -> Result<Vec<OutputView>, ControlError>;

    async fn validate(&self, proposal: &ConfigProposal) -> Result<ValidationReport, ControlError>;

    async fn describe_proposed_outputs(
        &self,
        proposal: &ConfigProposal,
    ) -> Result<Vec<ProposedOutput>, ControlError> {
        let _ = proposal;
        Ok(Vec::new())
    }

    async fn apply(
        &self,
        proposal: &ConfigProposal,
        author: &ChangeAuthor,
    ) -> Result<ApplyOutcome, ControlError>;

    async fn rollback(
        &self,
        target_revision: u64,
        base_revision: u64,
        author: &ChangeAuthor,
    ) -> Result<ApplyOutcome, ControlError>;

    async fn test_source(
        &self,
        source_id: &str,
        request: &SourceTestRequest,
        actor: &str,
    ) -> Result<SourceTestResult, ControlError>;

    async fn test_output(
        &self,
        output_id: &str,
        actor: &str,
    ) -> Result<OutputTestResult, ControlError>;

    async fn validate_monitor(
        &self,
        monitor_id: &str,
        definition: Option<&Value>,
    ) -> Result<MonitorValidation, ControlError>;

    fn routing(&self) -> sfd_findings::RoutingPolicy;

    /// The deployment id stamped on deliveries (origin marker), if any.
    fn deployment_id(&self) -> Option<String> {
        None
    }

    fn metrics(&self) -> Vec<MetricFamily>;

    fn subscribe_health(&self) -> tokio::sync::broadcast::Receiver<HealthChange>;

    /// Whether the runtime offers the live event tail (`GET /v1/events/tail`).
    fn event_tail_available(&self) -> bool {
        false
    }

    async fn subscribe_event_tail(
        &self,
        filter: &EventTailFilter,
        limits: &EventTailLimits,
    ) -> Result<EventTailSubscription, ControlError> {
        let _ = (filter, limits);
        Err(ControlError::NotSupported("the live event tail".into()))
    }

    async fn event_tail_snapshot(
        &self,
        filter: &EventTailFilter,
        limit: u32,
        limits: &EventTailLimits,
    ) -> Result<Vec<TailEvent>, ControlError> {
        let _ = (filter, limit, limits);
        Err(ControlError::NotSupported("the live event tail".into()))
    }

    async fn widening(
        &self,
        current: &Value,
        proposed: &Value,
    ) -> Result<Option<Vec<crate::analysis::EgressWidening>>, ControlError> {
        let _ = (current, proposed);
        Ok(None)
    }

    async fn external_assertions(
        &self,
        finding_id: &str,
    ) -> Result<Vec<ExternalAssertion>, ControlError> {
        let _ = finding_id;
        Ok(Vec::new())
    }

    async fn pending_external_assertions(
        &self,
        finding_ids: &[String],
    ) -> Result<std::collections::BTreeMap<String, u32>, ControlError> {
        let _ = finding_ids;
        Ok(Default::default())
    }

    async fn egress_policy(&self) -> Result<EgressPolicyView, ControlError> {
        Err(ControlError::NotSupported("egress policy changes".into()))
    }

    async fn validate_egress(
        &self,
        proposal: &EgressProposal,
    ) -> Result<EgressValidation, ControlError> {
        let _ = proposal;
        Err(ControlError::NotSupported("egress policy changes".into()))
    }

    async fn apply_egress(
        &self,
        proposal: &EgressProposal,
        author: &ChangeAuthor,
    ) -> Result<ApplyOutcome, ControlError> {
        let _ = (proposal, author);
        Err(ControlError::NotSupported("egress policy changes".into()))
    }

    async fn external_links(&self) -> Result<Vec<ExternalLink>, ControlError> {
        Ok(Vec::new())
    }

    async fn config_types(
        &self,
        kind: ConfigTypeKind,
    ) -> Result<Vec<ConfigTypeView>, ControlError> {
        let _ = kind;
        Ok(Vec::new())
    }

    async fn validate_rollback(
        &self,
        target_revision: u64,
        base_revision: u64,
    ) -> Result<ValidationReport, ControlError> {
        let _ = (target_revision, base_revision);
        Err(ControlError::NotSupported("rollback validation".into()))
    }

    /// First-run end-to-end check.
    async fn run_synthetic_check(
        &self,
        request: &SyntheticCheckRequest,
        actor: &str,
    ) -> Result<SyntheticCheckResult, ControlError> {
        let _ = (request, actor);
        Err(ControlError::NotSupported(
            "the synthetic end-to-end check".into(),
        ))
    }
}

/// Which configuration types to list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfigTypeKind {
    Source,
    Output,
    EgressRule,
}

/// One configurable type.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct ConfigTypeView {
    /// The `type` value of a configuration entry, e.g. `jsonl`, `otlp`, `webhook`, `slack`;
    /// `allow_rule` for the egress allow rule.
    #[serde(rename = "type")]
    pub type_name: String,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// JSON Schema (2020-12) of one configuration entry of this type, served exactly as the
    /// runtime supplies it (never redacted): credential fields carry `"x-sfd-secret-ref":
    /// true` and accept `secret://` references only. Schemas describe fields and must carry
    /// no secret values.
    #[schema(value_type = Object)]
    pub schema: Value,
    /// JSON Pointers of credential fields: `secret://` references only.
    #[serde(default)]
    pub secret_fields: Vec<String>,
}

/// `POST /v1/diagnostics/synthetic-finding`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SyntheticCheckRequest {
    /// Preferred source to feed the event through; the runtime chooses when absent.
    #[serde(default)]
    pub source_id: Option<String>,
}

/// The started check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct SyntheticCheckResult {
    pub run_id: String,
    /// The source the event was fed through.
    pub source_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_id: Option<String>,
    /// The synthetic finding, when already known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finding_id: Option<String>,
    /// `sfd:synthetic-check:<run_id>`.
    pub dedupe_key: String,
    /// Outputs that will receive a delivery marked as a test.
    #[serde(default)]
    pub outputs: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// Errors of [`ControlPlane`] calls.
#[derive(Debug, Clone, thiserror::Error)]
pub enum ControlError {
    #[error("{kind} {id} not found")]
    NotFound { kind: String, id: String },
    #[error("configuration revision conflict (current {current:?})")]
    Conflict { current: Option<u64> },
    #[error("invalid configuration")]
    Invalid(Box<ValidationReport>),
    /// The runtime cannot do this (API: 501 `not_supported`, message shown).
    #[error("not supported: {0}")]
    NotSupported(String),
    #[error("unavailable: {0}")]
    Unavailable(String),
    #[error("internal: {0}")]
    Internal(String),
}

/// Who is making a configuration change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangeAuthor {
    pub actor: String,
    pub display_name: String,
    pub comment: String,
    pub request_id: String,
}

/// Overall runtime status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum OverallStatus {
    Starting,
    Healthy,
    Degraded,
    ShuttingDown,
    Stopped,
    Failed,
}

/// State of one component (a supervised task, a connection, a worker).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ComponentState {
    Starting,
    Running,
    /// Running with problems.
    Degraded,
    Restarting,
    /// A bounded task reached its end.
    Completed,
    Failed,
    Stopped,
    /// Configured but not enabled.
    Disabled,
    Unknown,
}

/// One component of the runtime.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct ComponentHealth {
    /// e.g. `pipeline`, `stream`, `state`, `delivery`, `intel`, `nats-server`.
    pub name: String,
    /// e.g. `pipeline`, `stream`, `companion`, `worker`, `inference`.
    pub kind: String,
    pub state: ComponentState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    #[serde(default)]
    pub restarts: u64,
}

/// Event pipeline figures.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct PipelineStatus {
    pub events_processed: u64,
    pub late_events: u64,
    pub dead_lettered: u64,
    /// Messages waiting in the stream consumer.
    pub consumer_lag: u64,
    pub open_data_gaps: u64,
    pub processing_failures: u64,
}

/// Inference health; absent when inference is not configured.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct InferenceHealth {
    pub state: ComponentState,
    #[serde(default)]
    pub providers: Vec<ComponentHealth>,
    #[serde(default)]
    pub queued: u64,
}

/// The documented problem kinds.
pub const HEALTH_PROBLEM_KINDS: &[(&str, &str)] = &[
    (
        "store.writer_held",
        "The store's writer has been held for long.",
    ),
    (
        "store.read_waiters",
        "Readers are waiting for a store connection.",
    ),
    ("store.wal_size", "The store's write-ahead log is large."),
    (
        "store.stuck_reader",
        "A reader has held a snapshot for long (blocks checkpoints).",
    ),
    (
        "store.integrity",
        "The store's integrity check failed (also audit-chain verification problems).",
    ),
    (
        "source.reduced_coverage",
        "A source delivers less than expected (subject: source id).",
    ),
    (
        "source.capture_drops",
        "A source is dropping captured data (subject: source id).",
    ),
    (
        "source.not_approved",
        "A source's destination is not allowed by egress (subject: source id).",
    ),
    (
        "output.not_approved",
        "An output's destination is not allowed by egress (subject: output id).",
    ),
    (
        "pack.coverage",
        "A pack lacks telemetry it needs (subject: pack id).",
    ),
    (
        "inference.provider",
        "An inference provider is failing (subject: provider id).",
    ),
    (
        "inference.evaluation_mode",
        "Inference runs in evaluation mode.",
    ),
    ("investigation.backlog", "Investigations are backing up."),
    (
        "delivery.dead_letter",
        "Deliveries are dead-lettered (subject: output id).",
    ),
    (
        "delivery.breaker_open",
        "An output's circuit breaker is open; deliveries are paused (subject: output id).",
    ),
    (
        "pipeline.held",
        "The pipeline is holding events back (e.g. waiting for the store).",
    ),
    (
        "stream.in_order_recovery",
        "A stream is recovering its in-order position after a gap or restart.",
    ),
    (
        "config.warning",
        "The active configuration was accepted with a warning.",
    ),
    (
        "config.file_differs",
        "The configuration file on disk differs from the active revision.",
    ),
    (
        "config.removed_output",
        "An output was removed from the configuration while it still had deliveries.",
    ),
    (
        "config.restart_required",
        "A setting changed that takes effect only after a daemon restart (subject: may be a provider id).",
    ),
    (
        "config.unbound_ingest_token",
        "An ingest token is not bound to a source and may write to any push source (subject: token id; raised by the API).",
    ),
    (
        "store.quota",
        "The store is near or over its storage quota.",
    ),
    (
        "store.retention",
        "Retention is behind or failing (records are not being pruned as configured).",
    ),
    ("store.backup", "Backups are failing or overdue."),
    (
        "source.future_events",
        "A source is sending events dated ahead of their arrival; their time was adjusted (subject: source id).",
    ),
    (
        "source.push_refused",
        "Pushes to a source were refused: authentication or size failures versus overload, counted separately (subject: source id).",
    ),
    (
        "pipeline.budget_exceeded",
        "A processor exceeded its time budget.",
    ),
    (
        "pipeline.coverage_gap",
        "A processor or unit skipped work over its time budget; the skipped events were not analysed (subject: processor; see `coverage_gaps` in the health response).",
    ),
    (
        "pipeline.processor_stuck",
        "Critical: a processor call has not returned (the stuck call keeps the writer).",
    ),
    (
        "rules.cost_budget",
        "Detection rules exceed their evaluation cost budget (subject: rule or pack).",
    ),
    (
        "pipeline.sink_rejected",
        "Records were rejected by the event stream (e.g. oversize).",
    ),
    (
        "pipeline.dedupe_reset",
        "Critical: the event stream was re-created under the pipeline (deduplication state reset).",
    ),
    (
        "plugin.worker",
        "An out-of-process detector worker is down or failed to start (subject: detector id).",
    ),
    (
        "investigation.unresolved",
        "Critical: a pack's investigator does not resolve, so findings of that pack are not analysed (subject: pack id).",
    ),
    (
        "store.disk_space",
        "Free disk space for the store is low (warning) or nearly exhausted (critical).",
    ),
    (
        "config.*",
        "Any other configuration problem; the suffix names it.",
    ),
    ("other", "Anything else."),
];

/// How serious a health problem is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ProblemSeverity {
    Info,
    Warning,
    Critical,
}

/// One structured health problem.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct HealthProblem {
    /// A dotted kind, extensible: unknown kinds pass through unchanged (show them as text,
    /// group them under `other`). Documented kinds: `store.writer_held`,
    /// `store.read_waiters`, `store.wal_size`, `store.stuck_reader`, `store.integrity`,
    /// `store.quota`, `store.retention`, `store.backup`,
    /// `source.reduced_coverage`, `source.capture_drops`, `source.not_approved` (subject:
    /// source id), `output.not_approved` (subject: output id), `pack.coverage`,
    /// `inference.provider` (subject: provider id), `inference.evaluation_mode`,
    /// `investigation.backlog`, `investigation.unresolved` (critical; subject: pack id),
    /// `store.disk_space`, `delivery.dead_letter` and `delivery.breaker_open` (subject:
    /// output id), `pipeline.held`, `stream.in_order_recovery`, `source.future_events` and
    /// `source.push_refused` (subject: source id), `pipeline.budget_exceeded`,
    /// `pipeline.sink_rejected`, `pipeline.dedupe_reset` (critical), `plugin.worker`
    /// (subject: detector id), `config.warning`,
    /// `config.file_differs`, `config.removed_output`, `config.restart_required` (subject:
    /// may be a provider id), any other `config.*`, and `other`.
    pub kind: String,
    pub severity: ProblemSeverity,
    /// What it is about: a source, output, pack or provider id. Untrusted text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    /// Plain-text explanation. Untrusted text.
    pub message: String,
    /// Set by the runtime when `message` can quote plugin- or worker-controlled text (an
    /// exception, a breaker's last error, worker output): the message is then shown to
    /// administrators only; other callers get a fixed sentence for the kind. The marker, not the kind, decides.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub detail_restricted: bool,
    /// Since when the problem has been present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since: Option<DateTime<Utc>>,
}

/// The runtime health snapshot.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct HealthReport {
    pub status: OverallStatus,
    /// Human-readable problems behind `degraded` / `failed`. Untrusted text.
    #[serde(default)]
    pub problems: Vec<String>,
    /// The same problems, structured (parallel to `problems`, not necessarily one-to-one):
    /// group and filter on `kind` instead of matching words in the text.
    #[serde(default)]
    pub problem_details: Vec<HealthProblem>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_revision: Option<u64>,
    pub started_at: DateTime<Utc>,
    pub taken_at: DateTime<Utc>,
    #[serde(default)]
    pub components: Vec<ComponentHealth>,
    pub pipeline: PipelineStatus,
    /// Expected sources that have not produced their first event yet.
    #[serde(default)]
    pub waiting_for_sources: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inference: Option<InferenceHealth>,
    /// The daemon's full snapshot, secret-free. Only returned to administrators. It includes
    /// `coverage_gaps` (also given to operators as the response's `coverage_gaps`) and, per
    /// intel plugin, `last_rejected_draft` (plugin-controlled text: administrators only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<Object>)]
    pub detail: Option<Value>,
}

/// A health change, pushed to live streams as an `health` event.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct HealthChange {
    pub at: DateTime<Utc>,
    pub status: OverallStatus,
    #[serde(default)]
    pub problems: Vec<String>,
    /// The problems, structured, exactly as in [`HealthReport::problem_details`].
    #[serde(default)]
    pub problem_details: Vec<HealthProblem>,
    /// Names of components whose state changed.
    #[serde(default)]
    pub changed_components: Vec<String>,
}

/// Arrival state of an event kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum KindState {
    Receiving,
    Stale,
    Missing,
}

/// Coverage of a detector, correlator, monitor or pack.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum CoverageStatus {
    /// Everything it needs arrives.
    Full,
    /// Required inputs arrive; an optional one is missing or stale.
    Degraded,
    /// A required input is missing or stale.
    Blind,
    /// Its circuit breaker is open, or it is disabled.
    Disabled,
    /// Not yet known (no coverage refresh yet).
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct KindCoverageView {
    pub kind: String,
    pub state: KindState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_event_time: Option<DateTime<Utc>>,
    pub events: u64,
    /// Sources that can provide this kind (from configuration).
    #[serde(default)]
    pub sources: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct PluginCoverageView {
    pub id: String,
    /// `detector` or `correlator`.
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pack_id: Option<String>,
    pub status: CoverageStatus,
    #[serde(default)]
    pub missing_required: Vec<String>,
    #[serde(default)]
    pub stale_required: Vec<String>,
    #[serde(default)]
    pub missing_optional: Vec<String>,
    /// Every event kind it requires (so a source page can say which plugins it feeds).
    #[serde(default)]
    pub required_kinds: Vec<String>,
    #[serde(default)]
    pub optional_kinds: Vec<String>,
}

/// A requirement of an enabled pack that the configured sources cannot meet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct InstallGap {
    pub pack_id: String,
    pub kind: String,
    pub required: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct CoverageView {
    /// Event-time reference for staleness.
    pub as_of: DateTime<Utc>,
    pub stale_after_seconds: i64,
    pub kinds: Vec<KindCoverageView>,
    pub plugins: Vec<PluginCoverageView>,
    /// Install-time gaps: kinds enabled packs need that no configured source provides.
    #[serde(default)]
    pub install_gaps: Vec<InstallGap>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct PackView {
    pub id: String,
    pub version: String,
    pub content_hash: String,
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default)]
    pub required_kinds: Vec<String>,
    #[serde(default)]
    pub optional_kinds: Vec<String>,
    pub coverage: CoverageStatus,
    /// Monitor ids the pack defines.
    #[serde(default)]
    pub monitors: Vec<String>,
    /// Pack configuration, redacted (secrets as references).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<Object>)]
    pub config: Option<Value>,
    /// Display metadata the pack declares: the serialised `display` section of its manifest
    /// (`sfd_packs::Display`). Data only; never executable. The API serves it typed
    /// ([`crate::dto::PackDisplayMeta`]); unknown chart types are left out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<crate::dto::PackDisplayMeta>)]
    pub display: Option<Value>,
}

/// Where a monitor comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum MonitorOrigin {
    Pack,
    Manual,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum MonitorState {
    Active,
    Paused,
    /// Its definition does not compile against the current configuration.
    Invalid,
    /// Its pack is disabled.
    Disabled,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct MonitorView {
    pub id: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pack_id: Option<String>,
    pub origin: MonitorOrigin,
    pub version: String,
    pub state: MonitorState,
    pub coverage: CoverageStatus,
    /// The compiled plan (detectors, correlators, inputs) as data.
    #[schema(value_type = Object)]
    pub plan: Value,
    /// The definition as authored, redacted.
    #[schema(value_type = Object)]
    pub definition: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_evaluated_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

/// How a source gets its data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SourceMode {
    /// Streamed continuously (push or follow).
    Live,
    /// Pulled on a schedule.
    Scheduled,
    /// Queried on demand (federated evidence retrieval).
    Federated,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct SourceView {
    pub id: String,
    /// e.g. `otlp`, `jsonl`, `http`, `prometheus`.
    #[serde(rename = "type")]
    pub source_type: String,
    pub mode: SourceMode,
    pub enabled: bool,
    pub state: ComponentState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_event_at: Option<DateTime<Utc>>,
    /// Ingestion rate over the last minute, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub events_per_second: Option<f64>,
    /// Lag between event time and ingestion, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lag_seconds: Option<f64>,
    pub events_accepted: u64,
    pub records_rejected: u64,
    pub restarts: u64,
    pub failing: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    /// Event kinds this source provides (configured or observed).
    #[serde(default)]
    pub kinds: Vec<String>,
    /// Default classification of its events.
    pub classification: String,
    /// The runtime treats the source as idle: it has sent nothing for its idle timeout, so
    /// it is excluded from the low watermark and processing does not wait for it. It rejoins
    /// with its next event. Not a failure.
    #[serde(default)]
    pub idle: bool,
    /// Since when the source has been treated as idle; `null` when it is not idle.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle_since: Option<DateTime<Utc>>,
    /// The source's configuration entry, redacted (secrets as references).
    #[schema(value_type = Object)]
    pub config: Value,
}

/// Circuit breaker state of an output.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum BreakerState {
    Closed,
    Open,
    HalfOpen,
}

/// Secret-free description of an output (from `sfd_connectors::SinkDescription`), for any
/// sink kind (`webhook`, `slack`, `otlp`, ...).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct OutputDescription {
    /// e.g. `webhook`, `slack`, `otlp`.
    pub kind: String,
    /// `scheme://host:port` only; never a path, query or credential.
    pub destination: String,
    /// The address class the egress rule approved, e.g. `loopback`, `private`, `public`.
    pub address_class: String,
    /// True when data leaves the deployment's trust boundary.
    pub leaves_trust_boundary: bool,
    /// Highest classification delivered in full.
    pub max_classification: String,
    /// What happens above `max_classification`, e.g. `redact`, `drop`.
    pub on_exceed: String,
    pub signed: bool,
}

/// An external system's status report on a finding. On a protected
/// finding (high or critical severity, or mandatory) it is not applied: it is recorded as an
/// assertion an operator must confirm.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ExternalAssertion {
    pub at: DateTime<Utc>,
    /// How it arrived, e.g. `returned_event`, `callback`, `reconciliation`.
    pub channel: String,
    /// The output (sink) it came through.
    pub output: String,
    /// The status the external system reports, e.g. `resolved`.
    pub asserted_status: String,
    /// The finding revision it refers to.
    pub revision: u32,
    /// Whether it was applied to the finding.
    pub applied: bool,
    /// Why it was not applied (plain text), e.g. "protected finding: needs operator
    /// confirmation".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// The egress policy (secret-free).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct EgressPolicyView {
    /// The configuration revision the policy belongs to: the `base_revision` of a change.
    pub revision: Option<u64>,
    /// `local-only` (no public destinations, even if allowlisted) or `external`.
    pub network_mode: String,
    /// The allowlist: items of the `allow_rule` schema (`GET /v1/egress/types`):
    /// `{host | cidr, ports?, class, allow_plaintext?, transports?}`.
    #[schema(value_type = Vec<Object>)]
    pub allow: Vec<Value>,
}

/// A proposed egress policy: replaces the network mode and the whole allowlist.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct EgressProposal {
    pub base_revision: Option<u64>,
    /// `local-only` or `external`.
    pub network_mode: String,
    #[schema(value_type = Vec<Object>)]
    pub allow: Vec<Value>,
}

/// A configured destination the proposed policy would no longer allow.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct BlockedDestination {
    /// `source`, `output` or `inference_provider`.
    pub component: String,
    /// The source, output or provider id.
    pub id: String,
    /// `scheme://host:port` or `host:port`; never a path, query or credential.
    pub destination: String,
    /// `http` or the transport name (`kafka`, `nats`, `syslog-tls`, ...).
    pub transport: String,
    /// Why it would be refused (plain text), e.g. `no rule allows port 9093`.
    pub reason: String,
}

/// Result of validating an egress proposal.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct EgressValidation {
    pub report: ValidationReport,
    /// Configured destinations that would no longer be allowed (narrowing warnings).
    #[serde(default)]
    pub no_longer_allowed: Vec<BlockedDestination>,
}

/// What an external link opens.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum LinkPurpose {
    Logs,
    Traces,
    Metrics,
}

/// One administrator-configured link to an external tool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ExternalLink {
    pub purpose: LinkPurpose,
    /// Button text, 1-64 characters, plain text (e.g. `Open in Grafana`).
    pub label: String,
    /// An `https` URL (`http` only for a loopback host), at most 2048 bytes, without
    /// credentials, whose placeholders (`{entity_id}`, `{from}`, ...; see the list in the
    /// response) appear only after the host; literal braces are percent-encoded. The dashboard substitutes each placeholder with
    /// its percent-encoded value and leaves out links whose placeholders it cannot fill.
    pub url_template: String,
}

/// An output a configuration proposal would create or change, described as it would be after
/// applying the proposal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ProposedOutput {
    pub id: String,
    pub description: OutputDescription,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct OutputView {
    pub id: String,
    pub enabled: bool,
    pub description: OutputDescription,
    pub state: ComponentState,
    pub breaker: BreakerState,
    pub pending: u64,
    pub dead: u64,
    pub delivered: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oldest_pending_age_seconds: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_success_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    /// Routing for this output (severity thresholds, event types), as data.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<Object>)]
    pub routing: Option<Value>,
    /// The output's configuration entry, redacted.
    #[schema(value_type = Object)]
    pub config: Value,
}

/// One structured configuration change. `definition` objects are entries of the runtime
/// configuration's `sources`, `outputs` or `monitors` sections in their JSON form, with every
/// credential as a `secret://` reference (plaintext secrets are rejected by the API before
/// they reach the runtime).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum ConfigChange {
    CreateSource {
        #[schema(value_type = Object)]
        definition: Value,
    },
    ReplaceSource {
        id: String,
        #[schema(value_type = Object)]
        definition: Value,
    },
    SetSourceEnabled {
        id: String,
        enabled: bool,
    },
    CreateOutput {
        #[schema(value_type = Object)]
        definition: Value,
    },
    ReplaceOutput {
        id: String,
        #[schema(value_type = Object)]
        definition: Value,
    },
    SetOutputEnabled {
        id: String,
        enabled: bool,
    },
    /// Enable/disable an installed pack and/or replace its configuration.
    SetPack {
        id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        enabled: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[schema(value_type = Option<Object>)]
        config: Option<Value>,
    },
    CreateMonitor {
        #[schema(value_type = Object)]
        definition: Value,
    },
    ReplaceMonitor {
        id: String,
        #[schema(value_type = Object)]
        definition: Value,
    },
    /// Pause (`enabled: false`) or resume a monitor.
    SetMonitorEnabled {
        id: String,
        enabled: bool,
    },
}

/// A proposed change set against a base revision.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ConfigProposal {
    /// The configuration revision the client read (`null`: no configuration yet).
    pub base_revision: Option<u64>,
    /// Applied in order. 1-50 changes.
    pub changes: Vec<ConfigChange>,
}

/// Severity of a validation message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum IssueLevel {
    Error,
    Warning,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ValidationIssue {
    pub level: IssueLevel,
    /// Path in the configuration document, e.g. `sources[2].endpoint`.
    pub path: String,
    pub message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum DiffOp {
    Added,
    Removed,
    Changed,
}

/// One difference between two configuration documents (values redacted).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct ConfigDiffEntry {
    /// JSON Pointer (RFC 6901) into the document.
    pub path: String,
    pub op: DiffOp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<serde_json::Value>)]
    pub before: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<serde_json::Value>)]
    pub after: Option<Value>,
}

/// How a change affects coverage.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct CoverageImpact {
    /// Event kinds no longer provided by any source.
    #[serde(default)]
    pub kinds_lost: Vec<String>,
    #[serde(default)]
    pub kinds_gained: Vec<String>,
    /// Detectors/correlators/monitors that would become blind.
    #[serde(default)]
    pub newly_blind: Vec<String>,
    #[serde(default)]
    pub newly_covered: Vec<String>,
}

/// Result of validating a proposal.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct ValidationReport {
    pub valid: bool,
    pub base_revision: Option<u64>,
    #[serde(default)]
    pub issues: Vec<ValidationIssue>,
    /// What the change would modify in the configuration document.
    #[serde(default)]
    pub changes: Vec<ConfigDiffEntry>,
    #[serde(default)]
    pub coverage_impact: CoverageImpact,
    /// Whether applying needs a restart to take effect.
    pub restart_required: bool,
}

/// Whether an applied change is live.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum Activation {
    Live,
    RestartRequired,
}

/// Result of a committed change.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct ApplyOutcome {
    /// The new configuration revision.
    pub revision: u64,
    pub activation: Activation,
    /// e.g. why a restart is required. Untrusted text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    pub report: ValidationReport,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SourceTestRequest {
    /// 1-50; default 10.
    #[serde(default = "default_sample")]
    pub max_events: u32,
    /// 1-30; default 10.
    #[serde(default = "default_test_timeout")]
    pub timeout_seconds: u32,
}

fn default_sample() -> u32 {
    10
}
fn default_test_timeout() -> u32 {
    10
}

impl Default for SourceTestRequest {
    fn default() -> Self {
        Self {
            max_events: default_sample(),
            timeout_seconds: default_test_timeout(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct SourceTestResult {
    pub ok: bool,
    pub connected: bool,
    /// Human-readable outcome. Untrusted text.
    pub message: String,
    pub duration_ms: u64,
    /// Normalised sample events, redacted. Untrusted data: render as text.
    #[serde(default)]
    #[schema(value_type = Vec<Object>)]
    pub sample: Vec<Value>,
    /// Field paths that were redacted in the sample.
    #[serde(default)]
    pub redacted_fields: Vec<String>,
    /// Field paths observed in the sample with their JSON types (`string`, `number`, ...).
    #[serde(default)]
    pub schema: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum OutputTestOutcome {
    Delivered,
    Failed,
    TimedOut,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct OutputTestResult {
    pub outcome: OutputTestOutcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retryable: Option<bool>,
    /// Failure message or receipt detail. Untrusted text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_url: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct MonitorDependency {
    /// `event_kind`, `source`, `detector`, `pack`.
    pub kind: String,
    pub id: String,
    pub satisfied: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct MonitorValidation {
    pub valid: bool,
    #[serde(default)]
    pub issues: Vec<ValidationIssue>,
    /// The compiled plan, when it compiles.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<Object>)]
    pub plan: Option<Value>,
    #[serde(default)]
    pub dependencies: Vec<MonitorDependency>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MetricKind {
    Counter,
    Gauge,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MetricSample {
    pub labels: Vec<(String, String)>,
    pub value: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MetricFamily {
    pub name: String,
    pub help: String,
    pub kind: MetricKind,
    pub samples: Vec<MetricSample>,
}

impl MetricFamily {
    /// A family with one unlabelled sample.
    pub fn single(name: &str, help: &str, kind: MetricKind, value: f64) -> Self {
        Self {
            name: name.to_owned(),
            help: help.to_owned(),
            kind,
            samples: vec![MetricSample {
                labels: Vec::new(),
                value,
            }],
        }
    }
}

/// Whether an event arrived in time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum Timeliness {
    /// Within the watermark.
    OnTime,
    /// Behind the watermark (processed as a late event).
    Late,
    /// A correction of an earlier event.
    Correction,
}

/// Which events a tail shows. Empty lists match everything.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct EventTailFilter {
    /// Source ids (at most 20).
    #[serde(default)]
    pub sources: Vec<String>,
    /// Event kinds; one ending in `.` or `*` is a prefix (at most 20).
    #[serde(default)]
    pub kinds: Vec<String>,
    /// Events concerning this entity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<crate::schema::EntityRef>)]
    pub entity: Option<sfd_contracts::EntityRef>,
    #[serde(default)]
    pub timeliness: Vec<Timeliness>,
    /// Case-insensitive substring of the attribute rendering (at most 100 characters).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contains: Option<String>,
    /// The subscriber's clearance, set by the API (never by the client). An event above it (`unknown` counts as restricted) must be excluded before
    /// any other condition is evaluated: never matched against `contains` or `entity`, never
    /// delivered in any form, never counted in the subscription's figures (`dropped_since_last`,
    /// `source_rate_per_second`) and never consuming its rate. `null`: no limit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<String>)]
    pub max_classification: Option<sfd_contracts::EffectiveClassification>,
}

/// The limits a tail runs under (the effective values are in the `ready` event).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct EventTailLimits {
    /// Events per second delivered at most.
    pub max_events_per_second: u32,
    /// Bytes of event data per second delivered at most.
    pub max_bytes_per_second: u32,
    /// Largest attribute rendering per event, in bytes of canonical JSON.
    pub max_attribute_bytes: u32,
}

/// One event as the tail shows it. All text is untrusted data.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct TailEvent {
    pub event_id: String,
    pub source_id: String,
    pub kind: String,
    pub event_time: DateTime<Utc>,
    pub ingest_time: DateTime<Utc>,
    #[serde(default)]
    #[schema(value_type = Vec<crate::schema::EntityRef>)]
    pub entities: Vec<sfd_contracts::EntityRef>,
    pub timeliness: Timeliness,
    #[schema(value_type = crate::schema::Classification)]
    pub classification: sfd_contracts::Classification,
    /// The attributes. Complete: the attribute value itself (normally an object) and
    /// `attributes_truncated: false`. Over `limits.max_attribute_bytes` bytes of canonical
    /// JSON: a JSON **string** holding a prefix of that rendering (at most the bound, cut at a
    /// character boundary) and `attributes_truncated: true`. Never a wrapper object.
    pub attributes: Value,
    /// `attributes` is a string prefix of the rendering, not the value.
    #[serde(default)]
    pub attributes_truncated: bool,
    /// Size of the full attributes, in bytes of canonical JSON.
    pub original_size_bytes: u64,
    /// The event came back from one of SFD's own outputs (loop guard): not processed again.
    #[serde(default)]
    pub loop_guard: bool,
}

/// A runtime report on one tail subscription.
///
/// Timing: send one at least every second, the first within one second of subscribing
/// (sooner is better: the API shows the matching rate as "not measured yet" until the first
/// report arrives), and keep sending when nothing matches.
///
/// Ordering and exactness: a *matching* event is one that passes the subscription's filter.
/// Every matching event that arrived since the previous report (or since subscribing) is
/// either sent on the subscription **before** this report or counted in
/// `dropped_since_last`, exactly once. A report that cannot be sent (full channel) must carry
/// its count into the next one; keep a few channel slots free for reports (drop events, not
/// reports, when the channel is nearly full) so a flood cannot starve them. The API derives the matching-event arrival rate from these
/// counts: `(events received + dropped_since_last) / time between reports`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct TailStatus {
    /// When the report was made.
    pub at: DateTime<Utc>,
    /// Matching events since the previous report (or since subscribing) that were not sent on
    /// the subscription: sampled away, dropped on overload, or refused by a full channel.
    /// An exact count, not an estimate.
    pub dropped_since_last: u64,
    /// The runtime's sampling ratio for this subscription: the fraction of matching events it
    /// passes when not overloaded (1.0 = all, 0.1 = one in ten). Overload drops come on top
    /// and are counted in `dropped_since_last` only.
    pub sampling_ratio: f64,
    /// Events per second arriving at the subscription's sources (every source when the filter
    /// names none), of every kind and before any other filter, sampling or drop: the runtime's
    /// own recent estimate (for example over the last 10 seconds). Context for the dashboard
    /// ("the source sends 20,000 per second, 3,000 of them match"); `0.0` when unknown.
    pub source_rate_per_second: f64,
}

/// One item of a tail subscription.
#[derive(Debug, Clone, PartialEq)]
pub enum TailItem {
    Event(Box<TailEvent>),
    Status(TailStatus),
}

/// A live tail.
#[derive(Debug)]
pub struct EventTailSubscription {
    pub items: tokio::sync::mpsc::Receiver<TailItem>,
}

impl EventTailSubscription {
    /// A bounded channel for a subscription: publish with `try_send` only.
    pub fn channel(capacity: usize) -> (tokio::sync::mpsc::Sender<TailItem>, Self) {
        let (tx, rx) = tokio::sync::mpsc::channel(capacity.clamp(1, 1024));
        (tx, Self { items: rx })
    }
}
