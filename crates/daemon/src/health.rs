//! The daemon's health and metrics snapshot (spec 13.3: health reporting for data gaps, connector
//! failures; never silently reduce coverage).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Utc};
use serde::Serialize;
use sfd_connectors::SinkDescription;
use sfd_contracts::SharedClock;
use sfd_contracts::{EventKind, PackId, TenantId};
use sfd_core::metrics::FetchHealth;
use sfd_core::{PipelineMetrics, PipelineMetricsSnapshot, WatermarkConfig, WatermarkTracker};
use sfd_findings::{DeliveryWorker, WorkerHealth};
use sfd_ingest::{IngestMetrics, IngestMetricsSnapshot};
use sfd_intel::{CoverageReport, IntelHealth, IntelStage, KindState, OrphanNamespace};
use sfd_state::Store;

use crate::packs::PackSummary;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OverallStatus {
    Starting,
    Healthy,
    Degraded,
    ShuttingDown,
    Stopped,
    Failed,
}

/// State of a supervised task.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case", tag = "state")]
pub enum TaskState {
    Starting,
    Running,
    Restarting { retry_in_ms: u64 },
    Completed,
    Failed,
    Stopped,
}

pub use sfd_api::control::{HealthProblem, ProblemSeverity};

/// A typed problem (the one source of both health problem lists).
pub(crate) fn prob(
    kind: &str,
    severity: ProblemSeverity,
    subject: Option<String>,
    message: impl Into<String>,
) -> HealthProblem {
    HealthProblem {
        kind: kind.to_owned(),
        severity,
        subject,
        message: message.into(),
        since: None,
        detail_restricted: false,
    }
}

fn is_future_withheld(reason: &str) -> bool {
    reason.starts_with("future events withheld")
}

fn plugin_unit(unit: &str) -> Option<&str> {
    unit.strip_prefix("plugin/").filter(|id| !id.is_empty())
}

pub(crate) fn prob_restricted(
    kind: &str,
    severity: ProblemSeverity,
    subject: Option<String>,
    message: impl Into<String>,
) -> HealthProblem {
    HealthProblem {
        detail_restricted: true,
        ..prob(kind, severity, subject, message)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SourceHealth {
    pub id: String,
    #[serde(rename = "type")]
    pub source_type: String,
    #[serde(flatten)]
    pub state: TaskState,
    pub restarts: u64,
    pub consecutive_failures: u32,
    pub failing: bool,
    pub last_error: Option<String>,
    pub metrics: IngestMetricsSnapshot,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transport: Option<sfd_ingest::health::HealthSnapshot>,
    pub watermark: Option<sfd_core::SourceWatermarkState>,
}

/// The event pipeline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PipelineHealth {
    #[serde(flatten)]
    pub state: TaskState,
    pub restarts: u64,
    pub consecutive_failures: u32,
    pub last_error: Option<String>,
    pub metrics: PipelineCounters,
    pub open_data_gaps: u64,
    pub order: sfd_core::OrderHealth,
    pub watermarks: sfd_core::WatermarkHealth,
}

/// The event transport.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StreamHealth {
    pub provider: String,
    pub endpoint: Option<String>,
    pub connected: Option<bool>,
    pub managed: Option<CompanionHealth>,
}

/// A managed companion process (nats-server).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CompanionHealth {
    pub name: String,
    #[serde(flatten)]
    pub state: TaskState,
    pub pid: Option<u32>,
    pub restarts: u64,
    pub consecutive_failures: u32,
    pub last_exit: Option<String>,
    pub last_error: Option<String>,
}

/// Everything the daemon reports about itself.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct HealthSnapshot {
    pub tenant: String,
    pub demo: bool,
    pub status: OverallStatus,
    pub problems: Vec<String>,
    pub problem_details: Vec<HealthProblem>,
    pub config_revision: Option<u64>,
    pub deployment_id: Option<String>,
    pub started_at: DateTime<Utc>,
    pub taken_at: DateTime<Utc>,
    pub stream: StreamHealth,
    pub pipeline: PipelineHealth,
    /// "The pipeline cannot fetch", whatever the lag says.
    pub fetch: FetchHealth,
    pub sources: Vec<SourceHealth>,
    pub waiting_for_sources: Vec<String>,
    pub packs: Vec<PackSummary>,
    pub intel: Option<IntelHealth>,
    pub coverage: Option<CoverageReport>,
    /// Plugin state namespaces no registered plugin version uses (never deleted automatically).
    pub orphaned_namespaces: Vec<OrphanNamespace>,
    pub sinks: Vec<SinkDescription>,
    pub delivery: Option<WorkerHealth>,
    pub refreshed_at: Option<DateTime<Utc>>,
    pub refresh_errors: Vec<String>,
    pub reconciliation: crate::reconcile::ReconcileCountersSnapshot,
    pub inference: Option<serde_json::Value>,
    pub investigations: Option<serde_json::Value>,
    pub live_view: Option<sfd_core::tap::TapStatus>,
    pub workers: Vec<crate::workers::WorkerView>,
    pub store: Option<sfd_state::TelemetrySnapshot>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state_care: Option<crate::state_care::CareStatus>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub demo_note: Option<String>,
    pub disk_free_bytes: Option<u64>,
    pub finding_engine: Option<sfd_findings::EngineMetrics>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operational_context: Option<sfd_core::OperationalContextMetrics>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub knowledge: Vec<(String, String, String, u64)>,
    pub coverage_gaps: Vec<sfd_core::CoverageGapRecord>,
}

/// Serializable mirror of [`PipelineMetricsSnapshot`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
pub struct PipelineCounters {
    pub sink_accepted: u64,
    pub sink_duplicates: u64,
    pub sink_overloaded: u64,
    pub sink_unavailable: u64,
    pub sink_rejected: u64,
    pub checkpoints_written: u64,
    pub events_processed: u64,
    pub duplicates_skipped: u64,
    pub late_events: u64,
    pub corrections: u64,
    pub data_gaps: u64,
    pub data_gaps_closed: u64,
    pub dead_lettered: u64,
    pub poison_undecodable: u64,
    pub poison_exhausted: u64,
    pub dead_letter_failures: u64,
    pub batches_committed: u64,
    pub processing_failures: u64,
    pub commit_failures: u64,
    pub naks: u64,
    pub acks: u64,
    pub settle_failures: u64,
    pub batches_abandoned: u64,
    pub retention_gap_messages: u64,
    pub consumer_lag: u64,
    pub consumer_ack_pending: u64,
    pub consumer_expired_undelivered: u64,
    pub fetch_failures: u64,
    pub consecutive_fetch_failures: u64,
    pub sink_out_of_order: u64,
    pub in_order_recoveries: u64,
    pub in_order_recovery_failures: u64,
    pub recovered_outstanding: u64,
    pub idle_flushes: u64,
    pub held: u64,
    pub held_oldest_ms: u64,
    pub order_outstanding: u64,
    pub idle_sources: u64,
    pub watermark_sources: u64,
    pub low_watermark_unix_ms: u64,
    /// Single records the stream could never store, skipped.
    pub sink_rejected_events: u64,
    pub id_dedupe_rows: u64,
    pub dedupe_position_resets: u64,
    pub future_events: u64,
    pub processor_budget_exceeded: u64,
    pub watermark_ahead_of_clock_ms: u64,
    /// Events a processor or unit skipped because it ran over its time budget.
    pub coverage_gap_events: u64,
    pub coverage_gap_skips: u64,
    pub processors_stuck: u64,
}

impl From<PipelineMetricsSnapshot> for PipelineCounters {
    fn from(m: PipelineMetricsSnapshot) -> Self {
        Self {
            sink_accepted: m.sink_accepted,
            sink_duplicates: m.sink_duplicates,
            sink_overloaded: m.sink_overloaded,
            sink_unavailable: m.sink_unavailable,
            sink_rejected: m.sink_rejected,
            checkpoints_written: m.checkpoints_written,
            events_processed: m.events_processed,
            duplicates_skipped: m.duplicates_skipped,
            late_events: m.late_events,
            corrections: m.corrections,
            data_gaps: m.data_gaps,
            data_gaps_closed: m.data_gaps_closed,
            dead_lettered: m.dead_lettered,
            poison_undecodable: m.poison_undecodable,
            poison_exhausted: m.poison_exhausted,
            dead_letter_failures: m.dead_letter_failures,
            batches_committed: m.batches_committed,
            processing_failures: m.processing_failures,
            commit_failures: m.commit_failures,
            naks: m.naks,
            acks: m.acks,
            settle_failures: m.settle_failures,
            batches_abandoned: m.batches_abandoned,
            retention_gap_messages: m.retention_gap_messages,
            consumer_lag: m.consumer_lag,
            consumer_ack_pending: m.consumer_ack_pending,
            consumer_expired_undelivered: m.consumer_expired_undelivered,
            fetch_failures: m.fetch_failures,
            consecutive_fetch_failures: m.consecutive_fetch_failures,
            sink_out_of_order: m.sink_out_of_order,
            in_order_recoveries: m.in_order_recoveries,
            in_order_recovery_failures: m.in_order_recovery_failures,
            recovered_outstanding: m.recovered_outstanding,
            idle_flushes: m.idle_flushes,
            held: m.held,
            held_oldest_ms: m.held_oldest_ms,
            order_outstanding: m.order_outstanding,
            idle_sources: m.idle_sources,
            watermark_sources: m.watermark_sources,
            low_watermark_unix_ms: m.low_watermark_unix_ms,
            sink_rejected_events: m.sink_rejected_events,
            id_dedupe_rows: m.id_dedupe_rows,
            dedupe_position_resets: m.dedupe_position_resets,
            future_events: m.future_events,
            processor_budget_exceeded: m.processor_budget_exceeded,
            watermark_ahead_of_clock_ms: m.watermark_ahead_of_clock_ms,
            coverage_gap_events: m.coverage_gap_events,
            coverage_gap_skips: m.coverage_gap_skips,
            processors_stuck: m.processors_stuck,
        }
    }
}

pub(crate) struct SourceSlot {
    pub source_type: String,
    pub state: TaskState,
    pub restarts: u64,
    pub consecutive_failures: u32,
    pub failing: bool,
    pub last_error: Option<String>,
    pub current: Option<Arc<IngestMetrics>>,
    pub transport: Option<Arc<sfd_ingest::health::SourceHealth>>,
}

pub(crate) struct TaskSlot {
    pub state: TaskState,
    pub restarts: u64,
    pub consecutive_failures: u32,
    pub last_error: Option<String>,
}

impl TaskSlot {
    fn new() -> Self {
        Self {
            state: TaskState::Starting,
            restarts: 0,
            consecutive_failures: 0,
            last_error: None,
        }
    }
}

pub(crate) struct CompanionSlot {
    pub task: TaskSlot,
    pub pid: Option<u32>,
    pub last_exit: Option<String>,
}

pub(crate) struct Inner {
    pub status: OverallStatus,
    pub fatal: Option<String>,
    pub config_revision: Option<u64>,
    pub sources: BTreeMap<String, SourceSlot>,
    pub source_order: Vec<String>,
    pub pipeline: TaskSlot,
    pub companion: Option<CompanionSlot>,
}

/// Shared, live health state.
#[derive(Clone)]
pub struct HealthState {
    pub(crate) inner: Arc<Mutex<Inner>>,
    tenant: String,
    started_at: DateTime<Utc>,
    clock: SharedClock,
    pipeline_metrics: Arc<PipelineMetrics>,
    provider: String,
    endpoint: Option<String>,
    connection: Arc<Mutex<Option<async_nats::Client>>>,
    components: Arc<std::sync::RwLock<Option<Arc<Components>>>>,
    cache: Arc<Mutex<AsyncHealth>>,
    demo: Arc<std::sync::atomic::AtomicBool>,
    reconcile: Arc<std::sync::OnceLock<Arc<crate::reconcile::ReconcileCounters>>>,
    notice: Arc<Mutex<Option<String>>>,
    demo_note: Arc<Mutex<Option<String>>>,
    #[allow(clippy::type_complexity)]
    problems_since: Arc<Mutex<BTreeMap<(String, Option<String>, String), DateTime<Utc>>>>,
    disk: Arc<std::sync::OnceLock<crate::disk::DiskCheck>>,
    disk_free: Arc<Mutex<Option<u64>>>,
    aborts: Arc<std::sync::OnceLock<Arc<crate::abort_guard::AbortGuard>>>,
    maintenance: Arc<
        std::sync::OnceLock<(
            Store,
            crate::maintenance::SharedMaintenance,
            crate::maintenance::MaintenanceConfig,
        )>,
    >,
}

pub(crate) struct Components {
    pub store: Store,
    pub tenant: TenantId,
    pub stage: Arc<IntelStage>,
    pub finding_engine: Option<Arc<sfd_findings::FindingEngine>>,
    pub ops_context: Option<Arc<sfd_core::OperationalContextCounters>>,
    pub knowledge: Option<sfd_knowledge::KnowledgeService>,
    pub worker: Arc<DeliveryWorker>,
    pub packs: Vec<PackSummary>,
    pub required_kinds: BTreeMap<PackId, Vec<EventKind>>,
    pub sinks: Vec<SinkDescription>,
    pub deployment_id: String,
    pub watermarks: Arc<WatermarkConfig>,
    pub watermark_namespace: String,
    pub expected_sources: Vec<String>,
    pub warnings: Vec<String>,
    pub gateway: Option<sfd_inference::InferenceGateway>,
    pub orchestrator: Option<sfd_investigation::Orchestrator>,
    pub tap: Option<Arc<sfd_core::tap::EventTap>>,
    pub blocked_outputs: Vec<(sfd_contracts::SinkId, String)>,
    pub held_alert_after: std::time::Duration,
    pub inference_issues: Vec<sfd_inference::gateway::ActivationIssue>,
    /// Enabled packs' investigators that do not resolve (subject, message).
    pub unresolved_investigators: Vec<(String, String)>,
    pub workers: Arc<crate::workers::WorkerSet>,
}

#[derive(Default)]
struct AsyncHealth {
    refreshed_at: Option<DateTime<Utc>>,
    coverage: Option<CoverageReport>,
    orphans: Vec<OrphanNamespace>,
    delivery: Option<WorkerHealth>,
    seen_sources: Option<BTreeSet<String>>,
    errors: Vec<String>,
    investigations: Option<serde_json::Value>,
    coverage_gaps: Vec<sfd_core::CoverageGapRecord>,
}

impl HealthState {
    pub(crate) fn new(
        tenant: String,
        clock: SharedClock,
        pipeline_metrics: Arc<PipelineMetrics>,
        provider: String,
        endpoint: Option<String>,
        managed: bool,
    ) -> Self {
        let started_at = clock.now();
        Self {
            inner: Arc::new(Mutex::new(Inner {
                status: OverallStatus::Starting,
                fatal: None,
                config_revision: None,
                sources: BTreeMap::new(),
                source_order: Vec::new(),
                pipeline: TaskSlot::new(),
                companion: managed.then(|| CompanionSlot {
                    task: TaskSlot::new(),
                    pid: None,
                    last_exit: None,
                }),
            })),
            tenant,
            started_at,
            clock,
            pipeline_metrics,
            provider,
            endpoint,
            connection: Arc::new(Mutex::new(None)),
            components: Arc::new(std::sync::RwLock::new(None)),
            cache: Arc::new(Mutex::new(AsyncHealth::default())),
            demo: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            reconcile: Arc::new(std::sync::OnceLock::new()),
            notice: Arc::new(Mutex::new(None)),
            demo_note: Arc::new(Mutex::new(None)),
            problems_since: Arc::default(),
            maintenance: Arc::new(std::sync::OnceLock::new()),
            disk: Arc::new(std::sync::OnceLock::new()),
            aborts: Arc::new(std::sync::OnceLock::new()),
            disk_free: Arc::new(Mutex::new(None)),
        }
    }

    pub(crate) fn set_maintenance(
        &self,
        store: Store,
        state: crate::maintenance::SharedMaintenance,
        config: crate::maintenance::MaintenanceConfig,
    ) {
        let _ = self.maintenance.set((store, state, config));
    }

    pub(crate) fn set_abort_guard(&self, guard: Arc<crate::abort_guard::AbortGuard>) {
        let _ = self.aborts.set(guard);
    }

    pub(crate) fn set_disk(&self, check: crate::disk::DiskCheck) {
        *self.disk_free.lock().unwrap_or_else(|e| e.into_inner()) = check.free();
        let _ = self.disk.set(check);
    }

    /// Free bytes under the data directory at the last refresh.
    pub fn disk_free_bytes(&self) -> Option<u64> {
        *self.disk_free.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn set_demo_note(&self, note: Option<String>) {
        *self.demo_note.lock().unwrap_or_else(|e| e.into_inner()) = note;
    }

    pub(crate) fn set_notice(&self, notice: Option<String>) {
        *self.notice.lock().unwrap_or_else(|e| e.into_inner()) = notice;
    }

    pub(crate) fn set_reconcile_counters(&self, c: Arc<crate::reconcile::ReconcileCounters>) {
        let _ = self.reconcile.set(c);
    }

    pub(crate) fn set_demo(&self, demo: bool) {
        self.demo.store(demo, std::sync::atomic::Ordering::Relaxed);
    }

    /// Installs the components of the (new) runtime.
    pub(crate) fn set_components(&self, c: Components) {
        *self.components.write().unwrap_or_else(|e| e.into_inner()) = Some(Arc::new(c));
    }

    pub(crate) fn components(&self) -> Option<Arc<Components>> {
        self.components
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Forgets the per-runtime slots (sources, pipeline) before a new runtime starts.
    pub(crate) fn reset_runtime(&self) {
        self.with(|i| {
            i.sources.clear();
            i.source_order.clear();
            i.pipeline = TaskSlot::new();
        });
        let mut g = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        g.coverage = None;
        g.delivery = None;
    }

    pub async fn refresh(&self) {
        if let Some(d) = self.disk.get() {
            let d = d.clone();
            let free = tokio::task::spawn_blocking(move || d.free())
                .await
                .ok()
                .flatten();
            *self.disk_free.lock().unwrap_or_else(|e| e.into_inner()) = free;
        }
        let Some(c) = self.components() else {
            return;
        };
        let now = self.clock.now();
        let mut errors = Vec::new();
        let mut coverage = None;
        let mut orphans = Vec::new();
        let mut seen = None;
        let mut coverage_gaps = None;
        match c.store.read().await {
            Err(e) => errors.push(format!("store: {e}")),
            Ok(mut conn) => {
                match c.stage.coverage_report(&mut conn, &c.tenant, now).await {
                    Ok(r) => coverage = Some(r),
                    Err(e) => errors.push(format!("coverage report: {e}")),
                }
                match c.stage.orphaned_namespaces(&mut conn, &c.tenant).await {
                    Ok(o) => orphans = o,
                    Err(e) => errors.push(format!("orphaned namespaces: {e}")),
                }
                match sfd_core::CoverageGaps::list(
                    &mut conn,
                    &c.tenant,
                    crate::config::PIPELINE_CONSUMER,
                )
                .await
                {
                    Ok(g) => coverage_gaps = Some(g),
                    Err(e) => errors.push(format!("coverage gaps: {e}")),
                }
                match WatermarkTracker::load(
                    &mut conn,
                    &c.tenant,
                    c.watermarks.clone(),
                    c.watermark_namespace.clone(),
                )
                .await
                {
                    Ok(t) => {
                        seen = Some(t.partitions().map(|(s, _)| s.to_string()).collect());
                    }
                    Err(e) => errors.push(format!("watermarks: {e}")),
                }
            }
        }
        let investigations = match &c.orchestrator {
            None => None,
            Some(o) => {
                let range = sfd_contracts::TimeRange {
                    start: now - chrono::Duration::hours(24),
                    end: now,
                };
                match (o.metrics(range).await, o.pending_approvals(100).await) {
                    (Ok(m), Ok(p)) => Some(serde_json::json!({
                        "metrics": m,
                        "pending_approvals": p.len(),
                    })),
                    (Err(e), _) | (_, Err(e)) => {
                        errors.push(format!("investigations: {e}"));
                        None
                    }
                }
            }
        };
        let delivery = match c.worker.health().await {
            Ok(h) => Some(h),
            Err(e) => {
                errors.push(format!("delivery health: {e}"));
                None
            }
        };
        let mut g = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        g.refreshed_at = Some(now);
        g.investigations = investigations;
        g.coverage = coverage.or(g.coverage.take());
        g.orphans = orphans;
        g.delivery = delivery.or(g.delivery.take());
        g.seen_sources = seen.or(g.seen_sources.take());
        if let Some(cg) = coverage_gaps {
            g.coverage_gaps = cg;
        }
        g.errors = errors;
    }

    pub(crate) fn with<R>(&self, f: impl FnOnce(&mut Inner) -> R) -> R {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        f(&mut g)
    }

    pub(crate) fn set_client(&self, client: async_nats::Client) {
        *self.connection.lock().unwrap_or_else(|e| e.into_inner()) = Some(client);
    }

    /// Takes the stream client (to close it at shutdown); connectivity is no longer reported.
    pub(crate) fn take_client(&self) -> Option<async_nats::Client> {
        self.connection
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
    }

    pub(crate) fn register_source(&self, id: &str, source_type: &str) {
        self.with(|i| {
            i.source_order.push(id.to_owned());
            i.sources.insert(
                id.to_owned(),
                SourceSlot {
                    source_type: source_type.to_owned(),
                    state: TaskState::Starting,
                    restarts: 0,
                    consecutive_failures: 0,
                    failing: false,
                    last_error: None,
                    current: None,
                    transport: None,
                },
            );
        });
    }

    pub(crate) fn source<R>(&self, id: &str, f: impl FnOnce(&mut SourceSlot) -> R) -> Option<R> {
        self.with(|i| i.sources.get_mut(id).map(f))
    }

    /// A point-in-time snapshot.
    pub fn snapshot(&self) -> HealthSnapshot {
        let connected = self
            .connection
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|c| c.connection_state() == async_nats::connection::State::Connected);
        let metrics: PipelineCounters = self.pipeline_metrics.snapshot().into();
        let open_gaps = metrics.data_gaps.saturating_sub(metrics.data_gaps_closed);
        self.with(|i| {
            let watermarks = self.pipeline_metrics.watermark_health();
            let sources: Vec<SourceHealth> = i
                .source_order
                .iter()
                .filter_map(|id| {
                    let s = i.sources.get(id)?;
                    let m = s
                        .current
                        .as_ref()
                        .map(|c| c.snapshot())
                        .unwrap_or_default();
                    Some(SourceHealth {
                        id: id.clone(),
                        source_type: s.source_type.clone(),
                        state: s.state.clone(),
                        restarts: s.restarts,
                        consecutive_failures: s.consecutive_failures,
                        failing: s.failing,
                        last_error: s.last_error.clone(),
                        metrics: m,
                        transport: s.transport.as_ref().map(|t| t.snapshot()),
                        watermark: watermarks
                            .sources
                            .iter()
                            .find(|w| w.source_id.as_str() == id.as_str())
                            .cloned(),
                    })
                })
                .collect();
            let mut lost_problems = Vec::new();
            for src in &sources {
                let m = &src.metrics;
                let lost = m.dropped_buffer_full
                    + m.dropped_rate_limited
                    + m.dropped_on_shutdown
                    + m.records_lost_to_retention;
                if lost > 0 {
                    lost_problems.push(prob("source.reduced_coverage", ProblemSeverity::Warning, Some(src.id.clone()), format!(
                        "source {} lost {lost} messages ({} buffer full, {} rate limited, {} on \
                         shutdown, {} expired from retention before they were read): coverage \
                         is reduced",
                        src.id,
                        m.dropped_buffer_full,
                        m.dropped_rate_limited,
                        m.dropped_on_shutdown,
                        m.records_lost_to_retention
                    )));
                }
                if m.connections_refused + m.connections_closed_abnormally > 0 {
                    lost_problems.push(prob("source.reduced_coverage", ProblemSeverity::Warning, Some(src.id.clone()), format!(
                        "source {}: {} connections or datagrams refused, {} connections closed \
                         abnormally: senders may have lost data, coverage may be reduced",
                        src.id, m.connections_refused, m.connections_closed_abnormally
                    )));
                }
                if let Some(c) = src.transport.as_ref().and_then(|t| t.capture.as_ref())
                    && (c.records_dropped > 0 || c.last_error.is_some())
                {
                    lost_problems.push(prob(
                        "source.capture_drops",
                        ProblemSeverity::Warning,
                        Some(src.id.clone()),
                        format!(
                            "source {}: capture {} left out {} message(s) ({} written){}: the \
                             capture is incomplete (ingestion is unaffected)",
                            src.id,
                            c.path,
                            c.records_dropped,
                            c.records_written,
                            c.last_error
                                .as_deref()
                                .map(|e| format!("; last error: {e}"))
                                .unwrap_or_default()
                        ),
                    ));
                }
                if m.event_time_adjusted > 0 {
                    lost_problems.push(prob(
                        "source.future_events",
                        ProblemSeverity::Warning,
                        Some(src.id.clone()),
                        format!(
                            "source {}: {} event(s) were dated beyond ingest time plus the \
                             future-event bound (pipeline.max_future_skew) and set to their \
                             ingest time (original kept in sfd.event_time_adjusted): a sender's \
                             clock is wrong, or someone is pushing event time ahead",
                            src.id, m.event_time_adjusted
                        ),
                    ));
                }
                if m.push_requests_rejected + m.push_retry_responses > 0 {
                    lost_problems.push(prob(
                        "source.push_refused",
                        ProblemSeverity::Warning,
                        Some(src.id.clone()),
                        format!(
                            "source {}: {} push request(s) refused (unauthenticated, malformed or \
                             too large: 401/400/413) and {} answered as overloaded (429/503, the \
                             sender should retry): senders may have lost data",
                            src.id, m.push_requests_rejected, m.push_retry_responses
                        ),
                    ));
                }
                if let Some(t) = &src.transport
                    && let Some(e) = &t.last_error
                {
                    lost_problems.push(prob_restricted(if e.contains("not approved") { "source.not_approved" } else { "other" }, ProblemSeverity::Warning, Some(src.id.clone()), format!("source {}: {e}", src.id)));
                }
            }
            let companion = i.companion.as_ref().map(|c| CompanionHealth {
                name: "nats-server".into(),
                state: c.task.state.clone(),
                pid: c.pid,
                restarts: c.task.restarts,
                consecutive_failures: c.task.consecutive_failures,
                last_exit: c.last_exit.clone(),
                last_error: c.task.last_error.clone(),
            });
            let mut problems = lost_problems;
            if let Some(f) = &i.fatal {
                problems.push(prob("other", ProblemSeverity::Critical, None, format!("fatal: {f}")));
            }
            for s in &sources {
                match &s.state {
                    TaskState::Failed => problems.push(prob_restricted("source.reduced_coverage", ProblemSeverity::Critical, Some(s.id.clone()), format!(
                        "source {} has failed and will not be restarted: {}",
                        s.id,
                        s.last_error.as_deref().unwrap_or("unknown error")
                    ))),
                    _ if s.failing => problems.push(prob_restricted("source.reduced_coverage", ProblemSeverity::Warning, Some(s.id.clone()), format!(
                        "source {} is failing repeatedly ({} consecutive failures): {}",
                        s.id,
                        s.consecutive_failures,
                        s.last_error.as_deref().unwrap_or("unknown error")
                    ))),
                    TaskState::Restarting { .. } => {
                        problems.push(prob("source.reduced_coverage", ProblemSeverity::Info, Some(s.id.clone()), format!("source {} is restarting", s.id)))
                    }
                    _ => {}
                }
                if s.metrics.data_gaps > 0 {
                    problems.push(prob("source.reduced_coverage", ProblemSeverity::Warning, Some(s.id.clone()), format!(
                        "source {} could not honour {} resume position(s): input may have been missed",
                        s.id, s.metrics.data_gaps
                    )));
                }
            }
            if !matches!(i.pipeline.state, TaskState::Running | TaskState::Stopped) {
                problems.push(prob("other", ProblemSeverity::Critical, None, format!(
                    "pipeline is {}",
                    state_word(&i.pipeline.state)
                )));
            }
            if let Some(c) = &companion
                && !matches!(c.state, TaskState::Running | TaskState::Stopped)
            {
                problems.push(prob("other", ProblemSeverity::Critical, None, format!("managed nats-server is {}", state_word(&c.state))));
            }
            if connected == Some(false) {
                problems.push(prob("other", ProblemSeverity::Critical, None, "not connected to the event stream"));
            }
            if open_gaps > 0 {
                problems.push(prob("source.reduced_coverage", ProblemSeverity::Warning, None, format!("{open_gaps} source(s) idle beyond their idle timeout (data gap)")));
            }
            if metrics.dead_lettered > 0 || metrics.dead_letter_failures > 0 {
                problems.push(prob("other", ProblemSeverity::Warning, None, format!(
                    "{} event(s) dead-lettered, {} dead-letter failure(s)",
                    metrics.dead_lettered, metrics.dead_letter_failures
                )));
            }
            if let (Some(d), Some(free)) = (self.disk.get(), self.disk_free_bytes()) {
                let cfg = d.config;
                let sev = if free < cfg.critical_below_bytes {
                    Some(ProblemSeverity::Critical)
                } else if free < cfg.warning_below_bytes {
                    Some(ProblemSeverity::Warning)
                } else {
                    None
                };
                if let Some(sev) = sev {
                    problems.push(prob(
                        "store.disk_space",
                        sev,
                        None,
                        format!(
                            "only {} free under the data directory {} (state.disk_space: warning \
                             below {}, critical below {}): the state database and the event \
                             stream refuse writes when it runs out",
                            crate::disk::human(free),
                            d.path.display(),
                            crate::disk::human(cfg.warning_below_bytes),
                            crate::disk::human(cfg.critical_below_bytes)
                        ),
                    ));
                }
            }
            {
                let fetch = self.pipeline_metrics.fetch_health();
                let errors = sources
                    .iter()
                    .filter_map(|s| s.last_error.clone())
                    .chain(i.pipeline.last_error.clone())
                    .chain(fetch.last_error.clone());
                for e in errors {
                    if crate::disk::is_stream_out_of_storage(&e) {
                        problems.push(prob(
                            "store.disk_space",
                            ProblemSeverity::Critical,
                            None,
                            format!(
                                "the event stream refuses writes for lack of storage: ingestion \
                                 and processing stop until space is freed ({e})"
                            ),
                        ));
                        break;
                    }
                }
            }
            if let Some(h) = self.aborts.get().and_then(|g| g.history()) {
                problems.push(h.problem());
            }
            let cov = self.pipeline_metrics.coverage_health();
            for (key, g) in cov.gaps.iter().filter(|(_, g)| plugin_unit(&g.unit).is_none()) {
                problems.push(prob_restricted(
                    "pipeline.coverage_gap",
                    ProblemSeverity::Warning,
                    Some(key.clone()),
                    format!(
                        "coverage gap: {}/{} skipped {} event(s) in {} message(s): {}",
                        g.processor, g.unit, g.events, g.skips, g.last_reason
                    ),
                ));
            }
            if let Some(st) = &cov.stuck {
                problems.push(prob(
                    "pipeline.processor_stuck",
                    ProblemSeverity::Critical,
                    Some(st.processor.clone()),
                    format!(
                        "processor {} has run for {} ms, past its hard ceiling ({} ms): it holds \
                         the state writer (pipeline.hard_ceiling_action decides whether the \
                         process aborts so a supervisor restarts it)",
                        st.processor, st.running_for_ms, st.ceiling_ms
                    ),
                ));
            }
            if metrics.dedupe_position_resets > 0 {
                problems.push(prob(
                    "pipeline.dedupe_reset",
                    ProblemSeverity::Critical,
                    None,
                    format!(
                        "the events stream's sequences restarted {} time(s) (stream re-created or \
                         restored): the duplicate-suppression position was reset, so messages \
                         redelivered across the reset may be processed twice; find out why the \
                         stream was re-created",
                        metrics.dedupe_position_resets
                    ),
                ));
            }
            if metrics.processor_budget_exceeded > 0 {
                let timings = self.pipeline_metrics.processor_timings();
                let mut slow: Vec<(&String, &sfd_core::metrics::ProcessorTiming)> =
                    timings.iter().collect();
                slow.sort_by_key(|(_, t)| std::cmp::Reverse(t.max_micros));
                problems.push(prob(
                    "pipeline.budget_exceeded",
                    ProblemSeverity::Warning,
                    slow.first().map(|(n, _)| (*n).clone()),
                    format!(
                        "{} processor call(s) exceeded their time budget \
                         (pipeline.processor_time_budget / batch_time_budget): the batch was \
                         rolled back and retried one message at a time; a processor (or one of \
                         its units) that still exceeds it on a single message is skipped for \
                         that message and recorded as a coverage gap (pipeline.coverage_gap), \
                         the message itself is processed by the rest. Slowest: {}",
                        metrics.processor_budget_exceeded,
                        slow.iter()
                            .take(3)
                            .map(|(n, t)| format!("{n} (max {} ms)", t.max_micros / 1000))
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                ));
            }
            if metrics.sink_rejected_events > 0 {
                let recent = self.pipeline_metrics.rejected_records();
                let mut by_source: BTreeMap<String, (u64, String)> = BTreeMap::new();
                for r in &recent {
                    let e = by_source
                        .entry(r.source_id.to_string())
                        .or_insert((0, String::new()));
                    e.0 += 1;
                    e.1 = r.reason.clone();
                }
                problems.push(prob(
                    "pipeline.sink_rejected",
                    ProblemSeverity::Warning,
                    (by_source.len() == 1).then(|| by_source.keys().next().cloned()).flatten(),
                    format!(
                        "{} record(s) could never be stored in the events stream and were skipped \
                         (security review M6){}",
                        metrics.sink_rejected_events,
                        if by_source.is_empty() {
                            String::new()
                        } else {
                            format!(
                                "; recent by source: {}",
                                by_source
                                    .iter()
                                    .map(|(s, (n, why))| format!("{s}: {n} (last: {why})"))
                                    .collect::<Vec<_>>()
                                    .join("; ")
                            )
                        }
                    ),
                ));
            }
            if metrics.retention_gap_messages > 0 {
                problems.push(prob("other", ProblemSeverity::Warning, None, format!(
                    "{} event(s) expired from the stream before processing",
                    metrics.retention_gap_messages
                )));
            }
            let p2 = self.detection_health(&metrics, &mut problems);
            let status = match i.status {
                OverallStatus::Healthy if !problems.is_empty() => OverallStatus::Degraded,
                s => s,
            };
            {
                let now = self.clock.now();
                let mut seen = self.problems_since.lock().unwrap_or_else(|e| e.into_inner());
                let mut next = BTreeMap::new();
                for p in problems.iter_mut() {
                    let key = (p.kind.clone(), p.subject.clone(), p.message.clone());
                    let since = seen.get(&key).copied().unwrap_or(now);
                    p.since = Some(since);
                    next.insert(key, since);
                }
                *seen = next;
            }
            HealthSnapshot {
                tenant: self.tenant.clone(),
                demo: self.demo.load(std::sync::atomic::Ordering::Relaxed),
                status,
                problems: problems.iter().map(|p| p.message.clone()).collect(),
                problem_details: problems,
                config_revision: i.config_revision,
                deployment_id: p2.deployment_id,
                started_at: self.started_at,
                taken_at: self.clock.now(),
                stream: StreamHealth {
                    provider: self.provider.clone(),
                    endpoint: self.endpoint.clone(),
                    connected,
                    managed: companion,
                },
                pipeline: PipelineHealth {
                    state: i.pipeline.state.clone(),
                    restarts: i.pipeline.restarts,
                    consecutive_failures: i.pipeline.consecutive_failures,
                    last_error: i.pipeline.last_error.clone(),
                    metrics,
                    open_data_gaps: open_gaps,
                    order: self.pipeline_metrics.order_health(),
                    watermarks: watermarks.clone(),
                },
                fetch: self.pipeline_metrics.fetch_health(),
                sources,
                waiting_for_sources: p2.waiting,
                packs: p2.packs,
                intel: p2.intel,
                coverage: p2.coverage,
                orphaned_namespaces: p2.orphans,
                sinks: p2.sinks,
                delivery: p2.delivery,
                refreshed_at: p2.refreshed_at,
                refresh_errors: p2.errors,
                reconciliation: self
                    .reconcile
                    .get()
                    .map(|c| c.snapshot())
                    .unwrap_or_default(),
                inference: p2.inference,
                investigations: p2.investigations,
                live_view: p2.live_view,
                workers: p2.workers,
                store: self.maintenance.get().map(|(s, _, _)| s.telemetry()),
                state_care: self.maintenance.get().map(|(_, m, _)| {
                    m.lock().unwrap_or_else(|e| e.into_inner()).care.clone()
                }),
                demo_note: self.demo_note.lock().unwrap_or_else(|e| e.into_inner()).clone(),
                disk_free_bytes: self.disk_free_bytes(),
                finding_engine: self
                    .components()
                    .and_then(|c| c.finding_engine.as_ref().map(|e| e.metrics())),
                operational_context: self
                    .components()
                    .and_then(|c| c.ops_context.as_ref().map(|o| o.snapshot())),
                knowledge: self
                    .components()
                    .and_then(|c| c.knowledge.as_ref().map(|k| k.metrics()))
                    .unwrap_or_default()
                    .into_iter()
                    .map(|(n, s, r, v)| (n.to_owned(), s, r, v))
                    .collect(),
                coverage_gaps: self
                    .cache
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .coverage_gaps
                    .clone(),
            }
        })
    }

    fn detection_health(
        &self,
        metrics: &PipelineCounters,
        problems: &mut Vec<HealthProblem>,
    ) -> Phase2 {
        let fetch = self.pipeline_metrics.fetch_health();
        if fetch.consecutive_failures > 0 {
            problems.push(prob("other", ProblemSeverity::Critical, None, format!(
                "the pipeline cannot fetch from the event stream ({} consecutive failures; last \
                 error: {})",
                fetch.consecutive_failures,
                fetch.last_error.as_deref().unwrap_or("unknown")
            )));
        }
        if metrics.in_order_recovery_failures > 0 {
            problems.push(prob(
                "stream.in_order_recovery",
                ProblemSeverity::Warning,
                None,
                format!(
                    "in-order recovery of outstanding deliveries failed {} time(s): JetStream \
                     needs nats-server 2.14 or later for it (stream order is still kept, but \
                     after a crash or reconnect processing waits ack_wait for outstanding \
                     deliveries); upgrade nats-server",
                    metrics.in_order_recovery_failures
                ),
            ));
        }
        let Some(c) = self.components() else {
            return Phase2::default();
        };
        let order = self.pipeline_metrics.order_health();
        let after = u64::try_from(c.held_alert_after.as_millis()).unwrap_or(u64::MAX);
        for h in order
            .held_by_source
            .iter()
            .filter(|h| h.oldest_held_ms >= after)
        {
            problems.push(prob(
                "pipeline.held",
                ProblemSeverity::Warning,
                Some(h.source_id.to_string()),
                held_message(
                    h.source_id.as_str(),
                    h.held,
                    h.oldest_held_ms,
                    h.waiting_on.as_ref(),
                ),
            ));
        }
        let cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        problems.extend(c.warnings.iter().map(|w| {
            let kind = if w.starts_with("OTLP source") || w.contains("investigator") {
                "pack.coverage"
            } else {
                "config.warning"
            };
            prob(kind, ProblemSeverity::Warning, None, w.clone())
        }));
        if let Some((store, state, config)) = self.maintenance.get() {
            let m = state.lock().unwrap_or_else(|e| e.into_inner()).clone();
            problems.extend(crate::maintenance::problems(&store.telemetry(), &m, config));
        }
        problems.extend(
            self.notice
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone()
                .map(|n| prob("config.file_differs", ProblemSeverity::Info, None, n)),
        );
        let unresolvable = cache
            .investigations
            .as_ref()
            .and_then(|v| v.pointer("/metrics/counters"))
            .and_then(serde_json::Value::as_object)
            .map(|m| {
                m.iter()
                    .filter(|(k, _)| k.ends_with("admission/investigator_unresolvable"))
                    .filter_map(|(_, v)| v.as_u64())
                    .sum::<u64>()
            })
            .unwrap_or(0);
        let disposition = |suffix: &str| -> u64 {
            cache
                .investigations
                .as_ref()
                .and_then(|v| v.pointer("/metrics/dispositions"))
                .and_then(|m| m.get(suffix))
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0)
        };
        let (recommended, refused) = (disposition("recommended"), disposition("refused"));
        if refused >= 10 && refused * 4 > recommended * 3 {
            let top = cache
                .investigations
                .as_ref()
                .and_then(|v| v.pointer("/metrics/dispositions"))
                .and_then(serde_json::Value::as_object)
                .map(|m| {
                    let mut by: Vec<(&str, u64)> = m
                        .iter()
                        .filter_map(|(k, v)| Some((k.strip_prefix("refused/")?, v.as_u64()?)))
                        .collect();
                    by.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
                    by.iter()
                        .take(3)
                        .map(|(k, n)| format!("{k} {n}"))
                        .collect::<Vec<_>>()
                        .join(", ")
                })
                .unwrap_or_default();
            problems.push(prob(
                "investigation.dispositions_refused",
                ProblemSeverity::Info,
                None,
                format!(
                    "{refused} of {recommended} likely-benign recommendations in the last 24 h \
                     were refused by the host's rules (most frequent: {top}); the findings were \
                     handled as usual"
                ),
            ));
        }
        if unresolvable > 0 {
            problems.push(prob(
                "investigation.unresolved",
                ProblemSeverity::Critical,
                None,
                format!(
                    "{unresolvable} finding(s) in the last 24 h were NOT investigated because \
                     their pack's investigator does not resolve (the cancelled investigation's \
                     step detail names the missing grant and the line to add)"
                ),
            ));
        }
        // A pack's investigator that does not resolve leaves its findings uninvestigated (and its
        // approval-gated escalations never raised): loud.
        for (subject, m) in &c.unresolved_investigators {
            problems.push(prob(
                "investigation.unresolved",
                ProblemSeverity::Critical,
                Some(subject.clone()),
                m.clone(),
            ));
        }
        for (id, reason) in &c.blocked_outputs {
            problems.push(prob(
                "output.not_approved",
                ProblemSeverity::Critical,
                Some(id.to_string()),
                format!(
                    "output {id} is blocked by the egress policy: every delivery fails closed \
                     ({reason})"
                ),
            ));
        }
        for i in &c.inference_issues {
            use sfd_inference::gateway::ActivationIssueKind as K;
            match i.kind {
                K::EgressFailClosed => {}
                K::ResolutionDeferred => problems.push(prob(
                    "inference.provider",
                    ProblemSeverity::Warning,
                    i.provider.clone(),
                    format!(
                        "inference provider {}: its endpoint did not resolve at activation \
                         (checked again at each connection): {}",
                        i.provider.as_deref().unwrap_or("?"),
                        i.detail
                    ),
                )),
                K::RestartRequired => problems.push(prob(
                    "config.restart_required",
                    ProblemSeverity::Warning,
                    i.provider.clone(),
                    format!("inference: {} (restart the daemon to apply it)", i.detail),
                )),
                #[allow(unreachable_patterns)]
                _ => problems.push(prob_restricted(
                    "inference.provider",
                    ProblemSeverity::Warning,
                    i.provider.clone(),
                    i.detail.clone(),
                )),
            }
        }
        if let Some(gw) = &c.gateway {
            for (id, h) in gw.health_snapshot() {
                if let Some(denied) = &h.egress_denied {
                    problems.push(prob(
                        "inference.provider",
                        ProblemSeverity::Critical,
                        Some(id.clone()),
                        format!(
                            "inference provider {id} is refused by the egress policy: every call \
                             to it fails closed ({denied})"
                        ),
                    ));
                    continue;
                }
                if h.consecutive_failures > 0 {
                    problems.push(prob_restricted(
                        "inference.provider",
                        ProblemSeverity::Warning,
                        Some(id.clone()),
                        format!(
                            "inference provider {id} is failing ({} consecutive failures{})",
                            h.consecutive_failures,
                            h.last_error
                                .as_deref()
                                .map(|e| format!("; last error: {e}"))
                                .unwrap_or_default()
                        ),
                    ));
                }
            }
        }
        if let Some(o) = &c.orchestrator
            && o.config().escalation.is_evaluation_mode()
        {
            problems.push(prob(
                "inference.evaluation_mode",
                ProblemSeverity::Warning,
                None,
                format!(
                    "the escalation cascade runs in evaluation mode {:?} (acknowledged; not for \
                     production)",
                    o.config().escalation.mode
                ),
            ));
        }
        let workers = c.workers.views();
        problems.extend(crate::workers::problems_of(&workers));
        let intel = c.stage.health(self.clock.now());
        for p in &intel.plugins {
            for b in &p.breakers {
                if b.state != sfd_intel::BreakerState::Closed {
                    problems.push(prob_restricted("pack.coverage", ProblemSeverity::Warning, None, format!(
                        "plugin {}{} circuit breaker is {:?} ({} consecutive failures; last error: \
                         {})",
                        p.pack_id
                            .as_ref()
                            .map(|p| format!("{p}/"))
                            .unwrap_or_default(),
                        p.id,
                        b.state,
                        b.consecutive_failures,
                        b.last_error.as_deref().unwrap_or("unknown")
                    )));
                }
            }
        }
        // Observations the finding engine refused because their window ends beyond the clock plus
        // the future bound.
        if let Some(m) = c.finding_engine.as_ref().map(|e| e.metrics())
            && m.future_refused > 0
        {
            problems.push(prob(
                "source.future_events",
                ProblemSeverity::Warning,
                Some("finding-engine".into()),
                format!(
                    "{} observation(s) refused by the finding engine: dated beyond the future \
                     bound (pipeline.max_future_skew)",
                    m.future_refused
                ),
            ));
        }
        if let Some(m) = c.ops_context.as_ref().map(|o| o.snapshot())
            && m.ignored_untrusted_source > 0
        {
            problems.push(prob(
                "context.untrusted_change_records",
                ProblemSeverity::Warning,
                Some(sfd_core::OperationalContext::NAME.into()),
                format!(
                    "{} ops.change event(s) were ignored: their source is not trusted for \
                     operational context (sources[].trusted_for_context)",
                    m.ignored_untrusted_source
                ),
            ));
        }
        // Knowledge sources: a stale dataset, an unreachable provider, withheld lookups (recomputed
        // by the knowledge task; an investigation is never failed by any).
        for p in c
            .knowledge
            .as_ref()
            .map(|k| k.cached_problems())
            .unwrap_or_default()
        {
            problems.push(prob(
                &p.kind,
                ProblemSeverity::Warning,
                Some(format!("knowledge:{}", p.source)),
                p.message,
            ));
        }
        // A pack's rule cost overrun is absorbed inside its rule detector as counted rule errors:
        // never silent.
        for p in &intel.plugins {
            let Some(by_kind) = p
                .diagnostics
                .as_ref()
                .and_then(|d| d.get("errors_by_kind"))
                .and_then(serde_json::Value::as_object)
            else {
                continue;
            };
            for kind in ["cost_budget", "event_cost_budget", "batch_cost_budget"] {
                let n = by_kind
                    .get(kind)
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0);
                if n > 0 {
                    problems.push(prob(
                        "rules.cost_budget",
                        ProblemSeverity::Warning,
                        Some(format!(
                            "{}{}",
                            p.pack_id
                                .as_ref()
                                .map(|x| format!("{x}/"))
                                .unwrap_or_default(),
                            p.id
                        )),
                        format!(
                            "{}: {n} rule evaluation(s) skipped: rule cost budget ({kind}); \
                             raise packs.rule_limits or fix the pack's rules",
                            p.pack_id
                                .as_ref()
                                .map(|x| x.to_string())
                                .unwrap_or_else(|| p.id.to_string())
                        ),
                    ));
                }
            }
        }
        if let Some(d) = &cache.delivery {
            for s in &d.sinks {
                if !matches!(s.breaker, sfd_findings::BreakerState::Closed) {
                    problems.push(prob(
                        "delivery.breaker_open",
                        ProblemSeverity::Warning,
                        Some(s.sink_id.to_string()),
                        format!("sink {} circuit breaker is open", s.sink_id),
                    ));
                }
                if s.dead > 0 {
                    problems.push(prob(
                        "delivery.dead_letter",
                        ProblemSeverity::Warning,
                        Some(s.sink_id.to_string()),
                        format!(
                            "sink {} has {} dead-lettered deliveries (`sfd deliveries list --state \
                         dead`, `sfd deliveries retry <event-id>`)",
                            s.sink_id, s.dead
                        ),
                    ));
                }
                if !s.registered && (s.pending > 0 || s.leased > 0) {
                    problems.push(prob(
                        "config.removed_output",
                        ProblemSeverity::Warning,
                        Some(s.sink_id.to_string()),
                        format!(
                            "sink {} is no longer configured but has {} queued deliveries",
                            s.sink_id, s.pending
                        ),
                    ));
                }
            }
        }
        if let Some(cov) = &cache.coverage {
            for (pack, kinds) in &c.required_kinds {
                for k in kinds {
                    let state = cov
                        .kinds
                        .iter()
                        .find(|kc| &kc.kind == k)
                        .map(|kc| kc.state)
                        .unwrap_or(KindState::Missing);
                    if state != KindState::Receiving {
                        problems.push(prob(
                            "pack.coverage",
                            ProblemSeverity::Warning,
                            Some(pack.to_string()),
                            format!(
                                "pack {pack}: required event kind {k} is not arriving ({})",
                                match state {
                                    KindState::Stale => "stale",
                                    _ => "never seen",
                                }
                            ),
                        ));
                    }
                }
            }
        }
        // Plugins the intelligence stage did not start because the processor deadline was near:
        // reported through core as unit `plugin/<id>`, raised here with the plugin's pack named.
        for (key, g) in &self.pipeline_metrics.coverage_health().gaps {
            let Some(id) = plugin_unit(&g.unit) else {
                continue;
            };
            let pack = intel
                .plugins
                .iter()
                .find(|p| p.id.as_str() == id)
                .and_then(|p| p.pack_id.as_ref().map(|x| x.to_string()));
            problems.push(prob_restricted(
                "pipeline.coverage_gap",
                ProblemSeverity::Warning,
                Some(key.clone()),
                format!(
                    "coverage gap: {}plugin {id} (processor {}) skipped {} event(s) in {} \
                     message(s): {}",
                    pack.map(|p| format!("pack {p}, ")).unwrap_or_default(),
                    g.processor,
                    g.events,
                    g.skips,
                    g.last_reason
                ),
            ));
        }
        if let Some(cov) = &cache.coverage {
            let gaps = cov
                .detectors
                .iter()
                .map(|d| (&d.id, &d.gaps))
                .chain(cov.correlators.iter().map(|c| (&c.id, &c.gaps)));
            // Events a detector never saw because they were dated beyond their source's future
            // bound: by source, under `source.future_events`.
            let mut withheld: BTreeMap<String, (u64, BTreeSet<String>)> = BTreeMap::new();
            for (id, gaps) in gaps {
                let (future, other): (Vec<_>, Vec<_>) =
                    gaps.iter().partition(|g| is_future_withheld(&g.reason));
                for g in future {
                    for src in &g.sources {
                        let e = withheld.entry(src.to_string()).or_default();
                        e.0 += g.inputs;
                        e.1.insert(id.to_string());
                    }
                }
                if let Some(last) = other.last() {
                    let inputs: u64 = other.iter().map(|g| g.inputs).sum();
                    problems.push(prob_restricted(
                        "pipeline.coverage_gap",
                        ProblemSeverity::Warning,
                        Some(format!("intel/{id}")),
                        format!(
                            "coverage gap: plugin {id} skipped {} batch(es), {inputs} input(s) \
                             between {} and {}; last: {}",
                            other.len(),
                            other.first().map_or(last.first_time, |g| g.first_time),
                            last.last_time,
                            last.reason
                        ),
                    ));
                }
            }
            for (src, (inputs, plugins)) in withheld {
                problems.push(prob(
                    "source.future_events",
                    ProblemSeverity::Warning,
                    Some(src.clone()),
                    format!(
                        "source {src}: {inputs} event(s) withheld from detector(s) {} because \
                         they were dated beyond the source's future-event bound \
                         (max_future_skew); recorded as coverage gaps: a sender's clock is \
                         wrong, or someone is pushing future-dated events",
                        plugins.into_iter().collect::<Vec<_>>().join(", ")
                    ),
                ));
            }
        }
        let waiting: Vec<String> = match &cache.seen_sources {
            Some(seen) => c
                .expected_sources
                .iter()
                .filter(|s| !seen.contains(*s))
                .cloned()
                .collect(),
            None => Vec::new(),
        };
        for s in &waiting {
            problems.push(prob(
                "source.reduced_coverage",
                ProblemSeverity::Info,
                Some(s.clone()),
                format!(
                    "waiting for first event from source {s} (correlation windows cannot complete \
                 until it reports; set `expected: false` on a source that is legitimately silent)"
                ),
            ));
        }
        Phase2 {
            deployment_id: Some(c.deployment_id.clone()),
            waiting,
            packs: c.packs.clone(),
            intel: Some(intel),
            coverage: cache.coverage.clone(),
            orphans: cache.orphans.clone(),
            sinks: c.sinks.clone(),
            delivery: cache.delivery.clone(),
            refreshed_at: cache.refreshed_at,
            errors: cache.errors.clone(),
            inference: c.gateway.as_ref().map(|g| {
                let mut v = crate::analysis::gateway_health(g);
                if let Some(o) = &c.orchestrator {
                    let cfg = o.config();
                    v["escalation_mode"] = serde_json::to_value(cfg.escalation.mode)
                        .unwrap_or(serde_json::Value::Null);
                    v["evaluation_mode"] =
                        serde_json::Value::Bool(cfg.escalation.is_evaluation_mode());
                }
                v
            }),
            investigations: cache.investigations.clone(),
            live_view: c.tap.as_ref().map(|t| t.status()),
            workers,
        }
    }
}

#[derive(Default)]
struct Phase2 {
    deployment_id: Option<String>,
    waiting: Vec<String>,
    packs: Vec<PackSummary>,
    intel: Option<IntelHealth>,
    coverage: Option<CoverageReport>,
    orphans: Vec<OrphanNamespace>,
    sinks: Vec<SinkDescription>,
    delivery: Option<WorkerHealth>,
    refreshed_at: Option<DateTime<Utc>>,
    errors: Vec<String>,
    inference: Option<serde_json::Value>,
    investigations: Option<serde_json::Value>,
    live_view: Option<sfd_core::tap::TapStatus>,
    workers: Vec<crate::workers::WorkerView>,
}

fn state_word(s: &TaskState) -> String {
    match s {
        TaskState::Starting => "starting".into(),
        TaskState::Running => "running".into(),
        TaskState::Restarting { retry_in_ms } => format!("restarting (retry in {retry_in_ms} ms)"),
        TaskState::Completed => "completed".into(),
        TaskState::Failed => "failed".into(),
        TaskState::Stopped => "stopped".into(),
    }
}

impl HealthSnapshot {
    /// One log line per component, for the periodic summary.
    pub fn log(&self) {
        let p = &self.pipeline.metrics;
        tracing::info!(
            status = ?self.status,
            config_revision = ?self.config_revision,
            pipeline = %state_word(&self.pipeline.state),
            processed = p.events_processed,
            duplicates_skipped = p.duplicates_skipped,
            late = p.late_events,
            sink_accepted = p.sink_accepted,
            sink_duplicates = p.sink_duplicates,
            sink_overloaded = p.sink_overloaded,
            consumer_lag = p.consumer_lag,
            dead_lettered = p.dead_lettered,
            open_data_gaps = self.pipeline.open_data_gaps,
            pipeline_restarts = self.pipeline.restarts,
            stream_connected = ?self.stream.connected,
            "health"
        );
        if let Some(c) = &self.stream.managed {
            tracing::info!(state = %state_word(&c.state), pid = ?c.pid, restarts = c.restarts,
                last_exit = ?c.last_exit, "health: managed nats-server");
        }
        for s in &self.sources {
            let m = &s.metrics;
            tracing::info!(
                source_id = %s.id,
                source_type = %s.source_type,
                state = %state_word(&s.state),
                received = m.records_received,
                rejected = m.records_rejected,
                accepted = m.events_accepted,
                duplicate = m.events_duplicate,
                sink_retries = m.sink_retries,
                data_gaps = m.data_gaps,
                loop_suppressed = m.loop_suppressed,
                loop_protected = m.loop_protected,
                loop_foreign = m.loop_foreign,
                loop_unverified = m.loop_unverified,
                external_ref_matches = m.external_ref_matches,
                reconciled = m.reconciled,
                reconciliation_failures = m.reconciliation_failures,
                restarts = s.restarts,
                failing = s.failing,
                "health: source"
            );
        }
        if let Some(d) = &self.delivery {
            for s in &d.sinks {
                tracing::info!(
                    sink = %s.sink_id,
                    pending = s.pending,
                    leased = s.leased,
                    dead = s.dead,
                    delivered = s.delivered,
                    oldest_pending_age_seconds = ?s.oldest_pending_age_seconds,
                    breaker = ?s.breaker,
                    retries = s.counters.retries,
                    "health: sink"
                );
            }
        }
        if let Some(i) = &self.intel {
            let failing = i.plugins.iter().filter(|p| !p.breakers.is_empty()).count();
            tracing::info!(
                packs = %self
                    .packs
                    .iter()
                    .filter(|p| p.enabled)
                    .map(|p| format!("{}@{}", p.id, p.version))
                    .collect::<Vec<_>>()
                    .join(","),
                plugins = i.plugins.len(),
                plugins_with_failures = failing,
                orphaned_namespaces = self.orphaned_namespaces.len(),
                "health: intelligence"
            );
        }
        for p in &self.problems {
            tracing::warn!(problem = %p, "health problem");
        }
    }
}

fn human_ms(ms: u64) -> String {
    if ms < 60_000 {
        format!("{:.1}s", ms as f64 / 1000.0)
    } else {
        format!("{}m{:02}s", ms / 60_000, (ms % 60_000) / 1000)
    }
}

fn held_message(
    source: &str,
    held: u64,
    oldest_ms: u64,
    waiting_on: Option<&sfd_core::WaitingOn>,
) -> String {
    let behind = match waiting_on {
        Some(sfd_core::WaitingOn::Outstanding {
            stream_sequence,
            event_id,
            delivery_count,
            max_deliver,
            ..
        }) => format!(
            "behind message {event_id} (stream sequence {stream_sequence}, attempt \
             {delivery_count} of {max_deliver})"
        ),
        Some(sfd_core::WaitingOn::Recovery { recovery }) => format!(
            "behind the in-order recovery of {} outstanding delivery(ies) ({} back so far)",
            recovery.outstanding, recovery.resolved
        ),
        _ => "behind an older outstanding message".to_owned(),
    };
    format!(
        "source {source} has held {held} message(s) for {} {behind}",
        human_ms(oldest_ms)
    )
}

#[cfg(test)]
mod held_tests {
    use super::*;

    #[test]
    fn plugin_units_and_withheld_gaps_are_recognised() {
        assert_eq!(plugin_unit("plugin/dns-tunnel"), Some("dns-tunnel"));
        assert_eq!(plugin_unit("plugin/"), None);
        assert_eq!(plugin_unit("*"), None);
        assert_eq!(plugin_unit("network-security"), None);
        assert!(is_future_withheld(
            "future events withheld: dated beyond their source's max_future_skew"
        ));
        assert!(!is_future_withheld("call ceiling"));
    }

    #[test]
    fn problems_quoting_plugin_output_are_restricted() {
        let open = prob("store.wal_size", ProblemSeverity::Warning, None, "big");
        assert!(!open.detail_restricted);
        let r = prob_restricted("pack.coverage", ProblemSeverity::Warning, None, "x");
        assert!(r.detail_restricted);
        assert_eq!(
            (r.kind.as_str(), r.message.as_str()),
            ("pack.coverage", "x")
        );
        // The flag is serialised only when set (the API's serde default reads it back).
        let v = serde_json::to_value(&open).unwrap();
        assert!(v.get("detail_restricted").is_none(), "{v}");
        assert_eq!(serde_json::to_value(&r).unwrap()["detail_restricted"], true);
    }

    #[test]
    fn held_problem_names_source_count_age_and_the_blocking_message() {
        let id = sfd_contracts::EventId::new("evt_0123456789abcdef0123456789abcdef").unwrap();
        let w = sfd_core::WaitingOn::Outstanding {
            stream_sequence: 42,
            event_id: id,
            delivery_count: 2,
            max_deliver: 5,
        };
        assert_eq!(
            held_message("syslog-edge", 17, 125_000, Some(&w)),
            "source syslog-edge has held 17 message(s) for 2m05s behind message \
             evt_0123456789abcdef0123456789abcdef (stream sequence 42, attempt 2 of 5)"
        );
    }
}
