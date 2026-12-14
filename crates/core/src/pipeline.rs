//! The durable event pipeline: stream consumer -> dedupe -> watermarks -> processors -> commit ->
//! ack.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use sfd_contracts::{Event, SharedClock, SourceId, TenantId};
use sfd_state::{KvState, ProcessedIds, StateError, Store};
use sfd_stream::{
    Batch, ConsumerConfig, ConsumerName, Delivery, EventStream, Headers, MessageId,
    OutboundMessage, Retention, Settlement, StreamConsumer, StreamError, StreamSpec,
};
use tokio_util::sync::CancellationToken;
use tracing::Instrument;

/// [`Store::begin_write_as`] owner labels of the pipeline's write transactions.
pub const TX_BATCH: &str = "pipeline.batch";
/// Data-gap transaction of the clock-driven idle check.
pub const TX_IDLE_CHECK: &str = "pipeline.idle_check";
/// Expired processed-id pruning.
pub const TX_PRUNE: &str = "pipeline.prune";

use crate::codec::{
    HEADER_DLQ_CONSUMER, HEADER_DLQ_DELIVERY_COUNT, HEADER_DLQ_DETAIL,
    HEADER_DLQ_ORIGINAL_MESSAGE_ID, HEADER_DLQ_ORIGINAL_SEQUENCE, HEADER_DLQ_ORIGINAL_STREAM,
    HEADER_DLQ_REASON, dead_letter_address, decode_event, events_address, header_safe,
};
use crate::dedupe::PositionDedupe;
use crate::metrics::PipelineMetrics;
use crate::processor::{
    ClassifiedEvent, CommitObserver, CommittedBatch, EventProcessor, ProcessContext, ProcessorError,
};
use crate::watchdog::HardCeilingAction;
use crate::watermark::{DataGap, Timeliness, WatermarkConfig, WatermarkTracker};

/// How the pipeline recognises an event it has already processed (see [`crate::dedupe`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DuplicateSuppression {
    #[default]
    StreamPosition,
    PerEventIds,
}

/// Bounded exponential backoff, in real time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Backoff {
    pub initial: Duration,
    pub max: Duration,
}

impl Backoff {
    pub const NONE: Backoff = Backoff {
        initial: Duration::ZERO,
        max: Duration::ZERO,
    };

    /// Delay after the `n`-th consecutive failure (`n >= 1`): `initial * 2^(n-1)`, capped.
    pub fn delay(&self, n: u32) -> Duration {
        let factor = 1u32
            .checked_shl(n.saturating_sub(1).min(31))
            .unwrap_or(u32::MAX);
        self.initial.saturating_mul(factor).min(self.max)
    }
}

impl Default for Backoff {
    fn default() -> Self {
        Self {
            initial: Duration::from_millis(100),
            max: Duration::from_secs(30),
        }
    }
}

/// Configuration of an [`EventPipeline`].
#[derive(Debug, Clone)]
pub struct PipelineConfig {
    pub tenant: TenantId,
    pub consumer_name: ConsumerName,
    pub events_stream: StreamSpec,
    pub dead_letter_stream: StreamSpec,
    pub ack_wait: Duration,
    pub max_deliver: u32,
    pub max_batch: usize,
    pub max_ack_pending: usize,
    pub dedupe_horizon: Duration,
    pub watermarks: WatermarkConfig,
    pub expected_sources: BTreeSet<SourceId>,
    pub idle_flush_step: Duration,
    pub duplicate_suppression: DuplicateSuppression,
    pub id_dedupe_default: Option<Duration>,
    pub id_dedupe_per_source: std::collections::BTreeMap<SourceId, Duration>,
    pub processor_time_budget: Option<Duration>,
    pub batch_time_budget: Option<Duration>,
    pub processor_hard_ceiling: Option<Duration>,
    pub hard_ceiling_action: HardCeilingAction,
    pub max_future_skew: Duration,
    pub max_future_skew_per_source: std::collections::BTreeMap<SourceId, Duration>,
    pub fetch_wait: Duration,
    pub backoff: Backoff,
    pub settle_deadline: Duration,
    pub max_consecutive_fetch_failures: Option<u32>,
    pub nak_delay: Option<Duration>,
    pub health_check_interval: Duration,
    pub shutdown_grace: Duration,
    pub prune_every: u32,
    pub prune_limit: u32,
}

impl PipelineConfig {
    pub const DEFAULT_DEDUPE_HORIZON: Duration = Duration::from_secs(7 * 24 * 3600);

    pub fn new(tenant: TenantId, consumer_name: ConsumerName) -> Self {
        let events_stream = StreamSpec::work_queue(events_address(&tenant));
        let dead_letter_stream = StreamSpec::new(dead_letter_address(&tenant));
        let dedupe_horizon = Self::DEFAULT_DEDUPE_HORIZON.max(
            events_stream
                .limits
                .max_age
                .unwrap_or(Self::DEFAULT_DEDUPE_HORIZON),
        );
        Self {
            tenant,
            consumer_name,
            events_stream,
            dead_letter_stream,
            ack_wait: Duration::from_secs(30),
            max_deliver: 5,
            max_batch: 256,
            max_ack_pending: 256,
            dedupe_horizon,
            watermarks: WatermarkConfig::default(),
            expected_sources: BTreeSet::new(),
            idle_flush_step: Duration::from_secs(60),
            max_future_skew: crate::watermark::DEFAULT_MAX_FUTURE_SKEW,
            duplicate_suppression: DuplicateSuppression::StreamPosition,
            id_dedupe_default: None,
            id_dedupe_per_source: std::collections::BTreeMap::new(),
            processor_time_budget: Some(Duration::from_secs(10)),
            batch_time_budget: Some(Duration::from_secs(30)),
            processor_hard_ceiling: Some(Duration::from_secs(120)),
            hard_ceiling_action: HardCeilingAction::Abort,
            max_future_skew_per_source: std::collections::BTreeMap::new(),
            fetch_wait: Duration::from_secs(1),
            backoff: Backoff::default(),
            settle_deadline: Duration::from_secs(5),
            max_consecutive_fetch_failures: None,
            nak_delay: None,
            health_check_interval: Duration::from_secs(10),
            shutdown_grace: Duration::from_secs(5),
            prune_every: 50,
            prune_limit: 1000,
        }
    }

    pub fn consumer_config(&self) -> ConsumerConfig {
        let mut c = ConsumerConfig::new(
            self.events_stream.address.clone(),
            self.consumer_name.clone(),
        );
        c.ack_wait = self.ack_wait;
        c.max_deliver = self.max_deliver;
        c.max_batch = self.max_batch;
        c.max_ack_pending = self.max_ack_pending;
        c
    }

    pub fn validate(&self) -> Result<(), PipelineError> {
        let bad = |m: String| Err(PipelineError::Config(m));
        if self.events_stream.address != events_address(&self.tenant) {
            return bad(format!(
                "events stream {} is not the events stream of tenant {}",
                self.events_stream.address, self.tenant
            ));
        }
        if self.dead_letter_stream.address != dead_letter_address(&self.tenant) {
            return bad(format!(
                "dead-letter stream {} is not the dead-letter stream of tenant {}",
                self.dead_letter_stream.address, self.tenant
            ));
        }
        if let Some(ceiling) = self.processor_hard_ceiling {
            for (name, budget) in [
                ("processor_time_budget", self.processor_time_budget),
                ("batch_time_budget", self.batch_time_budget),
            ] {
                if let Some(b) = budget
                    && ceiling <= b
                {
                    return bad(format!(
                        "processor_hard_ceiling {ceiling:?} must exceed {name} {b:?}: the \
                         ceiling aborts the process, the budgets skip one processor"
                    ));
                }
            }
        }
        if self.dead_letter_stream.retention != Retention::Limits {
            return bad(
                "the dead-letter stream must use limits retention (it is retained history with \
                 any number of readers)"
                    .into(),
            );
        }
        if let Some(age) = self.events_stream.limits.max_age
            && self.dedupe_horizon < age
        {
            return bad(format!(
                "dedupe_horizon {:?} is shorter than the events stream max_age {age:?}: a \
                 committed message whose ack was lost could be redelivered after its \
                 processed id expired",
                self.dedupe_horizon
            ));
        }
        if self.max_ack_pending < self.max_batch {
            return bad("max_ack_pending must be >= max_batch".into());
        }
        self.consumer_config().validate()?;
        self.events_stream.validate()?;
        self.dead_letter_stream.validate()?;
        Ok(())
    }
}

#[derive(Debug, thiserror::Error)]
pub enum PipelineError {
    #[error("pipeline configuration invalid: {0}")]
    Config(String),
    #[error("stream: {0}")]
    Stream(#[from] StreamError),
    #[error("state store: {0}")]
    State(#[from] StateError),
}

/// What one [`EventPipeline::step`] did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StepReport {
    pub fetched: usize,
    pub processed: usize,
    pub duplicates: usize,
    pub late: usize,
    pub corrections: usize,
    pub gaps: usize,
    pub dead_lettered: usize,
    pub dead_letter_failures: usize,
    pub commits: usize,
    pub failures: usize,
    pub unconfirmed_settlements: usize,
    pub idle_flushes: usize,
    pub held: usize,
    pub future_events: usize,
    pub id_dedupe_rows: usize,
    pub coverage_gap_events: usize,
}

impl StepReport {
    fn absorb(&mut self, other: &StepReport) {
        self.fetched += other.fetched;
        self.processed += other.processed;
        self.duplicates += other.duplicates;
        self.late += other.late;
        self.corrections += other.corrections;
        self.gaps += other.gaps;
        self.dead_lettered += other.dead_lettered;
        self.dead_letter_failures += other.dead_letter_failures;
        self.commits += other.commits;
        self.failures += other.failures;
        self.unconfirmed_settlements += other.unconfirmed_settlements;
        self.idle_flushes += other.idle_flushes;
        self.future_events += other.future_events;
        self.id_dedupe_rows += other.id_dedupe_rows;
        self.coverage_gap_events += other.coverage_gap_events;
    }
}

enum GroupError {
    State(StateError),
    Processor(String, ProcessorError),
    Commit(StateError),
    Budget { processor: String, message: String },
}

impl std::fmt::Display for GroupError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::State(e) => write!(f, "state store: {e}"),
            Self::Processor(name, e) => write!(f, "processor {name}: {e}"),
            Self::Commit(e) => write!(f, "commit: {e}"),
            Self::Budget { message, .. } => f.write_str(message),
        }
    }
}

enum PoisonKind {
    Exhausted,
    Undecodable,
}

struct Poison {
    delivery: Delivery,
    kind: PoisonKind,
    reason: &'static str,
    detail: String,
}

#[derive(Default)]
struct OrderGate {
    held: BTreeMap<u64, (Delivery, Event)>,
    held_since: BTreeMap<u64, std::time::Instant>,
    outstanding: BTreeMap<u64, OutstandingMsg>,
    last_failure: BTreeMap<u64, String>,
    recovery: Option<Recovery>,
}

struct OutstandingMsg {
    source: SourceId,
    event_id: sfd_contracts::EventId,
    delivery_count: u32,
    max_deliver: u32,
}

struct Recovery {
    upto: u64,
    outstanding: u64,
    seen: BTreeSet<u64>,
}

impl OrderGate {
    fn active(&self) -> bool {
        !self.held.is_empty() || !self.outstanding.is_empty() || self.recovery.is_some()
    }

    fn saw(&mut self, seq: u64) {
        self.outstanding.remove(&seq);
        if let Some(r) = &mut self.recovery
            && seq <= r.upto
        {
            r.seen.insert(seq);
        }
    }

    /// Whether the message `seq` of `source` must wait.
    fn blocks(&self, seq: u64, source: &SourceId) -> bool {
        self.recovery.as_ref().is_some_and(|r| seq > r.upto)
            || self
                .outstanding
                .range(..seq)
                .any(|(_, o)| &o.source == source)
    }

    fn advance_floor(&mut self, ack_floor: u64) {
        self.outstanding.retain(|seq, _| *seq > ack_floor);
        self.last_failure.retain(|seq, _| *seq > ack_floor);
        if let Some(r) = &self.recovery
            && (ack_floor >= r.upto || r.seen.len() as u64 >= r.outstanding)
        {
            self.recovery = None;
        }
    }
}

#[derive(Default)]
struct PendingSettlements {
    acks: Vec<Delivery>,
    naks: Vec<Delivery>,
    terms: Vec<(Delivery, PoisonKind)>,
}

#[derive(Default)]
struct SettleState {
    skip_rest: bool,
    unconfirmed: usize,
    first_error: Option<String>,
}

fn duration_ms(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

fn count_true(v: &[bool]) -> u64 {
    v.iter().filter(|b| **b).count() as u64
}

/// The durable consumer loop for one tenant's events stream.
pub struct EventPipeline {
    config: PipelineConfig,
    stream: Arc<dyn EventStream>,
    consumer: Box<dyn StreamConsumer>,
    store: Store,
    clock: SharedClock,
    processors: Vec<Arc<dyn EventProcessor>>,
    observers: Vec<Arc<dyn CommitObserver>>,
    metrics: Arc<PipelineMetrics>,
    watermarks: WatermarkTracker,
    last_first_delivery: Option<u64>,
    gate: OrderGate,
    positions: PositionDedupe,
    positions_ns: String,
    ack_floor_hint: u64,
    needs_recovery: bool,
    last_epoch: u64,
    consecutive_failures: u32,
    next_health_check: Option<chrono::DateTime<chrono::Utc>>,
    commits_since_prune: u32,
    watchdog: crate::watchdog::Watchdog,
}

impl std::fmt::Debug for EventPipeline {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EventPipeline")
            .field("tenant", &self.config.tenant)
            .field("consumer", &self.config.consumer_name)
            .finish_non_exhaustive()
    }
}

impl EventPipeline {
    pub async fn new(
        config: PipelineConfig,
        stream: Arc<dyn EventStream>,
        store: Store,
        clock: SharedClock,
        processors: Vec<Arc<dyn EventProcessor>>,
        metrics: Arc<PipelineMetrics>,
    ) -> Result<Self, PipelineError> {
        config.validate()?;
        stream.ensure_stream(&config.events_stream).await?;
        stream.ensure_stream(&config.dead_letter_stream).await?;
        let consumer = stream.consumer(config.consumer_config()).await?;
        let mut gate = OrderGate::default();
        let last_epoch = stream.connection_epoch();
        match consumer.recover_in_order().await {
            Ok(r) => {
                PipelineMetrics::set(&metrics.recovered_outstanding, r.outstanding);
                if r.outstanding > 0 {
                    PipelineMetrics::inc(&metrics.in_order_recoveries);
                    tracing::info!(
                        outstanding = r.outstanding,
                        from = r.from_sequence,
                        to = r.to_sequence,
                        "outstanding deliveries made redeliverable in stream order"
                    );
                }
            }
            Err(e) => {
                PipelineMetrics::inc(&metrics.in_order_recovery_failures);
                tracing::error!(
                    error = %e,
                    "in-order recovery is unavailable (JetStream needs nats-server 2.14+): \
                     outstanding deliveries will return only after ack_wait; the pipeline \
                     holds newer messages until then to keep stream order"
                );
            }
        }
        let startup_stats = consumer.stats().await;
        let last_first_delivery = match &startup_stats {
            Ok(stats) => {
                if stats.ack_pending > 0 {
                    tracing::info!(
                        outstanding = stats.ack_pending,
                        upto = stats.delivered_stream_sequence,
                        "recovering outstanding deliveries in stream order"
                    );
                    gate.recovery = Some(Recovery {
                        upto: stats.delivered_stream_sequence,
                        outstanding: stats.ack_pending,
                        seen: BTreeSet::new(),
                    });
                }
                Some(stats.delivered_stream_sequence)
            }
            Err(e) => {
                tracing::warn!(error = %e, "consumer stats unavailable; retention-gap detection starts at the first delivery");
                None
            }
        };
        let (ack_floor, delivered) = startup_stats
            .as_ref()
            .map(|s| (s.ack_floor_stream_sequence, s.delivered_stream_sequence))
            .unwrap_or((0, 0));
        let positions_ns = PositionDedupe::namespace_for(config.consumer_name.as_str());
        let mut positions = {
            let mut conn = store.read().await?;
            PositionDedupe::load(&mut conn, &config.tenant, &positions_ns).await?
        }
        .unwrap_or_else(|| PositionDedupe::starting_at(ack_floor, delivered));
        let current = consumer.incarnation().map(|i| i.to_string());
        let recreated = match (positions.incarnation(), current.as_deref()) {
            (Some(stored), Some(now)) => stored != now,
            _ => match stream.stream_stats(&config.events_stream.address).await {
                Ok(ss) => ss.last_sequence < positions.max_committed(),
                Err(_) => false,
            },
        };
        if recreated {
            PipelineMetrics::inc(&metrics.dedupe_position_resets);
            tracing::error!(
                stored_incarnation = positions.incarnation().unwrap_or("none"),
                current_incarnation = current.as_deref().unwrap_or("none"),
                committed_up_to = positions.max_committed(),
                "the events stream was re-created: resetting duplicate suppression by position \
                 (none of its messages has been processed)"
            );
            positions = PositionDedupe::starting_at(ack_floor, 0);
        }
        positions.set_incarnation(current);
        let watermarks = {
            let mut conn = store.read().await?;
            WatermarkTracker::load(
                &mut conn,
                &config.tenant,
                Arc::new(config.watermarks.clone()),
                WatermarkTracker::namespace_for(config.consumer_name.as_str()),
            )
            .await?
            .with_max_future_skew(
                config.max_future_skew,
                config.max_future_skew_per_source.clone(),
            )
        };
        let watchdog = match config.processor_hard_ceiling {
            Some(ceiling) => crate::watchdog::Watchdog::start(
                ceiling,
                config.hard_ceiling_action,
                metrics.clone(),
            ),
            None => crate::watchdog::Watchdog::disabled(),
        };
        let mut pipeline = Self {
            config,
            stream,
            consumer,
            store,
            clock,
            processors,
            observers: Vec::new(),
            metrics,
            watermarks,
            last_first_delivery,
            gate,
            positions,
            positions_ns,
            ack_floor_hint: ack_floor,
            needs_recovery: false,
            last_epoch,
            consecutive_failures: 0,
            next_health_check: None,
            commits_since_prune: 0,
            watchdog,
        };
        pipeline.publish_health();
        Ok(pipeline)
    }

    pub fn config(&self) -> &PipelineConfig {
        &self.config
    }

    pub fn add_commit_observer(&mut self, observer: Arc<dyn CommitObserver>) {
        self.observers.push(observer);
    }

    fn notify_observers(&self, events: &[ClassifiedEvent], sizes: &[usize], gaps: &[DataGap]) {
        if self.observers.is_empty() || (events.is_empty() && gaps.is_empty()) {
            return;
        }
        let batch = CommittedBatch::new(&self.config.tenant, events, sizes, gaps, self.clock.now());
        for o in &self.observers {
            let outcome =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| o.committed(&batch)));
            if outcome.is_err() {
                PipelineMetrics::inc(&self.metrics.observer_failures);
                tracing::error!("commit observer panicked; ignored");
            }
        }
    }

    pub fn metrics(&self) -> &Arc<PipelineMetrics> {
        &self.metrics
    }

    /// The in-memory watermarks (equal to the persisted ones between transactions).
    pub fn watermarks(&self) -> &WatermarkTracker {
        &self.watermarks
    }

    /// The KvState namespace holding this pipeline's watermarks.
    pub fn watermark_namespace(&self) -> &str {
        self.watermarks.namespace()
    }

    /// Fetches once (waiting up to `fetch_wait`) and handles the batch.
    pub async fn step(&mut self) -> Result<StepReport, PipelineError> {
        self.recover_if_needed().await;
        let fetched = self.consumer.fetch(self.config.fetch_wait).await;
        self.record_fetch(&fetched);
        Ok(self.handle(fetched?).await)
    }

    fn record_fetch(&self, fetched: &Result<Batch, StreamError>) {
        match fetched {
            Ok(_) => self.metrics.record_fetch_success(),
            Err(e) => {
                self.metrics.record_fetch_failure(e, self.clock.now());
                tracing::warn!(
                    error = %e,
                    consecutive = self.metrics.fetch_health().consecutive_failures,
                    "event fetch failed"
                );
            }
        }
    }

    /// Steps until a fetch returns nothing (the consumer is caught up), or `max_steps` fetches.
    pub async fn run_until_idle(&mut self, max_steps: usize) -> Result<StepReport, PipelineError> {
        let mut total = StepReport::default();
        for _ in 0..max_steps {
            let r = self.step().await?;
            total.absorb(&r);
            if r.fetched == 0 {
                break;
            }
        }
        Ok(total)
    }

    /// Runs until `shutdown` is cancelled.
    pub async fn run(&mut self, shutdown: CancellationToken) -> Result<(), PipelineError> {
        let metrics = Arc::clone(&self.metrics);
        let grace = self.config.shutdown_grace;
        loop {
            self.recover_if_needed().await;
            let fetched = tokio::select! {
                biased;
                _ = shutdown.cancelled() => return Ok(()),
                r = self.consumer.fetch(self.config.fetch_wait) => r,
            };
            self.record_fetch(&fetched);
            let failed = match fetched {
                Err(e) => {
                    let consecutive = self.metrics.fetch_health().consecutive_failures;
                    if let Some(limit) = self.config.max_consecutive_fetch_failures
                        && consecutive >= u64::from(limit)
                    {
                        tracing::error!(error = %e, consecutive, "giving up after consecutive fetch failures");
                        return Err(PipelineError::Stream(e));
                    }
                    true
                }
                Ok(batch) => {
                    if batch.is_empty() {
                        // Never spin without yielding, whatever `fetch_wait` is.
                        tokio::task::yield_now().await;
                    }
                    let handling = self.handle(batch);
                    tokio::pin!(handling);
                    let report = tokio::select! {
                        r = &mut handling => r,
                        _ = shutdown.cancelled() => {
                            match tokio::time::timeout(grace, &mut handling).await {
                                Ok(r) => r,
                                Err(_) => {
                                    PipelineMetrics::inc(&metrics.batches_abandoned);
                                    tracing::warn!("in-flight batch abandoned at shutdown");
                                    return Ok(());
                                }
                            }
                        }
                    };
                    report.failures > 0
                }
            };
            if failed {
                self.consecutive_failures = self.consecutive_failures.saturating_add(1);
                let delay = self.config.backoff.delay(self.consecutive_failures);
                if !delay.is_zero() {
                    tokio::select! {
                        _ = shutdown.cancelled() => return Ok(()),
                        _ = tokio::time::sleep(delay) => {}
                    }
                }
            } else {
                self.consecutive_failures = 0;
            }
        }
    }

    async fn handle(&mut self, batch: Batch) -> StepReport {
        let mut report = StepReport {
            fetched: batch.len(),
            ..StepReport::default()
        };
        let Batch {
            deliveries,
            exhausted,
        } = batch;

        self.track_retention_gaps(&deliveries);
        for d in deliveries.iter().chain(&exhausted) {
            self.gate.saw(d.message().stream_sequence);
        }

        // It is acked and counted as a duplicate instead of being dead-lettered.
        let mut pending = PendingSettlements::default();
        let mut still_exhausted = Vec::with_capacity(exhausted.len());
        for d in exhausted {
            if self.already_processed(&d).await {
                report.duplicates += 1;
                PipelineMetrics::inc(&self.metrics.duplicates_skipped);
                pending.acks.push(d);
            } else {
                still_exhausted.push(d);
            }
        }
        let mut poison: Vec<Poison> = still_exhausted
            .into_iter()
            .map(|d| {
                let last = self
                    .gate
                    .last_failure
                    .remove(&d.message().stream_sequence)
                    .map(|f| format!("; last failure: {f}"))
                    .unwrap_or_default();
                let detail = format!(
                    "delivered {} times without being processed (max_deliver {}){last}",
                    d.delivery_count(),
                    d.max_deliver()
                );
                Poison {
                    delivery: d,
                    kind: PoisonKind::Exhausted,
                    reason: "max_deliver_exhausted",
                    detail,
                }
            })
            .collect();
        let mut good: Vec<(Delivery, Event)> = Vec::with_capacity(deliveries.len());
        for d in deliveries {
            match decode_event(&self.config.tenant, d.payload()) {
                Ok(event) => good.push((d, event)),
                Err(failure) => poison.push(Poison {
                    delivery: d,
                    kind: PoisonKind::Undecodable,
                    reason: failure.reason,
                    detail: failure.detail,
                }),
            }
        }
        good.sort_by_key(|(d, _)| d.message().stream_sequence);

        self.dead_letter_all(poison, &mut pending, &mut report)
            .await;
        let ready = self.gate_ready(good).await;
        if ready.iter().any(|(d, _)| d.is_redelivery()) || self.gate.active() {
            for item in ready {
                let (seq, source) = (item.0.message().stream_sequence, &item.1.source_id);
                if self.gate.blocks(seq, source) {
                    self.gate.held.insert(seq, item);
                    continue;
                }
                let r = self.commit_group(vec![item], &mut pending).await;
                report.absorb(&r);
            }
        } else if !ready.is_empty() {
            let r = self.commit_group(ready, &mut pending).await;
            report.absorb(&r);
        }
        self.settle(pending, &mut report).await;
        if report.unconfirmed_settlements > 0 {
            // Unsettled deliveries would otherwise return only after ack_wait, after newer
            // messages: have them redelivered first.
            self.needs_recovery = true;
        }
        self.keep_held_alive().await;
        report.held = self.gate.held.len();

        let r = self.health_check().await;
        report.absorb(&r);
        self.maybe_prune(report.commits).await;
        self.publish_health();
        report
    }

    fn id_dedupe_horizon(&self, source: &SourceId) -> Option<Duration> {
        self.config
            .id_dedupe_per_source
            .get(source)
            .copied()
            .or(self.config.id_dedupe_default)
            .filter(|h| !h.is_zero())
    }

    async fn recover_if_needed(&mut self) {
        let epoch = self.stream.connection_epoch();
        if epoch != self.last_epoch {
            self.last_epoch = epoch;
            self.needs_recovery = true;
        }
        if !self.needs_recovery {
            return;
        }
        if !self.gate.held.is_empty() {
            tracing::debug!(
                held = self.gate.held.len(),
                "releasing held deliveries before in-order recovery"
            );
            self.gate.held.clear();
            self.gate.held_since.clear();
        }
        match self.consumer.recover_in_order().await {
            Ok(r) => {
                self.needs_recovery = false;
                PipelineMetrics::set(&self.metrics.recovered_outstanding, r.outstanding);
                if r.outstanding > 0 {
                    PipelineMetrics::inc(&self.metrics.in_order_recoveries);
                }
            }
            Err(StreamError::InvalidConfig(e)) => {
                self.needs_recovery = false;
                tracing::debug!(error = %e, "recover_in_order not supported");
            }
            Err(e) => {
                PipelineMetrics::inc(&self.metrics.in_order_recovery_failures);
                tracing::warn!(error = %e, "recover_in_order failed; retried before the next fetch");
            }
        }
    }

    fn publish_health(&mut self) {
        let now = std::time::Instant::now();
        let gate = &mut self.gate;
        gate.held_since.retain(|seq, _| gate.held.contains_key(seq));
        for seq in gate.held.keys() {
            gate.held_since.entry(*seq).or_insert(now);
        }
        let mut by_source: BTreeMap<SourceId, (u64, std::time::Instant, u64)> = BTreeMap::new();
        for (seq, (_, e)) in &gate.held {
            let since = gate.held_since.get(seq).copied().unwrap_or(now);
            let entry = by_source
                .entry(e.source_id.clone())
                .or_insert((0, since, *seq));
            entry.0 += 1;
            entry.1 = entry.1.min(since);
            entry.2 = entry.2.min(*seq);
        }
        let recovery = gate
            .recovery
            .as_ref()
            .map(|r| crate::metrics::RecoveryState {
                upto: r.upto,
                outstanding: r.outstanding,
                resolved: r.seen.len() as u64,
            });
        let total = by_source.len();
        let held_by_source = by_source
            .into_iter()
            .take(crate::metrics::MAX_HEALTH_SOURCES)
            .map(|(source_id, (held, since, first_seq))| {
                let waiting_on = gate
                    .outstanding
                    .range(..first_seq)
                    .rev()
                    .find(|(_, o)| o.source == source_id)
                    .map(|(seq, o)| crate::metrics::WaitingOn::Outstanding {
                        stream_sequence: *seq,
                        event_id: o.event_id.clone(),
                        delivery_count: o.delivery_count,
                        max_deliver: o.max_deliver,
                    })
                    .or_else(|| {
                        recovery
                            .clone()
                            .map(|r| crate::metrics::WaitingOn::Recovery { recovery: r })
                    });
                crate::metrics::HeldSource {
                    source_id,
                    held,
                    oldest_held_ms: duration_ms(now.saturating_duration_since(since)),
                    waiting_on,
                }
            })
            .collect::<Vec<_>>();
        let oldest = gate
            .held_since
            .values()
            .min()
            .map(|t| duration_ms(now.saturating_duration_since(*t)));
        self.metrics.set_order_health(crate::metrics::OrderHealth {
            held: gate.held.len() as u64,
            oldest_held_ms: oldest,
            held_by_source,
            held_sources_truncated: total > crate::metrics::MAX_HEALTH_SOURCES,
            outstanding: gate.outstanding.len() as u64,
            recovering: recovery,
        });

        let low = self.watermarks.low_watermark(&self.config.expected_sources);
        let mut sources = Vec::new();
        let mut idle = 0u64;
        let mut count = 0usize;
        for (source_id, p) in self.watermarks.partitions() {
            count += 1;
            if p.open_gap.is_some() {
                idle += 1;
            }
            if sources.len() < crate::metrics::MAX_HEALTH_SOURCES {
                sources.push(crate::metrics::SourceWatermarkState {
                    source_id: source_id.clone(),
                    watermark: p.watermark,
                    max_event_time: p.max_event_time,
                    last_ingest_time: p.last_ingest_time,
                    idle: p.open_gap.is_some(),
                    idle_deadline: p.open_gap.as_ref().map(|g| g.idle_deadline),
                });
            }
        }
        PipelineMetrics::set(
            &self.metrics.dedupe_position_ranges,
            self.positions.ranges() as u64,
        );
        let now_clock = self.clock.now();
        let ahead = self
            .watermarks
            .partitions()
            .map(|(_, p)| (p.watermark - now_clock).num_milliseconds())
            .max()
            .unwrap_or(0)
            .max(0);
        PipelineMetrics::set(
            &self.metrics.watermark_ahead_of_clock_ms,
            u64::try_from(ahead).unwrap_or(0),
        );
        self.metrics
            .set_watermark_health(crate::metrics::WatermarkHealth {
                low_watermark: low,
                idle_sources: idle,
                sources_total: count as u64,
                sources_truncated: count > crate::metrics::MAX_HEALTH_SOURCES,
                sources,
            });
    }

    async fn gate_ready(&mut self, good: Vec<(Delivery, Event)>) -> Vec<(Delivery, Event)> {
        if !self.gate.outstanding.is_empty() || self.gate.recovery.is_some() {
            match self.consumer.stats().await {
                Ok(stats) => {
                    self.gate.advance_floor(stats.ack_floor_stream_sequence);
                    self.ack_floor_hint = self.ack_floor_hint.max(stats.ack_floor_stream_sequence);
                    if self.gate.recovery.is_none() {
                        tracing::debug!("in-order recovery complete");
                    }
                }
                Err(e) => {
                    tracing::warn!(error = %e, "consumer stats unavailable; order gate unchanged")
                }
            }
        }
        let mut candidates = std::mem::take(&mut self.gate.held);
        for (d, e) in good {
            candidates.insert(d.message().stream_sequence, (d, e));
        }
        let mut ready = Vec::with_capacity(candidates.len());
        for (seq, item) in candidates {
            if self.gate.blocks(seq, &item.1.source_id) {
                self.gate.held.insert(seq, item);
            } else {
                ready.push(item);
            }
        }
        ready
    }

    async fn keep_held_alive(&self) {
        if self.gate.held.is_empty() {
            return;
        }
        let touches = futures::future::join_all(self.gate.held.values().map(|(d, _)| d.progress()));
        match tokio::time::timeout(self.config.settle_deadline, touches).await {
            Ok(results) => {
                if let Some(Err(e)) = results.into_iter().find(Result::is_err) {
                    tracing::debug!(error = %e, "progress on a held delivery failed; it may be redelivered");
                }
            }
            Err(_) => tracing::debug!("progress on held deliveries timed out"),
        }
    }

    fn track_retention_gaps(&mut self, deliveries: &[Delivery]) {
        let mut firsts: Vec<u64> = deliveries
            .iter()
            .filter(|d| !d.is_redelivery())
            .map(|d| d.message().stream_sequence)
            .collect();
        firsts.sort_unstable();
        for seq in firsts {
            if let Some(last) = self.last_first_delivery
                && seq > last + 1
            {
                let lost = seq - last - 1;
                PipelineMetrics::add(&self.metrics.retention_gap_messages, lost);
                tracing::warn!(
                    lost,
                    after = last,
                    "stream messages expired before this consumer saw them"
                );
            }
            self.last_first_delivery = Some(self.last_first_delivery.map_or(seq, |l| l.max(seq)));
        }
    }

    async fn commit_group(
        &mut self,
        items: Vec<(Delivery, Event)>,
        pending: &mut PendingSettlements,
    ) -> StepReport {
        let (deliveries, events): (Vec<Delivery>, Vec<Event>) = items.into_iter().unzip();
        let sources: Vec<SourceId> = events.iter().map(|e| e.source_id.clone()).collect();
        let event_ids: Vec<sfd_contracts::EventId> =
            events.iter().map(|e| e.event_id.clone()).collect();
        let sequences: Vec<u64> = deliveries
            .iter()
            .map(|d| d.message().stream_sequence)
            .collect();
        let sizes: Vec<usize> = deliveries.iter().map(|d| d.payload().len()).collect();
        let mut excluded: BTreeMap<String, String> = BTreeMap::new();
        let mut events = Some(events);
        let outcome = loop {
            let attempt = if deliveries.len() == 1 {
                events.clone().expect("present")
            } else {
                events.take().expect("single attempt")
            };
            let mut working = self.watermarks.clone();
            let mut positions = self.positions.clone();
            positions.advance_to(self.ack_floor_hint);
            let r = self
                .run_group(
                    &mut working,
                    &mut positions,
                    attempt,
                    &sequences,
                    &sizes,
                    &excluded,
                )
                .await;
            match r {
                Err(GroupError::Budget { processor, message })
                    if deliveries.len() == 1
                        && !excluded.contains_key(&processor)
                        && excluded.len() < self.processors.len() =>
                {
                    tracing::warn!(
                        processor = %processor,
                        sequence = sequences[0],
                        "processor over its time budget: skipped for this message (coverage gap)"
                    );
                    excluded.insert(processor, header_safe(&message));
                }
                other => break other.map(|ok| (ok, working, positions)),
            }
        };
        match outcome {
            Ok(((report, gap_summaries), working, positions)) => {
                self.metrics.record_coverage_gaps(gap_summaries);
                for seq in &sequences {
                    self.gate.last_failure.remove(seq);
                }
                self.positions = positions;
                self.watermarks = working;
                self.count_committed(&report);
                pending.acks.extend(deliveries);
                report
            }
            Err(e) => {
                match &e {
                    GroupError::Commit(_) => PipelineMetrics::inc(&self.metrics.commit_failures),
                    _ => PipelineMetrics::inc(&self.metrics.processing_failures),
                }
                tracing::warn!(error = %e, messages = deliveries.len(), "batch rolled back; naking for retry");
                let reason = header_safe(&e.to_string());
                for d in &deliveries {
                    self.gate
                        .last_failure
                        .insert(d.message().stream_sequence, reason.clone());
                }
                for (d, (source, event_id)) in deliveries.iter().zip(sources.iter().zip(&event_ids))
                {
                    self.gate.outstanding.insert(
                        d.message().stream_sequence,
                        OutstandingMsg {
                            source: source.clone(),
                            event_id: event_id.clone(),
                            delivery_count: d.delivery_count(),
                            max_deliver: d.max_deliver(),
                        },
                    );
                }
                pending.naks.extend(deliveries);
                StepReport {
                    failures: 1,
                    ..StepReport::default()
                }
            }
        }
    }

    async fn run_group(
        &self,
        working: &mut WatermarkTracker,
        positions: &mut PositionDedupe,
        events: Vec<Event>,
        sequences: &[u64],
        sizes: &[usize],
        excluded: &BTreeMap<String, String>,
    ) -> Result<(StepReport, Vec<crate::metrics::CoverageGapEvent>), GroupError> {
        let tenant = &self.config.tenant;
        let scope = self.config.consumer_name.as_str();
        let mut tx = self
            .store
            .begin_write_as(TX_BATCH)
            .await
            .map_err(GroupError::State)?;
        let horizon =
            chrono::Duration::from_std(self.config.dedupe_horizon).unwrap_or(chrono::Duration::MAX);
        let expires_at = tx
            .now()
            .checked_add_signed(horizon)
            .unwrap_or(chrono::DateTime::<chrono::Utc>::MAX_UTC);

        let mut report = StepReport::default();
        let mut classified = Vec::with_capacity(events.len());
        let mut gaps: Vec<DataGap> = Vec::new();
        let mut classified_sizes = Vec::with_capacity(events.len());
        for ((event, &seq), &size) in events.into_iter().zip(sequences).zip(sizes) {
            let fresh = match self.config.duplicate_suppression {
                DuplicateSuppression::PerEventIds => ProcessedIds::insert_if_absent(
                    &mut tx,
                    tenant,
                    scope,
                    event.event_id.as_str(),
                    expires_at,
                )
                .await
                .map_err(GroupError::State)?,
                DuplicateSuppression::StreamPosition => {
                    let mut fresh = !positions.contains(seq);
                    if fresh && positions.legacy(seq) {
                        let row =
                            ProcessedIds::get(&mut tx, tenant, scope, event.event_id.as_str())
                                .await
                                .map_err(GroupError::State)?;
                        fresh = !row.is_some_and(|r| r.expires_at > tx.now());
                    }
                    if fresh && let Some(h) = self.id_dedupe_horizon(&event.source_id) {
                        let until = tx
                            .now()
                            .checked_add_signed(
                                chrono::Duration::from_std(h).unwrap_or(chrono::Duration::MAX),
                            )
                            .unwrap_or(chrono::DateTime::<chrono::Utc>::MAX_UTC);
                        fresh = ProcessedIds::insert_if_absent(
                            &mut tx,
                            tenant,
                            scope,
                            event.event_id.as_str(),
                            until,
                        )
                        .await
                        .map_err(GroupError::State)?;
                        if fresh {
                            report.id_dedupe_rows += 1;
                        }
                    }
                    positions.insert(seq);
                    fresh
                }
            };
            if !fresh {
                report.duplicates += 1;
                continue;
            }
            let obs = working.observe(&event);
            gaps.extend(obs.gaps);
            if obs.future {
                report.future_events += 1;
                tracing::warn!(
                    source = %event.source_id,
                    event_id = %event.event_id,
                    event_time = %event.event_time,
                    ingest_time = %event.ingest_time,
                    "event time beyond ingest time + max_future_skew: processed as late, no watermark moved"
                );
            }
            if obs.timeliness == Timeliness::Late {
                report.late += 1;
            }
            if event.is_correction() {
                report.corrections += 1;
            }
            classified.push(ClassifiedEvent {
                event,
                timeliness: obs.timeliness,
                watermark: obs.watermark,
                stream_sequence: seq,
            });
            classified_sizes.push(size);
        }
        report.processed = classified.len();
        let low_watermark = working.low_watermark(&self.config.expected_sources);
        let skipped = self
            .run_processors(&mut tx, &classified, &gaps, low_watermark, None, excluded)
            .await?;
        let gap_summaries = self
            .record_coverage_gaps(&mut tx, &classified, skipped)
            .await?;
        report.coverage_gap_events = gap_summaries.iter().map(|g| g.events as usize).sum();
        report.gaps = gaps.len();
        working
            .persist(&mut tx, tenant)
            .await
            .map_err(GroupError::State)?;
        if self.config.duplicate_suppression == DuplicateSuppression::StreamPosition {
            positions
                .persist(&mut tx, tenant, &self.positions_ns)
                .await
                .map_err(GroupError::State)?;
        }
        tx.commit().await.map_err(GroupError::Commit)?;
        report.commits = 1;
        Self::count_gaps(&self.metrics, &gaps);
        // Only after the commit: observers never see a transaction that rolled back.
        self.notify_observers(&classified, &classified_sizes, &gaps);
        Ok((report, gap_summaries))
    }

    async fn record_coverage_gaps(
        &self,
        tx: &mut sfd_state::WriteTx,
        events: &[ClassifiedEvent],
        skipped: Vec<(String, String, String)>,
    ) -> Result<Vec<crate::metrics::CoverageGapEvent>, GroupError> {
        let refs: Vec<&Event> = events.iter().map(|c| &c.event).collect();
        let mut out = Vec::with_capacity(skipped.len());
        for (processor, unit, reason) in skipped {
            crate::coverage::CoverageGaps::record(
                tx,
                &self.config.tenant,
                self.config.consumer_name.as_str(),
                &processor,
                &unit,
                &refs,
                &reason,
            )
            .await
            .map_err(GroupError::State)?;
            out.push(crate::metrics::CoverageGapEvent {
                processor,
                unit,
                events: refs.len() as u64,
                reason,
            });
        }
        Ok(out)
    }

    async fn run_processors(
        &self,
        tx: &mut sfd_state::WriteTx,
        events: &[ClassifiedEvent],
        gaps: &[DataGap],
        low_watermark: Option<chrono::DateTime<chrono::Utc>>,
        idle_check_at: Option<chrono::DateTime<chrono::Utc>>,
        excluded: &BTreeMap<String, String>,
    ) -> Result<Vec<(String, String, String)>, GroupError> {
        let mut skipped: Vec<(String, String, String)> = Vec::new();
        if events.is_empty() && gaps.is_empty() && idle_check_at.is_none() {
            return Ok(skipped);
        }
        let batch_started = std::time::Instant::now();
        for p in &self.processors {
            if let Some(reason) = excluded.get(p.name()) {
                skipped.push((
                    p.name().to_owned(),
                    crate::coverage::WHOLE_PROCESSOR.to_owned(),
                    reason.clone(),
                ));
                continue;
            }
            // Never an input to processing.
            let span = tracing::debug_span!(
                "processor",
                processor = p.name(),
                events = events.len(),
                gaps = gaps.len()
            );
            let remaining_batch = self
                .config
                .batch_time_budget
                .map(|b| b.saturating_sub(batch_started.elapsed()));
            let limit = match (self.config.processor_time_budget, remaining_batch) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            };
            let started = std::time::Instant::now();
            let sink = std::sync::Mutex::new(Vec::new());
            let ctx = ProcessContext::new(
                &self.config.tenant,
                self.config.consumer_name.as_str(),
                events,
                gaps,
                self.clock.as_ref(),
            )
            .with_low_watermark(low_watermark)
            .with_idle_check_at(idle_check_at)
            .with_deadline(limit.map(|l| started + l))
            .with_skip_sink(&sink);
            let fut = p.process(&ctx, tx).instrument(span);
            let running = self.watchdog.enter(p.name());
            let result = match limit {
                Some(limit) => tokio::time::timeout(limit, fut).await.ok(),
                None => Some(fut.await),
            };
            drop(running);
            let elapsed = started.elapsed();
            self.metrics
                .record_processor_time(p.name(), elapsed, matches!(result, Some(Ok(()))));
            // Synchronous (CPU-bound or blocking) code cannot be preempted: such a processor is
            // caught here, after it returns, by checking the time it took.
            let over_processor = self
                .config
                .processor_time_budget
                .is_some_and(|b| elapsed > b);
            let over_batch = self
                .config
                .batch_time_budget
                .is_some_and(|b| batch_started.elapsed() > b);
            if result.is_none() || over_processor || over_batch {
                PipelineMetrics::inc(&self.metrics.processor_budget_exceeded);
                let message = if over_batch && !over_processor {
                    format!(
                        "the batch exceeded its time budget of {:?} (processor {} ran {elapsed:?})",
                        self.config.batch_time_budget.unwrap_or_default(),
                        p.name()
                    )
                } else {
                    format!(
                        "processor {} exceeded its time budget of {:?} (ran {elapsed:?})",
                        p.name(),
                        limit.unwrap_or_default()
                    )
                };
                return Err(GroupError::Budget {
                    processor: p.name().to_owned(),
                    message,
                });
            }
            if let Some(result) = result {
                result.map_err(|e| GroupError::Processor(p.name().to_owned(), e))?;
            }
            for (unit, reason) in sink
                .into_inner()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
            {
                skipped.push((p.name().to_owned(), unit, reason));
            }
        }
        Ok(skipped)
    }

    fn count_gaps(metrics: &PipelineMetrics, gaps: &[DataGap]) {
        for g in gaps {
            if g.is_open() {
                PipelineMetrics::inc(&metrics.data_gaps);
                tracing::warn!(source = %g.source_id, since = %g.last_ingest_time, "data gap: source idle");
            } else {
                PipelineMetrics::inc(&metrics.data_gaps_closed);
            }
        }
    }

    fn count_committed(&self, r: &StepReport) {
        let m = &self.metrics;
        PipelineMetrics::add(&m.events_processed, r.processed as u64);
        PipelineMetrics::add(&m.duplicates_skipped, r.duplicates as u64);
        PipelineMetrics::add(&m.late_events, r.late as u64);
        PipelineMetrics::add(&m.corrections, r.corrections as u64);
        PipelineMetrics::add(&m.future_events, r.future_events as u64);
        PipelineMetrics::add(&m.id_dedupe_rows, r.id_dedupe_rows as u64);
        PipelineMetrics::add(&m.batches_committed, r.commits as u64);
    }

    async fn already_processed(&self, d: &Delivery) -> bool {
        if self.config.duplicate_suppression == DuplicateSuppression::StreamPosition
            && self.positions.contains(d.message().stream_sequence)
        {
            return true;
        }
        let Ok(event) = decode_event(&self.config.tenant, d.payload()) else {
            return false;
        };
        let Ok(mut conn) = self.store.read().await else {
            return false;
        };
        matches!(
            ProcessedIds::get(
                &mut conn,
                &self.config.tenant,
                self.config.consumer_name.as_str(),
                event.event_id.as_str(),
            )
            .await,
            Ok(Some(row)) if row.expires_at > self.clock.now()
        )
    }

    async fn dead_letter_all(
        &self,
        poison: Vec<Poison>,
        pending: &mut PendingSettlements,
        report: &mut StepReport,
    ) {
        if poison.is_empty() {
            return;
        }
        let mut built = Vec::with_capacity(poison.len());
        let mut publishable = Vec::with_capacity(poison.len());
        let mut first_error: Option<String> = None;
        let mut failed = 0usize;
        for p in poison {
            match self.dead_letter_message(&p) {
                Ok(m) => {
                    built.push(m);
                    publishable.push(p);
                }
                Err(e) => {
                    failed += 1;
                    first_error.get_or_insert_with(|| e.to_string());
                }
            }
        }
        let results = self.stream.publish_batch(built).await;
        for (p, r) in publishable.into_iter().zip(results) {
            match r {
                Ok(_) => {
                    tracing::warn!(
                        reason = p.reason,
                        sequence = p.delivery.message().stream_sequence,
                        message_id = %p.delivery.message().message_id,
                        "message dead-lettered"
                    );
                    pending.terms.push((p.delivery, p.kind));
                }
                Err(e) => {
                    failed += 1;
                    first_error.get_or_insert_with(|| e.to_string());
                }
            }
        }
        if failed > 0 {
            PipelineMetrics::add(&self.metrics.dead_letter_failures, failed as u64);
            report.dead_letter_failures += failed;
            tracing::error!(
                failed,
                error = first_error.as_deref().unwrap_or(""),
                "dead-letter publish failed; messages left unsettled for redelivery"
            );
        }
    }

    fn dead_letter_message(&self, p: &Poison) -> Result<OutboundMessage, StreamError> {
        let d = &p.delivery;
        let msg = d.message();
        let consumer = self.config.consumer_name.as_str();
        let mut headers = Headers::new();
        for (k, v) in msg.headers.iter() {
            headers.insert(k, v)?;
        }
        headers.insert(HEADER_DLQ_REASON, header_safe(p.reason))?;
        headers.insert(HEADER_DLQ_DETAIL, header_safe(&p.detail))?;
        headers.insert(
            HEADER_DLQ_ORIGINAL_SEQUENCE,
            msg.stream_sequence.to_string(),
        )?;
        headers.insert(HEADER_DLQ_ORIGINAL_MESSAGE_ID, msg.message_id.as_str())?;
        headers.insert(HEADER_DLQ_ORIGINAL_STREAM, msg.address.to_string())?;
        headers.insert(HEADER_DLQ_DELIVERY_COUNT, d.delivery_count().to_string())?;
        headers.insert(HEADER_DLQ_CONSUMER, consumer)?;
        let id = MessageId::new(format!("dlq:{consumer}:{}", msg.stream_sequence))?;
        Ok(OutboundMessage::new(
            self.config.dead_letter_stream.address.clone(),
            msg.partition.clone(),
            id,
            msg.payload.clone(),
        )
        .with_headers(headers))
    }

    async fn settle(&self, pending: PendingSettlements, report: &mut StepReport) {
        let mut state = SettleState::default();
        let acks = self
            .settle_round(pending.acks, Settlement::Ack, &mut state)
            .await;
        PipelineMetrics::add(&self.metrics.acks, count_true(&acks));
        let naks = self
            .settle_round(
                pending.naks,
                Settlement::Nak {
                    delay: self.config.nak_delay,
                },
                &mut state,
            )
            .await;
        PipelineMetrics::add(&self.metrics.naks, count_true(&naks));
        let (terms, kinds): (Vec<Delivery>, Vec<PoisonKind>) = pending.terms.into_iter().unzip();
        let termed = self.settle_round(terms, Settlement::Term, &mut state).await;
        for (ok, kind) in termed.into_iter().zip(kinds) {
            if ok {
                PipelineMetrics::inc(&self.metrics.dead_lettered);
                match kind {
                    PoisonKind::Exhausted => PipelineMetrics::inc(&self.metrics.poison_exhausted),
                    PoisonKind::Undecodable => {
                        PipelineMetrics::inc(&self.metrics.poison_undecodable)
                    }
                }
                report.dead_lettered += 1;
            } else {
                report.dead_letter_failures += 1;
            }
        }
        if state.unconfirmed > 0 {
            report.unconfirmed_settlements += state.unconfirmed;
            tracing::warn!(
                unconfirmed = state.unconfirmed,
                error = state.first_error.as_deref().unwrap_or(""),
                "settlements not confirmed; the messages will be redelivered (committed ones are skipped)"
            );
        }
    }

    async fn settle_round(
        &self,
        deliveries: Vec<Delivery>,
        settlement: Settlement,
        state: &mut SettleState,
    ) -> Vec<bool> {
        let n = deliveries.len();
        if n == 0 {
            return Vec::new();
        }
        let unconfirmed = |state: &mut SettleState, k: usize| {
            state.unconfirmed += k;
            PipelineMetrics::add(&self.metrics.settle_failures, k as u64);
        };
        if state.skip_rest {
            drop(deliveries);
            unconfirmed(state, n);
            return vec![false; n];
        }
        let deadline = self.config.settle_deadline;
        let results = match tokio::time::timeout(
            deadline,
            Delivery::settle_all(deliveries, settlement),
        )
        .await
        {
            Ok(results) => results,
            Err(_) => {
                state.skip_rest = true;
                state
                    .first_error
                    .get_or_insert_with(|| format!("no confirmation within {deadline:?}"));
                unconfirmed(state, n);
                return vec![false; n];
            }
        };
        let mut confirmed = Vec::with_capacity(n);
        for r in results {
            match r {
                Ok(()) => confirmed.push(true),
                Err(e) => {
                    if matches!(
                        e,
                        StreamError::Timeout(_)
                            | StreamError::Transport(_)
                            | StreamError::StaleDelivery(_)
                    ) {
                        state.skip_rest = true;
                    }
                    state.first_error.get_or_insert_with(|| e.to_string());
                    unconfirmed(state, 1);
                    confirmed.push(false);
                }
            }
        }
        confirmed
    }

    pub fn low_watermark(&self) -> Option<chrono::DateTime<chrono::Utc>> {
        self.watermarks.low_watermark(&self.config.expected_sources)
    }

    async fn health_check(&mut self) -> StepReport {
        let now = self.clock.now();
        if self.next_health_check.is_some_and(|next| now < next) {
            return StepReport::default();
        }
        let interval = chrono::Duration::from_std(self.config.health_check_interval)
            .unwrap_or(chrono::Duration::MAX);
        self.next_health_check = now.checked_add_signed(interval);
        let stats = match self.consumer.stats().await {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!(error = %e, "consumer stats unavailable; idle check skipped");
                return StepReport::default();
            }
        };
        PipelineMetrics::set(&self.metrics.consumer_lag, stats.lag());
        self.ack_floor_hint = self.ack_floor_hint.max(stats.ack_floor_stream_sequence);
        PipelineMetrics::set(&self.metrics.consumer_ack_pending, stats.ack_pending);
        PipelineMetrics::set(
            &self.metrics.consumer_expired_undelivered,
            stats.expired_undelivered(),
        );
        if stats.pending > 0 || self.gate.active() {
            return StepReport::default();
        }
        let mut working = self.watermarks.clone();
        let gaps = working.check_idle(now);
        // Forced when this check opened the last gap; otherwise at most one advance per
        // `idle_flush_step` of low-watermark progress.
        let flushed = working.flush_all_idle(now, self.config.idle_flush_step, !gaps.is_empty());
        if gaps.is_empty() && flushed.is_none() {
            return StepReport::default();
        }
        match self.commit_gaps(&mut working, &gaps, now).await {
            Ok(()) => {
                self.watermarks = working;
                Self::count_gaps(&self.metrics, &gaps);
                PipelineMetrics::inc(&self.metrics.batches_committed);
                if let Some(f) = flushed {
                    PipelineMetrics::inc(&self.metrics.idle_flushes);
                    tracing::info!(low_watermark = %f, "all sources idle: low watermark flushed");
                }
                StepReport {
                    gaps: gaps.len(),
                    commits: 1,
                    idle_flushes: usize::from(flushed.is_some()),
                    ..StepReport::default()
                }
            }
            Err(e) => {
                PipelineMetrics::inc(&self.metrics.processing_failures);
                self.next_health_check = None;
                tracing::warn!(error = %e, "data-gap transaction rolled back");
                StepReport {
                    failures: 1,
                    ..StepReport::default()
                }
            }
        }
    }

    async fn commit_gaps(
        &self,
        working: &mut WatermarkTracker,
        gaps: &[DataGap],
        checked_at: chrono::DateTime<chrono::Utc>,
    ) -> Result<(), GroupError> {
        let mut tx = self
            .store
            .begin_write_as(TX_IDLE_CHECK)
            .await
            .map_err(GroupError::State)?;
        let low_watermark = working.low_watermark(&self.config.expected_sources);
        let mut excluded = BTreeMap::new();
        let skipped = loop {
            match self
                .run_processors(
                    &mut tx,
                    &[],
                    gaps,
                    low_watermark,
                    Some(checked_at),
                    &excluded,
                )
                .await
            {
                Err(GroupError::Budget { processor, message })
                    if !excluded.contains_key(&processor)
                        && excluded.len() < self.processors.len() =>
                {
                    drop(tx);
                    tx = self
                        .store
                        .begin_write_as(TX_IDLE_CHECK)
                        .await
                        .map_err(GroupError::State)?;
                    excluded.insert(processor, header_safe(&message));
                }
                other => break other?,
            }
        };
        let gap_summaries = self.record_coverage_gaps(&mut tx, &[], skipped).await?;
        working
            .persist(&mut tx, &self.config.tenant)
            .await
            .map_err(GroupError::State)?;
        tx.commit().await.map_err(GroupError::Commit)?;
        self.metrics.record_coverage_gaps(gap_summaries);
        self.notify_observers(&[], &[], gaps);
        Ok(())
    }

    async fn maybe_prune(&mut self, commits: usize) {
        if self.config.prune_every == 0 || commits == 0 {
            return;
        }
        self.commits_since_prune = self
            .commits_since_prune
            .saturating_add(u32::try_from(commits).unwrap_or(u32::MAX));
        if self.commits_since_prune < self.config.prune_every {
            return;
        }
        self.commits_since_prune = 0;
        let limit = self.config.prune_limit.max(1);
        let mut total = 0u64;
        let result = loop {
            let pass = async {
                let mut tx = self.store.begin_write_as(TX_PRUNE).await?;
                let now = tx.now();
                let n = ProcessedIds::prune(&mut tx, &self.config.tenant, now, limit).await?;
                tx.commit().await?;
                Ok::<u64, StateError>(n)
            }
            .await;
            match pass {
                Ok(n) => {
                    total += n;
                    if n < u64::from(limit) {
                        break Ok(total);
                    }
                }
                Err(e) => break Err(e),
            }
        };
        match result {
            Ok(n) if n > 0 => tracing::debug!(pruned = n, "expired processed ids pruned"),
            Ok(_) => {}
            Err(e) => tracing::warn!(error = %e, "processed-id prune failed"),
        }
    }
}

/// Digest of a [`KvState`] namespace, read from a fresh read connection.
pub async fn namespace_digest(
    store: &Store,
    tenant: &TenantId,
    namespace: &str,
) -> Result<String, StateError> {
    let mut conn = store.read().await?;
    KvState::digest(&mut conn, tenant, namespace).await
}
