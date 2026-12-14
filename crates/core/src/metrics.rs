//! Pipeline counters (spec 13.3: explicit overload and dropped-event metrics; never silently reduce
//! monitoring coverage).

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use chrono::{DateTime, Utc};
use sfd_stream::StreamError;

macro_rules! metrics {
    ($( $(#[$doc:meta])* $name:ident ),* $(,)?) => {
        /// Plain atomic counters.
        #[derive(Debug, Default)]
        pub struct PipelineMetrics {
            $( $(#[$doc])* pub(crate) $name: AtomicU64, )*
            fetch: Mutex<FetchState>,
            order: Mutex<OrderHealth>,
            rejected: Mutex<std::collections::VecDeque<RejectedRecord>>,
            watermarks: Mutex<WatermarkHealth>,
            processors: Mutex<BTreeMap<String, ProcessorTiming>>,
            coverage: Mutex<CoverageHealth>,
        }

        /// A point-in-time copy of [`PipelineMetrics`].
        #[derive(
            Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize,
        )]
        #[serde(default)]
        pub struct PipelineMetricsSnapshot {
            $( $(#[$doc])* pub $name: u64, )*
        }

        impl PipelineMetrics {
            pub fn snapshot(&self) -> PipelineMetricsSnapshot {
                PipelineMetricsSnapshot {
                    $( $name: self.$name.load(Ordering::Relaxed), )*
                }
            }
        }
    };
}

metrics! {
    /// Events newly stored in the events stream by the sink.
    sink_accepted,
    /// Events the stream reported as duplicates of a message published within its dedupe
    /// window (same `event_id`). Not an error; nothing new was stored.
    sink_duplicates,
    /// Batches refused because the stream was full (`SinkError::Overloaded`). With the
    /// work-queue events stream this means the unprocessed backlog reached the stream's size
    /// limits; it clears as the pipeline acks.
    sink_overloaded,
    /// Batches that failed because the stream or state store was unavailable.
    sink_unavailable,
    /// Batches rejected as invalid (wrong tenant, mixed sources, failed validation).
    sink_rejected,
    /// Single records the stream can never store (too large, unencodable): skipped, the
    /// rest of the batch stored and its position checkpointed (security review M6). The most
    /// recent are listed by [`PipelineMetrics::rejected_records`].
    sink_rejected_events,
    /// Source positions durably written after a successful publish.
    checkpoints_written,

    /// Events handed to processors in a committed transaction (on time, late or correction).
    events_processed,
    /// Events skipped as already processed by this consumer: a redelivered stream message
    /// already committed (by position), or a re-sent event caught by id dedupe.
    duplicates_skipped,
    /// Processed-id rows written by per-source id dedupe (see `crate::dedupe`); 0 with the
    /// default configuration.
    id_dedupe_rows,
    /// Gauge: committed-sequence ranges above the position floor (holes left by out-of-order
    /// commits or unsettled messages; normally 0 or a few).
    dedupe_position_ranges,
    /// Times the events stream's sequences were found restarted (stream re-created) and the
    /// position record was reset.
    dedupe_position_resets,
    /// Processed events that were behind their partition's watermark.
    late_events,
    /// Processed events that correct an earlier event.
    corrections,
    /// Processed events whose `event_time` was beyond `ingest_time + max_future_skew`: kept
    /// (with their recorded time), classified late, never moving any watermark (security
    /// review H2).
    future_events,
    /// Data gaps opened (a source went idle for longer than its idle timeout).
    data_gaps,
    /// Data gaps closed (an idle source produced an event again).
    data_gaps_closed,
    /// All-idle flushes: idle checks that found every source idle and advanced the low
    /// watermark past everything received (committed transactions).
    idle_flushes,
    /// Messages published to the dead-letter stream and then terminated (the broker
    /// confirmed the term).
    dead_lettered,
    /// Of `dead_lettered`: messages that could not be decoded or failed validation.
    poison_undecodable,
    /// Of `dead_lettered`: messages that used up their delivery attempts.
    poison_exhausted,
    /// Dead-letter publishes that failed. The message was not terminated and will be surfaced
    /// again by the stream; the same message may be counted more than once here.
    dead_letter_failures,
    /// Transactions committed (one per batch, or one per message in isolation mode).
    batches_committed,
    /// Batches that failed before commit (processor or state error) and were rolled back.
    processing_failures,
    /// Events a processor or one of its units did not process (time budget overrun, or a
    /// unit the processor reported skipped); each is in a durable coverage-gap record (see
    /// `crate::coverage` and [`PipelineMetrics::coverage_health`]).
    coverage_gap_events,
    /// Skips recorded as coverage gaps: one per (processor or unit, transaction).
    coverage_gap_skips,
    /// 1 while a processor call is running past `processor_hard_ceiling` (a hung processor
    /// holding the writer), else 0 (gauge). See [`CoverageHealth::stuck`].
    processors_stuck,
    /// Processor calls that exceeded the per-processor or per-batch time budget; their
    /// transaction was rolled back (security review M5).
    processor_budget_exceeded,
    /// Commits that returned an error (the batch was naked; its outcome is resolved on retry
    /// by the processed-id dedupe).
    commit_failures,
    /// Naks of rolled-back deliveries confirmed by the broker.
    naks,
    /// Acks of committed deliveries confirmed by the broker.
    acks,
    /// Acks, naks and terms the broker did not confirm (error, timeout, stale delivery after
    /// a reconnect, the pipeline's `settle_deadline`, or skipped after an earlier failure in
    /// the same batch). Harmless for correctness: the message is redelivered and skipped
    /// (acked after commit), retried (naked) or re-terminated (dead-lettered).
    settle_failures,
    /// Commit observers (e.g. the live event tap) that panicked; the panic was contained.
    observer_failures,
    /// `recover_in_order` calls that found outstanding deliveries (startup after a crash,
    /// unconfirmed settlements, reconnects) and made them redeliverable in stream order.
    in_order_recoveries,
    /// `recover_in_order` calls that failed (e.g. JetStream on nats-server older than 2.14).
    /// Order is still kept by the pipeline's order gate, at the cost of waiting `ack_wait`
    /// for outstanding deliveries.
    in_order_recovery_failures,
    /// Gauge: deliveries the last successful `recover_in_order` found outstanding.
    recovered_outstanding,
    /// Batches abandoned at shutdown before commit (left unsettled for redelivery).
    batches_abandoned,
    /// Stream sequences skipped between consecutive first deliveries (compared with the
    /// stream's own record of the last first delivery across restarts): messages removed by
    /// `max_age` before this consumer saw them. Events lost, never quiet behaviour. Not
    /// affected by out-of-order settlement under work-queue retention.
    retention_gap_messages,

    /// Consumer lag (undelivered plus delivered-unsettled messages, exhausted ones included)
    /// at the last stats sample. With the default work-queue events stream this is also the
    /// stream's message count, i.e. how much of the size limits the backlog occupies.
    /// Sampled only every `health_check_interval`, so it may trail the stream.
    consumer_lag,
    /// Unacknowledged deliveries at the last stats sample.
    consumer_ack_pending,
    /// `ConsumerStats::expired_undelivered` at the last stats sample (a point-in-time gauge
    /// that returns to 0 after the next delivery; `retention_gap_messages` is the record).
    consumer_expired_undelivered,

    /// Failed fetches from the events stream (counter). Details: [`PipelineMetrics::fetch_health`].
    fetch_failures,
    /// Fetches failed in a row since the last successful one (gauge; 0 when healthy). A
    /// value that keeps growing means "the pipeline cannot fetch", whatever the lag says.
    consecutive_fetch_failures,

    /// Messages currently held for stream order (waiting for an older message of their
    /// source, or for in-order recovery after a restart).
    held,
    /// Age of the oldest held message, in milliseconds (monotonic clock; 0 when none).
    held_oldest_ms,
    /// Messages this pipeline left outstanding after a rollback, awaiting redelivery.
    order_outstanding,
    /// Sources currently idle (open data gap), excluded from the low watermark.
    idle_sources,
    /// Sources known to the watermark tracker.
    watermark_sources,
    /// Current low watermark as Unix milliseconds; 0 when it cannot be stated.
    low_watermark_unix_ms,
    /// How far the most advanced source's watermark is ahead of the pipeline clock, in
    /// milliseconds (0 when none is ahead). With the future-event bound this stays within
    /// `max_future_skew` of honest ingest times; a large value means forged ingest times or
    /// a clock problem (security review H2 alarm).
    watermark_ahead_of_clock_ms,

    /// Batches in which a publish failed while a *later* event of the same batch was stored.
    /// The source's resend will store the failed event after the later ones, so the stream
    /// (and processing) order of that batch differs from the source's order. See
    /// `crate::sink` for the consequences.
    sink_out_of_order,
}

/// A record the sink could never store, skipped with its source position advanced.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[non_exhaustive]
pub struct RejectedRecord {
    pub source_id: sfd_contracts::SourceId,
    pub event_id: sfd_contracts::EventId,
    pub reason: String,
}

/// One skip recorded as a coverage gap in a committed transaction (see `crate::coverage`).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[non_exhaustive]
pub struct CoverageGapEvent {
    pub processor: String,
    pub unit: String,
    pub events: u64,
    pub reason: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
#[non_exhaustive]
pub struct CoverageGapSummary {
    pub processor: String,
    pub unit: String,
    pub skips: u64,
    pub events: u64,
    pub last_reason: String,
}

/// A processor call running past the hard ceiling (see `crate::watchdog`).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[non_exhaustive]
pub struct StuckProcessor {
    pub processor: String,
    pub running_for_ms: u64,
    pub ceiling_ms: u64,
}

/// Work not done: skipped processors and units, and a hung processor if any.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
#[non_exhaustive]
pub struct CoverageHealth {
    pub gaps: BTreeMap<String, CoverageGapSummary>,
    pub stuck: Option<StuckProcessor>,
}

/// Most recent rejected records kept by [`PipelineMetrics::rejected_records`].
pub const MAX_REJECTED_RECORDS: usize = 32;

/// Most sources listed in [`OrderHealth`] and [`WatermarkHealth`].
pub const MAX_HEALTH_SOURCES: usize = 64;

#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
#[non_exhaustive]
pub struct OrderHealth {
    pub held: u64,
    pub oldest_held_ms: Option<u64>,
    pub held_by_source: Vec<HeldSource>,
    pub held_sources_truncated: bool,
    pub outstanding: u64,
    pub recovering: Option<RecoveryState>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[non_exhaustive]
pub struct HeldSource {
    pub source_id: sfd_contracts::SourceId,
    pub held: u64,
    pub oldest_held_ms: u64,
    pub waiting_on: Option<WaitingOn>,
}

/// The message (or recovery) a source's held messages wait for.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[non_exhaustive]
pub enum WaitingOn {
    Outstanding {
        stream_sequence: u64,
        event_id: sfd_contracts::EventId,
        delivery_count: u32,
        max_deliver: u32,
    },
    Recovery {
        recovery: RecoveryState,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[non_exhaustive]
pub struct RecoveryState {
    pub upto: u64,
    pub outstanding: u64,
    pub resolved: u64,
}

/// Low watermark and per-source watermark state, as of the last pipeline step.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
#[non_exhaustive]
pub struct WatermarkHealth {
    pub low_watermark: Option<DateTime<Utc>>,
    pub idle_sources: u64,
    pub sources_total: u64,
    pub sources: Vec<SourceWatermarkState>,
    pub sources_truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[non_exhaustive]
pub struct SourceWatermarkState {
    pub source_id: sfd_contracts::SourceId,
    pub watermark: DateTime<Utc>,
    pub max_event_time: DateTime<Utc>,
    pub last_ingest_time: DateTime<Utc>,
    pub idle: bool,
    pub idle_deadline: Option<DateTime<Utc>>,
}

/// Fetch health of a pipeline, for "pipeline cannot fetch" reporting.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
#[non_exhaustive]
pub struct FetchHealth {
    pub consecutive_failures: u64,
    pub failures: u64,
    pub last_error: Option<String>,
    pub last_error_at: Option<DateTime<Utc>>,
    pub failing_since: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
pub struct ProcessorTiming {
    pub calls: u64,
    pub failed_calls: u64,
    pub total_micros: u64,
    pub max_micros: u64,
}

#[derive(Debug, Default)]
struct FetchState {
    last_error: Option<String>,
    last_error_at: Option<DateTime<Utc>>,
    failing_since: Option<DateTime<Utc>>,
}

impl PipelineMetrics {
    pub fn new() -> Self {
        Self::default()
    }

    pub(crate) fn add(counter: &AtomicU64, n: u64) {
        if n > 0 {
            counter.fetch_add(n, Ordering::Relaxed);
        }
    }

    pub(crate) fn inc(counter: &AtomicU64) {
        counter.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn set(gauge: &AtomicU64, value: u64) {
        gauge.store(value, Ordering::Relaxed);
    }

    fn fetch_state(&self) -> std::sync::MutexGuard<'_, FetchState> {
        self.fetch
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(crate) fn record_fetch_success(&self) {
        Self::set(&self.consecutive_fetch_failures, 0);
        self.fetch_state().failing_since = None;
    }

    pub(crate) fn record_fetch_failure(&self, error: &StreamError, at: DateTime<Utc>) {
        Self::inc(&self.fetch_failures);
        Self::inc(&self.consecutive_fetch_failures);
        let mut state = self.fetch_state();
        state.last_error = Some(error.to_string());
        state.last_error_at = Some(at);
        state.failing_since.get_or_insert(at);
    }

    pub(crate) fn record_processor_time(&self, name: &str, elapsed: Duration, ok: bool) {
        let micros = u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX);
        let mut map = self
            .processors
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let t = match map.get_mut(name) {
            Some(t) => t,
            None => map.entry(name.to_owned()).or_default(),
        };
        t.calls += 1;
        if !ok {
            t.failed_calls += 1;
        }
        t.total_micros = t.total_micros.saturating_add(micros);
        t.max_micros = t.max_micros.max(micros);
    }

    pub(crate) fn set_order_health(&self, h: OrderHealth) {
        Self::set(&self.held, h.held);
        Self::set(&self.held_oldest_ms, h.oldest_held_ms.unwrap_or(0));
        Self::set(&self.order_outstanding, h.outstanding);
        *self
            .order
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = h;
    }

    pub(crate) fn set_watermark_health(&self, h: WatermarkHealth) {
        Self::set(&self.idle_sources, h.idle_sources);
        Self::set(&self.watermark_sources, h.sources_total);
        Self::set(
            &self.low_watermark_unix_ms,
            h.low_watermark
                .map_or(0, |t| u64::try_from(t.timestamp_millis()).unwrap_or(0)),
        );
        *self
            .watermarks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = h;
    }

    pub(crate) fn record_rejected(&self, r: RejectedRecord) {
        Self::inc(&self.sink_rejected_events);
        let mut q = self
            .rejected
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if q.len() == MAX_REJECTED_RECORDS {
            q.pop_front();
        }
        q.push_back(r);
    }

    pub fn rejected_records(&self) -> Vec<RejectedRecord> {
        self.rejected
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .cloned()
            .collect()
    }

    /// Held messages and what they wait for (see [`OrderHealth`]).
    pub fn order_health(&self) -> OrderHealth {
        self.order
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Low watermark and per-source idle state (see [`WatermarkHealth`]).
    pub fn watermark_health(&self) -> WatermarkHealth {
        self.watermarks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    pub(crate) fn record_coverage_gaps(&self, gaps: Vec<CoverageGapEvent>) {
        if gaps.is_empty() {
            return;
        }
        let mut h = self
            .coverage
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for g in gaps {
            Self::inc(&self.coverage_gap_skips);
            Self::add(&self.coverage_gap_events, g.events);
            tracing::warn!(
                processor = %g.processor,
                unit = %g.unit,
                events = g.events,
                reason = %g.reason,
                "coverage gap recorded"
            );
            let key = format!("{}/{}", g.processor, g.unit);
            if !h.gaps.contains_key(&key) && h.gaps.len() >= MAX_HEALTH_SOURCES {
                continue;
            }
            let e = h.gaps.entry(key).or_insert_with(|| CoverageGapSummary {
                processor: g.processor.clone(),
                unit: g.unit.clone(),
                ..CoverageGapSummary::default()
            });
            e.skips += 1;
            e.events += g.events;
            e.last_reason = g.reason;
        }
    }

    pub(crate) fn set_stuck(&self, stuck: Option<StuckProcessor>) {
        Self::set(&self.processors_stuck, u64::from(stuck.is_some()));
        self.coverage
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .stuck = stuck;
    }

    pub fn coverage_health(&self) -> CoverageHealth {
        self.coverage
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Per-processor time inside batch transactions, by processor name.
    pub fn processor_timings(&self) -> BTreeMap<String, ProcessorTiming> {
        self.processors
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    pub fn fetch_health(&self) -> FetchHealth {
        let state = self.fetch_state();
        FetchHealth {
            consecutive_failures: self.consecutive_fetch_failures.load(Ordering::Relaxed),
            failures: self.fetch_failures.load(Ordering::Relaxed),
            last_error: state.last_error.clone(),
            last_error_at: state.last_error_at,
            failing_since: state.failing_since,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_serde_round_trips() {
        let m = PipelineMetrics::new();
        PipelineMetrics::add(&m.events_processed, 7);
        PipelineMetrics::set(&m.consumer_lag, 3);
        let snap = m.snapshot();
        let v = serde_json::to_value(snap).unwrap();
        assert_eq!(v["events_processed"], 7);
        assert_eq!(v["consumer_lag"], 3);
        assert_eq!(
            serde_json::from_value::<PipelineMetricsSnapshot>(v).unwrap(),
            snap
        );
        let partial: PipelineMetricsSnapshot =
            serde_json::from_value(serde_json::json!({"acks": 2})).unwrap();
        assert_eq!((partial.acks, partial.events_processed), (2, 0));
    }
}
