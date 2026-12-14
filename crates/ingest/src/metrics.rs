//! Ingestion counters and rejection reporting (spec 13.3: explicit overload and dropped-event
//! metrics; never silently reduce coverage).

use std::collections::VecDeque;
use std::fmt;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::Serialize;
use sfd_contracts::SourceId;

/// Where a rejected record came from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RecordLocation {
    File {
        path: String,
        offset: u64,
    },
    Request {
        index: usize,
    },
    Stream {
        partition: String,
        offset: u64,
    },
    Event {
        event_id: String,
    },
    Otlp {
        signal: &'static str,
        resource: usize,
        scope: usize,
        item: usize,
        #[serde(skip_serializing_if = "Option::is_none")]
        point: Option<usize>,
        #[serde(skip_serializing_if = "Option::is_none")]
        line_offset: Option<u64>,
    },
}

impl fmt::Display for RecordLocation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RecordLocation::File { path, offset } => write!(f, "{path}@{offset}"),
            RecordLocation::Request { index } => write!(f, "request record {index}"),
            RecordLocation::Event { event_id } => write!(f, "event {event_id}"),
            RecordLocation::Stream { partition, offset } => write!(f, "{partition}@{offset}"),
            RecordLocation::Otlp {
                signal,
                resource,
                scope,
                item,
                point,
                line_offset,
            } => {
                if let Some(o) = line_offset {
                    write!(f, "line@{o} ")?;
                }
                write!(f, "{signal}[{resource}][{scope}][{item}]")?;
                if let Some(p) = point {
                    write!(f, "[{p}]")?;
                }
                Ok(())
            }
        }
    }
}

/// A record that could not be parsed or normalised.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, thiserror::Error)]
#[error("source {source_id}: record at {location} rejected: {reason}")]
pub struct RecordRejection {
    pub source_id: SourceId,
    pub location: RecordLocation,
    pub reason: String,
}

/// A point-in-time copy of the counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct IngestMetricsSnapshot {
    pub records_received: u64,
    pub records_rejected: u64,
    pub events_accepted: u64,
    pub events_duplicate: u64,
    pub batches_accepted: u64,
    pub sink_retries: u64,
    pub sink_rejections: u64,
    /// Push requests answered with "retry later" because the sink was overloaded/unavailable.
    pub push_retry_responses: u64,
    pub push_requests_rejected: u64,
    pub truncations: u64,
    pub rotations: u64,
    pub data_gaps: u64,
    pub loop_suppressed: u64,
    pub loop_protected: u64,
    pub loop_foreign: u64,
    pub loop_unverified: u64,
    pub external_ref_matches: u64,
    pub reconciled: u64,
    pub reconciliation_failures: u64,
    pub dropped_buffer_full: u64,
    /// Messages dropped by a rate limit on a transport that cannot push back (UDP syslog).
    pub dropped_rate_limited: u64,
    pub dropped_on_shutdown: u64,
    pub connections_refused: u64,
    pub connections_closed_abnormally: u64,
    pub records_lost_to_retention: u64,
    pub capture_dropped: u64,
    pub event_time_adjusted: u64,
}

const RECENT_REJECTIONS: usize = 128;

/// Shared, lock-free counters for one source.
#[derive(Debug, Default)]
pub struct IngestMetrics {
    records_received: AtomicU64,
    records_rejected: AtomicU64,
    events_accepted: AtomicU64,
    events_duplicate: AtomicU64,
    batches_accepted: AtomicU64,
    sink_retries: AtomicU64,
    sink_rejections: AtomicU64,
    push_retry_responses: AtomicU64,
    push_requests_rejected: AtomicU64,
    truncations: AtomicU64,
    rotations: AtomicU64,
    data_gaps: AtomicU64,
    loop_suppressed: AtomicU64,
    loop_protected: AtomicU64,
    loop_foreign: AtomicU64,
    loop_unverified: AtomicU64,
    external_ref_matches: AtomicU64,
    reconciled: AtomicU64,
    reconciliation_failures: AtomicU64,
    dropped_buffer_full: AtomicU64,
    dropped_rate_limited: AtomicU64,
    dropped_on_shutdown: AtomicU64,
    connections_refused: AtomicU64,
    connections_closed_abnormally: AtomicU64,
    records_lost_to_retention: AtomicU64,
    capture_dropped: AtomicU64,
    event_time_adjusted: AtomicU64,
    recent: Mutex<VecDeque<RecordRejection>>,
}

fn add(c: &AtomicU64, n: u64) {
    c.fetch_add(n, Ordering::Relaxed);
}

impl IngestMetrics {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn snapshot(&self) -> IngestMetricsSnapshot {
        let g = |c: &AtomicU64| c.load(Ordering::Relaxed);
        IngestMetricsSnapshot {
            records_received: g(&self.records_received),
            records_rejected: g(&self.records_rejected),
            events_accepted: g(&self.events_accepted),
            events_duplicate: g(&self.events_duplicate),
            batches_accepted: g(&self.batches_accepted),
            sink_retries: g(&self.sink_retries),
            sink_rejections: g(&self.sink_rejections),
            push_retry_responses: g(&self.push_retry_responses),
            push_requests_rejected: g(&self.push_requests_rejected),
            truncations: g(&self.truncations),
            rotations: g(&self.rotations),
            data_gaps: g(&self.data_gaps),
            loop_suppressed: g(&self.loop_suppressed),
            loop_protected: g(&self.loop_protected),
            loop_foreign: g(&self.loop_foreign),
            loop_unverified: g(&self.loop_unverified),
            external_ref_matches: g(&self.external_ref_matches),
            reconciled: g(&self.reconciled),
            reconciliation_failures: g(&self.reconciliation_failures),
            dropped_buffer_full: g(&self.dropped_buffer_full),
            dropped_rate_limited: g(&self.dropped_rate_limited),
            dropped_on_shutdown: g(&self.dropped_on_shutdown),
            connections_refused: g(&self.connections_refused),
            connections_closed_abnormally: g(&self.connections_closed_abnormally),
            records_lost_to_retention: g(&self.records_lost_to_retention),
            capture_dropped: g(&self.capture_dropped),
            event_time_adjusted: g(&self.event_time_adjusted),
        }
    }

    /// The most recent rejections (at most 128), oldest first.
    pub fn recent_rejections(&self) -> Vec<RecordRejection> {
        self.recent
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .cloned()
            .collect()
    }

    /// Counts, logs and remembers a rejected record.
    pub fn reject(&self, rejection: RecordRejection) {
        add(&self.records_rejected, 1);
        tracing::warn!(
            source_id = %rejection.source_id,
            location = %rejection.location,
            reason = %rejection.reason,
            "telemetry record rejected"
        );
        let mut recent = self.recent.lock().unwrap_or_else(|e| e.into_inner());
        if recent.len() == RECENT_REJECTIONS {
            recent.pop_front();
        }
        recent.push_back(rejection);
    }

    pub(crate) fn received(&self, n: usize) {
        add(&self.records_received, n as u64);
    }
    pub(crate) fn accepted(&self, receipt: sfd_core::source::AcceptReceipt) {
        add(&self.events_accepted, receipt.accepted as u64);
        add(&self.events_duplicate, receipt.duplicates as u64);
        add(&self.batches_accepted, 1);
    }
    pub(crate) fn sink_retry(&self) {
        add(&self.sink_retries, 1);
    }
    pub(crate) fn sink_rejection(&self) {
        add(&self.sink_rejections, 1);
    }
    pub(crate) fn push_retry_response(&self) {
        add(&self.push_retry_responses, 1);
    }
    pub(crate) fn push_request_rejected(&self) {
        add(&self.push_requests_rejected, 1);
    }
    pub(crate) fn truncation(&self) {
        add(&self.truncations, 1);
    }
    pub(crate) fn rotation(&self) {
        add(&self.rotations, 1);
    }
    pub(crate) fn data_gap(&self) {
        add(&self.data_gaps, 1);
    }
    pub(crate) fn loop_suppressed(&self) {
        add(&self.loop_suppressed, 1);
    }
    pub(crate) fn loop_protected(&self) {
        add(&self.loop_protected, 1);
    }
    pub(crate) fn loop_foreign(&self) {
        add(&self.loop_foreign, 1);
    }
    pub(crate) fn loop_unverified(&self) {
        add(&self.loop_unverified, 1);
    }
    pub(crate) fn external_ref_match(&self) {
        add(&self.external_ref_matches, 1);
    }
    pub(crate) fn reconciled(&self) {
        add(&self.reconciled, 1);
    }
    pub(crate) fn event_time_adjusted(&self, n: u64) {
        if n > 0 {
            add(&self.event_time_adjusted, n);
        }
    }

    pub(crate) fn capture_dropped(&self, n: u64) {
        add(&self.capture_dropped, n);
    }

    pub(crate) fn dropped_buffer_full(&self, n: u64) {
        add(&self.dropped_buffer_full, n);
    }
    pub(crate) fn dropped_rate_limited(&self) {
        add(&self.dropped_rate_limited, 1);
    }
    pub(crate) fn dropped_on_shutdown(&self, n: u64) {
        add(&self.dropped_on_shutdown, n);
    }
    pub(crate) fn connection_refused(&self) {
        add(&self.connections_refused, 1);
    }
    pub(crate) fn connection_closed_abnormally(&self) {
        add(&self.connections_closed_abnormally, 1);
    }
    pub(crate) fn records_lost_to_retention(&self, n: u64) {
        add(&self.records_lost_to_retention, n);
    }
    pub(crate) fn reconciliation_failure(&self) {
        add(&self.reconciliation_failures, 1);
    }
}
