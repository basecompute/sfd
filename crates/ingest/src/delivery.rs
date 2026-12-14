//! Handing batches to the sink, with bounded-backoff retry for pull sources.

use std::time::Duration;

use serde::{Deserialize, Serialize};
use sfd_core::source::{EventBatch, SharedEventSink, SinkError, SourceError};
use tokio_util::sync::CancellationToken;

use crate::metrics::{IngestMetrics, RecordLocation, RecordRejection};

/// Backoff for retrying a batch after `Overloaded` / `Unavailable`. The delay doubles from
/// `initial_backoff_ms` up to `max_backoff_ms` and the batch is retried until it is accepted,
/// rejected, or the source is shut down: a pull source never drops a batch because the sink is
/// busy, it stops reading instead.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct RetryPolicy {
    /// First retry delay after the sink reports overload or unavailability; doubles per retry.
    /// Must not exceed max_backoff_ms.
    #[schemars(range(min = 1))]
    pub initial_backoff_ms: u64,
    /// Longest retry delay. The batch is retried until accepted, rejected, or the source stops.
    #[schemars(range(min = 1))]
    pub max_backoff_ms: u64,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            initial_backoff_ms: 100,
            max_backoff_ms: 10_000,
        }
    }
}

impl RetryPolicy {
    pub(crate) fn validate(&self) -> Result<(), String> {
        if self.initial_backoff_ms == 0 || self.max_backoff_ms < self.initial_backoff_ms {
            return Err("retry: need 0 < initial_backoff_ms <= max_backoff_ms".to_owned());
        }
        Ok(())
    }
}

/// Outcome of [`deliver_with_retry`].
#[derive(Debug)]
pub(crate) enum Delivered {
    Accepted,
    Cancelled,
}

/// Sends `batch` until the sink accepts it.
pub(crate) async fn deliver_with_retry(
    sink: &SharedEventSink,
    batch: EventBatch,
    policy: &RetryPolicy,
    shutdown: &CancellationToken,
    metrics: &IngestMetrics,
) -> Result<Delivered, SourceError> {
    let source_id = batch.source_id.clone();
    let mut work = vec![batch];
    while let Some(b) = work.pop() {
        match send(sink, &b, policy, shutdown, metrics).await {
            Sent::Accepted => {}
            Sent::Cancelled => return Ok(Delivered::Cancelled),
            Sent::Rejected(e) => {
                metrics.sink_rejection();
                if b.events.len() > 1 {
                    let mut first = b.events;
                    let second = first.split_off(first.len() / 2);
                    work.push(EventBatch {
                        source_id: source_id.clone(),
                        events: second,
                        position: b.position,
                    });
                    work.push(EventBatch {
                        source_id: source_id.clone(),
                        events: first,
                        position: None,
                    });
                } else if let Some(event) = b.events.first() {
                    tracing::warn!(source_id = %source_id, event_id = %event.event_id, error = %e,
                        "sink refused one event; dropping it and continuing");
                    metrics.reject(RecordRejection {
                        source_id: source_id.clone(),
                        location: RecordLocation::Event {
                            event_id: event.event_id.to_string(),
                        },
                        reason: format!("refused by the event sink: {e}"),
                    });
                    if b.position.is_some() {
                        work.push(EventBatch {
                            source_id: source_id.clone(),
                            events: Vec::new(),
                            position: b.position,
                        });
                    }
                } else {
                    tracing::error!(source_id = %source_id, error = %e,
                        "sink refused a position-only batch; not retrying");
                    return Err(SourceError::Sink(e));
                }
            }
        }
    }
    Ok(Delivered::Accepted)
}

enum Sent {
    Accepted,
    Cancelled,
    Rejected(SinkError),
}

async fn send(
    sink: &SharedEventSink,
    batch: &EventBatch,
    policy: &RetryPolicy,
    shutdown: &CancellationToken,
    metrics: &IngestMetrics,
) -> Sent {
    let mut delay = policy.initial_backoff_ms;
    loop {
        match sink.accept(batch.clone()).await {
            Ok(receipt) => {
                metrics.accepted(receipt);
                return Sent::Accepted;
            }
            Err(e @ SinkError::Rejected(_)) => return Sent::Rejected(e),
            Err(e) => {
                metrics.sink_retry();
                tracing::warn!(source_id = %batch.source_id, error = %e, retry_in_ms = delay,
                    "sink cannot take batch; backing off");
                tokio::select! {
                    _ = shutdown.cancelled() => return Sent::Cancelled,
                    _ = tokio::time::sleep(Duration::from_millis(delay)) => {}
                }
                delay = delay.saturating_mul(2).min(policy.max_backoff_ms);
            }
        }
    }
}
