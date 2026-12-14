//! The production [`EventSink`]: publish to the tenant's events stream, then checkpoint.

use std::sync::Arc;

use async_trait::async_trait;
use sfd_contracts::{SourceId, TenantId};
use sfd_state::{Checkpoints, Store};
use sfd_stream::{EventStream, PublishOutcome, StreamAddress, StreamError, StreamSpec};

use crate::codec::{encode_event, events_address};
use crate::metrics::PipelineMetrics;
use crate::source::{AcceptReceipt, EventBatch, EventSink, SinkError, SourcePosition};

/// [`Store::begin_write_as`] owner label of the sink's source-checkpoint transactions.
pub const TX_SOURCE_CHECKPOINT: &str = "pipeline.checkpoint";

/// Checkpoint consumer name under which a source's resume positions are stored.
pub fn source_checkpoint_name(source: &SourceId) -> String {
    format!("source:{}", source.as_str())
}

pub async fn load_resume_positions(
    store: &Store,
    tenant: &TenantId,
    source: &SourceId,
) -> sfd_state::Result<Vec<SourcePosition>> {
    let mut conn = store.read().await?;
    let rows = Checkpoints::list(&mut conn, tenant, &source_checkpoint_name(source)).await?;
    Ok(rows
        .into_iter()
        .map(|c| SourcePosition {
            partition: c.partition,
            value: c.position,
        })
        .collect())
}

/// Publishes event batches to `sfd.<tenant>.events.<source>` and checkpoints source positions.
pub struct StreamEventSink {
    tenant: TenantId,
    address: StreamAddress,
    stream: Arc<dyn EventStream>,
    store: Store,
    metrics: Arc<PipelineMetrics>,
}

impl std::fmt::Debug for StreamEventSink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StreamEventSink")
            .field("tenant", &self.tenant)
            .field("address", &self.address)
            .finish_non_exhaustive()
    }
}

impl StreamEventSink {
    /// Creates a sink for `tenant`.
    pub async fn new(
        tenant: TenantId,
        stream: Arc<dyn EventStream>,
        store: Store,
        spec: Option<&StreamSpec>,
        metrics: Arc<PipelineMetrics>,
    ) -> Result<Self, SinkError> {
        let address = events_address(&tenant);
        if let Some(spec) = spec {
            if spec.address != address {
                return Err(SinkError::Rejected(format!(
                    "stream spec is for {}, expected {address}",
                    spec.address
                )));
            }
            stream.ensure_stream(spec).await.map_err(map_stream_error)?;
        }
        Ok(Self {
            tenant,
            address,
            stream,
            store,
            metrics,
        })
    }

    pub fn tenant(&self) -> &TenantId {
        &self.tenant
    }

    pub fn address(&self) -> &StreamAddress {
        &self.address
    }

    fn validate(&self, batch: &EventBatch) -> Result<(), SinkError> {
        for event in &batch.events {
            if event.tenant_id != self.tenant {
                return Err(SinkError::Rejected(format!(
                    "event {} is for tenant {}, this sink serves {}",
                    event.event_id, event.tenant_id, self.tenant
                )));
            }
            if event.source_id != batch.source_id {
                return Err(SinkError::Rejected(format!(
                    "event {} is from source {}, batch is from {}",
                    event.event_id, event.source_id, batch.source_id
                )));
            }
            event.validate().map_err(|e| {
                SinkError::Rejected(format!("event {} is invalid: {e}", event.event_id))
            })?;
        }
        Ok(())
    }

    async fn accept_inner(&self, batch: EventBatch) -> Result<AcceptReceipt, SinkError> {
        self.validate(&batch)?;
        // A record that can never be stored (unencodable, or too large for the stream) is rejected
        // on its own: the rest of the batch is published and the position advances.
        let mut rejected: Vec<(usize, String)> = Vec::new();
        let mut messages = Vec::with_capacity(batch.events.len());
        let mut index = Vec::with_capacity(batch.events.len());
        for (i, e) in batch.events.iter().enumerate() {
            match encode_event(&self.address, e) {
                Ok(m) => {
                    messages.push(m);
                    index.push(i);
                }
                Err(err) => rejected.push((i, err.to_string())),
            }
        }

        let mut receipt = AcceptReceipt::default();
        let results = if messages.is_empty() {
            Vec::new()
        } else {
            self.stream.publish_batch(messages).await
        };
        let mut error: Option<StreamError> = None;
        let mut first_failure: Option<usize> = None;
        let mut out_of_order = false;
        for (r, &i) in results.into_iter().zip(&index) {
            match r {
                Ok(PublishOutcome::Stored { .. }) => {
                    receipt.accepted += 1;
                    out_of_order |= first_failure.is_some();
                }
                Ok(PublishOutcome::Duplicate { .. }) => receipt.duplicates += 1,
                Err(e) if !is_retryable_publish_error(&e) => rejected.push((i, e.to_string())),
                Err(e) => {
                    first_failure.get_or_insert(i);
                    if error
                        .as_ref()
                        .is_none_or(|prev| severity(&e) > severity(prev))
                    {
                        error = Some(e);
                    }
                }
            }
        }
        // Whatever was stored is durable (and deduplicates on resend), so count it even when the
        // batch as a whole failed.
        PipelineMetrics::add(&self.metrics.sink_accepted, receipt.accepted as u64);
        PipelineMetrics::add(&self.metrics.sink_duplicates, receipt.duplicates as u64);
        if out_of_order {
            PipelineMetrics::inc(&self.metrics.sink_out_of_order);
            tracing::warn!(
                source = %batch.source_id,
                "a publish failed while a later event of the batch was stored; the resend \
                 will store the failed event(s) after it"
            );
        }
        if let Some(e) = error {
            return Err(map_stream_error(e));
        }
        // The batch is accepted: the rejected records are skipped for good (a resend could never
        // store them), counted and listed, and the position moves past them.
        rejected.sort_by_key(|(i, _)| *i);
        for (i, reason) in rejected {
            let e = &batch.events[i];
            tracing::error!(
                source = %batch.source_id,
                event_id = %e.event_id,
                reason = %reason,
                "record cannot be stored in the event stream; rejected and skipped"
            );
            self.metrics
                .record_rejected(crate::metrics::RejectedRecord {
                    source_id: batch.source_id.clone(),
                    event_id: e.event_id.clone(),
                    reason,
                });
        }

        if let Some(position) = &batch.position {
            self.write_position(&batch.source_id, position).await?;
            PipelineMetrics::inc(&self.metrics.checkpoints_written);
        }
        Ok(receipt)
    }

    async fn write_position(
        &self,
        source: &SourceId,
        position: &SourcePosition,
    ) -> Result<(), SinkError> {
        let unavailable = |e: sfd_state::StateError| {
            SinkError::Unavailable(format!("checkpoint write failed: {e}"))
        };
        let mut tx = self
            .store
            .begin_write_as(TX_SOURCE_CHECKPOINT)
            .await
            .map_err(unavailable)?;
        Checkpoints::put(
            &mut tx,
            &self.tenant,
            &source_checkpoint_name(source),
            &position.partition,
            &position.value,
        )
        .await
        .map_err(unavailable)?;
        tx.commit().await.map_err(unavailable)
    }
}

#[async_trait]
impl EventSink for StreamEventSink {
    async fn accept(&self, batch: EventBatch) -> Result<AcceptReceipt, SinkError> {
        let result = self.accept_inner(batch).await;
        match &result {
            Ok(_) => {}
            Err(SinkError::Overloaded(_)) => PipelineMetrics::inc(&self.metrics.sink_overloaded),
            Err(SinkError::Unavailable(_)) => PipelineMetrics::inc(&self.metrics.sink_unavailable),
            Err(SinkError::Rejected(_)) => PipelineMetrics::inc(&self.metrics.sink_rejected),
        }
        if let Err(e) = &result {
            tracing::warn!(tenant = %self.tenant, error = %e, "event batch not accepted");
        }
        result
    }
}

fn is_retryable_publish_error(e: &StreamError) -> bool {
    severity(e) < 2
}

fn severity(e: &StreamError) -> u8 {
    match e {
        StreamError::MessageTooLarge { .. } | StreamError::InvalidName(_) => 2,
        StreamError::Full { .. } => 1,
        StreamError::Timeout(_)
        | StreamError::StaleDelivery(_)
        | StreamError::Transport(_)
        | StreamError::StreamNotFound(_)
        | StreamError::InvalidConfig(_)
        | StreamError::Protocol(_) => 0,
    }
}

/// Maps a stream error to the sink's error vocabulary.
pub fn map_stream_error(e: StreamError) -> SinkError {
    match e {
        StreamError::Full { .. } => SinkError::Overloaded(e.to_string()),
        StreamError::MessageTooLarge { .. } | StreamError::InvalidName(_) => {
            SinkError::Rejected(e.to_string())
        }
        StreamError::Timeout(_)
        | StreamError::StaleDelivery(_)
        | StreamError::Transport(_)
        | StreamError::StreamNotFound(_)
        | StreamError::InvalidConfig(_)
        | StreamError::Protocol(_) => SinkError::Unavailable(e.to_string()),
    }
}
