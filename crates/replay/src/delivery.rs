//! Sandbox-safe delivery (spec 17.1 "redirect sinks to recording adapters so evaluations cannot
//! create production incidents").

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use sfd_contracts::{SinkId, TenantId};
use sfd_findings::{DeliveryWorker, TokioTimer, WorkerConfig};
use sfd_plugins::{DeliveryReceipt, DeliveryRequest, Sink, SinkError};
use sfd_state::Store;

use crate::error::ReplayError;
use crate::evaluation::RecordedDelivery;

/// A sink that records every delivery and always succeeds.
#[derive(Debug)]
pub struct RecordingSink {
    id: SinkId,
    seen: Mutex<Vec<RecordedDelivery>>,
}

impl RecordingSink {
    pub fn new(id: SinkId) -> Self {
        Self {
            id,
            seen: Mutex::new(Vec::new()),
        }
    }

    /// Everything delivered so far, in arrival order.
    pub fn deliveries(&self) -> Vec<RecordedDelivery> {
        self.seen.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

#[async_trait]
impl Sink for RecordingSink {
    fn id(&self) -> &SinkId {
        &self.id
    }

    fn kind(&self) -> &'static str {
        "recording"
    }

    async fn deliver(&self, r: &DeliveryRequest) -> Result<DeliveryReceipt, SinkError> {
        let event_type = serde_json::to_value(r.event_type)
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_default();
        self.seen
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(RecordedDelivery {
                finding_id: r.finding.finding_id.clone(),
                revision: r.finding.revision,
                sink_id: r.sink_id.clone(),
                event_type,
                event_id: r.event_id.clone(),
                severity: r.finding.severity,
                attempt: r.attempt,
            });
        Ok(DeliveryReceipt {
            external_id: Some(format!("recorded-{}", r.finding.finding_id)),
            external_url: None,
            detail: Some("recorded by the replay sandbox".into()),
        })
    }
}

/// Drains the outbox of `store` into recording sinks with the given ids.
pub(crate) async fn deliver_recorded(
    store: &Store,
    tenant: &TenantId,
    sinks: &[SinkId],
) -> Result<Vec<RecordedDelivery>, ReplayError> {
    let recorders: Vec<Arc<RecordingSink>> = sinks
        .iter()
        .map(|id| Arc::new(RecordingSink::new(id.clone())))
        .collect();
    if recorders.is_empty() {
        return Ok(Vec::new());
    }
    let worker = DeliveryWorker::new(
        store.clone(),
        tenant.clone(),
        recorders
            .iter()
            .map(|r| Arc::clone(r) as Arc<dyn Sink>)
            .collect(),
        WorkerConfig::new("sfd-replay", "sfd-replay"),
        Arc::new(TokioTimer),
    )
    .map_err(|e| ReplayError::Sandbox(format!("delivery worker: {e}")))?;
    let count = |rs: &[Arc<RecordingSink>]| rs.iter().map(|r| r.deliveries().len()).sum::<usize>();
    for _ in 0..10_000 {
        let before = count(&recorders);
        worker
            .run_once()
            .await
            .map_err(|e| ReplayError::Sandbox(format!("delivery worker: {e}")))?;
        if count(&recorders) == before {
            break;
        }
    }
    let mut all: Vec<RecordedDelivery> = recorders.iter().flat_map(|r| r.deliveries()).collect();
    all.sort();
    Ok(all)
}
