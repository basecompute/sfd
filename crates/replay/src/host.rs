use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sfd_contracts::{SharedClock, SinkId, TenantId};
use sfd_core::EventProcessor;
use sfd_findings::{DeliveryWorker, TokioTimer, WorkerConfig};
use sfd_plugins::Sink;
use sfd_state::Store;

use crate::delivery::RecordingSink;
use crate::evaluation::RecordedDelivery;

/// What a builder is given.
#[derive(Clone)]
pub struct SandboxContext {
    pub store: Store,
    pub clock: SharedClock,
    pub tenant: TenantId,
    pub consumer: String,
    pub dir: PathBuf,
    pub pinned_files: BTreeMap<String, PathBuf>,
}

impl std::fmt::Debug for SandboxContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SandboxContext")
            .field("tenant", &self.tenant)
            .field("consumer", &self.consumer)
            .field("dir", &self.dir)
            .field("pinned_files", &self.pinned_files)
            .finish_non_exhaustive()
    }
}

/// What a builder returns.
#[derive(Default)]
pub struct SandboxComponents {
    /// Registered with the pipeline in this order; names must match the manifest's `processors`.
    pub processors: Vec<Arc<dyn EventProcessor>>,
    /// Driven in this order (module docs); names must match the manifest's `workers`.
    pub workers: Vec<Arc<dyn SandboxWorker>>,
}

impl SandboxComponents {
    pub fn processors(processors: Vec<Arc<dyn EventProcessor>>) -> Self {
        Self {
            processors,
            workers: Vec::new(),
        }
    }
}

/// What one [`SandboxWorker::run_once`] call did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkerStep {
    Worked,
    Idle,
}

/// A component that acts between pipeline transactions, driven by the replay (module docs).
#[async_trait]
pub trait SandboxWorker: Send + Sync + 'static {
    /// Stable, unique name (pinned in the manifest's `workers`).
    fn name(&self) -> &str;

    /// One unit of work against the sandbox store.
    async fn run_once(&self) -> Result<WorkerStep, String>;

    /// The earliest virtual time at which work that is not runnable now becomes runnable, if any.
    async fn next_due(&self) -> Option<DateTime<Utc>> {
        None
    }

    /// A deterministic summary for the report's evaluation section (cost, steps, outcomes).
    async fn summary(&self) -> Option<Value> {
        None
    }
}

/// What the replay did with one worker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkerReport {
    pub name: String,
    pub steps: u64,
    pub wakeups: u64,
}

pub struct RecordingDeliveryWorker {
    worker: DeliveryWorker,
    sinks: Vec<Arc<RecordingSink>>,
}

impl RecordingDeliveryWorker {
    pub fn new(ctx: &SandboxContext, sinks: &[SinkId]) -> Result<Self, String> {
        let recorders: Vec<Arc<RecordingSink>> = sinks
            .iter()
            .map(|id| Arc::new(RecordingSink::new(id.clone())))
            .collect();
        let worker = DeliveryWorker::new(
            ctx.store.clone(),
            ctx.tenant.clone(),
            recorders
                .iter()
                .map(|r| Arc::clone(r) as Arc<dyn Sink>)
                .collect(),
            WorkerConfig::new("sfd-replay", "sfd-replay"),
            Arc::new(TokioTimer),
        )
        .map_err(|e| e.to_string())?;
        Ok(Self {
            worker,
            sinks: recorders,
        })
    }

    /// Everything delivered so far, in [`RecordedDelivery`] order.
    pub fn deliveries(&self) -> Vec<RecordedDelivery> {
        let mut all: Vec<RecordedDelivery> =
            self.sinks.iter().flat_map(|s| s.deliveries()).collect();
        all.sort();
        all
    }
}

#[async_trait]
impl SandboxWorker for RecordingDeliveryWorker {
    fn name(&self) -> &str {
        "sfd.replay.delivery"
    }

    async fn run_once(&self) -> Result<WorkerStep, String> {
        let before: usize = self.sinks.iter().map(|s| s.deliveries().len()).sum();
        self.worker.run_once().await.map_err(|e| e.to_string())?;
        let after: usize = self.sinks.iter().map(|s| s.deliveries().len()).sum();
        Ok(if after > before {
            WorkerStep::Worked
        } else {
            WorkerStep::Idle
        })
    }

    async fn summary(&self) -> Option<Value> {
        serde_json::to_value(self.deliveries()).ok()
    }
}
