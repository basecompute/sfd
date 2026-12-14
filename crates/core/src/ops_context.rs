use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use async_trait::async_trait;
use sfd_contracts::ops_change::OPS_CHANGE_KIND;
use sfd_contracts::{ChangeRecord, SourceId};
use sfd_state::{ChangeRecords, DEFAULT_MAX_CHANGE_RECORDS, WriteTx};

use crate::processor::{EventProcessor, ProcessContext, ProcessorError};

/// The longest window a stored change record may cover (7 days).
pub const MAX_CHANGE_WINDOW: chrono::Duration = chrono::Duration::days(7);

#[derive(Debug, Default)]
pub struct OperationalContextCounters {
    stored: AtomicU64,
    replaced: AtomicU64,
    ignored_untrusted_source: AtomicU64,
    rejected_invalid: AtomicU64,
    evicted: AtomicU64,
}

/// Snapshot of [`OperationalContextCounters`], for the daemon's metrics.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct OperationalContextMetrics {
    pub stored: u64,
    pub replaced: u64,
    pub ignored_untrusted_source: u64,
    pub rejected_invalid: u64,
    pub evicted: u64,
}

impl OperationalContextCounters {
    pub fn snapshot(&self) -> OperationalContextMetrics {
        let g = |a: &AtomicU64| a.load(Ordering::Relaxed);
        OperationalContextMetrics {
            stored: g(&self.stored),
            replaced: g(&self.replaced),
            ignored_untrusted_source: g(&self.ignored_untrusted_source),
            rejected_invalid: g(&self.rejected_invalid),
            evicted: g(&self.evicted),
        }
    }
}

/// See the module docs.
#[derive(Debug, Clone)]
pub struct OperationalContext {
    trusted: BTreeSet<SourceId>,
    max_rows: u32,
    counters: Arc<OperationalContextCounters>,
}

impl OperationalContext {
    pub const NAME: &'static str = "ops-context";

    /// A processor that accepts change records from `trusted` sources only.
    pub fn new(trusted: impl IntoIterator<Item = SourceId>) -> Self {
        Self {
            trusted: trusted.into_iter().collect(),
            max_rows: DEFAULT_MAX_CHANGE_RECORDS,
            counters: Arc::default(),
        }
    }

    pub fn with_max_rows(mut self, max_rows: u32) -> Self {
        self.max_rows = max_rows.max(1);
        self
    }

    /// Shares `counters` (so the daemon reads them across pipeline restarts).
    pub fn with_counters(mut self, counters: Arc<OperationalContextCounters>) -> Self {
        self.counters = counters;
        self
    }

    pub fn counters(&self) -> Arc<OperationalContextCounters> {
        self.counters.clone()
    }

    pub fn metrics(&self) -> OperationalContextMetrics {
        self.counters.snapshot()
    }
}

#[async_trait]
impl EventProcessor for OperationalContext {
    fn name(&self) -> &str {
        Self::NAME
    }

    async fn process(
        &self,
        ctx: &ProcessContext<'_>,
        tx: &mut WriteTx,
    ) -> Result<(), ProcessorError> {
        let c = &self.counters;
        for ev in ctx.events {
            let e = &ev.event;
            if e.kind.as_str() != OPS_CHANGE_KIND {
                continue;
            }
            if !self.trusted.contains(&e.source_id) {
                c.ignored_untrusted_source.fetch_add(1, Ordering::Relaxed);
                tracing::warn!(
                    source = %e.source_id,
                    event = %e.event_id,
                    "an ops.change event from a source that is not trusted for context was \
                     ignored (sources[].trusted_for_context)"
                );
                continue;
            }
            let record = match ChangeRecord::from_event(e, MAX_CHANGE_WINDOW) {
                Ok(r) => r,
                Err(err) => {
                    c.rejected_invalid.fetch_add(1, Ordering::Relaxed);
                    tracing::warn!(source = %e.source_id, event = %e.event_id, error = %err,
                        "an ops.change event is not a valid change record; ignored");
                    continue;
                }
            };
            let out = ChangeRecords::upsert(tx, ctx.tenant, &record, self.max_rows).await?;
            if out.created {
                c.stored.fetch_add(1, Ordering::Relaxed);
            } else {
                c.replaced.fetch_add(1, Ordering::Relaxed);
            }
            c.evicted.fetch_add(out.evicted, Ordering::Relaxed);
        }
        Ok(())
    }
}
