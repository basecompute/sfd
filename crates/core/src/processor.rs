//! The extension point for everything downstream of the event pipeline.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sfd_contracts::{Clock, Event, TenantId};
use sfd_state::{StateError, WriteTx};

pub use crate::watermark::{DataGap, Timeliness};

#[derive(Debug, Clone, PartialEq)]
pub struct ClassifiedEvent {
    pub event: Event,
    pub timeliness: Timeliness,
    pub watermark: Option<DateTime<Utc>>,
    pub stream_sequence: u64,
}

impl ClassifiedEvent {
    pub fn is_late(&self) -> bool {
        self.timeliness == Timeliness::Late
    }

    pub fn is_on_time(&self) -> bool {
        self.timeliness == Timeliness::OnTime
    }

    pub fn is_correction(&self) -> bool {
        self.event.is_correction()
    }
}

/// Everything a processor sees for one transaction.
#[non_exhaustive]
pub struct ProcessContext<'a> {
    pub tenant: &'a TenantId,
    pub consumer: &'a str,
    /// New events (never-before-processed `event_id`s for this consumer), in stream order.
    pub events: &'a [ClassifiedEvent],
    pub gaps: &'a [DataGap],
    pub clock: &'a dyn Clock,
    pub low_watermark: Option<DateTime<Utc>>,
    pub idle_check_at: Option<DateTime<Utc>>,
    pub deadline: Option<std::time::Instant>,
    skipped: Option<&'a std::sync::Mutex<Vec<(String, String)>>>,
}

impl<'a> ProcessContext<'a> {
    /// A context with no low watermark and no idle check.
    pub fn new(
        tenant: &'a TenantId,
        consumer: &'a str,
        events: &'a [ClassifiedEvent],
        gaps: &'a [DataGap],
        clock: &'a dyn Clock,
    ) -> Self {
        Self {
            tenant,
            consumer,
            events,
            gaps,
            clock,
            low_watermark: None,
            idle_check_at: None,
            deadline: None,
            skipped: None,
        }
    }

    pub fn with_deadline(mut self, deadline: Option<std::time::Instant>) -> Self {
        self.deadline = deadline;
        self
    }

    pub(crate) fn with_skip_sink(
        mut self,
        sink: &'a std::sync::Mutex<Vec<(String, String)>>,
    ) -> Self {
        self.skipped = Some(sink);
        self
    }

    pub fn report_skipped_unit(&self, unit: &str, reason: &str) {
        if let Some(sink) = self.skipped {
            sink.lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push((unit.to_owned(), reason.to_owned()));
        }
    }

    /// Whether the deadline has passed (see [`ProcessContext::deadline`]).
    pub fn past_deadline(&self) -> bool {
        self.deadline
            .is_some_and(|d| std::time::Instant::now() >= d)
    }

    pub fn with_low_watermark(mut self, low_watermark: Option<DateTime<Utc>>) -> Self {
        self.low_watermark = low_watermark;
        self
    }

    pub fn with_idle_check_at(mut self, idle_check_at: Option<DateTime<Utc>>) -> Self {
        self.idle_check_at = idle_check_at;
        self
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ProcessorError {
    #[error("state store: {0}")]
    State(#[from] StateError),
    #[error("{0}")]
    Failed(String),
}

/// A stage that consumes classified events inside the pipeline's transaction.
#[async_trait]
pub trait EventProcessor: Send + Sync + 'static {
    /// Stable, unique name (used in logs and errors).
    fn name(&self) -> &str;

    async fn process(
        &self,
        ctx: &ProcessContext<'_>,
        tx: &mut WriteTx,
    ) -> Result<(), ProcessorError>;
}

/// What a [`CommitObserver`] is shown: one committed transaction.
#[non_exhaustive]
pub struct CommittedBatch<'a> {
    pub tenant: &'a TenantId,
    pub events: &'a [ClassifiedEvent],
    pub encoded_sizes: &'a [usize],
    pub gaps: &'a [DataGap],
    pub committed_at: DateTime<Utc>,
}

impl<'a> CommittedBatch<'a> {
    pub fn new(
        tenant: &'a TenantId,
        events: &'a [ClassifiedEvent],
        encoded_sizes: &'a [usize],
        gaps: &'a [DataGap],
        committed_at: DateTime<Utc>,
    ) -> Self {
        Self {
            tenant,
            events,
            encoded_sizes,
            gaps,
            committed_at,
        }
    }
}

/// A read-only observer of committed transactions (live views, diagnostics).
pub trait CommitObserver: Send + Sync + 'static {
    fn committed(&self, batch: &CommittedBatch<'_>);
}
