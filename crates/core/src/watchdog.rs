//! Hard ceiling on one processor call.

use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::{Duration, Instant};

use crate::metrics::{PipelineMetrics, StuckProcessor};

/// What the watchdog does when a processor call passes the hard ceiling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum HardCeilingAction {
    #[default]
    Abort,
    Report,
}

#[derive(Debug)]
struct Running {
    processor: String,
    since: Instant,
}

#[derive(Debug, Default)]
struct Shared {
    running: Mutex<Option<Running>>,
}

/// Tracks the processor call in progress; the watchdog thread lives as long as this does.
#[derive(Debug)]
pub(crate) struct Watchdog {
    shared: Option<Arc<Shared>>,
}

impl Watchdog {
    pub(crate) fn disabled() -> Self {
        Self { shared: None }
    }

    pub(crate) fn start(
        ceiling: Duration,
        action: HardCeilingAction,
        metrics: Arc<PipelineMetrics>,
    ) -> Self {
        let shared = Arc::new(Shared::default());
        let weak = Arc::downgrade(&shared);
        let poll = (ceiling / 8).clamp(Duration::from_millis(10), Duration::from_secs(1));
        let spawned = std::thread::Builder::new()
            .name("sfd-processor-watchdog".into())
            .spawn(move || watch(&weak, ceiling, poll, action, &metrics));
        match spawned {
            Ok(_) => Self {
                shared: Some(shared),
            },
            Err(e) => {
                tracing::error!(error = %e, "could not start the processor watchdog; hard ceiling disabled");
                Self { shared: None }
            }
        }
    }

    pub(crate) fn enter(&self, processor: &str) -> RunningGuard<'_> {
        if let Some(s) = &self.shared {
            *s.running.lock().unwrap_or_else(PoisonError::into_inner) = Some(Running {
                processor: processor.to_owned(),
                since: Instant::now(),
            });
        }
        RunningGuard(self)
    }
}

/// Clears the running call on drop.
#[derive(Debug)]
pub(crate) struct RunningGuard<'a>(&'a Watchdog);

impl Drop for RunningGuard<'_> {
    fn drop(&mut self) {
        if let Some(s) = &self.0.shared {
            *s.running.lock().unwrap_or_else(PoisonError::into_inner) = None;
        }
    }
}

fn watch(
    weak: &Weak<Shared>,
    ceiling: Duration,
    poll: Duration,
    action: HardCeilingAction,
    metrics: &PipelineMetrics,
) {
    let mut reported = false;
    loop {
        std::thread::sleep(poll);
        let Some(shared) = weak.upgrade() else { return };
        let stuck = shared
            .running
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .filter(|r| r.since.elapsed() >= ceiling)
            .map(|r| StuckProcessor {
                processor: r.processor.clone(),
                running_for_ms: u64::try_from(r.since.elapsed().as_millis()).unwrap_or(u64::MAX),
                ceiling_ms: u64::try_from(ceiling.as_millis()).unwrap_or(u64::MAX),
            });
        drop(shared);
        match stuck {
            Some(s) => {
                metrics.set_stuck(Some(s.clone()));
                if !reported {
                    reported = true;
                    tracing::error!(
                        processor = %s.processor,
                        running_for_ms = s.running_for_ms,
                        ceiling = ?ceiling,
                        "processor call past the hard ceiling: it holds the writer"
                    );
                }
                if action == HardCeilingAction::Abort {
                    tracing::error!(
                        processor = %s.processor,
                        "aborting the process to release the writer; the uncommitted \
                         message will be redelivered after restart"
                    );
                    std::process::abort();
                }
            }
            None if reported => {
                reported = false;
                metrics.set_stuck(None);
            }
            None => {}
        }
    }
}
