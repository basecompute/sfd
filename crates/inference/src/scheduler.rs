//! Priority scheduling (spec 9.4 "Schedule background investigations separately from interactive
//! and urgent workloads", 13.3 "Bounded queues ... reserved resources for critical work").

use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;

use crate::config::SchedulingConfig;
use crate::request::Priority;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum QueueRejection {
    #[error("the {priority} queue is full ({capacity} waiting)")]
    QueueFull { priority: Priority, capacity: usize },
    #[error("waited {waited_ms} ms in the {priority} queue without a dispatch slot")]
    WaitExceeded { priority: Priority, waited_ms: u64 },
}

/// Snapshot for health and metrics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchedulerSnapshot {
    pub in_flight: usize,
    pub max_in_flight: usize,
    pub queued: [usize; 3],
}

struct Waiter {
    id: u64,
    tx: oneshot::Sender<()>,
}

struct State {
    in_flight: usize,
    non_urgent: usize,
    next_id: u64,
    queues: [VecDeque<Waiter>; 3],
}

struct Inner {
    cfg: SchedulingConfig,
    state: Mutex<State>,
}

impl Inner {
    fn can_run(&self, st: &State, p: Priority) -> bool {
        if st.in_flight >= self.cfg.max_in_flight {
            return false;
        }
        p == Priority::Urgent
            || st.non_urgent
                < self
                    .cfg
                    .max_in_flight
                    .saturating_sub(self.cfg.reserved_urgent)
                    .max(1)
    }

    fn take(st: &mut State, p: Priority) {
        st.in_flight += 1;
        if p != Priority::Urgent {
            st.non_urgent += 1;
        }
    }

    fn untake(st: &mut State, p: Priority) {
        st.in_flight = st.in_flight.saturating_sub(1);
        if p != Priority::Urgent {
            st.non_urgent = st.non_urgent.saturating_sub(1);
        }
    }

    fn capacity(&self, p: Priority) -> usize {
        match p {
            Priority::Urgent => self.cfg.urgent.capacity,
            Priority::Interactive => self.cfg.interactive.capacity,
            Priority::Background => self.cfg.background.capacity,
        }
    }

    fn max_wait(&self, p: Priority) -> Duration {
        match p {
            Priority::Urgent => self.cfg.urgent.max_wait.0,
            Priority::Interactive => self.cfg.interactive.max_wait.0,
            Priority::Background => self.cfg.background.max_wait.0,
        }
    }

    fn dispatch(&self, st: &mut State) {
        'outer: loop {
            for p in Priority::ALL {
                if !self.can_run(st, p) {
                    continue;
                }
                while let Some(w) = st.queues[p.index()].pop_front() {
                    Self::take(st, p);
                    if w.tx.send(()).is_ok() {
                        continue 'outer;
                    }
                    Self::untake(st, p);
                }
            }
            break;
        }
    }

    fn release(&self, p: Priority) {
        let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        Self::untake(&mut st, p);
        self.dispatch(&mut st);
    }
}

/// A dispatch slot; released on drop.
pub struct Permit {
    inner: Arc<Inner>,
    priority: Priority,
}

impl std::fmt::Debug for Permit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Permit")
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        self.inner.release(self.priority);
    }
}

#[derive(Clone)]
pub struct Scheduler {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for Scheduler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Scheduler")
            .field("snapshot", &self.snapshot())
            .finish()
    }
}

/// Why `acquire` returned without a slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AcquireError {
    Rejected(QueueRejection),
    Cancelled,
}

impl Scheduler {
    pub fn new(cfg: SchedulingConfig) -> Self {
        Self {
            inner: Arc::new(Inner {
                cfg,
                state: Mutex::new(State {
                    in_flight: 0,
                    non_urgent: 0,
                    next_id: 0,
                    queues: [VecDeque::new(), VecDeque::new(), VecDeque::new()],
                }),
            }),
        }
    }

    pub fn snapshot(&self) -> SchedulerSnapshot {
        let st = self.inner.state.lock().unwrap_or_else(|p| p.into_inner());
        SchedulerSnapshot {
            in_flight: st.in_flight,
            max_in_flight: self.inner.cfg.max_in_flight,
            queued: [st.queues[0].len(), st.queues[1].len(), st.queues[2].len()],
        }
    }

    /// Waits for a slot for `priority`, bounded by the class's queue capacity and wait.
    pub async fn acquire(
        &self,
        priority: Priority,
        cancel: &CancellationToken,
    ) -> Result<Permit, AcquireError> {
        let inner = &self.inner;
        let (id, rx) = {
            let mut st = inner.state.lock().unwrap_or_else(|p| p.into_inner());
            let ahead = Priority::ALL
                .iter()
                .filter(|q| **q <= priority)
                .any(|q| !st.queues[q.index()].is_empty());
            if !ahead && inner.can_run(&st, priority) {
                Inner::take(&mut st, priority);
                return Ok(Permit {
                    inner: inner.clone(),
                    priority,
                });
            }
            let capacity = inner.capacity(priority);
            if st.queues[priority.index()].len() >= capacity {
                return Err(AcquireError::Rejected(QueueRejection::QueueFull {
                    priority,
                    capacity,
                }));
            }
            let (tx, rx) = oneshot::channel();
            let id = st.next_id;
            st.next_id += 1;
            st.queues[priority.index()].push_back(Waiter { id, tx });
            (id, rx)
        };
        let wait = inner.max_wait(priority);
        let started = tokio::time::Instant::now();
        let mut rx = rx;
        let outcome = tokio::select! {
            r = &mut rx => if r.is_ok() { Ok(()) } else { Err(None) },
            _ = tokio::time::sleep(wait) => Err(Some(false)),
            _ = cancel.cancelled() => Err(Some(true)),
        };
        match outcome {
            Ok(()) => Ok(Permit {
                inner: inner.clone(),
                priority,
            }),
            Err(why) => {
                let mut st = inner.state.lock().unwrap_or_else(|p| p.into_inner());
                let q = &mut st.queues[priority.index()];
                if let Some(pos) = q.iter().position(|w| w.id == id) {
                    q.remove(pos);
                    drop(st);
                    match why {
                        Some(true) => Err(AcquireError::Cancelled),
                        _ => Err(AcquireError::Rejected(QueueRejection::WaitExceeded {
                            priority,
                            waited_ms: started.elapsed().as_millis() as u64,
                        })),
                    }
                } else {
                    drop(st);
                    let permit = Permit {
                        inner: inner.clone(),
                        priority,
                    };
                    if why == Some(true) {
                        drop(permit);
                        Err(AcquireError::Cancelled)
                    } else {
                        Ok(permit)
                    }
                }
            }
        }
    }
}
