//! The worker pool: workers claim investigations with leases and drive them (see
//! [`crate::engine`]).

use std::sync::Arc;
use std::time::Duration;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::engine::Orchestrator;
use crate::error::InvestigationError;

/// How the pool polls.
#[derive(Debug, Clone, Copy)]
pub struct PoolOptions {
    pub workers: usize,
    pub idle_poll: Duration,
    pub reconcile_every: u32,
}

impl Default for PoolOptions {
    fn default() -> Self {
        Self {
            workers: 4,
            idle_poll: Duration::from_millis(500),
            reconcile_every: 120,
        }
    }
}

/// A running pool.
pub struct WorkerPool {
    shutdown: CancellationToken,
    handles: Vec<JoinHandle<()>>,
}

impl std::fmt::Debug for WorkerPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WorkerPool")
            .field("workers", &self.handles.len())
            .finish()
    }
}

impl WorkerPool {
    pub fn spawn(orch: Orchestrator, opts: PoolOptions, name: &str) -> Self {
        let shutdown = CancellationToken::new();
        let name: Arc<str> = Arc::from(name);
        let reserved = orch
            .config()
            .investigations
            .reserved_urgent_workers
            .min(opts.workers.saturating_sub(1));
        let handles = (0..opts.workers.max(1))
            .map(|i| {
                let orch = orch.clone();
                let token = shutdown.clone();
                let name = name.clone();
                tokio::spawn(async move {
                    let worker = format!("{name}-{i}");
                    let mut idle = 0u32;
                    if i == 0
                        && let Err(e) = orch.reconcile_pending(500).await
                    {
                        tracing::warn!(error = %e, "pending-finding recovery failed");
                    }
                    loop {
                        if token.is_cancelled() {
                            break;
                        }
                        let class = if i < reserved {
                            sfd_state::ClaimClass::UrgentOnly
                        } else {
                            sfd_state::ClaimClass::Any
                        };
                        match orch.run_once_class(&worker, class, &token).await {
                            Ok(Some(_)) => {
                                idle = 0;
                                continue;
                            }
                            Ok(None) => {}
                            Err(InvestigationError::InjectedCrash(p)) => {
                                tracing::warn!(point = %p, "worker crashed (injected)");
                                break;
                            }
                            Err(e) => tracing::error!(error = %e, "worker round failed"),
                        }
                        idle += 1;
                        if i == 0
                            && opts.reconcile_every > 0
                            && idle.is_multiple_of(opts.reconcile_every)
                            && let Err(e) = orch.reconcile_pending(500).await
                        {
                            tracing::warn!(error = %e, "pending-finding recovery failed");
                        }
                        tokio::select! {
                            _ = token.cancelled() => break,
                            _ = tokio::time::sleep(opts.idle_poll) => {}
                        }
                    }
                })
            })
            .collect();
        Self { shutdown, handles }
    }

    /// Stops claiming and waits for every worker to finish or abandon its step.
    pub async fn shutdown(self) {
        self.shutdown.cancel();
        for h in self.handles {
            let _ = h.await;
        }
    }
}
