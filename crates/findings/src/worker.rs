//! The delivery worker: drains the durable outbox through sinks, outside any pipeline transaction
//!.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use futures::stream::FuturesUnordered;
use futures::{FutureExt, StreamExt};
use serde::{Deserialize, Serialize};
use sfd_contracts::{FindingId, SinkId, TenantId};
use sfd_plugins::{DeliveryRequest, OriginMarker, Sink, SinkError};
use sfd_state::{
    Delivery, DeliverySuccess, ExternalMapping, FailureOutcome, Findings, Lease, Outbox,
    StateError, Store,
};
use tokio_util::sync::CancellationToken;

use crate::backoff::{Admission, BackoffPolicy, Breaker, BreakerConfig, BreakerState};
use crate::error::FindingsError;
use crate::record::OutboxPayload;
use crate::routing::parse_event_name;
use crate::template::bound_text;

const TX_OWNER: &str = "outbox.worker";

/// Longest error text kept in health and the outbox.
pub const MAX_ERROR_CHARS: usize = 256;

/// Real-time waits: the sink call timeout, idle polling and the shutdown grace.
#[async_trait]
pub trait Timer: Send + Sync + 'static {
    async fn sleep(&self, duration: Duration);
}

/// [`Timer`] backed by `tokio::time::sleep`.
#[derive(Debug, Clone, Copy, Default)]
pub struct TokioTimer;

#[async_trait]
impl Timer for TokioTimer {
    async fn sleep(&self, duration: Duration) {
        tokio::time::sleep(duration).await;
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct WorkerConfig {
    pub worker_id: String,
    pub deployment_id: String,
    pub lease: chrono::Duration,
    pub lease_renew_every: Duration,
    pub call_timeout: Duration,
    pub max_in_flight_per_sink: u32,
    pub idle_poll: Duration,
    pub shutdown_grace: Duration,
    pub backoff: BackoffPolicy,
    pub breaker: BreakerConfig,
}

impl WorkerConfig {
    pub fn new(worker_id: impl Into<String>, deployment_id: impl Into<String>) -> Self {
        Self {
            worker_id: worker_id.into(),
            deployment_id: deployment_id.into(),
            lease: chrono::Duration::minutes(2),
            lease_renew_every: Duration::from_secs(20),
            call_timeout: Duration::from_secs(30),
            max_in_flight_per_sink: 4,
            idle_poll: Duration::from_secs(1),
            shutdown_grace: Duration::from_secs(5),
            backoff: BackoffPolicy::default(),
            breaker: BreakerConfig::default(),
        }
    }

    pub fn validate(&self) -> Result<(), FindingsError> {
        let timeout = chrono::Duration::from_std(self.call_timeout)
            .map_err(|_| FindingsError::Invalid("call_timeout out of range".into()))?;
        if self.lease <= timeout + chrono::Duration::seconds(30) {
            return Err(FindingsError::Invalid(
                "lease must exceed call_timeout + 30s so a timed-out call is recorded before its lease expires".into(),
            ));
        }
        if self.lease_renew_every.is_zero() {
            return Err(FindingsError::Invalid(
                "lease_renew_every must be positive".into(),
            ));
        }
        if self.max_in_flight_per_sink == 0 || self.backoff.max_attempts == 0 {
            return Err(FindingsError::Invalid(
                "max_in_flight_per_sink and max_attempts must be at least 1".into(),
            ));
        }
        if self.worker_id.is_empty() || self.deployment_id.is_empty() {
            return Err(FindingsError::Invalid(
                "worker_id and deployment_id must not be empty".into(),
            ));
        }
        Ok(())
    }
}

/// Counters per sink since the worker started.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DeliveryCounters {
    pub attempts: u64,
    pub delivered: u64,
    pub retries: u64,
    pub timeouts: u64,
    pub dead_lettered: u64,
    /// Outcomes not recorded because another worker took the delivery over.
    pub lease_lost: u64,
    pub record_errors: u64,
    pub external_ref_conflicts: u64,
    pub panics: u64,
    pub task_restarts: u64,
    pub lease_renewals: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LastError {
    pub at: DateTime<Utc>,
    pub message: String,
}

#[derive(Debug, Clone)]
struct SinkRuntime {
    breaker: Breaker,
    counters: DeliveryCounters,
    last_success_at: Option<DateTime<Utc>>,
    last_error: Option<LastError>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SinkHealth {
    pub sink_id: SinkId,
    pub registered: bool,
    pub kind: Option<String>,
    pub pending: u64,
    pub leased: u64,
    pub dead: u64,
    pub delivered: u64,
    pub oldest_pending_at: Option<DateTime<Utc>>,
    pub oldest_pending_age_seconds: Option<i64>,
    pub breaker: BreakerState,
    pub breaker_opened: u64,
    pub counters: DeliveryCounters,
    pub last_success_at: Option<DateTime<Utc>>,
    pub last_error: Option<LastError>,
}

/// Health and metrics snapshot of the worker.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WorkerHealth {
    pub worker_id: String,
    pub at: DateTime<Utc>,
    pub sinks: Vec<SinkHealth>,
}

/// What happened to one claimed delivery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeliveryOutcome {
    Delivered,
    WillRetry { next_attempt_at: DateTime<Utc> },
    DeadLettered,
    LeaseLost,
    RecordFailed,
    Abandoned,
}

/// Result of one round for one sink.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RoundReport {
    pub claimed: usize,
    pub outcomes: Vec<(String, DeliveryOutcome)>,
    pub breaker_blocked: bool,
    pub unregistered: bool,
}

/// See the module docs.
pub struct DeliveryWorker {
    store: Store,
    tenant: TenantId,
    sinks: BTreeMap<SinkId, Arc<dyn Sink>>,
    config: WorkerConfig,
    timer: Arc<dyn Timer>,
    runtime: Mutex<BTreeMap<SinkId, SinkRuntime>>,
}

impl std::fmt::Debug for DeliveryWorker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeliveryWorker")
            .field("tenant", &self.tenant)
            .field("sinks", &self.sinks.keys().collect::<Vec<_>>())
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl DeliveryWorker {
    pub fn new(
        store: Store,
        tenant: TenantId,
        sinks: Vec<Arc<dyn Sink>>,
        config: WorkerConfig,
        timer: Arc<dyn Timer>,
    ) -> Result<Self, FindingsError> {
        config.validate()?;
        let mut map = BTreeMap::new();
        for s in sinks {
            if map.insert(s.id().clone(), s.clone()).is_some() {
                return Err(FindingsError::Invalid(format!(
                    "sink {} registered twice",
                    s.id()
                )));
            }
        }
        let runtime = map
            .keys()
            .map(|id| {
                (
                    id.clone(),
                    SinkRuntime {
                        breaker: Breaker::new(&config.breaker),
                        counters: DeliveryCounters::default(),
                        last_success_at: None,
                        last_error: None,
                    },
                )
            })
            .collect();
        Ok(Self {
            store,
            tenant,
            sinks: map,
            config,
            timer,
            runtime: Mutex::new(runtime),
        })
    }

    pub fn config(&self) -> &WorkerConfig {
        &self.config
    }

    fn now(&self) -> DateTime<Utc> {
        self.store.clock().now()
    }

    fn with_runtime<R>(&self, sink: &SinkId, f: impl FnOnce(&mut SinkRuntime) -> R) -> Option<R> {
        let mut map = self.runtime.lock().unwrap_or_else(|p| p.into_inner());
        map.get_mut(sink).map(f)
    }

    /// Runs one task per registered sink until `cancel` fires.
    pub async fn run(self: Arc<Self>, cancel: CancellationToken) {
        let mut tasks = tokio::task::JoinSet::new();
        let mut owners: std::collections::HashMap<tokio::task::Id, (SinkId, u32)> =
            std::collections::HashMap::new();
        let spawn =
            |tasks: &mut tokio::task::JoinSet<()>, sink: SinkId, delay: Option<Duration>| {
                let me = self.clone();
                let cancel = cancel.clone();
                tasks
                    .spawn(async move {
                        if let Some(d) = delay {
                            tokio::select! {
                                _ = cancel.cancelled() => return,
                                _ = me.timer.sleep(d) => {}
                            }
                        }
                        me.run_sink(sink, cancel).await
                    })
                    .id()
            };
        for sink in self.sinks.keys().cloned() {
            let id = spawn(&mut tasks, sink.clone(), None);
            owners.insert(id, (sink, 0));
        }
        while let Some(joined) = tasks.join_next_with_id().await {
            let (id, err) = match joined {
                Ok((id, ())) => (id, None),
                Err(e) => (e.id(), Some(e)),
            };
            let Some((sink, restarts)) = owners.remove(&id) else {
                continue;
            };
            let Some(e) = err else { continue };
            if !e.is_panic() || cancel.is_cancelled() {
                continue;
            }
            let message = panic_text(e.into_panic());
            tracing::error!(sink = %sink, %message, "sink delivery task panicked; restarting");
            let now = self.now();
            self.with_runtime(&sink, |r| {
                r.counters.task_restarts += 1;
                r.breaker.on_failure(&self.config.breaker, now);
                r.last_error = Some(LastError {
                    at: now,
                    message: bound_text(&format!("sink task panicked: {message}"), MAX_ERROR_CHARS),
                });
            });
            let delay = Duration::from_secs(1u64 << restarts.min(6)).min(Duration::from_secs(60));
            let id = spawn(&mut tasks, sink.clone(), Some(delay));
            owners.insert(id, (sink, restarts.saturating_add(1)));
        }
    }

    async fn run_sink(&self, sink: SinkId, cancel: CancellationToken) {
        while !cancel.is_cancelled() {
            let busy = match self.run_sink_once(&sink, &cancel).await {
                Ok(r) => r.claimed > 0 && !r.breaker_blocked,
                Err(e) => {
                    tracing::warn!(sink = %sink, error = %e, "delivery round failed");
                    false
                }
            };
            if !busy {
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    _ = self.timer.sleep(self.config.idle_poll) => {}
                }
            }
        }
    }

    /// One round for every registered sink, concurrently.
    pub async fn run_once(&self) -> Result<BTreeMap<SinkId, RoundReport>, FindingsError> {
        let never = CancellationToken::new();
        let rounds = self.sinks.keys().map(|s| {
            let never = never.clone();
            async move { (s.clone(), self.run_sink_once(s, &never).await) }
        });
        let mut out = BTreeMap::new();
        for (s, r) in futures::future::join_all(rounds).await {
            out.insert(s, r?);
        }
        Ok(out)
    }

    /// One claim-and-deliver round for one sink (see the module docs).
    pub async fn run_sink_once(
        &self,
        sink_id: &SinkId,
        cancel: &CancellationToken,
    ) -> Result<RoundReport, FindingsError> {
        let Some(sink) = self.sinks.get(sink_id).cloned() else {
            return Ok(RoundReport {
                unregistered: true,
                ..RoundReport::default()
            });
        };
        let now = self.now();
        let admission = self
            .with_runtime(sink_id, |r| r.breaker.admit(now))
            .unwrap_or(Admission::Normal);
        let limit = match admission {
            Admission::Normal => self.config.max_in_flight_per_sink,
            Admission::Probe => 1,
            Admission::Blocked => {
                return Ok(RoundReport {
                    breaker_blocked: true,
                    ..RoundReport::default()
                });
            }
        };
        let claimed = {
            let mut tx = self.store.begin_write_as(TX_OWNER).await?;
            let c = Outbox::claim(
                &mut tx,
                &self.tenant,
                &self.config.worker_id,
                Some(sink_id),
                self.config.lease,
                limit,
            )
            .await?;
            tx.commit().await?;
            c
        };
        let mut report = RoundReport {
            claimed: claimed.len(),
            ..RoundReport::default()
        };
        let mut pending: Vec<String> = claimed.iter().map(|d| d.event_id.clone()).collect();
        let mut futs: FuturesUnordered<_> = claimed
            .into_iter()
            .map(|d| {
                let sink = sink.clone();
                async move {
                    let id = d.event_id.clone();
                    (id, self.deliver_one(sink.as_ref(), d).await)
                }
            })
            .collect();
        let stop = async {
            cancel.cancelled().await;
            self.timer.sleep(self.config.shutdown_grace).await;
        };
        tokio::pin!(stop);
        loop {
            tokio::select! {
                biased;
                next = futs.next() => match next {
                    Some((id, outcome)) => {
                        pending.retain(|p| p != &id);
                        report.outcomes.push((id, outcome));
                    }
                    None => break,
                },
                _ = &mut stop => {
                    for id in pending.drain(..) {
                        report.outcomes.push((id, DeliveryOutcome::Abandoned));
                    }
                    break;
                }
            }
        }
        Ok(report)
    }

    async fn deliver_one(&self, sink: &dyn Sink, d: Delivery) -> DeliveryOutcome {
        let sink_id = d.sink_id.clone();
        let Some(lease) = d.lease.clone() else {
            return DeliveryOutcome::RecordFailed;
        };
        self.with_runtime(&sink_id, |r| r.counters.attempts += 1);
        let max = self.config.backoff.max_attempts;
        if d.attempts > max {
            let reason = format!(
                "attempts exhausted ({} including expired leases, max {max})",
                d.attempts
            );
            return self.dead_letter(&d, &lease, &reason).await;
        }
        let request = match self.build_request(&d).await {
            Ok(r) => r,
            Err(BuildError::Permanent(reason)) => {
                return self.dead_letter(&d, &lease, &reason).await;
            }
            Err(BuildError::Store(e)) => {
                tracing::warn!(event_id = %d.event_id, error = %e, "could not build delivery");
                self.with_runtime(&sink_id, |r| r.counters.record_errors += 1);
                return DeliveryOutcome::RecordFailed;
            }
        };
        let mut lease = lease;
        let call = std::panic::AssertUnwindSafe(sink.deliver(&request)).catch_unwind();
        tokio::pin!(call);
        let timeout = self.timer.sleep(self.config.call_timeout);
        tokio::pin!(timeout);
        let mut renewing = true;
        let result = loop {
            tokio::select! {
                biased;
                r = &mut call => break Some(r),
                _ = &mut timeout => break None,
                _ = async {
                    if renewing {
                        self.timer.sleep(self.config.lease_renew_every).await
                    } else {
                        std::future::pending::<()>().await
                    }
                } => {
                    match self.renew(&d.event_id, &lease).await {
                        Ok(l) => {
                            lease = l;
                            self.with_runtime(&sink_id, |r| r.counters.lease_renewals += 1);
                        }
                        Err(e) => {
                            tracing::warn!(event_id = %d.event_id, error = %e, "lease renewal failed");
                            renewing = false;
                        }
                    }
                }
            }
        };
        let now = self.now();
        let result = match result {
            Some(Err(panic)) => {
                let message = format!("sink panicked: {}", panic_text(panic));
                self.with_runtime(&sink_id, |r| r.counters.panics += 1);
                return self.retry(&d, &lease, &message, None, now, false).await;
            }
            Some(Ok(r)) => Some(r),
            None => None,
        };
        match result {
            Some(Ok(receipt)) => {
                self.with_runtime(&sink_id, |r| r.breaker.on_response(&self.config.breaker));
                let success = DeliverySuccess {
                    // The external id is a key (mapping, lookups, sent back to the sink): kept byte
                    // for byte when it is sane, dropped otherwise; never rewritten.
                    external_id: receipt.external_id.filter(|s| {
                        !s.is_empty() && s.len() <= 512 && !s.chars().any(char::is_control)
                    }),
                    external_url: receipt.external_url.map(|s| bound_text(&s, 2048)),
                    detail: receipt.detail.map(|s| bound_text(&s, MAX_ERROR_CHARS)),
                };
                self.record_success(&d, &lease, success, now).await
            }
            Some(Err(SinkError::Permanent(msg))) => {
                self.with_runtime(&sink_id, |r| {
                    r.breaker.on_response(&self.config.breaker);
                    r.last_error = Some(LastError {
                        at: now,
                        message: bound_text(&msg, MAX_ERROR_CHARS),
                    });
                });
                self.dead_letter(&d, &lease, &msg).await
            }
            Some(Err(SinkError::Retryable {
                message,
                retry_after,
            })) => {
                self.retry(&d, &lease, &message, retry_after, now, false)
                    .await
            }
            None => {
                let msg = format!(
                    "timed out after {} ms",
                    self.config.call_timeout.as_millis()
                );
                self.retry(&d, &lease, &msg, None, now, true).await
            }
        }
    }

    async fn build_request(&self, d: &Delivery) -> Result<DeliveryRequest, BuildError> {
        let payload: OutboxPayload = serde_json::from_value(d.payload.clone())
            .map_err(|e| BuildError::Permanent(format!("undecodable outbox payload: {e}")))?;
        let event_type = parse_event_name(&d.event_type).ok_or_else(|| {
            BuildError::Permanent(format!("unknown event type {:?}", d.event_type))
        })?;
        let external_id = self
            .external_id(&d.sink_id, &d.finding_id)
            .await
            .map_err(BuildError::Store)?;
        let synthetic_test = crate::synthetic::is_synthetic(&payload.finding);
        Ok(DeliveryRequest {
            incident_id: payload.incident_id.clone(),
            tenant: self.tenant.clone(),
            sink_id: d.sink_id.clone(),
            event_id: d.event_id.clone(),
            event_type,
            finding: payload.finding,
            origin: OriginMarker {
                deployment_id: self.config.deployment_id.clone(),
                finding_id: d.finding_id.clone(),
                revision: d.revision,
            },
            idempotency_key: d.idempotency_key.clone(),
            external_id,
            attempt: d.attempts,
            now: self.now(),
            synthetic_test,
        })
    }

    async fn external_id(
        &self,
        sink: &SinkId,
        finding: &FindingId,
    ) -> Result<Option<String>, StateError> {
        let mut conn = self.store.read().await?;
        let refs = Findings::external_refs(&mut conn, &self.tenant, finding).await?;
        Ok(refs
            .into_iter()
            .filter(|r| &r.sink_id == sink)
            .max_by_key(|r| r.delivered_revision)
            .map(|r| r.external_id))
    }

    async fn record_success(
        &self,
        d: &Delivery,
        lease: &Lease,
        success: DeliverySuccess,
        now: DateTime<Utc>,
    ) -> DeliveryOutcome {
        let result = async {
            let mut tx = self.store.begin_write_as(TX_OWNER).await?;
            let o =
                Outbox::record_success_checked(&mut tx, &self.tenant, &d.event_id, lease, &success)
                    .await?;
            tx.commit().await?;
            Ok::<_, StateError>(o)
        }
        .await;
        match result {
            Ok(o) => {
                if let ExternalMapping::ConflictsWith { finding_id } = &o.mapping {
                    tracing::warn!(event_id = %d.event_id, other = %finding_id, "external reference conflict");
                    self.with_runtime(&d.sink_id, |r| r.counters.external_ref_conflicts += 1);
                }
                self.with_runtime(&d.sink_id, |r| {
                    r.counters.delivered += 1;
                    r.last_success_at = Some(now);
                });
                DeliveryOutcome::Delivered
            }
            Err(e) => self.record_error(d, e),
        }
    }

    async fn renew(&self, event_id: &str, lease: &Lease) -> Result<Lease, StateError> {
        let mut tx = self.store.begin_write_as(TX_OWNER).await?;
        let until = tx.now() + self.config.lease;
        let l = Outbox::renew(&mut tx, &self.tenant, event_id, lease, until).await?;
        tx.commit().await?;
        Ok(l)
    }

    async fn retry(
        &self,
        d: &Delivery,
        lease: &Lease,
        message: &str,
        retry_after: Option<Duration>,
        now: DateTime<Utc>,
        timeout: bool,
    ) -> DeliveryOutcome {
        let message = bound_text(message, MAX_ERROR_CHARS);
        self.with_runtime(&d.sink_id, |r| {
            r.breaker.on_failure(&self.config.breaker, now);
            if timeout {
                r.counters.timeouts += 1;
            }
            r.last_error = Some(LastError {
                at: now,
                message: message.clone(),
            });
        });
        let delay = self
            .config
            .backoff
            .delay(&d.event_id, d.attempts, retry_after);
        let next = chrono::Duration::from_std(delay)
            .ok()
            .and_then(|d| now.checked_add_signed(d))
            .unwrap_or(DateTime::<Utc>::MAX_UTC);
        let result = async {
            let mut tx = self.store.begin_write_as(TX_OWNER).await?;
            let o = Outbox::record_failure(
                &mut tx,
                &self.tenant,
                &d.event_id,
                lease,
                &message,
                next,
                self.config.backoff.max_attempts,
            )
            .await?;
            tx.commit().await?;
            Ok::<_, StateError>(o)
        }
        .await;
        match result {
            Ok(FailureOutcome::WillRetry { next_attempt_at }) => {
                self.with_runtime(&d.sink_id, |r| r.counters.retries += 1);
                DeliveryOutcome::WillRetry { next_attempt_at }
            }
            Ok(FailureOutcome::DeadLettered) => {
                self.with_runtime(&d.sink_id, |r| r.counters.dead_lettered += 1);
                DeliveryOutcome::DeadLettered
            }
            Err(e) => self.record_error(d, e),
        }
    }

    async fn dead_letter(&self, d: &Delivery, lease: &Lease, reason: &str) -> DeliveryOutcome {
        let reason = bound_text(reason, MAX_ERROR_CHARS);
        let result = async {
            let mut tx = self.store.begin_write_as(TX_OWNER).await?;
            Outbox::dead_letter(&mut tx, &self.tenant, &d.event_id, lease, &reason).await?;
            tx.commit().await
        }
        .await;
        match result {
            Ok(()) => {
                self.with_runtime(&d.sink_id, |r| r.counters.dead_lettered += 1);
                DeliveryOutcome::DeadLettered
            }
            Err(e) => self.record_error(d, e),
        }
    }

    fn record_error(&self, d: &Delivery, e: StateError) -> DeliveryOutcome {
        if matches!(e, StateError::LeaseLost { .. }) {
            tracing::info!(event_id = %d.event_id, "lease lost; outcome not recorded");
            self.with_runtime(&d.sink_id, |r| r.counters.lease_lost += 1);
            DeliveryOutcome::LeaseLost
        } else {
            tracing::warn!(event_id = %d.event_id, error = %e, "could not record delivery outcome");
            self.with_runtime(&d.sink_id, |r| r.counters.record_errors += 1);
            DeliveryOutcome::RecordFailed
        }
    }

    pub async fn health(&self) -> Result<WorkerHealth, FindingsError> {
        let stats = {
            let mut conn = self.store.read().await?;
            Outbox::stats(&mut conn, &self.tenant).await?
        };
        let runtime = self
            .runtime
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let mut ids: std::collections::BTreeSet<SinkId> =
            stats.iter().map(|s| s.sink_id.clone()).collect();
        ids.extend(self.sinks.keys().cloned());
        let sinks = ids
            .into_iter()
            .map(|id| {
                let s = stats.iter().find(|s| s.sink_id == id);
                let rt = runtime.get(&id);
                SinkHealth {
                    registered: self.sinks.contains_key(&id),
                    kind: self.sinks.get(&id).map(|s| s.kind().to_owned()),
                    pending: s.map_or(0, |s| s.pending),
                    leased: s.map_or(0, |s| s.leased),
                    dead: s.map_or(0, |s| s.dead),
                    delivered: s.map_or(0, |s| s.delivered),
                    oldest_pending_at: s.and_then(|s| s.oldest_pending_at),
                    oldest_pending_age_seconds: s
                        .and_then(|s| s.oldest_pending_age)
                        .map(|a| a.num_seconds()),
                    breaker: rt.map_or(BreakerState::Closed, |r| r.breaker.state),
                    breaker_opened: rt.map_or(0, |r| r.breaker.opened),
                    counters: rt.map(|r| r.counters.clone()).unwrap_or_default(),
                    last_success_at: rt.and_then(|r| r.last_success_at),
                    last_error: rt.and_then(|r| r.last_error.clone()),
                    sink_id: id,
                }
            })
            .collect();
        Ok(WorkerHealth {
            worker_id: self.config.worker_id.clone(),
            at: self.now(),
            sinks,
        })
    }
}

fn panic_text(p: Box<dyn std::any::Any + Send>) -> String {
    let text = if let Some(s) = p.downcast_ref::<&str>() {
        (*s).to_owned()
    } else if let Some(s) = p.downcast_ref::<String>() {
        s.clone()
    } else {
        "non-text panic payload".to_owned()
    };
    bound_text(&text, MAX_ERROR_CHARS)
}

enum BuildError {
    Permanent(String),
    Store(StateError),
}
