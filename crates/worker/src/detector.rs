//! [`WorkerDetector`]: an [`sfd_plugins::Detector`] whose logic runs in a supervised worker
//! process.

use std::collections::BTreeMap;
use std::sync::atomic::Ordering;

use async_trait::async_trait;
use prost::Message;
use sfd_plugins::{
    Detector, DetectorDescriptor, DetectorInput, ObservationDraft, PluginError, ScopedState,
};
use tokio::time::Instant;

use crate::convert::{
    StateView, check_response_shape, draft_from_proto, event_to_proto, gap_anchors, gap_to_proto,
    nanos,
};
use crate::error::WorkerError;
use crate::proto;
use crate::supervisor::WorkerSupervisor;

tokio::task_local! {
    static CALL_DEADLINE: Instant;
}

pub async fn with_call_deadline<F: std::future::Future>(deadline: Instant, fut: F) -> F::Output {
    CALL_DEADLINE.scope(deadline, fut).await
}

fn call_deadline() -> Option<Instant> {
    CALL_DEADLINE.try_with(|d| *d).ok()
}

const SCAN_PAGE: usize = 512;
const REQUEST_SLACK: usize = 4 * 1024;

/// A detector served by a worker process.
pub struct WorkerDetector {
    supervisor: WorkerSupervisor,
    descriptor: DetectorDescriptor,
    call: tokio::sync::Mutex<()>,
}

impl std::fmt::Debug for WorkerDetector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WorkerDetector")
            .field("id", &self.descriptor.id)
            .field("version", &self.descriptor.version)
            .finish_non_exhaustive()
    }
}

struct CallGuard<'a> {
    supervisor: &'a WorkerSupervisor,
    generation: u64,
    armed: bool,
}

impl Drop for CallGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.supervisor.condemn(
                self.generation,
                "killed: the host abandoned a call in flight",
            );
        }
    }
}

impl WorkerDetector {
    pub fn new(supervisor: WorkerSupervisor) -> Self {
        Self {
            descriptor: supervisor.descriptor().detector.clone(),
            supervisor,
            call: tokio::sync::Mutex::new(()),
        }
    }

    pub fn supervisor(&self) -> &WorkerSupervisor {
        &self.supervisor
    }

    async fn load_state(&self, state: &mut dyn ScopedState) -> Result<StateView, WorkerError> {
        let desc = self.supervisor.descriptor();
        let mut entries = BTreeMap::new();
        let mut bytes = 0usize;
        for prefix in &desc.state_prefixes {
            let mut after: Option<String> = None;
            loop {
                let page = state
                    .scan(prefix, after.as_deref(), SCAN_PAGE)
                    .await
                    .map_err(|e| WorkerError::State(format!("reading state: {e}")))?;
                let Some((last, _)) = page.last() else {
                    break;
                };
                let last = last.clone();
                for (k, v) in page {
                    if !k.starts_with(prefix.as_str()) {
                        continue;
                    }
                    bytes += k.len() + v.len();
                    entries.insert(k, v);
                }
                if entries.len() > desc.max_state_keys || bytes > desc.max_state_bytes {
                    return Err(WorkerError::State(format!(
                        "the committed state exceeds the detector's bounds ({} keys / {} bytes)",
                        desc.max_state_keys, desc.max_state_bytes
                    )));
                }
                after = Some(last);
            }
        }
        Ok(StateView::new(entries))
    }

    async fn run(
        &self,
        input: &DetectorInput<'_>,
        state: &mut dyn ScopedState,
        deadline: Instant,
    ) -> Result<Vec<ObservationDraft>, WorkerError> {
        let sup = &self.supervisor;
        let desc = sup.descriptor();
        let cfg = sup.config();
        let limits = &cfg.limits;

        let base = self.load_state(state).await?;
        let events = input
            .events
            .iter()
            .map(|e| event_to_proto(e, desc.needs_payload))
            .collect::<Result<Vec<_>, _>>()?;
        let gaps = input
            .gaps
            .iter()
            .map(gap_to_proto)
            .collect::<Result<Vec<_>, _>>()?;
        let anchors = gap_anchors(input.events, input.gaps);
        let now = nanos(input.clock.now(), "clock")?;

        let live = sup.wait_ready(deadline).await?;
        let mut guard = CallGuard {
            supervisor: sup,
            generation: live.generation,
            armed: false,
        };
        let mut client = live.data.clone();

        let mut view = base.clone();
        let mut drafts = Vec::new();
        let mut writes = 0usize;
        let mut next_event = 0usize;
        let mut first = true;
        while first || next_event < events.len() {
            let mut req = proto::DetectRequest {
                tenant_id: input.tenant.to_string(),
                clock_now_unix_nanos: now,
                events: Vec::new(),
                gaps: Vec::new(),
                state: view.to_proto(),
                request_id: sup.shared.request_ids.fetch_add(1, Ordering::Relaxed),
            };
            if first {
                req.gaps.extend(
                    gaps.iter()
                        .zip(&anchors)
                        .filter(|(_, a)| a.is_none())
                        .map(|(g, _)| g.clone()),
                );
            }
            let mut size = req.encoded_len();
            if size + REQUEST_SLACK > limits.max_request_bytes {
                return Err(WorkerError::RequestTooLarge(format!(
                    "state and gaps alone encode to {size} bytes, more than max_request_bytes \
                     {}",
                    limits.max_request_bytes
                )));
            }
            while next_event < events.len() && req.events.len() < limits.max_events_per_request {
                let ev = &events[next_event];
                let attached: Vec<&proto::DataGap> = gaps
                    .iter()
                    .zip(&anchors)
                    .filter(|(_, a)| **a == Some(next_event))
                    .map(|(g, _)| g)
                    .collect();
                let add = ev.encoded_len()
                    + 8
                    + attached.iter().map(|g| g.encoded_len() + 8).sum::<usize>();
                if size + add + REQUEST_SLACK > limits.max_request_bytes {
                    if req.events.is_empty() {
                        return Err(WorkerError::RequestTooLarge(format!(
                            "event {} does not fit in max_request_bytes {} with the current \
                             state",
                            ev.event_id, limits.max_request_bytes
                        )));
                    }
                    break;
                }
                size += add;
                req.events.push(ev.clone());
                req.gaps.extend(attached.into_iter().cloned());
                next_event += 1;
            }
            first = false;

            // No grpc-timeout header: the deadline is enforced here, so that its expiry always
            // takes the kill-and-restart path below (a worker cannot be interrupted).
            let request = tonic::Request::new(req);
            guard.armed = true;
            let result = tokio::time::timeout_at(deadline, client.detect_raw(request)).await;
            guard.armed = false;
            let resp = match result {
                Err(_) => {
                    sup.condemn(live.generation, "killed: a call ran into its deadline");
                    return Err(WorkerError::Timeout(limits.call_timeout_ms));
                }
                Ok(Err(status)) => {
                    let message = format!(
                        "{:?}: {}",
                        status.code(),
                        crate::convert::sanitize(
                            status.message(),
                            crate::convert::MAX_REFUSAL_CHARS
                        )
                    );
                    match status.code() {
                        tonic::Code::OutOfRange | tonic::Code::ResourceExhausted => {
                            return Err(WorkerError::InvalidResponse(format!(
                                "{message} (max_response_bytes {})",
                                limits.max_response_bytes
                            )));
                        }
                        tonic::Code::Unavailable
                        | tonic::Code::Unknown
                        | tonic::Code::Cancelled
                        | tonic::Code::Aborted => {
                            sup.settle(live.generation, std::time::Duration::from_millis(500))
                                .await;
                            if !sup.is_ready_generation(live.generation) {
                                return Err(WorkerError::Crashed(message));
                            }
                        }
                        _ => {}
                    }
                    return Err(WorkerError::Rpc(message));
                }
                Ok(Ok(r)) => {
                    let body = r.into_inner();
                    check_response_shape(
                        &body,
                        limits.max_drafts_per_batch.saturating_sub(drafts.len()),
                        limits.max_writes_per_batch.saturating_sub(writes),
                        limits,
                    )?;
                    proto::DetectResponse::decode(body).map_err(|e| {
                        WorkerError::InvalidResponse(format!("undecodable DetectResponse: {e}"))
                    })?
                }
            };
            if drafts.len() + resp.drafts.len() > limits.max_drafts_per_batch {
                return Err(WorkerError::InvalidResponse(format!(
                    "more than {} drafts in one batch",
                    limits.max_drafts_per_batch
                )));
            }
            writes += resp.writes.len();
            if writes > limits.max_writes_per_batch {
                return Err(WorkerError::InvalidResponse(format!(
                    "state write budget exceeded: more than {} writes in one batch",
                    limits.max_writes_per_batch
                )));
            }
            for d in &resp.drafts {
                drafts.push(draft_from_proto(d, &self.descriptor.signals, limits)?);
            }
            view.apply(&resp.writes, desc, limits)?;
            if !resp.diagnostics_json.is_empty() {
                let diag = (resp.diagnostics_json.len() <= limits.max_diagnostics_bytes)
                    .then(|| serde_json::from_str::<serde_json::Value>(&resp.diagnostics_json).ok())
                    .flatten();
                crate::supervisor_stats(sup, |s| s.worker_diagnostics = diag);
            }
        }
        drop(guard);

        for (key, value) in view.diff(&base) {
            match value {
                Some(v) => state.put(&key, &v).await,
                None => state.delete(&key).await.map(|_| ()),
            }
            .map_err(|e| WorkerError::State(format!("writing state: {e}")))?;
        }
        Ok(drafts)
    }
}

impl WorkerDetector {
    pub async fn evaluate_until(
        &self,
        input: &DetectorInput<'_>,
        state: &mut dyn ScopedState,
        deadline: Option<Instant>,
    ) -> Result<Vec<ObservationDraft>, WorkerError> {
        let _one = self.call.lock().await;
        let own = Instant::now() + self.supervisor.config().limits.call_timeout();
        let deadline = deadline.map_or(own, |d| d.min(own));
        let result = if deadline <= Instant::now() {
            Err(WorkerError::DeadlinePassed)
        } else {
            self.run(input, state, deadline).await
        };
        crate::supervisor_stats(&self.supervisor, |s| {
            s.calls += 1;
            if let Err(e) = &result {
                s.failed_calls += 1;
                s.last_error = Some(e.to_string());
                s.last_failure_cause = Some(e.cause());
                *s.failures_by_cause.entry(e.cause()).or_default() += 1;
            }
        });
        if let Err(e) = &result {
            tracing::warn!(detector = %self.descriptor.id, cause = %e.cause(), error = %e,
                "worker detector call failed");
        }
        result
    }
}

#[async_trait]
impl Detector for WorkerDetector {
    fn descriptor(&self) -> &DetectorDescriptor {
        &self.descriptor
    }

    fn diagnostics(&self) -> Option<serde_json::Value> {
        serde_json::to_value(self.supervisor.health()).ok()
    }

    async fn evaluate(
        &self,
        input: &DetectorInput<'_>,
        state: &mut dyn ScopedState,
    ) -> Result<Vec<ObservationDraft>, PluginError> {
        let deadline = call_deadline();
        self.evaluate_until(input, state, deadline)
            .await
            .map_err(WorkerError::into_plugin_error)
    }
}
