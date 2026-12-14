//! `GET /v1/events/stream`: the live stream.

use std::collections::HashMap;
use std::convert::Infallible;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Extension;
use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::response::sse::{Event, Sse};
use axum::response::{IntoResponse, Response};
use futures::StreamExt;
use sfd_contracts::TenantId;
use sfd_state::{ChangeEntry, ChangeFeed, FeedRead, Store};
use tokio::sync::{Notify, broadcast, mpsc};
use tokio_stream::wrappers::ReceiverStream;

use crate::auth::Principal;
use crate::dto::{StreamChange, StreamHeartbeat, StreamParams, StreamReady, StreamReset};
use crate::error::{ApiError, ErrorCode};
use crate::state::{AppState, StreamConfig};

const CATCH_UP_BATCH: u32 = 500;

/// Shared poller of the change feed.
pub struct FeedHub {
    store: Store,
    tenant: TenantId,
    tx: broadcast::Sender<Arc<ChangeEntry>>,
    notify: Arc<Notify>,
    started: AtomicBool,
}

impl FeedHub {
    pub fn new(store: Store, tenant: TenantId) -> Self {
        let (tx, _) = broadcast::channel(1024);
        Self {
            store,
            tenant,
            tx,
            notify: Arc::new(Notify::new()),
            started: AtomicBool::new(false),
        }
    }

    /// Wakes the poller now (the API calls this after its own writes).
    pub fn notify(&self) {
        self.notify.notify_one();
    }

    fn ensure_started(&self, poll: Duration, shutdown: tokio_util::sync::CancellationToken) {
        if self.started.swap(true, Ordering::SeqCst) {
            return;
        }
        let store = self.store.clone();
        let tenant = self.tenant.clone();
        let tx = self.tx.clone();
        let notify = self.notify.clone();
        tokio::spawn(async move {
            let mut cursor = match store.read().await {
                Ok(mut db) => ChangeFeed::head(&mut db, &tenant).await.unwrap_or(0),
                Err(_) => 0,
            };
            loop {
                tokio::select! {
                    _ = shutdown.cancelled() => break,
                    _ = notify.notified() => {}
                    _ = tokio::time::sleep(poll) => {}
                }
                loop {
                    let read = match store.read().await {
                        Ok(mut db) => {
                            ChangeFeed::read_after(&mut db, &tenant, cursor, CATCH_UP_BATCH).await
                        }
                        Err(e) => Err(e),
                    };
                    match read {
                        Ok(FeedRead::Entries {
                            entries,
                            next_cursor,
                            ..
                        }) => {
                            let n = entries.len();
                            for e in entries {
                                let _ = tx.send(Arc::new(e));
                            }
                            cursor = next_cursor;
                            if n < CATCH_UP_BATCH as usize {
                                break;
                            }
                        }
                        Ok(FeedRead::HistoryUnavailable { head, .. }) => {
                            cursor = head;
                            break;
                        }
                        Err(e) => {
                            tracing::warn!(target: "sfd_api", error = %e, "change feed poll failed");
                            break;
                        }
                    }
                }
            }
        });
    }
}

/// Concurrent stream accounting.
pub struct StreamRegistry {
    config: StreamConfig,
    counts: Mutex<(usize, HashMap<String, usize>)>,
}

/// Releases a stream slot on drop.
pub struct StreamSlot {
    registry: Arc<crate::state::Inner>,
    key: String,
}

impl Drop for StreamSlot {
    fn drop(&mut self) {
        let mut c = self.registry.streams.counts.lock().expect("streams");
        c.0 = c.0.saturating_sub(1);
        if let Some(n) = c.1.get_mut(&self.key) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                c.1.remove(&self.key);
            }
        }
        self.registry
            .metrics
            .streams_active
            .fetch_sub(1, Ordering::Relaxed);
    }
}

impl StreamRegistry {
    pub fn new(config: StreamConfig) -> Self {
        Self {
            config,
            counts: Mutex::new((0, HashMap::new())),
        }
    }

    fn acquire(state: &AppState, key: &str) -> Result<StreamSlot, ApiError> {
        let reg = &state.streams;
        let mut c = reg.counts.lock().expect("streams");
        let mine = c.1.get(key).copied().unwrap_or(0);
        if c.0 >= reg.config.max_total || mine >= reg.config.max_per_identity {
            return Err(ApiError::new(
                axum::http::StatusCode::TOO_MANY_REQUESTS,
                ErrorCode::TooManyStreams,
                "too many concurrent live streams",
            ));
        }
        c.0 += 1;
        *c.1.entry(key.to_owned()).or_default() += 1;
        state.metrics.streams_active.fetch_add(1, Ordering::Relaxed);
        Ok(StreamSlot {
            registry: state.0.clone(),
            key: key.to_owned(),
        })
    }
}

/// Whether `principal` may receive `entry`.
pub fn permitted(principal: &Principal, entry: &ChangeEntry) -> bool {
    if principal.findings_only() && entry.subject_type != "finding" {
        return false;
    }
    principal.effective_role().satisfies(entry.min_role)
}

/// The `change` event (only for changes within the caller's clearance).
pub fn change_view(e: &ChangeEntry, cursor: String) -> StreamChange {
    StreamChange {
        cursor,
        recorded_at: e.recorded_at,
        kind: e.kind.clone(),
        subject_type: e.subject_type.clone(),
        subject_id: e.subject_id.clone(),
        revision: e.revision,
        pack_id: e.pack_id.as_ref().map(|p| p.to_string()),
        severity: e.severity,
        status: e.status.clone(),
        classification: e.classification,
    }
}

fn change_event(e: &ChangeEntry, cursor: String) -> Event {
    Event::default()
        .id(cursor.clone())
        .event("change")
        .json_data(change_view(e, cursor))
        .unwrap_or_default()
}

fn seal_position(state: &AppState, principal: &Principal, seq: u64) -> String {
    let mut nonce = [0u8; 12];
    getrandom::fill(&mut nonce).expect("OS randomness");
    let mut data = seq.to_be_bytes().to_vec();
    let aad = format!("stream|{}", principal.key());
    state
        .cursor_key
        .seal_in_place_append_tag(
            ring::aead::Nonce::assume_unique_for_key(nonce),
            ring::aead::Aad::from(aad.as_bytes()),
            &mut data,
        )
        .expect("seal");
    let mut out = nonce.to_vec();
    out.extend_from_slice(&data);
    format!("p1{}", hex::encode(out))
}

fn open_position(state: &AppState, principal: &Principal, token: &str) -> Option<u64> {
    if token.len() > 256 {
        return None;
    }
    let raw = hex::decode(token.strip_prefix("p1")?).ok()?;
    if raw.len() != 12 + 8 + 16 {
        return None;
    }
    let (nonce, rest) = raw.split_at(12);
    let mut data = rest.to_vec();
    let aad = format!("stream|{}", principal.key());
    let plain = state
        .cursor_key
        .open_in_place(
            ring::aead::Nonce::assume_unique_for_key(nonce.try_into().ok()?),
            ring::aead::Aad::from(aad.as_bytes()),
            &mut data,
        )
        .ok()?;
    Some(u64::from_be_bytes(plain.try_into().ok()?))
}

fn named<T: serde::Serialize>(name: &str, value: &T) -> Event {
    Event::default()
        .event(name)
        .json_data(value)
        .unwrap_or_default()
}

/// Handler.
pub async fn stream(
    State(state): State<AppState>,
    Extension(principal): Extension<Arc<Principal>>,
    headers: HeaderMap,
    Query(params): Query<StreamParams>,
) -> Response {
    let given = match headers.get("last-event-id") {
        Some(v) => Some(v.to_str().unwrap_or_default().trim().to_owned()),
        None => params.cursor,
    };
    let (resume, invalid) = match given.as_deref() {
        None => (None, false),
        Some("start") => (Some(0), false),
        Some(t) => match open_position(&state, &principal, t) {
            Some(seq) => (Some(seq), false),
            None => (None, true),
        },
    };
    let slot = match StreamRegistry::acquire(&state, &principal.key()) {
        Ok(s) => s,
        Err(e) => return e.into_response(),
    };
    let cfg = state.config.stream;
    state
        .hub
        .ensure_started(cfg.poll_interval, state.shutdown.clone());
    let (out, rx) = mpsc::channel::<Event>(cfg.client_buffer.max(1));
    let live = state.hub.tx.subscribe();
    let health = state.control.subscribe_health();
    tokio::spawn(run_client(
        state.clone(),
        principal,
        (resume, invalid),
        out,
        live,
        health,
        slot,
    ));
    let body = ReceiverStream::new(rx).map(Ok::<_, Infallible>);
    let mut resp = Sse::new(body).into_response();
    resp.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    resp.headers_mut().insert(
        "x-accel-buffering",
        axum::http::HeaderValue::from_static("no"),
    );
    resp
}

/// Why a client loop ended.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum End {
    ClientGone,
    Slow,
    Invalid,
    Shutdown,
    StoreError,
}

struct Client {
    state: AppState,
    principal: Arc<Principal>,
    out: mpsc::Sender<Event>,
    cursor: u64,
    slow_timeout: Duration,
}

impl Client {
    async fn emit(&self, ev: Event) -> Result<(), End> {
        match self.out.send_timeout(ev, self.slow_timeout).await {
            Ok(()) => Ok(()),
            Err(mpsc::error::SendTimeoutError::Timeout(_)) => {
                self.state
                    .metrics
                    .streams_slow_disconnected
                    .fetch_add(1, Ordering::Relaxed);
                Err(End::Slow)
            }
            Err(mpsc::error::SendTimeoutError::Closed(_)) => Err(End::ClientGone),
        }
    }

    fn position(&self, seq: u64) -> String {
        seal_position(&self.state, &self.principal, seq)
    }

    async fn deliver(&mut self, e: &ChangeEntry) -> Result<(), End> {
        let clearance = self.principal.clearance(&self.state);
        if permitted(&self.principal, e) && crate::clearance::visible(e.classification, clearance) {
            let cursor = self.position(e.seq);
            self.emit(change_event(e, cursor)).await?;
        }
        self.cursor = e.seq;
        Ok(())
    }

    async fn catch_up(&mut self) -> Result<(), End> {
        loop {
            let read = match self.state.store.read().await {
                Ok(mut db) => {
                    ChangeFeed::read_after(
                        &mut db,
                        self.state.tenant(),
                        self.cursor,
                        CATCH_UP_BATCH,
                    )
                    .await
                }
                Err(e) => Err(e),
            };
            match read {
                Ok(FeedRead::Entries { entries, .. }) => {
                    let n = entries.len();
                    for e in &entries {
                        self.deliver(e).await?;
                    }
                    if n < CATCH_UP_BATCH as usize {
                        return Ok(());
                    }
                }
                Ok(FeedRead::HistoryUnavailable { head, .. }) => {
                    self.emit(named(
                        "reset",
                        &StreamReset {
                            reason: "history_unavailable".into(),
                            cursor: self.position(head),
                        },
                    ))
                    .await?;
                    self.cursor = head;
                    return Ok(());
                }
                Err(e) => {
                    tracing::warn!(target: "sfd_api", error = %e, "stream catch-up failed");
                    return Err(End::StoreError);
                }
            }
        }
    }
}

async fn run_client(
    state: AppState,
    principal: Arc<Principal>,
    (resume, invalid): (Option<u64>, bool),
    out: mpsc::Sender<Event>,
    mut live: broadcast::Receiver<Arc<ChangeEntry>>,
    mut health: broadcast::Receiver<crate::control::HealthChange>,
    _slot: StreamSlot,
) -> End {
    let cfg = state.config.stream;
    let head = match state.store.read().await {
        Ok(mut db) => ChangeFeed::head(&mut db, state.tenant()).await.unwrap_or(0),
        Err(_) => return End::StoreError,
    };
    let mut client = Client {
        cursor: resume.unwrap_or(head),
        state: state.clone(),
        principal,
        out,
        slow_timeout: cfg.slow_client_timeout,
    };
    let ready = Event::default()
        .retry(Duration::from_secs(3))
        .event("ready")
        .json_data(StreamReady {
            cursor: client.position(client.cursor),
            head: client.position(head),
            heartbeat_seconds: cfg.heartbeat.as_secs().max(1),
        })
        .unwrap_or_default();
    let result: Result<(), End> = async {
        client.emit(ready).await?;
        if invalid {
            client
                .emit(named(
                    "reset",
                    &StreamReset {
                        reason: "cursor_invalid".into(),
                        cursor: client.position(head),
                    },
                ))
                .await?;
        }
        client.catch_up().await?;
        let mut beat =
            tokio::time::interval_at(tokio::time::Instant::now() + cfg.heartbeat, cfg.heartbeat);
        loop {
            tokio::select! {
                _ = state.shutdown.cancelled() => return Err(End::Shutdown),
                _ = client.out.closed() => return Err(End::ClientGone),
                msg = live.recv() => match msg {
                    Ok(e) => {
                        if e.seq <= client.cursor {
                            continue;
                        }
                        if e.seq == client.cursor + 1 {
                            client.deliver(&e).await?;
                        } else {
                            client.catch_up().await?;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => client.catch_up().await?,
                    Err(broadcast::error::RecvError::Closed) => return Err(End::Shutdown),
                },
                h = health.recv() => match h {
                    Ok(mut h) => {
                        h.problems = h.problems.iter().map(|p| crate::handlers::bound_text(p)).collect();
                        h.problem_details = crate::handlers::health::bound_problems(&h.problem_details);
                        if client.principal.effective_role() != sfd_state::Role::Administrator {
                            crate::handlers::health::restrict_worker_text(
                                &mut h.problems,
                                &mut h.problem_details,
                                &mut [],
                            );
                        }
                        client.emit(named("health", &h)).await?
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => {}
                    Err(broadcast::error::RecvError::Closed) => {
                        health = tokio::sync::broadcast::channel(1).1;
                    }
                },
                _ = beat.tick() => {
                    if !client.principal.still_valid(&client.state).await {
                        return Err(End::Invalid);
                    }
                    client.catch_up().await?;
                    client.emit(named("heartbeat", &StreamHeartbeat {
                        at: client.state.now(),
                        cursor: client.position(client.cursor),
                    })).await?;
                }
            }
        }
    }
    .await;
    match result {
        Ok(()) => End::ClientGone,
        Err(e) => {
            tracing::debug!(target: "sfd_api", end = ?e, "stream ended");
            e
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn slow_client_is_disconnected_without_blocking() {
        let (out, _rx) = mpsc::channel::<Event>(1);
        out.send(Event::default()).await.unwrap();
        let r = out
            .send_timeout(Event::default(), Duration::from_millis(20))
            .await;
        assert!(matches!(r, Err(mpsc::error::SendTimeoutError::Timeout(_))));
    }
}
