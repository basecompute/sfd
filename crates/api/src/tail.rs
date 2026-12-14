//! `GET /v1/events/tail`: a live, bounded, sampled, rate-limited, classification-gated view of
//! incoming events.

use std::collections::HashMap;
use std::convert::Infallible;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};

use axum::Extension;
use axum::extract::{RawQuery, State};
use axum::response::sse::{Event, Sse};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Utc};
use futures::StreamExt;
use serde::Serialize;
use serde_json::{Value, json};
use sfd_contracts::{Classification, EntityId, EntityRef, EntityType};
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use utoipa::{IntoParams, ToSchema};

use crate::auth::Principal;
use crate::control::{EventTailFilter, EventTailLimits, TailEvent, TailItem, Timeliness};
use crate::error::{ApiError, ApiResult, ErrorCode};
use crate::handlers::{control, parse_enum, query_pairs, single, values};
use crate::limits::{Limiter, Rate};
use crate::middleware::RequestCtx;
use crate::state::AppState;

/// Query parameters (documentation). Lists accept repeated keys or comma-separated values.
#[derive(Debug, Clone, Default, IntoParams)]
#[into_params(parameter_in = Query)]
#[allow(dead_code)]
pub struct TailParams {
    /// Source ids (at most 20).
    pub source: Option<Vec<String>>,
    /// Event kinds; a kind ending in `.` or `*` is a prefix (at most 20).
    pub kind: Option<Vec<String>>,
    /// With `entity_id`: events concerning this entity.
    pub entity_type: Option<String>,
    pub entity_id: Option<String>,
    #[param(value_type = Option<Vec<Timeliness>>)]
    pub timeliness: Option<Vec<String>>,
    /// Case-insensitive substring of the attribute rendering (at most 100 characters).
    pub q: Option<String>,
    /// Requested events per second (1 to the server maximum, default the maximum).
    pub max_rate: Option<u32>,
    /// Backfill size (0 to the server maximum, default the maximum).
    pub backfill: Option<u32>,
}

/// An entity as the tail shows it; `id` is `null` when withheld.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct TailEntity {
    #[serde(rename = "type")]
    pub entity_type: String,
    pub id: Option<String>,
}

/// One event in a batch. All text is untrusted data.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct TailEventView {
    pub event_id: String,
    pub source_id: String,
    pub kind: String,
    pub event_time: DateTime<Utc>,
    pub ingest_time: DateTime<Utc>,
    pub entities: Vec<TailEntity>,
    pub timeliness: Timeliness,
    #[schema(value_type = crate::schema::Classification)]
    pub classification: Classification,
    /// The complete attributes (any JSON value, normally an object). `null` when withheld or
    /// when truncated (then `attributes_preview` holds the prefix).
    pub attributes: Option<Value>,
    /// Set exactly when the attributes were over the attribute bound: a prefix of their
    /// canonical JSON rendering, at most `limits.max_attribute_bytes` bytes, cut at a character
    /// boundary. Plain text, not parseable JSON. `null` otherwise.
    pub attributes_preview: Option<String>,
    /// The attributes were over the bound: `attributes` is `null` and `attributes_preview` is
    /// set.
    pub attributes_truncated: bool,
    /// Size of the full attributes in bytes (even when truncated).
    pub original_size_bytes: u64,
    pub loop_guard: bool,
}

/// `backfill` and `events` messages.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct TailBatch {
    pub backfill: bool,
    pub items: Vec<TailEventView>,
}

/// `ready`: effective limits and filter.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct TailReady {
    pub limits: EventTailLimits,
    pub max_backfill: u32,
    pub batch_interval_ms: u64,
    pub status_interval_ms: u64,
    pub heartbeat_seconds: u64,
    pub filter: EventTailFilter,
    #[schema(value_type = crate::schema::Classification)]
    pub clearance: Classification,
}

/// `status`: counts since the stream opened, and current rates.
///
/// A *matching* event passes this stream's filter. Every count runs from the moment the
/// stream opened, `elapsed_seconds` ago, and these hold in every status:
///
/// * `matched = offered + dropped_upstream` (what arrived at the sources and matched);
/// * `offered = delivered + dropped_rate_limit` (what reached this API, after the runtime's
///   sampling and overload drops; pending events are flushed before each status);
/// * `dropped = dropped_upstream + dropped_rate_limit`, so `matched = delivered + dropped`;
/// * for a steady source, `source_rate_per_second * elapsed_seconds ≈ matched`.
///
/// The runtime reports its drops at least once a second, so `dropped_upstream` (and with it
/// `matched`) lags by at most one report: events offered since the latest report count as
/// matched and offered, their upstream drops arrive with the next report.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct TailStatusView {
    pub at: DateTime<Utc>,
    /// Seconds since the stream opened: the interval every count covers.
    pub elapsed_seconds: f64,
    /// Matching events that arrived at the sources: `offered + dropped_upstream`.
    pub matched: u64,
    /// Matching events the runtime handed to this API (after its sampling and overload
    /// drops): `delivered + dropped_rate_limit`.
    pub offered: u64,
    /// Events sent to this client (including metadata-only ones).
    pub delivered: u64,
    /// `dropped_upstream + dropped_rate_limit`.
    pub dropped: u64,
    /// Matching events the runtime sampled away or dropped on overload, as reported so far.
    pub dropped_upstream: u64,
    /// Offered events over this stream's events-per-second or bytes-per-second budget.
    pub dropped_rate_limit: u64,
    /// The runtime's sampling ratio as of its latest report: the fraction of matching events
    /// it passes when not overloaded (1.0 = all). Overload drops are not in it; the overall
    /// fraction reaching this API is `offered / matched`.
    pub sampling_ratio: f64,
    /// Matching events per second arriving at the sources (before sampling and drops),
    /// measured between the runtime's two latest reports (the first: from the stream opening
    /// to the first report) as `(offered + dropped_upstream)` growth over that time. `null`
    /// until the first report: not measured yet (never a placeholder 0).
    pub source_rate_per_second: Option<f64>,
    /// Length in seconds of the interval `source_rate_per_second` was measured over; `null`
    /// with it.
    pub source_rate_interval_seconds: Option<f64>,
    /// The runtime's own estimate of events per second arriving at this stream's sources, of
    /// every kind and before any other filter (context: "20,000 per second arrive, 3,000
    /// match"). `null` until the first report or when the runtime does not know.
    pub source_total_rate_per_second: Option<f64>,
    /// Events per second delivered to this client since the previous status (from the
    /// stream opening for the first).
    pub delivered_rate_per_second: f64,
}

/// Concurrent tail accounting.
#[derive(Default)]
pub struct TailRegistry {
    counts: Mutex<(usize, HashMap<String, usize>)>,
}

pub struct TailSlot {
    state: AppState,
    key: String,
}

impl Drop for TailSlot {
    fn drop(&mut self) {
        let mut c = self.state.tails.counts.lock().expect("tails");
        c.0 = c.0.saturating_sub(1);
        if let Some(n) = c.1.get_mut(&self.key) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                c.1.remove(&self.key);
            }
        }
        self.state
            .metrics
            .tail_active
            .fetch_sub(1, Ordering::Relaxed);
    }
}

impl TailRegistry {
    fn acquire(state: &AppState, key: &str) -> ApiResult<TailSlot> {
        let cfg = state.config.tail;
        let mut c = state.tails.counts.lock().expect("tails");
        if c.0 >= cfg.max_total || c.1.get(key).copied().unwrap_or(0) >= cfg.max_per_identity {
            return Err(ApiError::new(
                axum::http::StatusCode::TOO_MANY_REQUESTS,
                ErrorCode::TooManyStreams,
                "too many concurrent event tails",
            ));
        }
        c.0 += 1;
        *c.1.entry(key.to_owned()).or_default() += 1;
        state.metrics.tail_active.fetch_add(1, Ordering::Relaxed);
        Ok(TailSlot {
            state: state.clone(),
            key: key.to_owned(),
        })
    }
}

/// Rate-bounded audit of tail access.
pub struct TailAuditor {
    budget: Limiter,
    suppressed: Mutex<u64>,
}

impl Default for TailAuditor {
    fn default() -> Self {
        Self {
            budget: Limiter::new(Rate::new(30, 30), 16),
            suppressed: Mutex::new(0),
        }
    }
}

impl TailAuditor {
    async fn record(&self, state: &AppState, actor: &str, action: &str, mut detail: Value) {
        if !self.budget.check("all", state.limiters.now()).allowed {
            *self.suppressed.lock().expect("tail audit") += 1;
            return;
        }
        let suppressed = std::mem::take(&mut *self.suppressed.lock().expect("tail audit"));
        detail["suppressed"] = json!(suppressed);
        if let Err(e) = crate::audit::append(state, actor, action, "telemetry/tail", detail).await {
            tracing::warn!(target: "sfd_api", error = %e, "tail audit failed");
        }
    }
}

fn valid_kind(k: &str) -> bool {
    let k = k.trim_end_matches('*');
    !k.is_empty()
        && k.len() <= 128
        && k.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
}

fn parse_filter(state: &AppState, raw: Option<&str>) -> ApiResult<(EventTailFilter, u32, u32)> {
    let cfg = state.config.tail;
    let pairs = query_pairs(raw)?;
    let sources = values(&pairs, "source");
    if sources.len() > 20 {
        return Err(ApiError::invalid_field("source", "at most 20 sources"));
    }
    for s in &sources {
        sfd_contracts::SourceId::new(s.clone())
            .map_err(|_| ApiError::invalid_field("source", "invalid source id"))?;
    }
    let kinds = values(&pairs, "kind");
    if kinds.len() > 20 {
        return Err(ApiError::invalid_field("kind", "at most 20 kinds"));
    }
    if kinds.iter().any(|k| !valid_kind(k)) {
        return Err(ApiError::invalid_field(
            "kind",
            "kinds are dotted names, optionally ending in `.` or `*`",
        ));
    }
    let timeliness = values(&pairs, "timeliness")
        .iter()
        .map(|t| parse_enum::<Timeliness>("timeliness", t))
        .collect::<ApiResult<Vec<_>>>()?;
    let entity = match (single(&pairs, "entity_type"), single(&pairs, "entity_id")) {
        (Some(t), Some(i)) => Some(EntityRef {
            entity_type: EntityType::new(t)
                .map_err(|_| ApiError::invalid_field("entity_type", "invalid entity type"))?,
            id: EntityId::new(i)
                .map_err(|_| ApiError::invalid_field("entity_id", "invalid entity id"))?,
        }),
        (None, None) => None,
        _ => {
            return Err(ApiError::invalid_field(
                "entity_id",
                "entity_type and entity_id go together",
            ));
        }
    };
    let contains = match single(&pairs, "q") {
        Some(q) if q.chars().count() > 100 || q.chars().any(char::is_control) => {
            return Err(ApiError::invalid_field(
                "q",
                "q is at most 100 characters without control characters",
            ));
        }
        Some(q) if q.trim().is_empty() => None,
        other => other,
    };
    let num = |key: &str| -> ApiResult<Option<u32>> {
        single(&pairs, key)
            .map(|v| {
                v.parse::<u32>()
                    .map_err(|_| ApiError::invalid_field(key, format!("{key} must be a number")))
            })
            .transpose()
    };
    let rate = match num("max_rate")? {
        Some(0) => {
            return Err(ApiError::invalid_field(
                "max_rate",
                "max_rate is at least 1",
            ));
        }
        Some(r) => r.min(cfg.max_events_per_second),
        None => cfg.max_events_per_second,
    };
    let backfill = num("backfill")?
        .unwrap_or(cfg.max_backfill)
        .min(cfg.max_backfill);
    Ok((
        EventTailFilter {
            sources,
            kinds,
            entity,
            timeliness,
            contains,
            max_classification: None,
        },
        rate.max(1),
        backfill,
    ))
}

/// The caller's view of one event (only events within the caller's clearance reach it).
pub fn view(e: TailEvent, max_attribute_bytes: u32) -> TailEventView {
    let entities = e
        .entities
        .iter()
        .map(|r| TailEntity {
            entity_type: r.entity_type.to_string(),
            id: Some(r.id.to_string()),
        })
        .collect();
    let bound = |text: &str| -> String {
        let mut cut = (max_attribute_bytes as usize).min(text.len());
        while !text.is_char_boundary(cut) {
            cut -= 1;
        }
        text[..cut].to_owned()
    };
    let (attributes, preview) = match e.attributes {
        Value::String(prefix) if e.attributes_truncated => (None, Some(bound(&prefix))),
        v => {
            let text = serde_json::to_string(&v).unwrap_or_default();
            if e.attributes_truncated || text.len() > max_attribute_bytes as usize {
                (None, Some(bound(&text)))
            } else {
                (Some(v), None)
            }
        }
    };
    TailEventView {
        event_id: e.event_id,
        source_id: e.source_id,
        kind: e.kind,
        event_time: e.event_time,
        ingest_time: e.ingest_time,
        entities,
        timeliness: e.timeliness,
        classification: e.classification,
        attributes,
        attributes_truncated: preview.is_some(),
        attributes_preview: preview,
        original_size_bytes: e.original_size_bytes,
        loop_guard: e.loop_guard,
    }
}

struct Bucket {
    capacity: f64,
    tokens: f64,
    per_sec: f64,
    last: tokio::time::Instant,
}

impl Bucket {
    fn new(per_sec: u32) -> Self {
        let c = f64::from(per_sec.max(1));
        Self {
            capacity: c,
            tokens: c,
            per_sec: c,
            last: tokio::time::Instant::now(),
        }
    }
    fn refill(&mut self) {
        let now = tokio::time::Instant::now();
        self.tokens =
            (self.tokens + (now - self.last).as_secs_f64() * self.per_sec).min(self.capacity);
        self.last = now;
    }
}

fn named<T: Serialize>(name: &str, v: &T) -> Event {
    Event::default()
        .event(name)
        .json_data(v)
        .unwrap_or_default()
}

pub async fn tail(
    State(state): State<AppState>,
    Extension(principal): Extension<Arc<Principal>>,
    ctx: Option<Extension<RequestCtx>>,
    RawQuery(raw): RawQuery,
) -> Response {
    match open(state, principal, ctx.map(|c| c.0), raw).await {
        Ok(r) => r,
        Err(e) => e.into_response(),
    }
}

async fn open(
    state: AppState,
    principal: Arc<Principal>,
    ctx: Option<RequestCtx>,
    raw: Option<String>,
) -> ApiResult<Response> {
    if !state.control.event_tail_available() {
        return Err(ApiError::new(
            axum::http::StatusCode::NOT_IMPLEMENTED,
            ErrorCode::NotSupported,
            "the live event tail is not available in this deployment",
        ));
    }
    let (mut filter, rate, backfill_n) = parse_filter(&state, raw.as_deref())?;
    let clearance = principal.clearance(&state);
    filter.max_classification = Some(clearance.effective());
    let slot = TailRegistry::acquire(&state, &principal.key())?;
    let cfg = state.config.tail;
    let limits = EventTailLimits {
        max_events_per_second: rate,
        max_bytes_per_second: cfg.max_bytes_per_second,
        max_attribute_bytes: cfg.max_attribute_bytes,
    };
    let backfill = if backfill_n > 0 {
        control(
            &state,
            state
                .control
                .event_tail_snapshot(&filter, backfill_n, &limits),
        )
        .await?
    } else {
        Vec::new()
    };
    let subscription =
        control(&state, state.control.subscribe_event_tail(&filter, &limits)).await?;
    let actor = principal.actor();
    state
        .tail_audit
        .record(
            &state,
            &actor,
            "telemetry.tail_opened",
            json!({
                "filter": filter,
                "max_rate": rate,
                "request_id": ctx.as_ref().map(|c| c.request_id.clone()),
                "client_ip": ctx.as_ref().map(|c| c.client_ip.to_string()),
            }),
        )
        .await;
    let (out, rx) = mpsc::channel::<Event>(cfg.client_buffer.max(1));
    let ready = TailReady {
        limits,
        max_backfill: cfg.max_backfill,
        batch_interval_ms: cfg.batch_interval.as_millis() as u64,
        status_interval_ms: cfg.status_interval.as_millis() as u64,
        heartbeat_seconds: state.config.stream.heartbeat.as_secs().max(1),
        filter,
        clearance,
    };
    let backfill: Vec<TailEventView> = backfill
        .into_iter()
        .filter(|e| e.classification.effective() <= clearance.effective())
        .take(backfill_n as usize)
        .map(|e| view(e, cfg.max_attribute_bytes))
        .collect();
    tokio::spawn(run(
        state.clone(),
        principal,
        subscription.items,
        out,
        ready,
        backfill,
        slot,
        actor,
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
    Ok(resp)
}

struct Totals {
    opened: tokio::time::Instant,
    offered: u64,
    delivered: u64,
    dropped_upstream: u64,
    dropped_rate_limit: u64,
    sampling_ratio: f64,
    source_rate: Option<(f64, f64)>,
    source_total_rate: Option<f64>,
    report: (u64, tokio::time::Instant),
    delivered_last: (u64, tokio::time::Instant),
}

impl Totals {
    fn new() -> Self {
        let now = tokio::time::Instant::now();
        Self {
            opened: now,
            offered: 0,
            delivered: 0,
            dropped_upstream: 0,
            dropped_rate_limit: 0,
            sampling_ratio: 1.0,
            source_rate: None,
            source_total_rate: None,
            report: (0, now),
            delivered_last: (0, now),
        }
    }

    fn report(&mut self, s: &crate::control::TailStatus) {
        self.dropped_upstream += s.dropped_since_last;
        let now = tokio::time::Instant::now();
        let matched = self.offered + self.dropped_upstream;
        let secs = (now - self.report.1).as_secs_f64();
        if secs > 0.0 {
            self.source_rate = Some(((matched - self.report.0) as f64 / secs, secs));
        }
        self.report = (matched, now);
        if s.sampling_ratio.is_finite() {
            self.sampling_ratio = s.sampling_ratio.clamp(0.0, 1.0);
        }
        self.source_total_rate = (s.source_rate_per_second.is_finite()
            && s.source_rate_per_second > 0.0)
            .then_some(s.source_rate_per_second);
    }

    fn view(&mut self, at: DateTime<Utc>) -> TailStatusView {
        let now = tokio::time::Instant::now();
        let secs = (now - self.delivered_last.1).as_secs_f64().max(0.001);
        let v = TailStatusView {
            at,
            elapsed_seconds: (now - self.opened).as_secs_f64(),
            matched: self.offered + self.dropped_upstream,
            offered: self.offered,
            delivered: self.delivered,
            dropped: self.dropped_upstream + self.dropped_rate_limit,
            dropped_upstream: self.dropped_upstream,
            dropped_rate_limit: self.dropped_rate_limit,
            sampling_ratio: self.sampling_ratio,
            source_rate_per_second: self.source_rate.map(|r| r.0),
            source_rate_interval_seconds: self.source_rate.map(|r| r.1),
            source_total_rate_per_second: self.source_total_rate,
            delivered_rate_per_second: (self.delivered - self.delivered_last.0) as f64 / secs,
        };
        self.delivered_last = (self.delivered, now);
        v
    }
}

#[allow(clippy::too_many_arguments)]
async fn run(
    state: AppState,
    principal: Arc<Principal>,
    mut items: mpsc::Receiver<TailItem>,
    out: mpsc::Sender<Event>,
    ready: TailReady,
    backfill: Vec<TailEventView>,
    _slot: TailSlot,
    actor: String,
) {
    let cfg = state.config.tail;
    let slow = state.config.stream.slow_client_timeout;
    let clearance = ready.clearance;
    let max_pending = ready.limits.max_events_per_second as usize;
    let mut events = Bucket::new(ready.limits.max_events_per_second);
    let mut bytes = Bucket::new(ready.limits.max_bytes_per_second);
    let mut t = Totals::new();
    let mut pending: Vec<TailEventView> = Vec::with_capacity(max_pending);
    let emit = |out: &mpsc::Sender<Event>, ev: Event| {
        let out = out.clone();
        async move { out.send_timeout(ev, slow).await.is_ok() }
    };
    let started = tokio::time::Instant::now();
    let mut ended = "client_gone";
    'run: {
        if !emit(&out, named("ready", &ready)).await {
            break 'run;
        }
        if !emit(
            &out,
            named(
                "backfill",
                &TailBatch {
                    backfill: true,
                    items: backfill,
                },
            ),
        )
        .await
        {
            ended = "slow_client";
            break 'run;
        }
        let mut batch = tokio::time::interval(cfg.batch_interval);
        let mut status = tokio::time::interval_at(
            tokio::time::Instant::now() + cfg.status_interval,
            cfg.status_interval,
        );
        let mut beat = tokio::time::interval_at(
            tokio::time::Instant::now() + state.config.stream.heartbeat,
            state.config.stream.heartbeat,
        );
        loop {
            tokio::select! {
                _ = state.shutdown.cancelled() => { ended = "shutdown"; break; }
                _ = out.closed() => break,
                item = items.recv() => match item {
                    None => { ended = "subscription_ended"; break; }
                    Some(TailItem::Status(s)) => t.report(&s),
                    Some(TailItem::Event(e)) if e.classification.effective() > clearance.effective() => {}
                    Some(TailItem::Event(e)) => {
                        t.offered += 1;
                        let v = view(*e, cfg.max_attribute_bytes);
                        let size = serde_json::to_vec(&v).map(|b| b.len()).unwrap_or(0) as f64;
                        events.refill();
                        bytes.refill();
                        if events.tokens >= 1.0 && bytes.tokens >= size && pending.len() < max_pending {
                            events.tokens -= 1.0;
                            bytes.tokens -= size;
                            pending.push(v);
                            state.metrics.tail_max_pending.fetch_max(pending.len() as u64, Ordering::Relaxed);
                        } else {
                            t.dropped_rate_limit += 1;
                        }
                    }
                },
                _ = batch.tick() => {
                    if !pending.is_empty() {
                        let items = std::mem::take(&mut pending);
                        t.delivered += items.len() as u64;
                        if !emit(&out, named("events", &TailBatch { backfill: false, items })).await {
                            ended = "slow_client";
                            state.metrics.streams_slow_disconnected.fetch_add(1, Ordering::Relaxed);
                            break;
                        }
                    }
                }
                _ = status.tick() => {
                    if !pending.is_empty() {
                        let items = std::mem::take(&mut pending);
                        t.delivered += items.len() as u64;
                        if !emit(&out, named("events", &TailBatch { backfill: false, items })).await {
                            ended = "slow_client";
                            break;
                        }
                    }
                    let s = t.view(state.now());
                    if !emit(&out, named("status", &s)).await {
                        ended = "slow_client";
                        break;
                    }
                }
                _ = beat.tick() => {
                    if !principal.still_valid(&state).await {
                        ended = "credentials_invalid";
                        break;
                    }
                    if !emit(&out, named("heartbeat", &json!({"at": state.now()}))).await {
                        ended = "slow_client";
                        break;
                    }
                }
            }
        }
    }
    drop(items);
    state
        .tail_audit
        .record(
            &state,
            &actor,
            "telemetry.tail_closed",
            json!({
                "ended": ended,
                "seconds": started.elapsed().as_secs(),
                "matched": t.offered + t.dropped_upstream,
                "offered": t.offered,
                "delivered": t.delivered,
                "dropped": t.dropped_upstream + t.dropped_rate_limit,
            }),
        )
        .await;
}
