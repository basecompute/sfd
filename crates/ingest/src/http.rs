//! Generic HTTP/JSON ingestion: `POST /v1/events`.

use std::net::SocketAddr;
use std::sync::Arc;

use async_trait::async_trait;
use axum::Router;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sfd_contracts::{Event, SourceId};
use sfd_core::source::{
    EventBatch, SharedEventSink, SinkError, Source, SourceContext, SourceError,
};

use crate::PushContext;
use crate::auth::{Authenticated, PushRequestInfo, PushTransport, SharedAuthorizer, check_bind};
use crate::loop_guard::{Arrival, LoopGuard, ReconcileError};
use crate::metrics::{IngestMetrics, RecordLocation, RecordRejection};
use crate::normalise::MappingConfig;
use crate::pipeline::{Prepared, RecordInput, RecordPipeline};
use crate::push_server::{
    BudgetRefusal, ServerLimits, gunzip_bounded, json_decode_estimate, reserve,
};

/// Configuration of one HTTP/JSON source.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(title = "HTTP / JSON source")]
#[serde(deny_unknown_fields)]
pub struct HttpIngestConfig {
    /// How each posted JSON record becomes an event (a mapping, or `{preset: name}`).
    #[serde(deserialize_with = "crate::presets::deserialize_mapping")]
    #[schemars(schema_with = "crate::presets::mapping_schema")]
    pub mapping: MappingConfig,
    /// Listen address for [`HttpSource`]. Not used when the daemon mounts
    /// [`HttpIngest::router`] on its own server.
    #[schemars(
        description = "Listen address. Not used when the daemon serves this source on its API listener."
    )]
    #[serde(default = "default_listen")]
    #[schemars(schema_with = "crate::schema::socket_addr")]
    pub listen: SocketAddr,
    /// Largest request body accepted, as received (compressed or not).
    #[serde(default = "default_max_body")]
    #[schemars(range(min = 1))]
    pub max_body_bytes: usize,
    /// Largest request body after gzip decompression.
    #[serde(default = "default_max_decompressed")]
    #[schemars(range(min = 1))]
    pub max_decompressed_bytes: usize,
    /// Most records in one request; the whole request is refused above it.
    #[serde(default = "default_max_records")]
    #[schemars(range(min = 1))]
    pub max_records: usize,
    /// At most this many per-record errors are listed in a 422 response (all are counted).
    #[serde(default = "default_max_errors")]
    pub max_reported_errors: usize,
    /// Retry-After sent with 429 when the pipeline is overloaded.
    #[serde(default = "default_retry_overloaded")]
    pub retry_after_overloaded_secs: u64,
    /// Retry-After sent with 503 when the pipeline is unavailable.
    #[serde(default = "default_retry_unavailable")]
    pub retry_after_unavailable_secs: u64,
    /// Connection, timeout and decode bounds of the push listener (see `push_server`).
    #[schemars(
        description = "Connection, header and request timeouts, HTTP/2 stream and header limits, and the decode bounds (estimated heap per request, decompression ratio) of the listener. Requests are authenticated from their headers before the body is read."
    )]
    #[schemars(!skip_serializing_if)]
    #[serde(default, skip_serializing_if = "ServerLimits::is_default")]
    pub server: ServerLimits,
}

fn default_listen() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 8088))
}
fn default_max_body() -> usize {
    4 * 1024 * 1024
}
fn default_max_decompressed() -> usize {
    16 * 1024 * 1024
}
fn default_max_records() -> usize {
    5_000
}
fn default_max_errors() -> usize {
    100
}
fn default_retry_overloaded() -> u64 {
    1
}
fn default_retry_unavailable() -> u64 {
    5
}

impl HttpIngestConfig {
    pub fn new(mapping: MappingConfig) -> Self {
        Self {
            mapping,
            listen: default_listen(),
            max_body_bytes: default_max_body(),
            max_decompressed_bytes: default_max_decompressed(),
            max_records: default_max_records(),
            max_reported_errors: default_max_errors(),
            retry_after_overloaded_secs: default_retry_overloaded(),
            retry_after_unavailable_secs: default_retry_unavailable(),
            server: ServerLimits::default(),
        }
    }

    pub fn validate(&self) -> Result<(), SourceError> {
        self.mapping
            .validate()
            .map_err(|e| SourceError::Config(e.to_string()))?;
        if self.max_body_bytes == 0 || self.max_decompressed_bytes == 0 || self.max_records == 0 {
            return Err(SourceError::Config(
                "http size and record limits must be greater than zero".into(),
            ));
        }
        self.server
            .validate()
            .map_err(|e| SourceError::Config(format!("http.{e}")))
    }
}

#[derive(Clone)]
struct Core {
    push: PushContext,
    pipeline: RecordPipeline,
    cfg: HttpIngestConfig,
}

/// `POST /v1/events` for one tenant and source.
#[derive(Clone)]
pub struct HttpIngest {
    core: Arc<Core>,
}

enum Failure {
    Status(StatusCode, String),
    Invalid(Vec<(usize, String)>),
}

impl HttpIngest {
    pub fn new(push: PushContext, cfg: HttpIngestConfig) -> Result<Self, SourceError> {
        cfg.validate()?;
        let pipeline = RecordPipeline::json(
            push.tenant_id.clone(),
            push.source_id.clone(),
            cfg.mapping.clone(),
            push.default_classification,
            None,
        )
        .map_err(|e| SourceError::Config(e.to_string()))?;
        Ok(Self {
            core: Arc::new(Core {
                push,
                pipeline,
                cfg,
            }),
        })
    }

    /// Enables alert-loop recognition (see [`crate::loop_guard`]).
    pub fn with_loop_guard(self, guard: LoopGuard) -> Self {
        let mut core = (*self.core).clone();
        core.pipeline = core.pipeline.with_loop_guard(Some(guard));
        Self {
            core: Arc::new(core),
        }
    }

    pub fn metrics(&self) -> Arc<IngestMetrics> {
        self.core.push.metrics.clone()
    }

    /// A router serving `POST /v1/events`.
    pub fn router(&self) -> Router {
        Router::new()
            .route(
                "/v1/events",
                post(
                    |State(core): State<Arc<Core>>,
                     auth: Option<axum::Extension<Authenticated>>,
                     headers: HeaderMap,
                     body: Bytes| {
                        handle(core, auth.is_some(), headers, body)
                    },
                ),
            )
            .layer(DefaultBodyLimit::max(self.core.cfg.max_body_bytes))
            .layer(axum::middleware::from_fn_with_state(
                self.core.clone(),
                guard,
            ))
            .with_state(self.core.clone())
    }

    /// Serves the router on `listener` until `shutdown` is cancelled.
    pub async fn serve(
        &self,
        listener: tokio::net::TcpListener,
        shutdown: tokio_util::sync::CancellationToken,
    ) -> Result<(), SourceError> {
        let addr = listener
            .local_addr()
            .map_err(|e| SourceError::Io(e.to_string()))?;
        check_bind(&*self.core.push.authorizer, addr)?;
        crate::push_server::serve(listener, self.router(), &self.core.cfg.server, shutdown).await
    }
}

fn media_type(headers: &HeaderMap, name: header::HeaderName) -> Option<String> {
    headers.get(name).map(|v| {
        v.to_str()
            .unwrap_or("")
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase()
    })
}

fn error_body(status: StatusCode, message: impl Into<String>) -> Response {
    (status, axum::Json(json!({"error": message.into()}))).into_response()
}

async fn guard(
    State(core): State<Arc<Core>>,
    mut req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let info = PushRequestInfo {
        transport: PushTransport::HttpJson,
        tenant_id: &core.push.tenant_id,
        source_id: &core.push.source_id,
        headers: req.headers(),
    };
    if let Err(e) = core.push.authorizer.authorize(&info).await {
        core.push.metrics.push_request_rejected();
        // The reason is not echoed: an authorizer must never be able to leak a credential into a
        // response.
        tracing::debug!(source_id = %core.push.source_id, reason = %e, "push request refused");
        return error_body(StatusCode::UNAUTHORIZED, "unauthenticated");
    }
    req.extensions_mut().insert(Authenticated);
    next.run(req).await
}

async fn handle(core: Arc<Core>, authenticated: bool, headers: HeaderMap, body: Bytes) -> Response {
    let m = &core.push.metrics;
    if !authenticated {
        m.push_request_rejected();
        return error_body(StatusCode::UNAUTHORIZED, "unauthenticated");
    }
    let mut single = false;
    let ndjson = match media_type(&headers, header::CONTENT_TYPE).as_deref() {
        Some("application/json") => false,
        Some("application/cloudevents+json") => {
            single = true;
            false
        }
        Some("application/x-ndjson" | "application/ndjson" | "application/jsonl") => true,
        other => {
            m.push_request_rejected();
            return error_body(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                format!("unsupported content type {other:?}"),
            );
        }
    };
    let gzip = match media_type(&headers, header::CONTENT_ENCODING).as_deref() {
        None | Some("identity") => false,
        Some("gzip") => true,
        Some(other) => {
            m.push_request_rejected();
            return error_body(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                format!("unsupported content encoding {other:?}"),
            );
        }
    };

    let ingest_time = core.push.clock.now();
    let limits = &core.cfg.server;
    let raw = if gzip {
        let (max, ratio) = (
            core.cfg.max_decompressed_bytes,
            limits.max_decompression_ratio,
        );
        match tokio::task::spawn_blocking(move || gunzip_bounded(&body, max, ratio)).await {
            Ok(Ok(v)) => Bytes::from(v),
            Ok(Err(e)) => {
                m.push_request_rejected();
                let status = if e.starts_with("invalid") {
                    StatusCode::BAD_REQUEST
                } else {
                    StatusCode::PAYLOAD_TOO_LARGE
                };
                return error_body(status, e);
            }
            Err(e) => return error_body(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
        }
    } else {
        body
    };
    let _reservation = match reserve(
        json_decode_estimate(&raw) + raw.len() as u64,
        limits,
        std::time::Duration::from_millis(limits.request_timeout_ms),
    )
    .await
    {
        Ok(r) => r,
        Err(BudgetRefusal::TooLarge(msg)) => {
            m.push_request_rejected();
            return error_body(StatusCode::PAYLOAD_TOO_LARGE, msg);
        }
        Err(BudgetRefusal::Busy) => {
            m.push_retry_response();
            let mut r = error_body(StatusCode::TOO_MANY_REQUESTS, "decode budget exhausted");
            r.headers_mut().insert(
                header::RETRY_AFTER,
                axum::http::HeaderValue::from(core.cfg.retry_after_overloaded_secs),
            );
            return r;
        }
    };
    let c = core.clone();
    let parsed = tokio::task::spawn_blocking(move || -> Result<(Vec<Prepared>, usize), Failure> {
        let records = parse_body(&raw, ndjson, single, c.cfg.max_records)?;
        let n = records.len();
        let mut prepared = Vec::with_capacity(n);
        let mut errors = Vec::new();
        for (index, rec) in records {
            match rec {
                Ok(v) => {
                    let p = c.pipeline.prepare_record(
                        &v,
                        &RecordInput {
                            ingest_time,
                            arrival: Arrival::HttpJson,
                            location: RecordLocation::Request { index },
                            offset: None,
                        },
                    );
                    errors.extend(
                        p.outcome()
                            .rejected
                            .iter()
                            .map(|(_, reason)| (index, reason.clone())),
                    );
                    prepared.push(p);
                }
                Err(reason) => errors.push((index, reason)),
            }
        }
        if errors.is_empty() {
            Ok((prepared, n))
        } else {
            c.push.metrics.received(n);
            Err(Failure::Invalid(errors))
        }
    })
    .await;

    let (items, n) = match parsed {
        Ok(Ok(v)) => v,
        Ok(Err(Failure::Status(status, msg))) => {
            m.push_request_rejected();
            return error_body(status, msg);
        }
        Ok(Err(Failure::Invalid(errors))) => {
            m.push_request_rejected();
            let count = errors.len();
            let listed: Vec<Value> = errors
                .iter()
                .take(core.cfg.max_reported_errors)
                .map(|(i, r)| json!({"index": i, "reason": r}))
                .collect();
            for (index, reason) in errors {
                m.reject(RecordRejection {
                    source_id: core.push.source_id.clone(),
                    location: RecordLocation::Request { index },
                    reason,
                });
            }
            return (
                StatusCode::UNPROCESSABLE_ENTITY,
                axum::Json(json!({
                    "error": "batch rejected: invalid records; nothing was accepted",
                    "rejected_count": count,
                    "rejected": listed,
                })),
            )
                .into_response();
        }
        Err(e) => return error_body(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    m.received(n);
    let (events, suppressed) = match finish_all(&core, items).await {
        Ok(v) => v,
        Err(e) => {
            m.push_retry_response();
            tracing::warn!(source_id = %core.push.source_id, error = %e,
                "loop reconciliation unavailable; asking the client to retry");
            let mut resp = error_body(StatusCode::SERVICE_UNAVAILABLE, e.to_string());
            resp.headers_mut().insert(
                header::RETRY_AFTER,
                HeaderValue::from(core.cfg.retry_after_unavailable_secs),
            );
            return resp;
        }
    };
    let ok_body = |accepted: usize, duplicates: usize| {
        let mut b = json!({"accepted": accepted, "duplicates": duplicates});
        if suppressed > 0 {
            b["loop_suppressed"] = json!(suppressed);
        }
        (StatusCode::OK, axum::Json(b)).into_response()
    };
    if events.is_empty() {
        return ok_body(0, 0);
    }
    let batch = EventBatch {
        source_id: core.push.source_id.clone(),
        events,
        position: None,
    };
    match core.push.sink.accept(batch).await {
        Ok(r) => {
            m.accepted(r);
            ok_body(r.accepted, r.duplicates)
        }
        Err(e) => sink_error_response(&core, e),
    }
}

fn sink_error_response(core: &Core, e: SinkError) -> Response {
    let m = &core.push.metrics;
    let (status, retry_after) = match &e {
        SinkError::Overloaded(_) => (
            StatusCode::TOO_MANY_REQUESTS,
            Some(core.cfg.retry_after_overloaded_secs),
        ),
        SinkError::Unavailable(_) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Some(core.cfg.retry_after_unavailable_secs),
        ),
        SinkError::Rejected(_) => (StatusCode::UNPROCESSABLE_ENTITY, None),
    };
    if e.is_retryable() {
        m.push_retry_response();
    } else {
        m.sink_rejection();
    }
    let mut resp = error_body(status, e.to_string());
    if let Some(secs) = retry_after {
        resp.headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from(secs));
    }
    resp
}

async fn finish_all(
    core: &Core,
    prepared: Vec<Prepared>,
) -> Result<(Vec<Event>, usize), ReconcileError> {
    let m = &core.push.metrics;
    let mut outcomes = Vec::with_capacity(prepared.len());
    for p in prepared {
        outcomes.push(core.pipeline.finish(p, None).await?);
    }
    let mut events = Vec::new();
    let mut returned = Vec::new();
    for o in outcomes {
        let mut counters = o.counters;
        counters.records_received = 0;
        m.apply_counters(&counters);
        events.extend(o.events);
        returned.extend(o.returned);
    }
    let mut suppressed = 0;
    for r in returned {
        let s = r.suppressed;
        core.pipeline.reconcile(r, m).await?;
        if s {
            suppressed += 1;
        }
    }
    Ok((events, suppressed))
}

type Parsed = Vec<(usize, Result<Value, String>)>;

fn parse_body(
    raw: &[u8],
    ndjson: bool,
    single: bool,
    max_records: usize,
) -> Result<Parsed, Failure> {
    let too_many = || {
        Failure::Status(
            StatusCode::PAYLOAD_TOO_LARGE,
            format!("more than {max_records} records in one request"),
        )
    };
    if ndjson {
        let mut out = Vec::new();
        for (i, line) in raw.split(|b| *b == b'\n').enumerate() {
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            if line.iter().all(u8::is_ascii_whitespace) {
                continue;
            }
            if out.len() == max_records {
                return Err(too_many());
            }
            out.push((
                i,
                serde_json::from_slice::<Value>(line).map_err(|e| format!("invalid JSON: {e}")),
            ));
        }
        return Ok(out);
    }
    let v: Value = serde_json::from_slice(raw)
        .map_err(|e| Failure::Status(StatusCode::BAD_REQUEST, format!("invalid JSON body: {e}")))?;
    let items = match v {
        v @ Value::Object(_) if single => vec![v],
        Value::Array(items) => items,
        Value::Object(mut map)
            if map.len() == 1 && map.get("events").is_some_and(Value::is_array) =>
        {
            match map.remove("events") {
                Some(Value::Array(items)) => items,
                _ => Vec::new(),
            }
        }
        _ => {
            return Err(Failure::Status(
                StatusCode::BAD_REQUEST,
                "body must be a JSON array of records or {\"events\": [...]}".into(),
            ));
        }
    };
    if items.len() > max_records {
        return Err(too_many());
    }
    Ok(items.into_iter().map(Ok).enumerate().collect())
}

pub struct HttpSource {
    id: SourceId,
    cfg: HttpIngestConfig,
    authorizer: SharedAuthorizer,
    metrics: Arc<IngestMetrics>,
    listener: std::net::TcpListener,
    guard: Option<LoopGuard>,
}

impl HttpSource {
    pub fn bind(
        id: SourceId,
        cfg: HttpIngestConfig,
        authorizer: SharedAuthorizer,
    ) -> Result<Self, SourceError> {
        cfg.validate()?;
        check_bind(&*authorizer, cfg.listen)?;
        let listener = std::net::TcpListener::bind(cfg.listen)
            .map_err(|e| SourceError::Io(format!("bind {}: {e}", cfg.listen)))?;
        listener
            .set_nonblocking(true)
            .map_err(|e| SourceError::Io(e.to_string()))?;
        Ok(Self {
            id,
            cfg,
            authorizer,
            metrics: Arc::new(IngestMetrics::new()),
            listener,
            guard: None,
        })
    }

    /// Uses `metrics` instead of a fresh set, so counters survive a supervised restart.
    pub fn with_metrics(mut self, metrics: Arc<IngestMetrics>) -> Self {
        self.metrics = metrics;
        self
    }

    /// Enables alert-loop recognition (see [`crate::loop_guard`]).
    pub fn with_loop_guard(mut self, guard: LoopGuard) -> Self {
        self.guard = Some(guard);
        self
    }

    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.listener.local_addr().ok()
    }

    pub fn metrics(&self) -> Arc<IngestMetrics> {
        self.metrics.clone()
    }
}

#[async_trait]
impl Source for HttpSource {
    fn id(&self) -> &SourceId {
        &self.id
    }

    async fn run(
        self: Box<Self>,
        ctx: SourceContext,
        sink: SharedEventSink,
    ) -> Result<(), SourceError> {
        let this = *self;
        let push = PushContext::from_source_context(
            this.id.clone(),
            &ctx,
            sink,
            this.authorizer,
            this.metrics,
        );
        let mut ingest = HttpIngest::new(push, this.cfg)?;
        if let Some(g) = this.guard {
            ingest = ingest.with_loop_guard(g);
        }
        let listener = tokio::net::TcpListener::from_std(this.listener)
            .map_err(|e| SourceError::Io(e.to_string()))?;
        ingest.serve(listener, ctx.shutdown.clone()).await
    }
}
