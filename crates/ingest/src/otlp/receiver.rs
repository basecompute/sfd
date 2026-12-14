//! OTLP/HTTP and OTLP/gRPC endpoints.

use std::net::SocketAddr;
use std::sync::Arc;

use async_trait::async_trait;
use axum::Router;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use chrono::{DateTime, Utc};
use opentelemetry_proto::tonic::collector::logs::v1::logs_service_server::{
    LogsService, LogsServiceServer,
};
use opentelemetry_proto::tonic::collector::logs::v1::{
    ExportLogsPartialSuccess, ExportLogsServiceRequest, ExportLogsServiceResponse,
};
use opentelemetry_proto::tonic::collector::metrics::v1::metrics_service_server::{
    MetricsService, MetricsServiceServer,
};
use opentelemetry_proto::tonic::collector::metrics::v1::{
    ExportMetricsPartialSuccess, ExportMetricsServiceRequest, ExportMetricsServiceResponse,
};
use opentelemetry_proto::tonic::collector::trace::v1::trace_service_server::{
    TraceService, TraceServiceServer,
};
use opentelemetry_proto::tonic::collector::trace::v1::{
    ExportTracePartialSuccess, ExportTraceServiceRequest, ExportTraceServiceResponse,
};
use prost::Message;
use serde::{Deserialize, Serialize};
use sfd_contracts::SourceId;
use sfd_core::source::{
    EventBatch, SharedEventSink, SinkError, Source, SourceContext, SourceError,
};
use tokio_util::sync::CancellationToken;
use tonic::codec::CompressionEncoding;

use super::mapping::{OtlpMappingConfig, OtlpPayload, Signal};
use crate::PushContext;
use crate::auth::{Authenticated, PushRequestInfo, PushTransport, SharedAuthorizer, check_bind};
use crate::loop_guard::{Arrival, LoopGuard};
use crate::metrics::{IngestMetrics, RecordLocation};
use crate::pipeline::{Prepared, RecordInput, RecordPipeline};
use crate::push_server::{
    BudgetRefusal, ServerLimits, gunzip_bounded, is_grpc, json_decode_estimate, reserve,
};

/// Receiver configuration. Every field has a default.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(title = "OTLP source", description = "Every field has a default.")]
#[serde(default, deny_unknown_fields)]
pub struct OtlpReceiverConfig {
    /// How OTLP log records, spans and metric data points become events: entities, kinds,
    /// layout, limits.
    pub mapping: OtlpMappingConfig,
    /// OTLP/gRPC listen address for [`OtlpSource`] (standard port 4317). `None` disables it.
    #[schemars(
        description = "OTLP/gRPC listen address (standard port 4317). Absent: no gRPC listener."
    )]
    #[schemars(schema_with = "crate::schema::opt_socket_addr")]
    pub grpc_listen: Option<SocketAddr>,
    /// OTLP/HTTP listen address for [`OtlpSource`] (standard port 4318). `None` disables it.
    #[schemars(
        description = "OTLP/HTTP listen address (standard port 4318). Absent: no HTTP listener of its own."
    )]
    #[schemars(schema_with = "crate::schema::opt_socket_addr")]
    pub http_listen: Option<SocketAddr>,
    /// Largest request body as received (compressed or not).
    #[schemars(range(min = 1))]
    pub max_body_bytes: usize,
    /// Largest request after decompression (also the gRPC decoded message limit).
    #[schemars(range(min = 1))]
    pub max_decompressed_bytes: usize,
    /// Events per sink batch; larger requests are split.
    #[schemars(range(min = 1))]
    pub max_events_per_sink_batch: usize,
    /// Retry-After sent with HTTP 429 when the pipeline is overloaded.
    pub retry_after_overloaded_secs: u64,
    /// Retry-After sent with HTTP 503 when the pipeline is unavailable.
    pub retry_after_unavailable_secs: u64,
    /// Connection, timeout and decode bounds of the push listener (see `push_server`).
    #[schemars(
        description = "Connection, header and request timeouts, HTTP/2 stream and header limits, and the decode bounds (estimated heap per request, decompression ratio) of the listener. Requests are authenticated from their headers before the body is read."
    )]
    #[schemars(!skip_serializing_if)]
    #[serde(skip_serializing_if = "ServerLimits::is_default")]
    pub server: ServerLimits,
}

impl Default for OtlpReceiverConfig {
    fn default() -> Self {
        Self {
            mapping: OtlpMappingConfig::default(),
            grpc_listen: Some(SocketAddr::from(([127, 0, 0, 1], 4317))),
            http_listen: Some(SocketAddr::from(([127, 0, 0, 1], 4318))),
            max_body_bytes: 4 * 1024 * 1024,
            max_decompressed_bytes: 16 * 1024 * 1024,
            max_events_per_sink_batch: 2_000,
            retry_after_overloaded_secs: 1,
            retry_after_unavailable_secs: 5,
            server: ServerLimits::default(),
        }
    }
}

impl OtlpReceiverConfig {
    pub fn validate(&self) -> Result<(), SourceError> {
        self.mapping
            .validate()
            .map_err(|e| SourceError::Config(e.to_string()))?;
        if self.max_body_bytes == 0
            || self.max_decompressed_bytes == 0
            || self.max_events_per_sink_batch == 0
        {
            return Err(SourceError::Config(
                "otlp size and batch limits must be greater than zero".into(),
            ));
        }
        self.server
            .validate()
            .map_err(|e| SourceError::Config(format!("otlp.{e}")))
    }
}

/// `google.rpc.Status`, the OTLP/HTTP error body (details are not populated).
#[derive(Clone, PartialEq, Message, Serialize, Deserialize)]
pub struct RpcStatus {
    #[prost(int32, tag = "1")]
    pub code: i32,
    #[prost(string, tag = "2")]
    pub message: String,
}

#[derive(Debug)]
pub(crate) enum ExportError {
    Unauthenticated(String),
    BadRequest(String),
    Unsupported(String),
    TooLarge(String),
    Sink(SinkError),
    Internal(String),
}

pub(crate) struct ExportOk {
    pub rejected: i64,
    pub message: String,
}

#[derive(Clone)]
pub(crate) struct OtlpCore {
    push: PushContext,
    pipeline: RecordPipeline,
    cfg: OtlpReceiverConfig,
}

impl OtlpCore {
    async fn authorize(
        &self,
        transport: PushTransport,
        headers: &HeaderMap,
    ) -> Result<(), ExportError> {
        let info = PushRequestInfo {
            transport,
            tenant_id: &self.push.tenant_id,
            source_id: &self.push.source_id,
            headers,
        };
        self.push.authorizer.authorize(&info).await.map_err(|e| {
            // Logged at debug only and never echoed: see `crate::auth`.
            tracing::debug!(source_id = %self.push.source_id, reason = %e, "push request refused");
            ExportError::Unauthenticated("unauthenticated".to_owned())
        })
    }

    fn prepare(
        &self,
        payload: &OtlpPayload,
        arrival: Arrival,
        ingest_time: DateTime<Utc>,
    ) -> Result<Prepared, ExportError> {
        self.pipeline
            .prepare_otlp(
                payload,
                &RecordInput {
                    ingest_time,
                    arrival,
                    location: RecordLocation::Request { index: 0 },
                    offset: None,
                },
            )
            .map_err(|e| ExportError::TooLarge(e.to_string()))
    }

    async fn export(self: &Arc<Self>, payload: OtlpPayload) -> Result<ExportOk, ExportError> {
        let ingest_time = self.push.clock.now();
        let core = self.clone();
        let prepared = tokio::task::spawn_blocking(move || {
            core.prepare(&payload, Arrival::OtlpGrpc, ingest_time)
        })
        .await
        .map_err(|e| ExportError::Internal(e.to_string()))??;
        self.deliver(prepared).await
    }

    async fn export_http(
        self: &Arc<Self>,
        signal: Signal,
        json: bool,
        gzip: bool,
        body: Bytes,
    ) -> Result<ExportOk, ExportError> {
        let ingest_time = self.push.clock.now();
        let limits = &self.cfg.server;
        let raw: Bytes = if gzip {
            let (max, ratio) = (
                self.cfg.max_decompressed_bytes,
                limits.max_decompression_ratio,
            );
            tokio::task::spawn_blocking(move || gunzip_bounded(&body, max, ratio))
                .await
                .map_err(|e| ExportError::Internal(e.to_string()))?
                .map(Bytes::from)
                .map_err(|e| {
                    if e.starts_with("invalid") {
                        ExportError::BadRequest(e)
                    } else {
                        ExportError::TooLarge(e)
                    }
                })?
        } else {
            body
        };
        let estimate = if json {
            json_decode_estimate(&raw)
        } else {
            super::budget::decode_estimate(signal, &raw).map_err(|e| {
                ExportError::BadRequest(format!(
                    "cannot decode {} request: {}",
                    signal.as_str(),
                    e.0
                ))
            })?
        };
        let _reservation = reserve(
            estimate + raw.len() as u64,
            limits,
            std::time::Duration::from_millis(limits.request_timeout_ms),
        )
        .await
        .map_err(|r| match r {
            BudgetRefusal::TooLarge(m) => ExportError::TooLarge(m),
            BudgetRefusal::Busy => {
                ExportError::Sink(SinkError::Overloaded("decode budget exhausted".into()))
            }
        })?;
        let core = self.clone();
        let prepared = tokio::task::spawn_blocking(move || {
            let payload = decode(signal, json, &raw)?;
            core.prepare(&payload, Arrival::OtlpHttp, ingest_time)
        })
        .await
        .map_err(|e| ExportError::Internal(e.to_string()))??;
        self.deliver(prepared).await
    }

    async fn deliver(&self, prepared: Prepared) -> Result<ExportOk, ExportError> {
        let m = &self.push.metrics;
        let unavailable = |e: crate::loop_guard::ReconcileError| {
            m.push_retry_response();
            ExportError::Sink(SinkError::Unavailable(format!("loop reconciliation: {e}")))
        };
        let outcome = self
            .pipeline
            .finish(prepared, None)
            .await
            .map_err(unavailable)?;
        m.record_outcome(&self.push.source_id, &outcome);
        let rejected = outcome.rejected.len();
        let mut message = String::new();
        if rejected > 0 {
            message = format!("{rejected} item(s) rejected");
            for (location, reason) in outcome.rejected.iter().take(5) {
                message.push_str(&format!("; {location}: {reason}"));
            }
        }
        for r in outcome.returned {
            self.pipeline.reconcile(r, m).await.map_err(unavailable)?;
        }
        for chunk in outcome.events.chunks(self.cfg.max_events_per_sink_batch) {
            let batch = EventBatch {
                source_id: self.push.source_id.clone(),
                events: chunk.to_vec(),
                position: None,
            };
            match self.push.sink.accept(batch).await {
                Ok(receipt) => m.accepted(receipt),
                Err(e) => {
                    if e.is_retryable() {
                        m.push_retry_response();
                    } else {
                        m.sink_rejection();
                    }
                    return Err(ExportError::Sink(e));
                }
            }
        }
        Ok(ExportOk {
            rejected: rejected as i64,
            message,
        })
    }

    fn note_failure(&self, e: &ExportError) {
        match e {
            ExportError::Sink(_) => {}
            _ => self.push.metrics.push_request_rejected(),
        }
        tracing::debug!(source_id = %self.push.source_id, error = ?e, "otlp export failed");
    }
}

fn decode(signal: Signal, json: bool, raw: &[u8]) -> Result<OtlpPayload, ExportError> {
    let bad = |e: String| {
        ExportError::BadRequest(format!("cannot decode {} request: {e}", signal.as_str()))
    };
    Ok(match (signal, json) {
        (Signal::Logs, false) => OtlpPayload::Logs(
            ExportLogsServiceRequest::decode(raw).map_err(|e| bad(e.to_string()))?,
        ),
        (Signal::Traces, false) => OtlpPayload::Traces(
            ExportTraceServiceRequest::decode(raw).map_err(|e| bad(e.to_string()))?,
        ),
        (Signal::Metrics, false) => OtlpPayload::Metrics(
            ExportMetricsServiceRequest::decode(raw).map_err(|e| bad(e.to_string()))?,
        ),
        (Signal::Logs, true) => {
            OtlpPayload::Logs(serde_json::from_slice(raw).map_err(|e| bad(e.to_string()))?)
        }
        (Signal::Traces, true) => {
            OtlpPayload::Traces(serde_json::from_slice(raw).map_err(|e| bad(e.to_string()))?)
        }
        (Signal::Metrics, true) => {
            OtlpPayload::Metrics(serde_json::from_slice(raw).map_err(|e| bad(e.to_string()))?)
        }
    })
}

#[derive(Clone)]
pub struct OtlpReceiver {
    core: Arc<OtlpCore>,
}

impl OtlpReceiver {
    pub fn new(push: PushContext, cfg: OtlpReceiverConfig) -> Result<Self, SourceError> {
        cfg.validate()?;
        let pipeline = RecordPipeline::otlp(
            push.tenant_id.clone(),
            push.source_id.clone(),
            cfg.mapping.clone(),
            push.default_classification,
            None,
        )
        .map_err(|e| SourceError::Config(e.to_string()))?;
        Ok(Self {
            core: Arc::new(OtlpCore {
                push,
                pipeline,
                cfg,
            }),
        })
    }

    /// Enables alert-loop recognition of log records (see [`crate::loop_guard`]).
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

    pub fn http_router(&self) -> Router {
        let r = |signal: Signal| {
            post(
                move |State(core): State<Arc<OtlpCore>>,
                      auth: Option<axum::Extension<Authenticated>>,
                      headers: HeaderMap,
                      body: Bytes| {
                    http_export(core, signal, auth.is_some(), headers, body)
                },
            )
        };
        Router::new()
            .route("/v1/logs", r(Signal::Logs))
            .route("/v1/metrics", r(Signal::Metrics))
            .route("/v1/traces", r(Signal::Traces))
            .layer(DefaultBodyLimit::max(self.core.cfg.max_body_bytes))
            .layer(axum::middleware::from_fn_with_state(
                self.core.clone(),
                http_guard,
            ))
            .with_state(self.core.clone())
    }

    pub fn grpc_routes(&self) -> tonic::service::Routes {
        let router =
            self.grpc_services()
                .into_axum_router()
                .layer(axum::middleware::from_fn_with_state(
                    self.core.clone(),
                    grpc_guard,
                ));
        tonic::service::Routes::from(router)
    }

    fn grpc_services(&self) -> tonic::service::Routes {
        let svc = OtlpGrpc(self.core.clone());
        let max = self.core.cfg.max_decompressed_bytes;
        let logs = LogsServiceServer::new(svc.clone())
            .accept_compressed(CompressionEncoding::Gzip)
            .max_decoding_message_size(max);
        let traces = TraceServiceServer::new(svc.clone())
            .accept_compressed(CompressionEncoding::Gzip)
            .max_decoding_message_size(max);
        let metrics = MetricsServiceServer::new(svc)
            .accept_compressed(CompressionEncoding::Gzip)
            .max_decoding_message_size(max);
        tonic::service::Routes::new(logs)
            .add_service(traces)
            .add_service(metrics)
    }

    /// Serves OTLP/HTTP on `listener` until `shutdown` is cancelled.
    pub async fn serve_http(
        &self,
        listener: tokio::net::TcpListener,
        shutdown: CancellationToken,
    ) -> Result<(), SourceError> {
        let addr = listener
            .local_addr()
            .map_err(|e| SourceError::Io(e.to_string()))?;
        check_bind(&*self.core.push.authorizer, addr)?;
        crate::push_server::serve(
            listener,
            self.http_router(),
            &self.core.cfg.server,
            shutdown,
        )
        .await
    }

    /// Serves OTLP/gRPC on `listener` until `shutdown` is cancelled (same bind rule).
    pub async fn serve_grpc(
        &self,
        listener: tokio::net::TcpListener,
        shutdown: CancellationToken,
    ) -> Result<(), SourceError> {
        let addr = listener
            .local_addr()
            .map_err(|e| SourceError::Io(e.to_string()))?;
        check_bind(&*self.core.push.authorizer, addr)?;
        crate::push_server::serve(
            listener,
            self.grpc_routes().into_axum_router(),
            &self.core.cfg.server,
            shutdown,
        )
        .await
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

async fn http_guard(
    State(core): State<Arc<OtlpCore>>,
    mut req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    if let Err(e) = core.authorize(PushTransport::OtlpHttp, req.headers()).await {
        core.note_failure(&e);
        let json =
            media_type(req.headers(), header::CONTENT_TYPE).as_deref() == Some("application/json");
        return error_response(&core, json, e);
    }
    req.extensions_mut().insert(Authenticated);
    next.run(req).await
}

async fn grpc_guard(
    State(core): State<Arc<OtlpCore>>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    use http_body_util::BodyExt;
    let status = |s: tonic::Status| s.into_http::<axum::body::Body>();
    if !is_grpc(req.headers()) {
        return status(tonic::Status::invalid_argument("not a gRPC request"));
    }
    if let Err(e) = core.authorize(PushTransport::OtlpGrpc, req.headers()).await {
        core.note_failure(&e);
        return status(tonic::Status::unauthenticated("unauthenticated"));
    }
    let path = req.uri().path();
    let signal = if path.ends_with("LogsService/Export") {
        Signal::Logs
    } else if path.ends_with("TraceService/Export") {
        Signal::Traces
    } else if path.ends_with("MetricsService/Export") {
        Signal::Metrics
    } else {
        return status(tonic::Status::unimplemented("unknown method"));
    };
    let cfg = &core.cfg;
    let limits = &cfg.server;
    let refuse = |m: String| {
        core.push.metrics.push_request_rejected();
        tonic::Status::resource_exhausted(m)
    };
    let (mut parts, body) = req.into_parts();
    let bytes = match http_body_util::Limited::new(body, cfg.max_body_bytes + 5)
        .collect()
        .await
    {
        Ok(b) => b.to_bytes(),
        Err(_) => {
            return status(refuse(format!(
                "request body exceeds {} bytes",
                cfg.max_body_bytes
            )));
        }
    };
    if bytes.len() < 5 {
        return status(tonic::Status::invalid_argument("missing gRPC message"));
    }
    let len = u32::from_be_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]) as usize;
    if bytes.len() != 5 + len {
        return status(tonic::Status::invalid_argument(
            "exactly one gRPC message per call",
        ));
    }
    let message = bytes.slice(5..);
    let raw: Bytes = match bytes[0] {
        0 => message,
        1 => {
            let gzip = parts
                .headers
                .get("grpc-encoding")
                .and_then(|v| v.to_str().ok())
                == Some("gzip");
            if !gzip {
                return status(tonic::Status::unimplemented("only gzip compression"));
            }
            let (max, ratio) = (cfg.max_decompressed_bytes, limits.max_decompression_ratio);
            match tokio::task::spawn_blocking(move || gunzip_bounded(&message, max, ratio)).await {
                Ok(Ok(v)) => Bytes::from(v),
                Ok(Err(e)) if e.starts_with("invalid") => {
                    return status(tonic::Status::invalid_argument(e));
                }
                Ok(Err(e)) => return status(refuse(e)),
                Err(e) => return status(tonic::Status::internal(e.to_string())),
            }
        }
        _ => return status(tonic::Status::invalid_argument("bad gRPC frame flag")),
    };
    if raw.len() > cfg.max_decompressed_bytes {
        return status(refuse(format!(
            "message exceeds {} bytes",
            cfg.max_decompressed_bytes
        )));
    }
    let estimate = match super::budget::decode_estimate(signal, &raw) {
        Ok(e) => e,
        Err(e) => return status(tonic::Status::invalid_argument(e.0)),
    };
    let reservation = match reserve(
        estimate + raw.len() as u64,
        limits,
        std::time::Duration::from_millis(limits.request_timeout_ms),
    )
    .await
    {
        Ok(r) => r,
        Err(BudgetRefusal::TooLarge(m)) => return status(refuse(m)),
        Err(BudgetRefusal::Busy) => {
            core.push.metrics.push_retry_response();
            return status(tonic::Status::resource_exhausted(
                "decode budget exhausted; retry later",
            ));
        }
    };
    let mut framed = Vec::with_capacity(5 + raw.len());
    framed.push(0);
    framed.extend_from_slice(&(raw.len() as u32).to_be_bytes());
    framed.extend_from_slice(&raw);
    drop(raw);
    parts.headers.remove("grpc-encoding");
    parts.extensions.insert(Authenticated);
    let resp = next
        .run(axum::extract::Request::from_parts(
            parts,
            axum::body::Body::from(framed),
        ))
        .await;
    drop(reservation);
    resp
}

async fn http_export(
    core: Arc<OtlpCore>,
    signal: Signal,
    authenticated: bool,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let json = match media_type(&headers, header::CONTENT_TYPE).as_deref() {
        Some("application/x-protobuf" | "application/protobuf") => false,
        Some("application/json") => true,
        other => {
            let e = ExportError::Unsupported(format!("unsupported content type {other:?}"));
            core.note_failure(&e);
            return error_response(&core, false, e);
        }
    };
    let result = async {
        if !authenticated {
            return Err(ExportError::Unauthenticated("unauthenticated".to_owned()));
        }
        let gzip = match media_type(&headers, header::CONTENT_ENCODING).as_deref() {
            None | Some("identity") => false,
            Some("gzip") => true,
            Some(other) => {
                return Err(ExportError::Unsupported(format!(
                    "unsupported content encoding {other:?}"
                )));
            }
        };
        core.export_http(signal, json, gzip, body).await
    }
    .await;
    match result {
        Ok(ok) => success_response(signal, json, ok),
        Err(e) => {
            core.note_failure(&e);
            error_response(&core, json, e)
        }
    }
}

fn encoded<T: Message + Serialize>(json: bool, status: StatusCode, msg: &T) -> Response {
    let (body, ct) = if json {
        // Absent messages are omitted rather than written as `null`.
        let mut v = serde_json::to_value(msg).unwrap_or_default();
        if let serde_json::Value::Object(m) = &mut v {
            m.retain(|_, x| !x.is_null());
        }
        (
            serde_json::to_vec(&v).unwrap_or_default(),
            "application/json",
        )
    } else {
        (msg.encode_to_vec(), "application/x-protobuf")
    };
    (status, [(header::CONTENT_TYPE, ct)], body).into_response()
}

fn success_response(signal: Signal, json: bool, ok: ExportOk) -> Response {
    let partial = ok.rejected > 0;
    match signal {
        Signal::Logs => encoded(
            json,
            StatusCode::OK,
            &ExportLogsServiceResponse {
                partial_success: partial.then_some(ExportLogsPartialSuccess {
                    rejected_log_records: ok.rejected,
                    error_message: ok.message,
                }),
            },
        ),
        Signal::Traces => encoded(
            json,
            StatusCode::OK,
            &ExportTraceServiceResponse {
                partial_success: partial.then_some(ExportTracePartialSuccess {
                    rejected_spans: ok.rejected,
                    error_message: ok.message,
                }),
            },
        ),
        Signal::Metrics => encoded(
            json,
            StatusCode::OK,
            &ExportMetricsServiceResponse {
                partial_success: partial.then_some(ExportMetricsPartialSuccess {
                    rejected_data_points: ok.rejected,
                    error_message: ok.message,
                }),
            },
        ),
    }
}

fn error_response(core: &OtlpCore, json: bool, e: ExportError) -> Response {
    const INVALID_ARGUMENT: i32 = 3;
    const INTERNAL: i32 = 13;
    const UNAVAILABLE: i32 = 14;
    const RESOURCE_EXHAUSTED: i32 = 8;
    const UNAUTHENTICATED: i32 = 16;
    let (status, code, message, retry_after) = match e {
        ExportError::Unauthenticated(m) => (StatusCode::UNAUTHORIZED, UNAUTHENTICATED, m, None),
        ExportError::BadRequest(m) => (StatusCode::BAD_REQUEST, INVALID_ARGUMENT, m, None),
        ExportError::Unsupported(m) => (
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            INVALID_ARGUMENT,
            m,
            None,
        ),
        ExportError::TooLarge(m) => (StatusCode::PAYLOAD_TOO_LARGE, INVALID_ARGUMENT, m, None),
        ExportError::Sink(SinkError::Overloaded(m)) => (
            StatusCode::TOO_MANY_REQUESTS,
            RESOURCE_EXHAUSTED,
            m,
            Some(core.cfg.retry_after_overloaded_secs),
        ),
        ExportError::Sink(SinkError::Unavailable(m)) => (
            StatusCode::SERVICE_UNAVAILABLE,
            UNAVAILABLE,
            m,
            Some(core.cfg.retry_after_unavailable_secs),
        ),
        ExportError::Sink(SinkError::Rejected(m)) => {
            (StatusCode::BAD_REQUEST, INVALID_ARGUMENT, m, None)
        }
        ExportError::Internal(m) => (StatusCode::INTERNAL_SERVER_ERROR, INTERNAL, m, None),
    };
    let mut resp = encoded(json, status, &RpcStatus { code, message });
    if let Some(secs) = retry_after {
        resp.headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from(secs));
    }
    resp
}

#[derive(Clone)]
struct OtlpGrpc(Arc<OtlpCore>);

impl OtlpGrpc {
    async fn run(
        &self,
        extensions: &tonic::Extensions,
        payload: OtlpPayload,
    ) -> Result<ExportOk, tonic::Status> {
        let result = async {
            if extensions.get::<Authenticated>().is_none() {
                return Err(ExportError::Unauthenticated("unauthenticated".to_owned()));
            }
            self.0.export(payload).await
        }
        .await;
        result.map_err(|e| {
            self.0.note_failure(&e);
            match e {
                ExportError::Unauthenticated(m) => tonic::Status::unauthenticated(m),
                ExportError::BadRequest(m)
                | ExportError::Unsupported(m)
                | ExportError::TooLarge(m)
                | ExportError::Sink(SinkError::Rejected(m)) => tonic::Status::invalid_argument(m),
                ExportError::Sink(SinkError::Overloaded(m) | SinkError::Unavailable(m)) => {
                    tonic::Status::unavailable(m)
                }
                ExportError::Internal(m) => tonic::Status::internal(m),
            }
        })
    }
}

#[tonic::async_trait]
impl LogsService for OtlpGrpc {
    async fn export(
        &self,
        request: tonic::Request<ExportLogsServiceRequest>,
    ) -> Result<tonic::Response<ExportLogsServiceResponse>, tonic::Status> {
        let (_, extensions, req) = request.into_parts();
        let ok = self.run(&extensions, OtlpPayload::Logs(req)).await?;
        Ok(tonic::Response::new(ExportLogsServiceResponse {
            partial_success: (ok.rejected > 0).then_some(ExportLogsPartialSuccess {
                rejected_log_records: ok.rejected,
                error_message: ok.message,
            }),
        }))
    }
}

#[tonic::async_trait]
impl TraceService for OtlpGrpc {
    async fn export(
        &self,
        request: tonic::Request<ExportTraceServiceRequest>,
    ) -> Result<tonic::Response<ExportTraceServiceResponse>, tonic::Status> {
        let (_, extensions, req) = request.into_parts();
        let ok = self.run(&extensions, OtlpPayload::Traces(req)).await?;
        Ok(tonic::Response::new(ExportTraceServiceResponse {
            partial_success: (ok.rejected > 0).then_some(ExportTracePartialSuccess {
                rejected_spans: ok.rejected,
                error_message: ok.message,
            }),
        }))
    }
}

#[tonic::async_trait]
impl MetricsService for OtlpGrpc {
    async fn export(
        &self,
        request: tonic::Request<ExportMetricsServiceRequest>,
    ) -> Result<tonic::Response<ExportMetricsServiceResponse>, tonic::Status> {
        let (_, extensions, req) = request.into_parts();
        let ok = self.run(&extensions, OtlpPayload::Metrics(req)).await?;
        Ok(tonic::Response::new(ExportMetricsServiceResponse {
            partial_success: (ok.rejected > 0).then_some(ExportMetricsPartialSuccess {
                rejected_data_points: ok.rejected,
                error_message: ok.message,
            }),
        }))
    }
}

pub struct OtlpSource {
    id: SourceId,
    cfg: OtlpReceiverConfig,
    authorizer: SharedAuthorizer,
    metrics: Arc<IngestMetrics>,
    http: Option<std::net::TcpListener>,
    grpc: Option<std::net::TcpListener>,
    guard: Option<LoopGuard>,
}

impl OtlpSource {
    pub fn bind(
        id: SourceId,
        cfg: OtlpReceiverConfig,
        authorizer: SharedAuthorizer,
    ) -> Result<Self, SourceError> {
        cfg.validate()?;
        let bind =
            |addr: Option<SocketAddr>| -> Result<Option<std::net::TcpListener>, SourceError> {
                let Some(addr) = addr else { return Ok(None) };
                check_bind(&*authorizer, addr)?;
                let l = std::net::TcpListener::bind(addr)
                    .map_err(|e| SourceError::Io(format!("bind {addr}: {e}")))?;
                l.set_nonblocking(true)
                    .map_err(|e| SourceError::Io(e.to_string()))?;
                Ok(Some(l))
            };
        let http = bind(cfg.http_listen)?;
        let grpc = bind(cfg.grpc_listen)?;
        if http.is_none() && grpc.is_none() {
            return Err(SourceError::Config(
                "otlp source needs http_listen and/or grpc_listen".into(),
            ));
        }
        Ok(Self {
            id,
            cfg,
            authorizer,
            metrics: Arc::new(IngestMetrics::new()),
            http,
            grpc,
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

    pub fn http_addr(&self) -> Option<SocketAddr> {
        self.http.as_ref().and_then(|l| l.local_addr().ok())
    }

    pub fn grpc_addr(&self) -> Option<SocketAddr> {
        self.grpc.as_ref().and_then(|l| l.local_addr().ok())
    }

    pub fn metrics(&self) -> Arc<IngestMetrics> {
        self.metrics.clone()
    }
}

#[async_trait]
impl Source for OtlpSource {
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
            this.authorizer.clone(),
            this.metrics.clone(),
        );
        let mut receiver = OtlpReceiver::new(push, this.cfg)?;
        if let Some(g) = this.guard {
            receiver = receiver.with_loop_guard(g);
        }
        let to_tokio = |l: std::net::TcpListener| {
            tokio::net::TcpListener::from_std(l).map_err(|e| SourceError::Io(e.to_string()))
        };
        let local = ctx.shutdown.child_token();
        let mut tasks = tokio::task::JoinSet::new();
        if let Some(l) = this.http {
            let (r, l, s) = (receiver.clone(), to_tokio(l)?, local.clone());
            tasks.spawn(async move { r.serve_http(l, s).await });
        }
        if let Some(l) = this.grpc {
            let (r, l, s) = (receiver.clone(), to_tokio(l)?, local.clone());
            tasks.spawn(async move { r.serve_grpc(l, s).await });
        }
        let mut result = Ok(());
        while let Some(joined) = tasks.join_next().await {
            let r = joined
                .map_err(|e| SourceError::Io(format!("otlp server task failed: {e}")))
                .and_then(|r| r);
            if let Err(e) = r {
                local.cancel();
                if result.is_ok() {
                    result = Err(e);
                }
            }
        }
        result
    }
}
