//! Shared pieces of the streaming sources (syslog, Kafka, NATS): message payload formats, the
//! record a message presents to its mapping, and batched delivery.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sfd_contracts::{Classification, Event, SourceId, TenantId};
use sfd_core::source::{EventBatch, SharedEventSink, SourceError, SourcePosition};
use tokio_util::sync::CancellationToken;

use crate::delivery::{Delivered, RetryPolicy, deliver_with_retry};
use crate::loop_guard::{
    ExternalRefLookup, ExternalRefMatch, LoopGuard, ReconcileError, ReturnedFinding, with_backoff,
};
use crate::metrics::IngestMetrics;
use crate::normalise::{IdentityBasis, MappingConfig, MappingError};
use crate::otlp::OtlpMappingConfig;
use crate::pipeline::{Prepared, RecordInput, RecordPipeline};

/// What a message payload holds.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
// Same shape as `RecordFormat`: a config, built once per route, so variant size is moot.
#[allow(clippy::large_enum_variant)]
pub enum PayloadFormat {
    /// A JSON object, mapped by a [`MappingConfig`].
    Json(
        #[serde(deserialize_with = "crate::presets::deserialize_boxed_mapping")]
        #[schemars(schema_with = "crate::presets::mapping_schema")]
        Box<MappingConfig>,
    ),
    /// An OTLP/JSON export request (Collector `file`-exporter shape).
    OtlpJson(OtlpMappingConfig),
    /// Text: the record is `{"message": <payload as UTF-8>}` (invalid UTF-8 is replaced with
    /// U+FFFD and the record gets `"invalid_utf8": true`), mapped by a [`MappingConfig`].
    Text(
        #[serde(deserialize_with = "crate::presets::deserialize_boxed_mapping")]
        #[schemars(schema_with = "crate::presets::mapping_schema")]
        Box<MappingConfig>,
    ),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PayloadKind {
    Json,
    OtlpJson,
    Text,
}

impl PayloadFormat {
    pub fn kind(&self) -> PayloadKind {
        match self {
            PayloadFormat::Json(_) => PayloadKind::Json,
            PayloadFormat::OtlpJson(_) => PayloadKind::OtlpJson,
            PayloadFormat::Text(_) => PayloadKind::Text,
        }
    }
}

/// Event-time fallback for streamed messages whose record has no event time.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, schemars::JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum TimeFallback {
    /// None: the mapping's `event_time.missing` policy applies.
    #[default]
    None,
    /// The transport's message timestamp (Kafka record timestamp, NATS JetStream message
    /// time) is written into the record under the mapping's `event_time.field`, as RFC 3339,
    /// when that field is absent or `null`. The record then carries the time it was given,
    /// so the event is replay-stable. Requires `event_time.field` to be a single top-level
    /// key.
    MessageTimestamp,
}

impl PayloadFormat {
    pub(crate) fn validate(&self, fallback: TimeFallback) -> Result<(), String> {
        match self {
            PayloadFormat::Json(m) | PayloadFormat::Text(m) => {
                m.validate().map_err(|e| e.to_string())?;
                if fallback == TimeFallback::MessageTimestamp {
                    let f = m.event_time.field.as_str();
                    if f.contains('.') || f.starts_with('/') {
                        return Err(format!(
                            "time_fallback: message_timestamp needs event_time.field to be a \
                             single top-level key, not {f:?}"
                        ));
                    }
                }
                Ok(())
            }
            PayloadFormat::OtlpJson(m) => m.validate().map_err(|e| e.to_string()),
        }
    }

    /// A pipeline for this format.
    pub fn pipeline(
        &self,
        tenant: TenantId,
        source_id: SourceId,
        default_classification: Classification,
        guard: Option<LoopGuard>,
        offset_identity: bool,
    ) -> Result<RecordPipeline, MappingError> {
        match self {
            PayloadFormat::Json(m) | PayloadFormat::Text(m) => {
                let mut m = (**m).clone();
                if offset_identity {
                    m.identity.basis = IdentityBasis::Offset;
                }
                RecordPipeline::json(tenant, source_id, m, default_classification, guard)
            }
            PayloadFormat::OtlpJson(m) => {
                RecordPipeline::otlp(tenant, source_id, m.clone(), default_classification, guard)
            }
        }
    }
}

/// Transport facts a message carries besides its payload.
#[derive(Debug, Clone, Default)]
pub struct MessageContext {
    pub metadata: Option<(String, Map<String, Value>)>,
    pub timestamp: Option<DateTime<Utc>>,
    pub time_fallback: TimeFallback,
}

/// The JSON record a JSON or text message presents to its mapping.
pub fn message_record(
    format: &PayloadFormat,
    payload: &[u8],
    ctx: &MessageContext,
) -> Result<Option<Value>, String> {
    let (mut v, mapping) = match format {
        PayloadFormat::OtlpJson(_) => return Ok(None),
        PayloadFormat::Json(m) => (
            serde_json::from_slice::<Value>(payload).map_err(|e| format!("invalid JSON: {e}"))?,
            m,
        ),
        PayloadFormat::Text(m) => {
            let mut rec = Map::new();
            match std::str::from_utf8(payload) {
                Ok(s) => {
                    rec.insert("message".into(), s.into());
                }
                Err(_) => {
                    rec.insert(
                        "message".into(),
                        String::from_utf8_lossy(payload).into_owned().into(),
                    );
                    rec.insert("invalid_utf8".into(), true.into());
                }
            }
            (Value::Object(rec), m)
        }
    };
    if let Value::Object(obj) = &mut v {
        if let (TimeFallback::MessageTimestamp, Some(t)) = (ctx.time_fallback, ctx.timestamp) {
            let key = mapping.event_time.field.as_str();
            if obj.get(key).is_none_or(Value::is_null) {
                obj.insert(
                    key.to_owned(),
                    t.to_rfc3339_opts(SecondsFormat::AutoSi, true).into(),
                );
            }
        }
        if let Some((key, meta)) = &ctx.metadata {
            obj.insert(key.clone(), Value::Object(meta.clone()));
        }
    }
    Ok(Some(v))
}

#[derive(Debug, Clone, PartialEq)]
pub enum RecordBody {
    Record(Value),
    Bytes(Vec<u8>),
    Rejected(String),
}

/// Exactly what a live streaming source hands to [`RecordPipeline`] for one transport message.
#[derive(Debug, Clone, PartialEq)]
pub struct TransportRecord {
    pub ingest_time: DateTime<Utc>,
    pub arrival: crate::loop_guard::Arrival,
    pub location: crate::metrics::RecordLocation,
    pub offset: Option<(String, u64)>,
    pub body: RecordBody,
}

impl TransportRecord {
    /// The pipeline input.
    pub fn input(&self) -> RecordInput<'_> {
        RecordInput {
            ingest_time: self.ingest_time,
            arrival: self.arrival,
            location: self.location.clone(),
            offset: self.offset.as_ref().map(|(partition, offset)| {
                crate::normalise::RecordOffset {
                    partition,
                    offset: *offset,
                }
            }),
        }
    }

    /// Runs it through `pipeline`.
    pub fn prepare(&self, pipeline: &RecordPipeline) -> Prepared {
        let input = self.input();
        match &self.body {
            RecordBody::Record(v) => pipeline.prepare_record(v, &input),
            RecordBody::Bytes(b) => pipeline.prepare_line(b, &input),
            RecordBody::Rejected(reason) => pipeline.prepare_rejection(&input, reason.clone()),
        }
    }
}

/// The body of a payload in a format (see [`message_record`]).
pub(crate) fn body_of(format: &PayloadFormat, payload: &[u8], ctx: &MessageContext) -> RecordBody {
    match message_record(format, payload, ctx) {
        Ok(Some(record)) => RecordBody::Record(record),
        Ok(None) | Err(_) => RecordBody::Bytes(payload.to_vec()),
    }
}

/// Hex of bytes (for non-UTF-8 keys and header values).
pub(crate) fn hex(b: &[u8]) -> String {
    crate::otlp::hex_bytes(b)
}

/// A byte string as JSON: UTF-8 text verbatim, otherwise `{"hex": "..."}`.
pub(crate) fn bytes_json(b: &[u8]) -> Value {
    match std::str::from_utf8(b) {
        Ok(s) => Value::String(s.to_owned()),
        Err(_) => {
            let mut m = Map::new();
            m.insert("hex".into(), hex(b).into());
            Value::Object(m)
        }
    }
}

pub(crate) struct RetryingLookup {
    pub inner: Arc<dyn ExternalRefLookup>,
    pub policy: RetryPolicy,
    pub shutdown: CancellationToken,
}

#[async_trait]
impl ExternalRefLookup for RetryingLookup {
    async fn find_by_external_ref(
        &self,
        tenant: &TenantId,
        external_ref: &str,
    ) -> Result<Option<ExternalRefMatch>, ReconcileError> {
        let mut delay = self.policy.initial_backoff_ms;
        loop {
            match self.inner.find_by_external_ref(tenant, external_ref).await {
                Err(ReconcileError::Retryable(e)) => {
                    tracing::warn!(error = %e, retry_in_ms = delay,
                        "external reference lookup unavailable; backing off");
                    tokio::select! {
                        _ = self.shutdown.cancelled() => {
                            return Err(ReconcileError::Retryable("shutting down".into()));
                        }
                        _ = tokio::time::sleep(Duration::from_millis(delay)) => {}
                    }
                    delay = delay.saturating_mul(2).min(self.policy.max_backoff_ms);
                }
                other => return other,
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Flow {
    Continue,
    Stop,
}

pub(crate) struct Emitter {
    pub pipeline: RecordPipeline,
    lookup: Option<RetryingLookup>,
    sink: SharedEventSink,
    metrics: Arc<IngestMetrics>,
    retry: RetryPolicy,
    shutdown: CancellationToken,
    max_batch: usize,
    pending: Vec<Event>,
    pending_returned: Vec<ReturnedFinding>,
}

impl Emitter {
    pub fn new(
        pipeline: RecordPipeline,
        sink: SharedEventSink,
        metrics: Arc<IngestMetrics>,
        retry: RetryPolicy,
        shutdown: CancellationToken,
        max_batch: usize,
    ) -> Self {
        let lookup = pipeline
            .guard()
            .and_then(|g| g.external_refs().cloned())
            .map(|inner| RetryingLookup {
                inner,
                policy: retry.clone(),
                shutdown: shutdown.clone(),
            });
        Self {
            pipeline,
            lookup,
            sink,
            metrics,
            retry,
            shutdown,
            max_batch: max_batch.max(1),
            pending: Vec::new(),
            pending_returned: Vec::new(),
        }
    }

    pub fn pending(&self) -> usize {
        self.pending.len() + self.pending_returned.len()
    }

    /// Completes one prepared record and queues its outcome.
    pub async fn push(&mut self, prepared: Prepared) -> Flow {
        let lookup = self.lookup.as_ref().map(|l| l as &dyn ExternalRefLookup);
        let outcome = match self.pipeline.finish(prepared, lookup).await {
            Ok(o) => o,
            Err(_) => return Flow::Stop,
        };
        self.metrics
            .record_outcome(self.pipeline.source_id(), &outcome);
        self.pending.extend(outcome.events);
        self.pending_returned.extend(outcome.returned);
        Flow::Continue
    }

    pub async fn flush(&mut self, position: Option<SourcePosition>) -> Result<Flow, SourceError> {
        while let Some(r) = self.pending_returned.first().cloned() {
            let (pipeline, metrics) = (&self.pipeline, &*self.metrics);
            let done = with_backoff(&self.retry, &self.shutdown, || {
                pipeline.reconcile(r.clone(), metrics)
            })
            .await;
            if done.is_none() {
                return Ok(Flow::Stop);
            }
            self.pending_returned.remove(0);
        }
        if self.pending.is_empty() && position.is_none() {
            return Ok(Flow::Continue);
        }
        let mut events = std::mem::take(&mut self.pending);
        loop {
            let rest = if events.len() > self.max_batch {
                events.split_off(self.max_batch)
            } else {
                Vec::new()
            };
            let last = rest.is_empty();
            let batch = EventBatch {
                source_id: self.pipeline.source_id().clone(),
                events,
                position: if last { position.clone() } else { None },
            };
            match deliver_with_retry(
                &self.sink,
                batch,
                &self.retry,
                &self.shutdown,
                &self.metrics,
            )
            .await?
            {
                Delivered::Accepted => {}
                Delivered::Cancelled => return Ok(Flow::Stop),
            }
            if last {
                return Ok(Flow::Continue);
            }
            events = rest;
        }
    }

    /// Events not yet delivered (counted as lost by push sources at shutdown).
    pub fn undelivered(&self) -> usize {
        self.pending.len()
    }
}
