use async_trait::async_trait;
use http::header::{CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue, USER_AGENT};
use opentelemetry_proto::tonic::collector::logs::v1::{
    ExportLogsServiceRequest, ExportLogsServiceResponse,
};
use opentelemetry_proto::tonic::common::v1::{
    AnyValue, ArrayValue, InstrumentationScope, KeyValue, any_value,
};
use opentelemetry_proto::tonic::logs::v1::{LogRecord, ResourceLogs, ScopeLogs};
use opentelemetry_proto::tonic::resource::v1::Resource;
use prost::Message;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sfd_contracts::{Severity, SinkId};
use sfd_plugins::{DeliveryReceipt, DeliveryRequest, Sink, SinkError};
use std::collections::BTreeMap;
use std::fmt;
use std::path::PathBuf;
use tokio_util::sync::CancellationToken;
use url::Url;

use crate::config::{ConfigDuration, ConfigError};
use crate::description::SinkDescription;
use crate::limits::RateLimitConfig;
use crate::outbound::{
    Endpoint, HttpSettings, SinkDeps, check_addressed, default_connect_timeout,
    default_max_body_bytes, default_max_concurrency, default_max_response_bytes,
    default_max_retry_after, default_timeout, origin_of, parse_endpoint, parse_output,
    payload_error, resolve_secret_for,
};
use crate::payload::{
    EVENT_SCHEMA_VERSION, PreparedFinding, RedactionPolicy, event_type_name, prepare_finding,
};
use crate::secret::SecretRef;
use crate::text::{clean, sanitize};

pub const KIND: &str = "otlp";
pub const PROTOCOL_HTTP_PROTOBUF: &str = "http/protobuf";
pub const CONTENT_TYPE_PROTOBUF: &str = "application/x-protobuf";
pub const DEFAULT_SERVICE_NAME: &str = "superfluid-defence";
pub const LOGS_PATH: &str = "/v1/logs";
pub const SCOPE_NAME: &str = "sfd.findings";

pub const RES_SERVICE_NAME: &str = "service.name";
pub const RES_DEPLOYMENT_ID: &str = crate::origin::otlp::RESOURCE_DEPLOYMENT_ID;
pub const RES_TENANT_ID: &str = "sfd.tenant.id";

pub const ATTR_EVENT_ID: &str = crate::origin::otlp::EVENT_ID;
pub const ATTR_EVENT_TYPE: &str = "sfd.event.type";
pub const ATTR_EVENT_SCHEMA_VERSION: &str = "sfd.event.schema_version";
pub const ATTR_TEST: &str = "sfd.test";
pub const ATTR_IDEMPOTENCY_KEY: &str = "sfd.idempotency_key";
pub const ATTR_FINDING_ID: &str = "sfd.finding.id";
pub const ATTR_FINDING_REVISION: &str = "sfd.finding.revision";
pub const ATTR_FINDING_TYPE: &str = "sfd.finding.type";
pub const ATTR_FINDING_TITLE: &str = "sfd.finding.title";
pub const ATTR_FINDING_SEVERITY: &str = "sfd.finding.severity";
pub const ATTR_FINDING_CONFIDENCE: &str = "sfd.finding.confidence";
pub const ATTR_FINDING_CONFIDENCE_CALIBRATED: &str = "sfd.finding.confidence_calibrated";
pub const ATTR_FINDING_STATUS: &str = "sfd.finding.status";
pub const ATTR_FINDING_ANALYSIS_STATE: &str = "sfd.finding.analysis_state";
pub const ATTR_FINDING_MAY_PRESENT_AS_CLEARED: &str = "sfd.finding.may_present_as_cleared";
pub const ATTR_FINDING_PACK_ID: &str = "sfd.finding.pack_id";
pub const ATTR_FINDING_DEDUPE_KEY: &str = "sfd.finding.dedupe_key";
/// String array of `<entity type>:<entity id>`.
pub const ATTR_FINDING_ENTITIES: &str = "sfd.finding.entities";
pub const ATTR_FINDING_ENTITIES_TOTAL: &str = "sfd.finding.entities_total";
pub const ATTR_FINDING_EVIDENCE_COUNT: &str = "sfd.finding.evidence_count";
pub const ATTR_FINDING_CLASSIFICATION: &str = "sfd.finding.classification";
pub const ATTR_FINDING_INVESTIGATION_ID: &str = "sfd.finding.investigation_id";
pub const ATTR_FINDING_FIRST_OBSERVED_AT: &str = "sfd.finding.first_observed_at";
pub const ATTR_FINDING_LAST_OBSERVED_AT: &str = "sfd.finding.last_observed_at";
pub const ATTR_ORIGIN_DEPLOYMENT_ID: &str = crate::origin::otlp::DEPLOYMENT_ID;
pub const ATTR_ORIGIN_FINDING_ID: &str = crate::origin::otlp::FINDING_ID;
pub const ATTR_ORIGIN_REVISION: &str = crate::origin::otlp::REVISION;
pub const ATTR_REDACTION_APPLIED: &str = "sfd.redaction.applied";
pub const ATTR_REDACTION_ACTION: &str = "sfd.redaction.action";
pub const ATTR_REDACTION_MAX_CLASSIFICATION: &str = "sfd.redaction.max_classification";
pub const ATTR_TRUNCATED: &str = "sfd.truncated";

const USER_AGENT_VALUE: &str = concat!("sfd-otlp/", env!("CARGO_PKG_VERSION"));

/// OTLP severity number for an SFD severity.
pub fn severity_number(s: Severity) -> i32 {
    match s {
        Severity::Info => 9,
        Severity::Low => 13,
        Severity::Medium => 14,
        Severity::High => 17,
        Severity::Critical => 21,
    }
}

fn default_protocol() -> String {
    PROTOCOL_HTTP_PROTOBUF.to_owned()
}
fn default_service_name() -> String {
    DEFAULT_SERVICE_NAME.to_owned()
}
fn default_rate_limit() -> Option<RateLimitConfig> {
    Some(RateLimitConfig {
        per_minute: 600,
        burst: 20,
    })
}
fn default_max_attribute_chars() -> usize {
    4096
}
fn default_max_entities() -> usize {
    32
}

/// One `outputs` entry with `type: otlp`.
///
/// ```yaml
/// - id: local-observability
///   type: otlp
///   endpoint: http://collector.internal:4318      # path defaults to /v1/logs
///   headers: {authorization: secret://collector-auth}   # optional, values are secrets
/// ```
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(
    title = "OpenTelemetry (OTLP) output",
    description = "Each finding revision exported as one OTLP log record over OTLP/HTTP protobuf, carrying SFD's origin marker."
)]
pub struct OtlpSinkConfig {
    #[schemars(schema_with = "crate::schema::sink_id")]
    pub id: SinkId,
    #[serde(rename = "type")]
    #[schemars(schema_with = "crate::schema::type_otlp")]
    pub kind: String,
    /// The collector's OTLP/HTTP logs URL (usually port 4318). A URL without a path gets
    /// /v1/logs. The egress policy must allow it.
    #[schemars(title = "Endpoint URL", length(min = 1), example = &"http://collector.internal:4318")]
    pub endpoint: String,
    #[serde(default = "default_protocol")]
    #[schemars(schema_with = "crate::schema::otlp_protocol")]
    pub protocol: String,
    /// Extra request headers whose values are secret references (for example
    /// authorization). Names are lower-case; transport headers such as content-type, host
    /// or user-agent are refused.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    #[schemars(
        title = "Secret headers",
        extend("propertyNames" = {"pattern": "^[a-z0-9-]{1,64}$"})
    )]
    pub headers: BTreeMap<String, SecretRef>,
    /// The service.name resource attribute of exported records.
    #[serde(default = "default_service_name")]
    #[schemars(title = "Service name", length(min = 1, max = 128))]
    pub service_name: String,
    /// Only findings at or above this severity are routed here (applied by the routing
    /// policy, not by the output).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(title = "Minimum severity")]
    pub min_severity: Option<Severity>,
    /// Deadline for one request: connect, send and read the response. 100ms to 300s.
    #[serde(default = "default_timeout")]
    #[schemars(title = "Timeout")]
    pub timeout: ConfigDuration,
    /// Deadline for opening the connection. Positive and at most the timeout.
    #[serde(default = "default_connect_timeout")]
    #[schemars(title = "Connect timeout")]
    pub connect_timeout: ConfigDuration,
    /// Requests in flight at once.
    #[serde(default = "default_max_concurrency")]
    #[schemars(title = "Concurrent requests", range(min = 1, max = 256))]
    pub max_concurrency: u32,
    /// Request rate limit; null disables it.
    #[serde(default = "default_rate_limit")]
    #[schemars(title = "Rate limit")]
    pub rate_limit: Option<RateLimitConfig>,
    /// Longest wait for a free slot or rate token before the delivery is retried later.
    /// Defaults to the timeout; at most 600s.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(title = "Queue timeout")]
    pub queue_timeout: Option<ConfigDuration>,
    /// Largest response body read, in bytes.
    #[serde(default = "default_max_response_bytes")]
    #[schemars(title = "Maximum response size", range(min = 1, max = 16_777_216))]
    pub max_response_bytes: usize,
    /// Largest encoded request, in bytes; a bigger record fails permanently.
    #[serde(default = "default_max_body_bytes")]
    #[schemars(title = "Maximum request size", range(min = 4096, max = 33_554_432))]
    pub max_body_bytes: usize,
    /// Longer attribute and body strings are cut to this many characters.
    #[serde(default = "default_max_attribute_chars")]
    #[schemars(title = "Maximum attribute length", range(min = 256, max = 65_536))]
    pub max_attribute_chars: usize,
    /// At most this many entities are listed per record; the real count is also sent.
    #[serde(default = "default_max_entities")]
    #[schemars(title = "Maximum entities", range(min = 1, max = 1000))]
    pub max_entities: usize,
    /// Upper bound on the Retry-After the destination may ask for. At most 24h.
    #[serde(default = "default_max_retry_after")]
    #[schemars(title = "Maximum Retry-After")]
    pub max_retry_after: ConfigDuration,
    /// Path to a PEM bundle of the only CAs trusted for this destination, instead of the
    /// operating system's store. Only with an https URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(title = "CA bundle file")]
    pub ca_file: Option<PathBuf>,
    /// What this output may receive.
    #[serde(default)]
    #[schemars(title = "Redaction")]
    pub redaction: RedactionPolicy,
}

impl fmt::Debug for OtlpSinkConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OtlpSinkConfig")
            .field("id", &self.id)
            .field(
                "endpoint",
                &format_args!("{} (path redacted)", origin_of(&self.endpoint)),
            )
            .field("protocol", &self.protocol)
            .field("headers", &self.headers)
            .field("service_name", &self.service_name)
            .field("min_severity", &self.min_severity)
            .field("timeout", &self.timeout)
            .field("max_concurrency", &self.max_concurrency)
            .field("rate_limit", &self.rate_limit)
            .field("ca_file", &self.ca_file)
            .field("redaction", &self.redaction)
            .finish_non_exhaustive()
    }
}

const RESERVED_HEADERS: &[&str] = &[
    "content-type",
    "content-length",
    "content-encoding",
    "host",
    "user-agent",
    "connection",
    "transfer-encoding",
    "te",
    "trailer",
    "upgrade",
    "keep-alive",
    "proxy-authorization",
];

impl OtlpSinkConfig {
    pub fn new(id: SinkId, endpoint: impl Into<String>) -> Self {
        Self {
            id,
            kind: KIND.to_owned(),
            endpoint: endpoint.into(),
            protocol: default_protocol(),
            headers: BTreeMap::new(),
            service_name: default_service_name(),
            min_severity: None,
            timeout: default_timeout(),
            connect_timeout: default_connect_timeout(),
            max_concurrency: default_max_concurrency(),
            rate_limit: default_rate_limit(),
            queue_timeout: None,
            max_response_bytes: default_max_response_bytes(),
            max_body_bytes: default_max_body_bytes(),
            max_attribute_chars: default_max_attribute_chars(),
            max_entities: default_max_entities(),
            max_retry_after: default_max_retry_after(),
            ca_file: None,
            redaction: RedactionPolicy::default(),
        }
    }

    fn section(&self) -> String {
        format!("outputs[{}]", self.id)
    }

    pub fn http_settings(&self) -> HttpSettings {
        HttpSettings {
            timeout: self.timeout.0,
            connect_timeout: self.connect_timeout.0,
            max_concurrency: self.max_concurrency,
            rate_limit: self.rate_limit,
            queue_timeout: self.queue_timeout.map(|q| q.0),
            max_response_bytes: self.max_response_bytes,
            max_retry_after: self.max_retry_after.0,
            ca_file: self.ca_file.clone(),
        }
    }

    /// Validates the config; returns the logs URL.
    pub fn validate(&self) -> Result<Url, ConfigError> {
        let section = self.section();
        let err = |field: &str, msg: &str| ConfigError::new(&section, field, msg);
        if self.kind != KIND {
            return Err(err("type", "must be \"otlp\" for this adapter"));
        }
        match self.protocol.as_str() {
            PROTOCOL_HTTP_PROTOBUF => {}
            "grpc" => {
                return Err(err(
                    "protocol",
                    "gRPC is not supported by this adapter; use the collector's OTLP/HTTP \
                     endpoint (conventionally port 4318) with protocol http/protobuf",
                ));
            }
            _ => return Err(err("protocol", "must be http/protobuf")),
        }
        let mut url = parse_endpoint(&section, "endpoint", &self.endpoint)?;
        if url.path() == "/" || url.path().is_empty() {
            url.set_path(LOGS_PATH);
        }
        for name in self.headers.keys() {
            let ok = !name.is_empty()
                && name.len() <= 64
                && name
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                && !RESERVED_HEADERS.contains(&name.as_str());
            if !ok {
                return Err(ConfigError::new(
                    &section,
                    format!(
                        "headers.{}",
                        sanitize(name, false).chars().take(64).collect::<String>()
                    ),
                    "header names must be lower-case [a-z0-9-] and not a transport header",
                ));
            }
        }
        let sn = &self.service_name;
        if sn.is_empty() || sn.len() > 128 || sn.chars().any(char::is_control) {
            return Err(err(
                "service_name",
                "must be 1-128 characters without control characters",
            ));
        }
        self.http_settings().validate(&section)?;
        if !(4 * 1024..=32 * 1024 * 1024).contains(&self.max_body_bytes) {
            return Err(err("max_body_bytes", "must be between 4096 and 33554432"));
        }
        if !(256..=65_536).contains(&self.max_attribute_chars) {
            return Err(err("max_attribute_chars", "must be between 256 and 65536"));
        }
        if !(1..=1000).contains(&self.max_entities) {
            return Err(err("max_entities", "must be between 1 and 1000"));
        }
        Ok(url)
    }
}

fn kv(key: &str, value: any_value::Value) -> KeyValue {
    KeyValue {
        key: key.to_owned(),
        value: Some(AnyValue { value: Some(value) }),
        ..Default::default()
    }
}

/// Limits applied by [`build_request`].
#[derive(Debug, Clone, Copy)]
pub struct RecordLimits {
    pub max_attribute_chars: usize,
    pub max_entities: usize,
}

fn unix_nanos(t: chrono::DateTime<chrono::Utc>) -> u64 {
    t.timestamp_nanos_opt()
        .and_then(|n| u64::try_from(n).ok())
        .unwrap_or(0)
}

/// Builds the export request for one delivery.
pub fn build_request(
    req: &DeliveryRequest,
    prepared: &PreparedFinding,
    service_name: &str,
    limits: RecordLimits,
) -> ExportLogsServiceRequest {
    let f = &req.finding;
    let truncated = std::cell::Cell::new(!prepared.truncated_fields.is_empty());
    let text = |s: &str, newlines: bool| -> String {
        if s.chars().count() > limits.max_attribute_chars {
            truncated.set(true);
        }
        if newlines {
            let normalised = s.replace("\r\n", "\n");
            sfd_contracts::text::neutralise_bounded(&normalised, limits.max_attribute_chars)
                .into_owned()
        } else {
            sfd_contracts::text::neutralise_inline_bounded(s, limits.max_attribute_chars)
                .into_owned()
        }
    };
    let s = |v: String| any_value::Value::StringValue(v);

    let title = text(prepared.str_field("title").unwrap_or(""), false);
    let body = match prepared.str_field("summary") {
        Some(summary) => format!("{title}\n\n{}", text(summary, true)),
        None => title.clone(),
    };

    let entities = prepared.array_field("entities");
    let entity_values: Vec<AnyValue> = entities
        .iter()
        .take(limits.max_entities)
        .map(|e| {
            let t = e.get("type").and_then(Value::as_str).unwrap_or("?");
            let id = e.get("id").and_then(Value::as_str).unwrap_or("?");
            AnyValue {
                value: Some(s(format!("{t}:{id}"))),
            }
        })
        .collect();
    if entities.len() > limits.max_entities {
        truncated.set(true);
    }

    let mut attrs = vec![
        kv(ATTR_EVENT_ID, s(req.event_id.clone())),
        kv(ATTR_EVENT_TYPE, s(event_type_name(req.event_type).into())),
        kv(ATTR_EVENT_SCHEMA_VERSION, s(EVENT_SCHEMA_VERSION.into())),
        kv(ATTR_TEST, any_value::Value::BoolValue(req.synthetic_test)),
        kv(
            ATTR_IDEMPOTENCY_KEY,
            s(req.idempotency_key.as_str().to_owned()),
        ),
        kv(ATTR_FINDING_ID, s(f.finding_id.to_string())),
        kv(
            ATTR_FINDING_REVISION,
            any_value::Value::IntValue(i64::from(f.revision)),
        ),
        kv(ATTR_FINDING_TYPE, s(f.finding_type.to_string())),
        kv(ATTR_FINDING_TITLE, s(title.clone())),
        kv(ATTR_FINDING_SEVERITY, s(f.severity.as_str().into())),
        kv(
            ATTR_FINDING_CONFIDENCE,
            s(f.confidence.level.as_str().into()),
        ),
        kv(
            ATTR_FINDING_CONFIDENCE_CALIBRATED,
            any_value::Value::BoolValue(f.confidence.calibrated),
        ),
        kv(ATTR_FINDING_STATUS, s(f.status.as_str().into())),
        kv(
            ATTR_FINDING_ANALYSIS_STATE,
            s(serde_json::to_value(f.analysis_state)
                .ok()
                .and_then(|v| v.as_str().map(str::to_owned))
                .unwrap_or_default()),
        ),
        kv(
            ATTR_FINDING_MAY_PRESENT_AS_CLEARED,
            any_value::Value::BoolValue(f.analysis_state.may_present_as_cleared()),
        ),
        kv(ATTR_FINDING_PACK_ID, s(f.pack_id.to_string())),
        kv(
            ATTR_FINDING_ENTITIES,
            any_value::Value::ArrayValue(ArrayValue {
                values: entity_values,
            }),
        ),
        kv(
            ATTR_FINDING_ENTITIES_TOTAL,
            any_value::Value::IntValue(i64::try_from(entities.len()).unwrap_or(i64::MAX)),
        ),
        kv(
            ATTR_FINDING_EVIDENCE_COUNT,
            any_value::Value::IntValue(i64::try_from(f.evidence_refs.len()).unwrap_or(i64::MAX)),
        ),
        kv(
            ATTR_FINDING_CLASSIFICATION,
            s(f.classification.as_str().into()),
        ),
        kv(
            ATTR_FINDING_FIRST_OBSERVED_AT,
            s(f.first_observed_at
                .to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true)),
        ),
        kv(
            ATTR_FINDING_LAST_OBSERVED_AT,
            s(f.last_observed_at
                .to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true)),
        ),
        kv(
            ATTR_ORIGIN_DEPLOYMENT_ID,
            s(req.origin.deployment_id.clone()),
        ),
        kv(ATTR_ORIGIN_FINDING_ID, s(req.origin.finding_id.to_string())),
        kv(
            ATTR_ORIGIN_REVISION,
            any_value::Value::IntValue(i64::from(req.origin.revision)),
        ),
        kv(
            ATTR_REDACTION_APPLIED,
            any_value::Value::BoolValue(prepared.redaction.applied),
        ),
        kv(
            ATTR_REDACTION_MAX_CLASSIFICATION,
            s(crate::payload::effective_str(prepared.redaction.max_classification).into()),
        ),
    ];
    if prepared.redaction.applied {
        attrs.push(kv(
            ATTR_REDACTION_ACTION,
            s(prepared.redaction.action.as_str().into()),
        ));
    }
    if let Some(d) = prepared.str_field("dedupe_key") {
        attrs.push(kv(ATTR_FINDING_DEDUPE_KEY, s(d.to_owned())));
    }
    if let Some(inv) = &f.investigation_id {
        attrs.push(kv(ATTR_FINDING_INVESTIGATION_ID, s(inv.to_string())));
    }
    attrs.push(kv(
        ATTR_TRUNCATED,
        any_value::Value::BoolValue(truncated.get()),
    ));

    let record = LogRecord {
        time_unix_nano: unix_nanos(f.updated_at.unwrap_or(f.created_at)),
        observed_time_unix_nano: unix_nanos(req.now),
        severity_number: severity_number(f.severity),
        severity_text: f.severity.as_str().to_owned(),
        body: Some(AnyValue {
            value: Some(s(body)),
        }),
        attributes: attrs,
        event_name: format!("sfd.{}", event_type_name(req.event_type)),
        ..Default::default()
    };
    let resource = Resource {
        attributes: vec![
            kv(RES_SERVICE_NAME, s(sanitize(service_name, false))),
            kv(RES_DEPLOYMENT_ID, s(req.origin.deployment_id.clone())),
            kv(RES_TENANT_ID, s(req.tenant.to_string())),
        ],
        ..Default::default()
    };
    ExportLogsServiceRequest {
        resource_logs: vec![ResourceLogs {
            resource: Some(resource),
            scope_logs: vec![ScopeLogs {
                scope: Some(InstrumentationScope {
                    name: SCOPE_NAME.to_owned(),
                    version: EVENT_SCHEMA_VERSION.to_owned(),
                    ..Default::default()
                }),
                log_records: vec![record],
                ..Default::default()
            }],
            ..Default::default()
        }],
    }
}

#[derive(Clone, PartialEq, Message)]
struct RpcStatus {
    #[prost(int32, tag = "1")]
    code: i32,
    #[prost(string, tag = "2")]
    message: String,
}

fn rpc_message(body: &[u8]) -> String {
    match RpcStatus::decode(body) {
        Ok(s) if !s.message.is_empty() => format!(": {}", clean(&s.message, 200, false).0),
        _ => String::new(),
    }
}

pub struct OtlpSink {
    config: OtlpSinkConfig,
    endpoint: Endpoint,
    deps: SinkDeps,
}

impl fmt::Debug for OtlpSink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OtlpSink")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl OtlpSink {
    pub fn new(config: OtlpSinkConfig, deps: SinkDeps) -> Result<Self, ConfigError> {
        let url = config.validate()?;
        let endpoint = Endpoint::new(
            &config.section(),
            "endpoint",
            config.id.as_str(),
            url,
            config.http_settings(),
            &deps.egress,
        )?;
        Ok(Self {
            config,
            endpoint,
            deps,
        })
    }

    pub fn from_value(value: Value, deps: SinkDeps) -> Result<Self, ConfigError> {
        Self::new(parse_output(value)?, deps)
    }

    pub fn with_cancellation(mut self, token: CancellationToken) -> Self {
        self.endpoint.set_cancellation(token);
        self
    }

    pub fn config(&self) -> &OtlpSinkConfig {
        &self.config
    }

    pub fn describe(&self) -> SinkDescription {
        let d = self.endpoint.destination();
        SinkDescription {
            id: self.config.id.clone(),
            kind: KIND,
            destination: d.origin(),
            address_class: d.class,
            leaves_trust_boundary: d.leaves_trust_boundary(),
            max_classification: self.config.redaction.max_classification,
            on_exceed: self.config.redaction.on_exceed,
            signed: false,
        }
    }

    pub async fn check_health(&self) -> Result<(), SinkError> {
        self.endpoint.check_health().await?;
        self.secret_headers().await.map(|_| ())
    }

    async fn secret_headers(&self) -> Result<Vec<(HeaderName, HeaderValue)>, SinkError> {
        let mut out = Vec::with_capacity(self.config.headers.len());
        if self.config.headers.is_empty() {
            return Ok(out);
        }
        // The destination must pass egress (DNS included) before any header secret is read.
        self.endpoint.check_health().await?;
        let use_ = crate::secret::SecretUse::new(
            "output",
            self.config.id.as_str(),
            Some(self.endpoint.destination().origin()),
        );
        for (name, reference) in &self.config.headers {
            let field = format!("headers.{name}");
            let value = resolve_secret_for(&*self.deps.secrets, reference, &field, &use_).await?;
            let bytes = value.expose();
            if bytes.is_empty() || !bytes.iter().all(|b| (0x20..0x7f).contains(b)) {
                return Err(SinkError::Permanent(format!(
                    "{field}: secret {reference} is not a valid header value (printable ASCII)"
                )));
            }
            let mut v = HeaderValue::from_bytes(bytes)
                .map_err(|_| SinkError::Permanent(format!("{field}: invalid header value")))?;
            v.set_sensitive(true);
            let n = HeaderName::from_bytes(name.as_bytes())
                .map_err(|_| SinkError::Permanent(format!("{field}: invalid header name")))?;
            out.push((n, v));
        }
        Ok(out)
    }
}

#[async_trait]
impl Sink for OtlpSink {
    fn id(&self) -> &SinkId {
        &self.config.id
    }

    fn kind(&self) -> &'static str {
        KIND
    }

    async fn deliver(&self, request: &DeliveryRequest) -> Result<DeliveryReceipt, SinkError> {
        check_addressed(request, &self.config.id)?;
        let prepared = prepare_finding(
            request,
            &self.config.redaction,
            self.config.max_attribute_chars.max(1024),
        )
        .map_err(payload_error)?;
        let export = build_request(
            request,
            &prepared,
            &self.config.service_name,
            RecordLimits {
                max_attribute_chars: self.config.max_attribute_chars,
                max_entities: self.config.max_entities,
            },
        );
        let body = export.encode_to_vec();
        if body.len() > self.config.max_body_bytes {
            return Err(SinkError::Permanent(format!(
                "the OTLP request is {} bytes, over this output's max_body_bytes ({})",
                body.len(),
                self.config.max_body_bytes
            )));
        }
        let mut headers = HeaderMap::new();
        for (n, v) in self.secret_headers().await? {
            headers.insert(n, v);
        }
        headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_static(CONTENT_TYPE_PROTOBUF),
        );
        headers.insert(USER_AGENT, HeaderValue::from_static(USER_AGENT_VALUE));

        let resp = self
            .endpoint
            .post(self.endpoint.url(), headers, body)
            .await?;
        let code = resp.status.as_u16();
        if resp.status.is_success() {
            let mut detail = format!("HTTP {code}");
            if !resp.over_limit
                && let Ok(r) = ExportLogsServiceResponse::decode(resp.body.as_slice())
                && let Some(p) = r.partial_success
            {
                let msg = clean(&p.error_message, 200, false).0;
                if p.rejected_log_records > 0 {
                    return Err(SinkError::Permanent(format!(
                        "the collector rejected the log record (partial success, {} rejected): {msg}",
                        p.rejected_log_records
                    )));
                }
                if !msg.is_empty() {
                    detail.push_str(&format!("; collector warning: {msg}"));
                }
            }
            tracing::debug!(output = %self.config.id, event_id = %request.event_id, "otlp exported");
            return Ok(DeliveryReceipt {
                external_id: None,
                external_url: None,
                detail: Some(detail),
            });
        }
        let message = format!("collector answered HTTP {code}{}", rpc_message(&resp.body));
        if matches!(code, 429 | 502 | 503 | 504) {
            Err(SinkError::Retryable {
                message,
                retry_after: self.endpoint.retry_after(&resp, request.now),
            })
        } else {
            Err(SinkError::Permanent(message))
        }
    }
}
