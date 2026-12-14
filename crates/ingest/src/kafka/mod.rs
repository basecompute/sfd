//! Kafka source (spec 8.1: streaming event transport).

pub(crate) mod client;
mod gate;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sfd_connectors::secret::{SecretRef, SecretResolver};
use sfd_contracts::SourceId;
use sfd_core::source::{SharedEventSink, Source, SourceContext, SourceError, SourcePosition};
use tokio_util::sync::CancellationToken;

use crate::delivery::RetryPolicy;
use crate::health::SourceHealth;
use crate::loop_guard::{Arrival, LoopGuard};
use crate::metrics::{IngestMetrics, RecordLocation};
use crate::netpolicy::{ConnectPurpose, ConnectRequest, ConnectionApprover};
use crate::stream_input::{
    Emitter, Flow, MessageContext, PayloadFormat, RecordBody, TimeFallback, TransportRecord,
    body_of, bytes_json,
};
use client::{KRecord, KafkaClient, KafkaError, Tp};

fn is_default<T: Default + PartialEq>(v: &T) -> bool {
    *v == T::default()
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct KafkaTopic {
    /// The topic name.
    #[schemars(extend("examples" = ["telemetry"]))]
    pub name: String,
    /// What the record values hold: json, otlp_json or text.
    pub format: PayloadFormat,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct KafkaTls {
    /// PEM CA bundle the brokers are verified against. Required: the source trusts only the
    /// configured CAs (krafka would otherwise fall back to its bundled public root store).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(!default, with = "PathBuf")]
    #[schemars(
        description = "PEM CA bundle the brokers are verified against. Required: only the configured CAs are trusted."
    )]
    #[schemars(extend("examples" = ["/etc/sfd/kafka-ca.pem"]))]
    pub ca_file: Option<PathBuf>,
    /// PEM client certificate chain for mutual TLS (with client_key).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_cert_file: Option<PathBuf>,
    /// The client certificate's private key (PEM), as a secret reference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_key: Option<SecretRef>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SaslMechanism {
    Plain,
    ScramSha256,
    ScramSha512,
    Oauthbearer,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct KafkaSasl {
    /// plain, scram_sha256 and scram_sha512 need username and password; oauthbearer needs
    /// token.
    pub mechanism: SaslMechanism,
    /// SASL user name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// SASL password, as a secret reference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<SecretRef>,
    /// OAUTHBEARER token (resolved when the client connects).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<SecretRef>,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, schemars::JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum StartFrom {
    #[default]
    Earliest,
    Latest,
}

/// Event identity for JSON/text values.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, schemars::JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum StreamIdentity {
    /// From the transport position (Kafka topic/partition/offset, JetStream stream sequence).
    #[default]
    Offset,
    /// The mapping's own identity configuration.
    Mapping,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct KafkaLimits {
    /// Most records fetched per poll.
    #[schemars(range(min = 1))]
    pub max_poll_records: usize,
    /// Events per batch handed to the pipeline.
    #[schemars(range(min = 1))]
    pub batch_max_events: usize,
    /// How long a poll waits for records.
    #[schemars(range(min = 1))]
    pub poll_timeout_ms: u64,
    /// How often topic metadata is refreshed to find added partitions.
    #[schemars(range(min = 1))]
    pub metadata_refresh_ms: u64,
    /// Time allowed to connect to a broker.
    #[schemars(range(min = 1))]
    pub connect_timeout_ms: u64,
    /// Time allowed for a broker request.
    #[schemars(range(min = 1))]
    pub request_timeout_ms: u64,
}

impl Default for KafkaLimits {
    fn default() -> Self {
        Self {
            max_poll_records: 500,
            batch_max_events: 1_000,
            poll_timeout_ms: 500,
            metadata_refresh_ms: 30_000,
            connect_timeout_ms: 10_000,
            request_timeout_ms: 30_000,
        }
    }
}

fn default_client_id() -> String {
    "sfd-ingest".to_owned()
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(
    title = "Kafka source",
    description = "Read-only: positions are checkpointed by SFD, and the consumer group (commit_hint_group) is written for lag tooling only. Topic names must be unique."
)]
#[serde(deny_unknown_fields)]
pub struct KafkaConfig {
    /// Bootstrap brokers as host:port. Every broker connection, including those the cluster
    /// advertises, must be approved by the egress policy.
    #[schemars(length(min = 1))]
    #[schemars(extend("examples" = [["kafka-1.internal:9093"]]))]
    pub bootstrap: Vec<String>,
    /// Topics to read, each with the format of its record values.
    #[schemars(length(min = 1))]
    pub topics: Vec<KafkaTopic>,
    /// Client id sent to the brokers.
    #[serde(default = "default_client_id")]
    pub client_id: String,
    /// TLS to the brokers (SSL / SASL_SSL listeners).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<KafkaTls>,
    /// SASL authentication. The credential needs only DESCRIBE and READ on the topics.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sasl: Option<KafkaSasl>,
    /// Where partitions without a checkpoint start: earliest (default; nothing missed) or
    /// latest.
    #[schemars(!skip_serializing_if)]
    #[serde(default, skip_serializing_if = "is_default")]
    pub start_from: StartFrom,
    /// offset (default): event ids from topic, partition and offset (stable across redelivery
    /// and replay). mapping: the mapping's own identity.
    #[schemars(!skip_serializing_if)]
    #[serde(default, skip_serializing_if = "is_default")]
    pub identity: StreamIdentity,
    /// If set, JSON and text records get this key holding topic, partition, offset, key,
    /// headers and timestamp.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata_field: Option<String>,
    /// message_timestamp: use the record's Kafka timestamp when the mapping's event-time field
    /// is absent (requires that field to be a single top-level key).
    #[schemars(!skip_serializing_if)]
    #[serde(default, skip_serializing_if = "is_default")]
    pub time_fallback: TimeFallback,
    /// If set, offsets are also committed to this (inactive) consumer group after delivery, for
    /// lag tooling only. Never read back.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit_hint_group: Option<String>,
    /// Poll, batch, timeout and metadata-refresh limits.
    #[schemars(!skip_serializing_if)]
    #[serde(default, skip_serializing_if = "is_default")]
    pub limits: KafkaLimits,
    /// Backoff after broker errors and while the pipeline is overloaded.
    #[schemars(!skip_serializing_if)]
    #[serde(default, skip_serializing_if = "is_default")]
    pub retry: RetryPolicy,
    /// Records accepted messages, raw, to a file for replay (see [`crate::capture`]). Off
    /// unless set. The file is raw telemetry: handle it as such.
    #[schemars(
        description = "Record every accepted message, raw and before mapping, to a file for replay. Off unless set. The file is raw telemetry; see the capture block for handling."
    )]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capture: Option<crate::capture::CaptureConfig>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KafkaParsing {
    pub topics: Vec<(String, crate::stream_input::PayloadKind)>,
    pub identity: StreamIdentity,
    pub metadata_field: Option<String>,
    pub time_fallback: TimeFallback,
}

impl KafkaConfig {
    pub fn parsing(&self) -> KafkaParsing {
        KafkaParsing {
            topics: self
                .topics
                .iter()
                .map(|t| (t.name.clone(), t.format.kind()))
                .collect(),
            identity: self.identity,
            metadata_field: self.metadata_field.clone(),
            time_fallback: self.time_fallback,
        }
    }

    pub fn validate(&self) -> Result<(), SourceError> {
        let c = |s: String| SourceError::Config(s);
        if self.bootstrap.is_empty() {
            return Err(c("kafka.bootstrap must not be empty".into()));
        }
        for b in &self.bootstrap {
            let ok = b
                .rsplit_once(':')
                .is_some_and(|(h, p)| !h.is_empty() && p.parse::<u16>().is_ok());
            if !ok {
                return Err(c(format!("kafka.bootstrap entry {b:?} is not host:port")));
            }
        }
        if self.topics.is_empty() {
            return Err(c("kafka.topics must not be empty".into()));
        }
        let mut seen = BTreeSet::new();
        for (i, t) in self.topics.iter().enumerate() {
            if t.name.is_empty() || !seen.insert(&t.name) {
                return Err(c(format!("kafka.topics[{i}].name is empty or repeated")));
            }
            t.format
                .validate(self.time_fallback)
                .map_err(|e| c(format!("kafka.topics[{i}].format: {e}")))?;
        }
        if let Some(s) = &self.sasl {
            let ok = match s.mechanism {
                SaslMechanism::Oauthbearer => s.token.is_some(),
                _ => s.username.is_some() && s.password.is_some(),
            };
            if !ok {
                return Err(c(
                    "kafka.sasl: plain/scram need username and password; oauthbearer needs token"
                        .into(),
                ));
            }
        }
        if let Some(t) = &self.tls
            && t.ca_file.is_none()
        {
            return Err(c(
                "kafka.tls.ca_file is required: brokers are verified against configured CAs only"
                    .into(),
            ));
        }
        if let Some(t) = &self.tls
            && t.client_cert_file.is_some() != t.client_key.is_some()
        {
            return Err(c(
                "kafka.tls.client_cert_file and kafka.tls.client_key go together".into(),
            ));
        }
        let l = &self.limits;
        for (name, v) in [
            ("max_poll_records", l.max_poll_records as u64),
            ("batch_max_events", l.batch_max_events as u64),
            ("poll_timeout_ms", l.poll_timeout_ms),
            ("metadata_refresh_ms", l.metadata_refresh_ms),
            ("connect_timeout_ms", l.connect_timeout_ms),
            ("request_timeout_ms", l.request_timeout_ms),
        ] {
            if v == 0 {
                return Err(c(format!("kafka.limits.{name} must be greater than zero")));
            }
        }
        if let Some(cap) = &self.capture {
            cap.validate().map_err(|e| c(format!("kafka.{e}")))?;
        }
        self.retry.validate().map_err(|e| c(format!("kafka.{e}")))
    }
}

/// The value of a Kafka [`SourcePosition`] (JSON).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct KafkaPosition {
    pub v: u32,
    pub next_offset: i64,
}

impl KafkaPosition {
    pub fn partition_name(topic: &str, partition: i32) -> String {
        format!("kafka:{topic}:{partition}")
    }

    pub fn encode(topic: &str, partition: i32, next_offset: i64) -> SourcePosition {
        SourcePosition {
            partition: Self::partition_name(topic, partition),
            value: serde_json::to_vec(&KafkaPosition { v: 1, next_offset }).unwrap_or_default(),
        }
    }

    pub fn decode(p: &SourcePosition) -> Result<Self, String> {
        let k: KafkaPosition = serde_json::from_slice(&p.value)
            .map_err(|e| format!("undecodable kafka position: {e}"))?;
        if k.v != 1 || k.next_offset < 0 {
            return Err("unsupported kafka position".into());
        }
        Ok(k)
    }
}

/// The record metadata written under `metadata_field` (public so replay builds the same).
pub fn record_metadata(
    topic: &str,
    partition: i32,
    offset: i64,
    key: Option<&[u8]>,
    headers: &[(String, Option<Vec<u8>>)],
    timestamp_ms: i64,
) -> Map<String, Value> {
    let mut m = Map::new();
    m.insert("topic".into(), topic.into());
    m.insert("partition".into(), partition.into());
    m.insert("offset".into(), offset.into());
    if let Some(k) = key {
        m.insert("key".into(), bytes_json(k));
    }
    if !headers.is_empty() {
        let mut h = Map::new();
        for (name, v) in headers {
            let v = v.as_deref().map_or(Value::Null, bytes_json);
            match h.get_mut(name) {
                None => {
                    h.insert(name.clone(), v);
                }
                Some(Value::Array(a)) => a.push(v),
                Some(prev) => {
                    let first = prev.take();
                    *prev = Value::Array(vec![first, v]);
                }
            }
        }
        m.insert("headers".into(), Value::Object(h));
    }
    if let Some(t) = DateTime::<Utc>::from_timestamp_millis(timestamp_ms) {
        m.insert(
            "timestamp".into(),
            t.to_rfc3339_opts(SecondsFormat::AutoSi, true).into(),
        );
    }
    m
}

/// One Kafka record as recorded (for replay) or consumed (live).
#[derive(Debug, Clone, Copy)]
pub struct KafkaMessage<'a> {
    pub topic: &'a str,
    pub partition: i32,
    pub offset: i64,
    pub key: Option<&'a [u8]>,
    pub value: Option<&'a [u8]>,
    pub headers: &'a [(String, Option<Vec<u8>>)],
    pub timestamp_ms: i64,
}

pub fn kafka_record(
    cfg: &KafkaConfig,
    msg: &KafkaMessage<'_>,
    ingest_time: DateTime<Utc>,
) -> TransportRecord {
    let partition = KafkaPosition::partition_name(msg.topic, msg.partition);
    let offset = u64::try_from(msg.offset).unwrap_or(0);
    let body = match (cfg.topics.iter().find(|t| t.name == msg.topic), msg.value) {
        (None, _) => RecordBody::Rejected(format!("topic {} is not configured", msg.topic)),
        (Some(_), None) => RecordBody::Rejected("tombstone: the record has no value".into()),
        (Some(t), Some(value)) => {
            let mctx = MessageContext {
                metadata: cfg.metadata_field.as_ref().map(|k| {
                    (
                        k.clone(),
                        record_metadata(
                            msg.topic,
                            msg.partition,
                            msg.offset,
                            msg.key,
                            msg.headers,
                            msg.timestamp_ms,
                        ),
                    )
                }),
                timestamp: DateTime::<Utc>::from_timestamp_millis(msg.timestamp_ms),
                time_fallback: cfg.time_fallback,
            };
            body_of(&t.format, value, &mctx)
        }
    };
    TransportRecord {
        ingest_time,
        arrival: Arrival::Kafka,
        location: RecordLocation::Stream {
            partition: partition.clone(),
            offset,
        },
        offset: Some((partition, offset)),
        body,
    }
}

/// The pipeline the live source uses for `topic` (`None`: not configured).
pub fn topic_pipeline(
    cfg: &KafkaConfig,
    topic: &str,
    tenant: sfd_contracts::TenantId,
    source_id: SourceId,
    default_classification: sfd_contracts::Classification,
    guard: Option<LoopGuard>,
) -> Option<Result<crate::pipeline::RecordPipeline, crate::normalise::MappingError>> {
    let t = cfg.topics.iter().find(|t| t.name == topic)?;
    Some(t.format.pipeline(
        tenant,
        source_id,
        default_classification,
        guard,
        cfg.identity == StreamIdentity::Offset,
    ))
}

pub struct KafkaSource {
    id: SourceId,
    cfg: KafkaConfig,
    approver: Arc<dyn ConnectionApprover>,
    secrets: Option<Arc<dyn SecretResolver>>,
    metrics: Arc<IngestMetrics>,
    health: Arc<SourceHealth>,
    guard: Option<LoopGuard>,
}

impl KafkaSource {
    /// Validates the configuration.
    pub fn new(
        id: SourceId,
        cfg: KafkaConfig,
        approver: Arc<dyn ConnectionApprover>,
        secrets: Option<Arc<dyn SecretResolver>>,
    ) -> Result<Self, SourceError> {
        cfg.validate()?;
        let needs_secrets =
            cfg.sasl.is_some() || cfg.tls.as_ref().is_some_and(|t| t.client_key.is_some());
        if needs_secrets && secrets.is_none() {
            return Err(SourceError::Config(
                "kafka credentials are secret references; a secret resolver is required".into(),
            ));
        }
        Ok(Self {
            id,
            cfg,
            approver,
            secrets,
            metrics: Arc::new(IngestMetrics::new()),
            health: Arc::new(SourceHealth::new()),
            guard: None,
        })
    }

    pub fn metrics(&self) -> Arc<IngestMetrics> {
        self.metrics.clone()
    }

    pub fn health(&self) -> Arc<SourceHealth> {
        self.health.clone()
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

    fn broker_secrets(&self) -> Vec<SecretRef> {
        let mut v = Vec::new();
        if let Some(s) = &self.cfg.sasl {
            v.extend(s.password.clone());
            v.extend(s.token.clone());
        }
        if let Some(t) = &self.cfg.tls {
            v.extend(t.client_key.clone());
        }
        v
    }

    async fn bootstrap_origins(&self) -> Result<Vec<String>, String> {
        let mut out = Vec::new();
        for b in &self.cfg.bootstrap {
            let (host, port) = b
                .rsplit_once(':')
                .and_then(|(h, p)| Some((h.trim_matches(['[', ']']), p.parse::<u16>().ok()?)))
                .ok_or_else(|| format!("bad bootstrap entry {b}"))?;
            self.approver
                .approve(&ConnectRequest {
                    source_id: &self.id,
                    purpose: ConnectPurpose::KafkaBroker,
                    host,
                    port,
                })
                .await
                .map_err(|e| e.to_string())?;
            out.push(gate::broker_origin(host, port)?);
        }
        Ok(out)
    }

    async fn connect(&self, stop: &CancellationToken) -> Result<client::Client, String> {
        let l = &self.cfg.limits;
        let credentials = match (&self.secrets, self.broker_secrets()) {
            (Some(s), refs) if !refs.is_empty() => Some(Arc::new(gate::CredentialGrant {
                secrets: s.clone(),
                refs,
                source_id: self.id.clone(),
            })),
            _ => None,
        };
        let gate = gate::start(
            self.id.clone(),
            self.approver.clone(),
            self.health.clone(),
            Duration::from_millis(l.connect_timeout_ms),
            credentials,
            stop.clone(),
        )
        .await
        .map_err(|e| format!("cannot start egress gate: {e}"))?;
        let origins = self.bootstrap_origins().await?;
        let resolve = |r: &SecretRef| {
            let secrets = self.secrets.clone();
            let (r, origins, id) = (r.clone(), origins.clone(), self.id.clone());
            async move {
                let s = secrets.ok_or("no secret resolver")?;
                let mut value = None;
                for o in origins {
                    let use_ =
                        sfd_connectors::secret::SecretUse::new("source", id.as_str(), Some(o));
                    let b = s.resolve_for(&r, &use_).await.map_err(|e| format!("{e}"))?;
                    value.get_or_insert(b);
                }
                value
                    .map(|b| b.expose().to_vec())
                    .ok_or_else(|| "no bootstrap brokers".to_string())
            }
        };
        let tls = match &self.cfg.tls {
            None => None,
            Some(t) => {
                let ca = t.ca_file.as_ref().ok_or("kafka.tls.ca_file is required")?;
                let ca_pem = crate::files::read_config_file(ca)
                    .map_err(|e| format!("kafka.tls.ca_file {}: {e}", ca.display()))?;
                let client_identity = match (&t.client_cert_file, &t.client_key) {
                    (Some(cert), Some(key)) => {
                        let pem = crate::files::read_config_file(cert).map_err(|e| {
                            format!("kafka.tls.client_cert_file {}: {e}", cert.display())
                        })?;
                        Some((pem, resolve(key).await?))
                    }
                    _ => None,
                };
                Some(client::TlsSettings {
                    ca_pem,
                    client_identity,
                })
            }
        };
        let sasl = match &self.cfg.sasl {
            None => None,
            Some(s) => Some(match s.mechanism {
                SaslMechanism::Oauthbearer => client::SaslSettings::OauthBearer {
                    token: String::from_utf8(resolve(s.token.as_ref().ok_or("token")?).await?)
                        .map_err(|_| "kafka.sasl.token is not UTF-8")?,
                },
                m => {
                    let username = s.username.clone().unwrap_or_default();
                    let password =
                        String::from_utf8(resolve(s.password.as_ref().ok_or("password")?).await?)
                            .map_err(|_| "kafka.sasl.password is not UTF-8")?;
                    match m {
                        SaslMechanism::Plain => client::SaslSettings::Plain { username, password },
                        SaslMechanism::ScramSha256 => {
                            client::SaslSettings::ScramSha256 { username, password }
                        }
                        _ => client::SaslSettings::ScramSha512 { username, password },
                    }
                }
            }),
        };
        client::connect(client::ConnectSettings {
            bootstrap: self.cfg.bootstrap.clone(),
            client_id: self.cfg.client_id.clone(),
            connect_timeout: Duration::from_millis(l.connect_timeout_ms),
            request_timeout: Duration::from_millis(l.request_timeout_ms),
            max_poll_records: l.max_poll_records,
            proxy: (gate.addr, gate.username, gate.password),
            tls,
            sasl,
        })
        .await
    }
}

#[async_trait]
impl Source for KafkaSource {
    fn id(&self) -> &SourceId {
        &self.id
    }

    async fn run(
        self: Box<Self>,
        ctx: SourceContext,
        sink: SharedEventSink,
    ) -> Result<(), SourceError> {
        let stop = ctx.shutdown.child_token();
        let mut delay = self.cfg.retry.initial_backoff_ms;
        let mut client = loop {
            if ctx.shutdown.is_cancelled() {
                return Ok(());
            }
            let connected = tokio::select! {
                _ = ctx.shutdown.cancelled() => return Ok(()),
                c = self.connect(&stop) => c,
            };
            match connected {
                Ok(c) => break c,
                Err(e) => {
                    self.health.degraded(format!("connect: {e}"));
                    tracing::warn!(source_id = %self.id, error = %e, retry_in_ms = delay,
                        "kafka connect failed");
                    tokio::select! {
                        _ = ctx.shutdown.cancelled() => return Ok(()),
                        _ = tokio::time::sleep(Duration::from_millis(delay)) => {}
                    }
                    delay = delay.saturating_mul(2).min(self.cfg.retry.max_backoff_ms);
                }
            }
        };
        let recorder = self.cfg.capture.as_ref().map(|cap| {
            crate::capture::CaptureRecorder::start(
                cap,
                crate::capture::header(
                    crate::capture::CaptureTransport::Kafka,
                    &self.id,
                    crate::capture::parsing_hash(&self.cfg.parsing()),
                    cap,
                    ctx.default_classification,
                ),
                &self.health,
                self.metrics.clone(),
            )
        });
        let result = consume(
            &mut client,
            &self.id,
            &self.cfg,
            &ctx,
            sink,
            self.metrics.clone(),
            self.health.clone(),
            self.guard.clone(),
            recorder.as_ref(),
        )
        .await;
        if let Some(r) = recorder {
            r.close().await;
        }
        // Closing can wait on connections to unreachable or unapproved brokers: bounded.
        let _ = tokio::time::timeout(Duration::from_secs(2), client.close()).await;
        stop.cancel();
        self.health.stopped();
        result
    }
}

/// The consuming loop, generic over the client so it is tested against a fake.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn consume<C: KafkaClient>(
    client: &mut C,
    id: &SourceId,
    cfg: &KafkaConfig,
    ctx: &SourceContext,
    sink: SharedEventSink,
    metrics: Arc<IngestMetrics>,
    health: Arc<SourceHealth>,
    guard: Option<LoopGuard>,
    recorder: Option<&crate::capture::CaptureRecorder>,
) -> Result<(), SourceError> {
    let mut emitters: HashMap<String, (PayloadFormat, Emitter)> = HashMap::new();
    for t in &cfg.topics {
        let pipeline = topic_pipeline(
            cfg,
            &t.name,
            ctx.tenant_id.clone(),
            id.clone(),
            ctx.default_classification,
            guard.clone(),
        )
        .ok_or_else(|| SourceError::Config(format!("topic {} not configured", t.name)))?
        .map_err(|e| SourceError::Config(e.to_string()))?;
        let e = Emitter::new(
            pipeline,
            sink.clone(),
            metrics.clone(),
            cfg.retry.clone(),
            ctx.shutdown.clone(),
            cfg.limits.batch_max_events,
        );
        emitters.insert(t.name.clone(), (t.format.clone(), e));
    }
    let resume: HashMap<&str, &SourcePosition> = ctx
        .resume
        .iter()
        .map(|p| (p.partition.as_str(), p))
        .collect();
    let mut st = State {
        positions: BTreeMap::new(),
        delay: cfg.retry.initial_backoff_ms,
        recorder,
    };

    loop {
        if ctx.shutdown.is_cancelled() {
            return Ok(());
        }
        let assigned = tokio::select! {
            _ = ctx.shutdown.cancelled() => return Ok(()),
            r = assign_all(client, cfg, &resume, &mut st, &metrics, &mut emitters) => r,
        };
        match assigned {
            Ok(Flow::Continue) => break,
            Ok(Flow::Stop) => return Ok(()),
            Err(StepError::Sink(e)) => return Err(e),
            Err(StepError::Kafka(e)) => {
                if let Flow::Stop = backoff(&mut st, cfg, &health, &ctx.shutdown, &e).await {
                    return Ok(());
                }
            }
        }
    }
    health.running();
    let refresh = Duration::from_millis(cfg.limits.metadata_refresh_ms);
    let mut next_refresh = tokio::time::Instant::now() + refresh;
    loop {
        if ctx.shutdown.is_cancelled() {
            return Ok(());
        }
        if tokio::time::Instant::now() >= next_refresh {
            next_refresh = tokio::time::Instant::now() + refresh;
            let added = tokio::select! {
                _ = ctx.shutdown.cancelled() => return Ok(()),
                r = add_new_partitions(client, cfg, &mut st, &metrics) => r,
            };
            if let Err(e) = added {
                tracing::warn!(source_id = %id, error = %e, "kafka metadata refresh failed");
            }
        }
        let polled = tokio::select! {
            _ = ctx.shutdown.cancelled() => return Ok(()),
            r = client.poll(Duration::from_millis(cfg.limits.poll_timeout_ms)) => r,
        };
        match polled {
            Ok(records) => {
                st.delay = cfg.retry.initial_backoff_ms;
                if let Flow::Stop =
                    deliver(client, cfg, ctx, records, &mut st, &mut emitters).await?
                {
                    return Ok(());
                }
                health.running();
                for ((t, p), lag) in client.lag().await {
                    health.set_lag(&KafkaPosition::partition_name(&t, p), lag);
                }
            }
            Err(KafkaError::OutOfRange(tps)) => {
                match reposition(client, &tps, &mut st, &metrics, &mut emitters).await {
                    Ok(Flow::Stop) => return Ok(()),
                    Ok(Flow::Continue) => {}
                    Err(StepError::Sink(e)) => return Err(e),
                    Err(StepError::Kafka(e)) => {
                        if let Flow::Stop = backoff(&mut st, cfg, &health, &ctx.shutdown, &e).await
                        {
                            return Ok(());
                        }
                    }
                }
            }
            Err(e) => {
                if let Flow::Stop = backoff(&mut st, cfg, &health, &ctx.shutdown, &e).await {
                    return Ok(());
                }
            }
        }
    }
}

struct State<'r> {
    positions: BTreeMap<Tp, i64>,
    delay: u64,
    recorder: Option<&'r crate::capture::CaptureRecorder>,
}

enum StepError {
    Kafka(KafkaError),
    Sink(SourceError),
}

impl From<KafkaError> for StepError {
    fn from(e: KafkaError) -> Self {
        StepError::Kafka(e)
    }
}

async fn backoff(
    st: &mut State<'_>,
    cfg: &KafkaConfig,
    health: &SourceHealth,
    shutdown: &CancellationToken,
    e: &KafkaError,
) -> Flow {
    health.degraded(e.to_string());
    tracing::warn!(error = %e, retry_in_ms = st.delay, "kafka source backing off");
    let d = Duration::from_millis(st.delay);
    st.delay = st.delay.saturating_mul(2).min(cfg.retry.max_backoff_ms);
    tokio::select! {
        _ = shutdown.cancelled() => Flow::Stop,
        _ = tokio::time::sleep(d) => Flow::Continue,
    }
}

async fn assign_all<C: KafkaClient>(
    client: &mut C,
    cfg: &KafkaConfig,
    resume: &HashMap<&str, &SourcePosition>,
    st: &mut State<'_>,
    metrics: &IngestMetrics,
    emitters: &mut HashMap<String, (PayloadFormat, Emitter)>,
) -> Result<Flow, StepError> {
    let mut tps = Vec::new();
    for t in &cfg.topics {
        for p in client.partitions(&t.name).await? {
            tps.push((t.name.clone(), p));
        }
    }
    let offsets = client.offsets(&tps).await?;
    let mut skipped = Vec::new();
    let mut by_topic: BTreeMap<String, Vec<(i32, i64)>> = BTreeMap::new();
    for tp in &tps {
        let (earliest, latest) = offsets.get(tp).copied().unwrap_or((0, 0));
        let name = KafkaPosition::partition_name(&tp.0, tp.1);
        let checkpoint = match resume.get(name.as_str()).map(|p| KafkaPosition::decode(p)) {
            Some(Ok(k)) => Some(k.next_offset),
            Some(Err(e)) => {
                metrics.data_gap();
                tracing::warn!(partition = %name, error = %e,
                    "ignoring undecodable checkpoint; starting from the earliest offset");
                Some(earliest)
            }
            None => None,
        };
        let start = match checkpoint {
            None => match cfg.start_from {
                StartFrom::Earliest => earliest,
                StartFrom::Latest => latest,
            },
            Some(c) => clamp(&name, c, earliest, latest, metrics, &mut skipped, tp),
        };
        st.positions.insert(tp.clone(), start);
        by_topic
            .entry(tp.0.clone())
            .or_default()
            .push((tp.1, start));
    }
    for (topic, positions) in by_topic {
        client.assign(&topic, &positions).await?;
    }
    persist_skips(skipped, st, emitters).await
}

fn clamp(
    name: &str,
    at: i64,
    earliest: i64,
    latest: i64,
    metrics: &IngestMetrics,
    skipped: &mut Vec<Tp>,
    tp: &Tp,
) -> i64 {
    if at < earliest {
        let lost = (earliest - at) as u64;
        metrics.records_lost_to_retention(lost);
        metrics.data_gap();
        tracing::warn!(partition = %name, from = at, to = earliest, lost,
            "kafka records deleted by retention before they were read (data gap)");
        skipped.push(tp.clone());
        earliest
    } else if at > latest {
        metrics.truncation();
        tracing::warn!(partition = %name, checkpoint = at, log_end = latest,
            "kafka checkpoint is beyond the log end (topic recreated or truncated); \
             continuing from the log end");
        skipped.push(tp.clone());
        latest
    } else {
        at
    }
}

async fn persist_skips(
    skipped: Vec<Tp>,
    st: &State<'_>,
    emitters: &mut HashMap<String, (PayloadFormat, Emitter)>,
) -> Result<Flow, StepError> {
    for tp in skipped {
        let Some((_, e)) = emitters.get_mut(&tp.0) else {
            continue;
        };
        let next = st.positions.get(&tp).copied().unwrap_or(0);
        match e
            .flush(Some(KafkaPosition::encode(&tp.0, tp.1, next)))
            .await
        {
            Ok(Flow::Continue) => {}
            Ok(Flow::Stop) => return Ok(Flow::Stop),
            Err(e) => return Err(StepError::Sink(e)),
        }
    }
    Ok(Flow::Continue)
}

async fn reposition<C: KafkaClient>(
    client: &mut C,
    tps: &[Tp],
    st: &mut State<'_>,
    metrics: &IngestMetrics,
    emitters: &mut HashMap<String, (PayloadFormat, Emitter)>,
) -> Result<Flow, StepError> {
    let offsets = client.offsets(tps).await?;
    let mut skipped = Vec::new();
    for tp in tps {
        let Some(&(earliest, latest)) = offsets.get(tp) else {
            continue;
        };
        let cur = st.positions.get(tp).copied().unwrap_or(earliest);
        let name = KafkaPosition::partition_name(&tp.0, tp.1);
        let next = clamp(&name, cur, earliest, latest, metrics, &mut skipped, tp);
        st.positions.insert(tp.clone(), next);
        client.seek(tp, next).await?;
    }
    persist_skips(skipped, st, emitters).await
}

async fn add_new_partitions<C: KafkaClient>(
    client: &mut C,
    cfg: &KafkaConfig,
    st: &mut State<'_>,
    metrics: &IngestMetrics,
) -> Result<(), KafkaError> {
    for t in &cfg.topics {
        let parts = client.partitions(&t.name).await?;
        let new: Vec<Tp> = parts
            .iter()
            .map(|p| (t.name.clone(), *p))
            .filter(|tp| !st.positions.contains_key(tp))
            .collect();
        if new.is_empty() {
            continue;
        }
        let offsets = client.offsets(&new).await?;
        for tp in &new {
            let earliest = offsets.get(tp).map_or(0, |o| o.0);
            st.positions.insert(tp.clone(), earliest);
            tracing::info!(topic = %tp.0, partition = tp.1, "kafka partition added; reading from earliest");
        }
        let positions: Vec<(i32, i64)> = st
            .positions
            .iter()
            .filter(|(tp, _)| tp.0 == t.name)
            .map(|(tp, o)| (tp.1, *o))
            .collect();
        client.assign(&t.name, &positions).await?;
    }
    let _ = metrics;
    Ok(())
}

async fn deliver<C: KafkaClient>(
    client: &mut C,
    cfg: &KafkaConfig,
    ctx: &SourceContext,
    records: Vec<KRecord>,
    st: &mut State<'_>,
    emitters: &mut HashMap<String, (PayloadFormat, Emitter)>,
) -> Result<Flow, SourceError> {
    let mut i = 0;
    while i < records.len() {
        let tp = (records[i].topic.clone(), records[i].partition);
        let mut j = i;
        while j < records.len() && records[j].topic == tp.0 && records[j].partition == tp.1 {
            j += 1;
        }
        let Some((_, emitter)) = emitters.get_mut(&tp.0) else {
            i = j;
            continue;
        };
        let mut last = None;
        for r in &records[i..j] {
            if st.positions.get(&tp).is_some_and(|p| r.offset < *p) {
                continue;
            }
            let msg = KafkaMessage {
                topic: &r.topic,
                partition: r.partition,
                offset: r.offset,
                key: r.key.as_deref(),
                value: r.value.as_deref(),
                headers: &r.headers,
                timestamp_ms: r.timestamp_ms,
            };
            let now = ctx.clock.now();
            if let Some(r) = st.recorder {
                r.record(&crate::capture::kafka_line(&msg, now));
            }
            let prepared = kafka_record(cfg, &msg, now).prepare(&emitter.pipeline);
            if let Flow::Stop = emitter.push(prepared).await {
                return Ok(Flow::Stop);
            }
            last = Some(r.offset);
        }
        if let Some(last) = last {
            let next = last + 1;
            if let Flow::Stop = emitter
                .flush(Some(KafkaPosition::encode(&tp.0, tp.1, next)))
                .await?
            {
                return Ok(Flow::Stop);
            }
            st.positions.insert(tp.clone(), next);
            if let Some(group) = &cfg.commit_hint_group
                && let Err(e) = client.commit_hint(group, &[(tp.clone(), next)]).await
            {
                tracing::debug!(error = %e, "kafka commit hint failed (not authoritative)");
            }
        }
        i = j;
    }
    Ok(Flow::Continue)
}

#[cfg(test)]
mod tests;
