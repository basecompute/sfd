//! NATS source (spec 8.1: streaming event transport): core subjects (at-most-once push) or a
//! JetStream pull consumer on an existing stream (durable, at-least-once).

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use futures::StreamExt;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sfd_connectors::secret::{SecretRef, SecretResolver};
use sfd_contracts::SourceId;
use sfd_core::source::{SharedEventSink, Source, SourceContext, SourceError};
use tokio_util::sync::CancellationToken;

use crate::delivery::RetryPolicy;
use crate::health::SourceHealth;
use crate::kafka::StreamIdentity;
use crate::loop_guard::{Arrival, LoopGuard};
use crate::metrics::{IngestMetrics, RecordLocation};
use crate::netpolicy::{ConnectPurpose, ConnectRequest, ConnectionApprover};

use crate::pipeline::RecordPipeline;
use crate::stream_input::{
    Emitter, Flow, MessageContext, PayloadFormat, RecordBody, TimeFallback, TransportRecord,
    body_of,
};

fn is_default<T: Default + PartialEq>(v: &T) -> bool {
    *v == T::default()
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NatsRoute {
    /// Subject pattern: '*' matches one token, '>' the rest. The first matching route wins.
    #[schemars(extend("examples" = ["telemetry.>"]))]
    pub subject: String,
    /// What the payloads hold: json, otlp_json or text.
    pub format: PayloadFormat,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NatsCore {
    /// Subjects to subscribe to, each with its payload format.
    #[schemars(length(min = 1))]
    pub routes: Vec<NatsRoute>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NatsJetStream {
    /// The existing stream to read. It is never created or modified.
    #[schemars(extend("examples" = ["TELEMETRY"]))]
    pub stream: String,
    /// The durable pull consumer to read through. It must use explicit acknowledgements; it is
    /// never updated or deleted.
    #[schemars(extend("examples" = ["sfd"]))]
    pub consumer: String,
    /// Create the named consumer (explicit acks, deliver all, filtered to the route subjects)
    /// if, and only if, it does not exist.
    #[schemars(!skip_serializing_if)]
    #[serde(default, skip_serializing_if = "is_default")]
    pub create_consumer: bool,
    /// Subjects of the stream to map, each with its payload format; messages matching no route
    /// are rejected and counted.
    #[schemars(length(min = 1))]
    pub routes: Vec<NatsRoute>,
}

/// Exactly one method.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NatsAuth {
    /// Token, as a secret reference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<SecretRef>,
    /// User name (with password).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    /// Password, as a secret reference (with user).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<SecretRef>,
    /// NKey seed, as a secret reference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nkey_seed: Option<SecretRef>,
    /// The content of a `.creds` file (JWT and seed).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credentials: Option<SecretRef>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NatsTls {
    /// PEM CA bundle; without it the operating system trust store is used. With a client
    /// certificate, async-nats also loads the OS trust store and fails to connect if any of
    /// its entries is unreadable (a client-library behaviour).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_file: Option<PathBuf>,
    /// PEM client certificate chain for mutual TLS (with client_key; needs ca_file).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_cert_file: Option<PathBuf>,
    /// The client certificate's private key (PEM), as a secret reference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_key: Option<SecretRef>,
    /// The name server certificates are verified against. Default: the servers' host name
    /// (required when they have several).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct NatsLimits {
    /// Events per batch handed to the pipeline.
    #[schemars(range(min = 1))]
    pub batch_max_events: usize,
    /// Core NATS: longest a received message waits before its batch is delivered.
    #[schemars(range(min = 1))]
    pub batch_max_delay_ms: u64,
    /// JetStream: most messages per fetch.
    #[schemars(range(min = 1))]
    pub fetch_batch: usize,
    /// JetStream: how long one fetch waits for messages.
    #[schemars(range(min = 1))]
    pub fetch_expires_ms: u64,
    /// Core: per-subscription client buffer.
    #[schemars(range(min = 1))]
    pub subscription_capacity: usize,
    /// Time allowed to connect to a server.
    #[schemars(range(min = 1))]
    pub connect_timeout_ms: u64,
    /// JetStream: in-progress ack interval while the sink retries (keep below the
    /// consumer's ack wait).
    #[schemars(range(min = 1))]
    pub progress_interval_ms: u64,
    /// Core: how long undelivered messages are retried at shutdown.
    pub drain_timeout_ms: u64,
}

impl Default for NatsLimits {
    fn default() -> Self {
        Self {
            batch_max_events: 1_000,
            batch_max_delay_ms: 200,
            fetch_batch: 256,
            fetch_expires_ms: 1_000,
            subscription_capacity: 8_192,
            connect_timeout_ms: 10_000,
            progress_interval_ms: 10_000,
            drain_timeout_ms: 5_000,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("oneOf" = [
    {"required": ["core"], "properties": {"core": {"type": "object"}}},
    {"required": ["jetstream"], "properties": {"jetstream": {"type": "object"}}}
]))]
#[schemars(
    title = "NATS source",
    description = "Exactly one of core and jetstream (expressed as oneOf). With TLS (a tls block or tls:// servers) and servers of different host names, tls.server_name is required. JetStream consumers must use explicit acknowledgements; streams and consumers are never modified."
)]
#[serde(deny_unknown_fields)]
pub struct NatsConfig {
    /// Servers as nats://host:port or tls://host:port. Each is approved by the egress policy
    /// and the client connects only to the approved addresses; servers the cluster advertises
    /// are ignored.
    #[schemars(length(min = 1))]
    #[schemars(extend("examples" = [["nats://nats.internal:4222"]]))]
    pub servers: Vec<String>,
    /// Exactly one of: token, user + password, nkey_seed, credentials (all secret references).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<NatsAuth>,
    /// TLS to the servers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<NatsTls>,
    /// Core NATS subscriptions: at-most-once; messages dropped by the client while delivery is
    /// backed up are counted. Exactly one of core and jetstream.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub core: Option<NatsCore>,
    /// A JetStream durable pull consumer: messages are acknowledged only after delivery, so
    /// nothing is lost on a crash. Exactly one of core and jetstream.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jetstream: Option<NatsJetStream>,
    /// JetStream: offset (default; event ids from stream and sequence) or mapping (the
    /// mapping's own identity). Core NATS always uses the mapping's identity.
    #[schemars(!skip_serializing_if)]
    #[serde(default, skip_serializing_if = "is_default")]
    pub identity: StreamIdentity,
    /// If set, JSON and text records get this key holding subject, stream, sequence and
    /// headers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata_field: Option<String>,
    /// JetStream: message_timestamp uses the publish time when the mapping's event-time field
    /// is absent (requires that field to be a single top-level key).
    #[schemars(!skip_serializing_if)]
    #[serde(default, skip_serializing_if = "is_default")]
    pub time_fallback: TimeFallback,
    /// Batch, fetch, buffer and timeout limits.
    #[schemars(!skip_serializing_if)]
    #[serde(default, skip_serializing_if = "is_default")]
    pub limits: NatsLimits,
    /// Backoff after connection errors and while the pipeline is overloaded.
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
pub struct NatsParsing {
    pub stream: Option<String>,
    pub routes: Vec<(String, crate::stream_input::PayloadKind)>,
    pub identity: StreamIdentity,
    pub metadata_field: Option<String>,
    pub time_fallback: TimeFallback,
}

impl NatsConfig {
    pub fn parsing(&self) -> NatsParsing {
        NatsParsing {
            stream: self.jetstream.as_ref().map(|j| j.stream.clone()),
            routes: self
                .routes()
                .iter()
                .map(|r| (r.subject.clone(), r.format.kind()))
                .collect(),
            identity: self.identity,
            metadata_field: self.metadata_field.clone(),
            time_fallback: self.time_fallback,
        }
    }
}

fn scheme(server: &str) -> Option<&str> {
    match server.split_once("://") {
        None => Some("nats"),
        Some((s @ ("nats" | "tls"), _)) => Some(s),
        Some(_) => None,
    }
}

fn hostnames(servers: &[String]) -> std::collections::BTreeSet<String> {
    servers
        .iter()
        .filter_map(|s| host_port(s))
        .map(|(h, _)| h)
        .filter(|h| h.parse::<std::net::IpAddr>().is_err())
        .collect()
}

fn host_port(server: &str) -> Option<(String, u16)> {
    let rest = server.split_once("://").map_or(server, |(_, r)| r);
    let rest = rest.rsplit_once('@').map_or(rest, |(_, r)| r);
    let rest = rest.trim_end_matches('/');
    if let Some(v6) = rest.strip_prefix('[') {
        let (h, p) = v6.split_once(']')?;
        let port = p.strip_prefix(':').map_or(Some(4222), |p| p.parse().ok())?;
        return Some((h.to_owned(), port));
    }
    match rest.rsplit_once(':') {
        Some((h, p)) => Some((h.to_owned(), p.parse().ok()?)),
        None => Some((rest.to_owned(), 4222)),
    }
    .filter(|(h, _)| !h.is_empty())
}

impl NatsConfig {
    fn routes(&self) -> &[NatsRoute] {
        match (&self.core, &self.jetstream) {
            (Some(c), _) => &c.routes,
            (_, Some(j)) => &j.routes,
            _ => &[],
        }
    }

    pub fn validate(&self) -> Result<(), SourceError> {
        let c = |s: String| SourceError::Config(s);
        if self.servers.is_empty() {
            return Err(c("nats.servers must not be empty".into()));
        }
        for s in &self.servers {
            if host_port(s).is_none() || s.contains('@') || scheme(s).is_none() {
                return Err(c(format!(
                    "nats.servers entry {s:?} is not nats://host:port or tls://host:port \
                     (credentials belong in nats.auth)"
                )));
            }
        }
        let uses_tls = self.tls.is_some() || self.servers.iter().any(|s| scheme(s) == Some("tls"));
        if uses_tls
            && self
                .tls
                .as_ref()
                .and_then(|t| t.server_name.as_ref())
                .is_none()
            && hostnames(&self.servers).len() > 1
        {
            return Err(c(
                "nats.tls.server_name is required when the servers have different host names \
                 (connections are pinned to approved addresses and verified against one name)"
                    .into(),
            ));
        }
        if self.core.is_some() == self.jetstream.is_some() {
            return Err(c("nats: configure exactly one of core, jetstream".into()));
        }
        if self.routes().is_empty() {
            return Err(c("nats routes must not be empty".into()));
        }
        for (i, r) in self.routes().iter().enumerate() {
            if !valid_subject_pattern(&r.subject) {
                return Err(c(format!(
                    "nats routes[{i}].subject {:?} is not a valid subject",
                    r.subject
                )));
            }
            r.format
                .validate(self.time_fallback)
                .map_err(|e| c(format!("nats routes[{i}].format: {e}")))?;
        }
        if let Some(a) = &self.auth {
            let methods = [
                a.token.is_some(),
                a.user.is_some() || a.password.is_some(),
                a.nkey_seed.is_some(),
                a.credentials.is_some(),
            ];
            if methods.iter().filter(|m| **m).count() != 1
                || a.user.is_some() != a.password.is_some()
            {
                return Err(c(
                    "nats.auth: exactly one of token, user+password, nkey_seed, credentials".into(),
                ));
            }
        }
        if let Some(t) = &self.tls {
            if t.client_cert_file.is_some() != t.client_key.is_some() {
                return Err(c(
                    "nats.tls.client_cert_file and nats.tls.client_key go together".into(),
                ));
            }
            if t.client_cert_file.is_some() && t.ca_file.is_none() {
                return Err(c(
                    "nats.tls client certificates need nats.tls.ca_file".into()
                ));
            }
        }
        let l = &self.limits;
        for (name, v) in [
            ("batch_max_events", l.batch_max_events as u64),
            ("batch_max_delay_ms", l.batch_max_delay_ms),
            ("fetch_batch", l.fetch_batch as u64),
            ("fetch_expires_ms", l.fetch_expires_ms),
            ("subscription_capacity", l.subscription_capacity as u64),
            ("connect_timeout_ms", l.connect_timeout_ms),
            ("progress_interval_ms", l.progress_interval_ms),
        ] {
            if v == 0 {
                return Err(c(format!("nats.limits.{name} must be greater than zero")));
            }
        }
        if let Some(cap) = &self.capture {
            cap.validate().map_err(|e| c(format!("nats.{e}")))?;
        }
        self.retry.validate().map_err(|e| c(format!("nats.{e}")))
    }
}

fn valid_subject_pattern(s: &str) -> bool {
    let toks: Vec<&str> = s.split('.').collect();
    !s.is_empty()
        && toks.iter().enumerate().all(|(i, t)| {
            !t.is_empty()
                && !t.contains(char::is_whitespace)
                && (*t != ">" || i == toks.len() - 1)
                && (!t.contains(['*', '>']) || t.len() == 1)
        })
}

/// NATS subject matching: `*` one token, `>` one or more trailing tokens.
pub fn subject_matches(pattern: &str, subject: &str) -> bool {
    let mut p = pattern.split('.');
    let mut s = subject.split('.');
    loop {
        match (p.next(), s.next()) {
            (Some(">"), Some(_)) => return true,
            (Some("*"), Some(_)) => {}
            (Some(a), Some(b)) if a == b => {}
            (None, None) => return true,
            _ => return false,
        }
    }
}

/// The metadata written under `metadata_field` (public so replay builds the same).
pub fn message_metadata(
    subject: &str,
    stream: Option<(&str, u64)>,
    headers: &[(String, String)],
) -> Map<String, Value> {
    let mut m = Map::new();
    m.insert("subject".into(), subject.into());
    if let Some((name, seq)) = stream {
        m.insert("stream".into(), name.into());
        m.insert("sequence".into(), seq.into());
    }
    let mut grouped: Vec<(String, Vec<Value>)> = Vec::new();
    for (k, v) in headers {
        match grouped.iter_mut().find(|(n, _)| n == k) {
            Some((_, vs)) => vs.push(Value::from(v.as_str())),
            None => grouped.push((k.clone(), vec![Value::from(v.as_str())])),
        }
    }
    grouped.sort_by(|a, b| a.0.cmp(&b.0));
    if !grouped.is_empty() {
        let hm = grouped.into_iter().map(|(k, mut vals)| {
            let v = if vals.len() == 1 {
                vals.pop().unwrap_or(Value::Null)
            } else {
                Value::Array(vals)
            };
            (k, v)
        });
        m.insert("headers".into(), Value::Object(hm.collect()));
    }
    m
}

pub fn header_pairs(headers: Option<&async_nats::HeaderMap>) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    if let Some(h) = headers {
        for (k, vs) in h.iter() {
            for v in vs {
                out.push((k.to_string(), v.as_str().to_owned()));
            }
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

/// One NATS message as recorded (for replay) or received (live).
#[derive(Debug, Clone, Copy)]
pub struct NatsMessage<'a> {
    pub subject: &'a str,
    pub payload: &'a [u8],
    pub headers: &'a [(String, String)],
    pub stream: Option<(&'a str, u64)>,
    pub published: Option<DateTime<Utc>>,
    pub receive_sequence: u64,
}

pub fn nats_record(
    cfg: &NatsConfig,
    msg: &NatsMessage<'_>,
    ingest_time: DateTime<Utc>,
) -> (Option<usize>, TransportRecord) {
    let route = cfg
        .routes()
        .iter()
        .position(|r| subject_matches(&r.subject, msg.subject));
    let (partition, offset, identity) = match msg.stream {
        Some((stream, seq)) => (
            format!("nats:{stream}"),
            seq,
            cfg.identity == StreamIdentity::Offset,
        ),
        None => (format!("nats:{}", msg.subject), msg.receive_sequence, false),
    };
    let body = match route {
        None => RecordBody::Rejected(format!("no route matches subject {}", msg.subject)),
        Some(i) => {
            let mctx = MessageContext {
                metadata: cfg.metadata_field.as_ref().map(|k| {
                    (
                        k.clone(),
                        message_metadata(msg.subject, msg.stream, msg.headers),
                    )
                }),
                timestamp: msg.published,
                time_fallback: if msg.stream.is_some() {
                    cfg.time_fallback
                } else {
                    TimeFallback::None
                },
            };
            body_of(&cfg.routes()[i].format, msg.payload, &mctx)
        }
    };
    let record = TransportRecord {
        ingest_time,
        arrival: Arrival::Nats,
        location: RecordLocation::Stream {
            partition: partition.clone(),
            offset,
        },
        offset: identity.then_some((partition, offset)),
        body,
    };
    (route, record)
}

/// The pipelines the live source uses, one per route, in route order.
pub fn route_pipelines(
    cfg: &NatsConfig,
    tenant: sfd_contracts::TenantId,
    source_id: SourceId,
    default_classification: sfd_contracts::Classification,
    guard: Option<LoopGuard>,
) -> Result<Vec<RecordPipeline>, crate::normalise::MappingError> {
    let offset_identity = cfg.jetstream.is_some() && cfg.identity == StreamIdentity::Offset;
    cfg.routes()
        .iter()
        .map(|r| {
            r.format.pipeline(
                tenant.clone(),
                source_id.clone(),
                default_classification,
                guard.clone(),
                offset_identity,
            )
        })
        .collect()
}

pub struct NatsSource {
    id: SourceId,
    cfg: NatsConfig,
    approver: Arc<dyn ConnectionApprover>,
    secrets: Option<Arc<dyn SecretResolver>>,
    metrics: Arc<IngestMetrics>,
    health: Arc<SourceHealth>,
    guard: Option<LoopGuard>,
}

impl NatsSource {
    pub fn new(
        id: SourceId,
        cfg: NatsConfig,
        approver: Arc<dyn ConnectionApprover>,
        secrets: Option<Arc<dyn SecretResolver>>,
    ) -> Result<Self, SourceError> {
        cfg.validate()?;
        let needs = cfg.auth.is_some() || cfg.tls.as_ref().is_some_and(|t| t.client_key.is_some());
        if needs && secrets.is_none() {
            return Err(SourceError::Config(
                "nats credentials are secret references; a secret resolver is required".into(),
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

    async fn secret(&self, r: &SecretRef) -> Result<String, String> {
        let s = self.secrets.as_ref().ok_or("no secret resolver")?;
        let mut value = None;
        for origin in self.server_origins()? {
            let b = s
                .resolve_for(
                    r,
                    &sfd_connectors::secret::SecretUse::new(
                        "source",
                        self.id.as_str(),
                        Some(origin),
                    ),
                )
                .await
                .map_err(|e| e.to_string())?;
            value.get_or_insert(b);
        }
        let b = value.ok_or("no servers")?;
        String::from_utf8(b.expose().to_vec()).map_err(|_| format!("{r} is not UTF-8"))
    }

    fn server_origins(&self) -> Result<Vec<String>, String> {
        self.cfg
            .servers
            .iter()
            .map(|s| {
                let (host, port) = host_port(s).ok_or("bad server")?;
                let host = if host.contains(':') {
                    format!("[{host}]")
                } else {
                    host
                };
                sfd_connectors::egress::normalize_origin(&format!("nats://{host}:{port}"))
                    .map_err(|e| format!("server {s}: {e}"))
            })
            .collect()
    }

    async fn pinned_servers(&self) -> Result<Vec<async_nats::ServerAddr>, String> {
        let mut out = Vec::new();
        for s in &self.cfg.servers {
            let (host, port) = host_port(s).ok_or("bad server")?;
            let scheme = scheme(s).ok_or("bad scheme")?;
            let addrs = self
                .approver
                .approve(&ConnectRequest {
                    source_id: &self.id,
                    purpose: ConnectPurpose::NatsServer,
                    host: &host,
                    port,
                })
                .await
                .map_err(|e| e.to_string())?;
            for a in addrs {
                let ip = match a.ip() {
                    std::net::IpAddr::V6(v6) => format!("[{v6}]"),
                    v4 => v4.to_string(),
                };
                self.health
                    .add_endpoint(format!("{scheme}://{host}:{port} -> {ip}:{}", a.port()));
                out.push(
                    format!("{scheme}://{ip}:{}", a.port())
                        .parse()
                        .map_err(|e| format!("{e}"))?,
                );
            }
        }
        if out.is_empty() {
            return Err("the approver returned no addresses".into());
        }
        Ok(out)
    }

    async fn connect(&self) -> Result<async_nats::Client, String> {
        let servers = self.pinned_servers().await?;
        let metrics = self.metrics.clone();
        let health = self.health.clone();
        let mut opts = async_nats::ConnectOptions::new()
            .ignore_discovered_servers()
            .connection_timeout(Duration::from_millis(self.cfg.limits.connect_timeout_ms))
            .subscription_capacity(self.cfg.limits.subscription_capacity)
            .event_callback(move |event| {
                let (metrics, health) = (metrics.clone(), health.clone());
                async move {
                    match event {
                        async_nats::Event::SlowConsumer(_) => metrics.dropped_buffer_full(1),
                        async_nats::Event::Disconnected => health.degraded("nats disconnected"),
                        async_nats::Event::Connected => health.running(),
                        _ => {}
                    }
                }
            });
        if let Some(a) = &self.cfg.auth {
            if let Some(t) = &a.token {
                opts = opts.token(self.secret(t).await?);
            } else if let (Some(u), Some(p)) = (&a.user, &a.password) {
                opts = opts.user_and_password(u.clone(), self.secret(p).await?);
            } else if let Some(n) = &a.nkey_seed {
                opts = opts.nkey(self.secret(n).await?);
            } else if let Some(c) = &a.credentials {
                opts = opts
                    .credentials(&self.secret(c).await?)
                    .map_err(|e| format!("nats.auth.credentials: {}", e.kind()))?;
            }
        }
        if let Some(t) = &self.cfg.tls {
            if let Some(ca) = &t.ca_file {
                crate::files::read_config_file(ca)
                    .map_err(|e| format!("nats.tls.ca_file {}: {e}", ca.display()))?;
            }
            opts = match (&t.ca_file, &t.client_cert_file) {
                (Some(ca), None) => opts.add_root_certificates(ca.clone()).require_tls(true),
                _ => opts
                    .tls_client_config(self.tls_config(t).await?)
                    .require_tls(true),
            };
        }
        // (async-nats' `tls_server_name` also asks for TLS, so it is set only when TLS is
        // configured; a plain nats:// server that demands TLS needs the `tls` block.)
        let uses_tls =
            self.cfg.tls.is_some() || self.cfg.servers.iter().any(|s| scheme(s) == Some("tls"));
        let names = hostnames(&self.cfg.servers);
        let name = self
            .cfg
            .tls
            .as_ref()
            .and_then(|t| t.server_name.clone())
            .or_else(|| {
                (names.len() == 1)
                    .then(|| names.into_iter().next())
                    .flatten()
            });
        if let (true, Some(n)) = (uses_tls, name) {
            opts = opts.tls_server_name(n);
        }
        opts.connect(servers).await.map_err(|e| e.to_string())
    }

    async fn tls_config(&self, t: &NatsTls) -> Result<rustls::ClientConfig, String> {
        use rustls::pki_types::pem::PemObject;
        use rustls::pki_types::{CertificateDer, PrivateKeyDer};
        use sfd_connectors::tls::{Trust, client_config, crypto_provider, load_ca_bundle};
        let Some(ca) = &t.ca_file else {
            return client_config(&Trust::Platform);
        };
        let roots = load_ca_bundle(ca)?;
        if let (Some(cert), Some(key)) = (&t.client_cert_file, &t.client_key) {
            let mut store = rustls::RootCertStore::empty();
            for r in roots {
                store.add(r).map_err(|e| e.to_string())?;
            }
            let chain = crate::files::read_config_file(cert)
                .map_err(|e| format!("{}: {}", cert.display(), e))?;
            let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&chain)
                .collect::<Result<_, _>>()
                .map_err(|e| e.to_string())?;
            let key = self.secret(key).await?;
            let key = PrivateKeyDer::from_pem_slice(key.as_bytes())
                .map_err(|_| "nats.tls.client_key is not a PEM private key".to_owned())?;
            return rustls::ClientConfig::builder_with_provider(crypto_provider())
                .with_safe_default_protocol_versions()
                .map_err(|e| e.to_string())?
                .with_root_certificates(store)
                .with_client_auth_cert(chain, key)
                .map_err(|e| e.to_string());
        }
        client_config(&Trust::Bundle(roots))
    }
}

struct Routes {
    routes: Vec<(String, PayloadFormat, Emitter)>,
    recorder: Option<crate::capture::CaptureRecorder>,
}

impl Routes {
    async fn flush_all(&mut self) -> Result<Flow, SourceError> {
        for (_, _, e) in &mut self.routes {
            if let Flow::Stop = e.flush(None).await? {
                return Ok(Flow::Stop);
            }
        }
        Ok(Flow::Continue)
    }

    fn pending(&self) -> usize {
        self.routes.iter().map(|(_, _, e)| e.pending()).sum()
    }

    fn undelivered(&self) -> usize {
        self.routes.iter().map(|(_, _, e)| e.undelivered()).sum()
    }
}

#[async_trait]
impl Source for NatsSource {
    fn id(&self) -> &SourceId {
        &self.id
    }

    async fn run(
        self: Box<Self>,
        ctx: SourceContext,
        sink: SharedEventSink,
    ) -> Result<(), SourceError> {
        let jetstream = self.cfg.jetstream.is_some();
        let token = if jetstream {
            ctx.shutdown.clone()
        } else {
            let drain = CancellationToken::new();
            let (stop, d, deadline) = (
                ctx.shutdown.clone(),
                drain.clone(),
                Duration::from_millis(self.cfg.limits.drain_timeout_ms),
            );
            tokio::spawn(async move {
                stop.cancelled().await;
                tokio::time::sleep(deadline).await;
                d.cancel();
            });
            drain
        };
        let pipelines = route_pipelines(
            &self.cfg,
            ctx.tenant_id.clone(),
            self.id.clone(),
            ctx.default_classification,
            self.guard.clone(),
        )
        .map_err(|e| SourceError::Config(e.to_string()))?;
        let recorder = self.cfg.capture.as_ref().map(|cap| {
            crate::capture::CaptureRecorder::start(
                cap,
                crate::capture::header(
                    crate::capture::CaptureTransport::Nats,
                    &self.id,
                    crate::capture::parsing_hash(&self.cfg.parsing()),
                    cap,
                    ctx.default_classification,
                ),
                &self.health,
                self.metrics.clone(),
            )
        });
        let mut routes = Routes {
            routes: Vec::new(),
            recorder,
        };
        for (r, pipeline) in self.cfg.routes().iter().zip(pipelines) {
            let e = Emitter::new(
                pipeline,
                sink.clone(),
                self.metrics.clone(),
                self.cfg.retry.clone(),
                token.clone(),
                self.cfg.limits.batch_max_events,
            );
            routes.routes.push((r.subject.clone(), r.format.clone(), e));
        }
        let mut delay = self.cfg.retry.initial_backoff_ms;
        let result = loop {
            if ctx.shutdown.is_cancelled() {
                break Ok(());
            }
            let client = match self.connect().await {
                Ok(c) => c,
                Err(e) => {
                    self.health.degraded(format!("connect: {e}"));
                    tracing::warn!(source_id = %self.id, error = %e, "nats connect failed");
                    tokio::select! {
                        _ = ctx.shutdown.cancelled() => break Ok(()),
                        _ = tokio::time::sleep(Duration::from_millis(delay)) => {}
                    }
                    delay = delay.saturating_mul(2).min(self.cfg.retry.max_backoff_ms);
                    continue;
                }
            };
            self.health.running();
            self.health.add_connections(1);
            let r = if let Some(js) = &self.cfg.jetstream {
                self.run_jetstream(&client, js, &ctx, &mut routes).await
            } else {
                self.run_core(&client, &ctx, &mut routes).await
            };
            self.health.add_connections(-1);
            let _ = client.drain().await;
            match r {
                Ok(Some(e)) => {
                    self.health.degraded(e.clone());
                    tracing::warn!(source_id = %self.id, error = %e, "nats source restarting");
                    tokio::select! {
                        _ = ctx.shutdown.cancelled() => break Ok(()),
                        _ = tokio::time::sleep(Duration::from_millis(delay)) => {}
                    }
                    delay = delay.saturating_mul(2).min(self.cfg.retry.max_backoff_ms);
                }
                Ok(None) => break Ok(()),
                Err(e) => break Err(e),
            }
        };
        if !jetstream {
            let left = routes.undelivered() as u64;
            if left > 0 {
                self.metrics.dropped_on_shutdown(left);
            }
        }
        if let Some(r) = routes.recorder.take() {
            r.close().await;
        }
        self.health.stopped();
        result
    }
}

impl NatsSource {
    async fn run_core(
        &self,
        client: &async_nats::Client,
        ctx: &SourceContext,
        routes: &mut Routes,
    ) -> Result<Option<String>, SourceError> {
        let mut subs = Vec::new();
        for (i, (subject, _, _)) in routes.routes.iter().enumerate() {
            let sub = client
                .subscribe(subject.clone())
                .await
                .map_err(|e| SourceError::Io(format!("subscribe {subject}: {e}")))?;
            subs.push(sub.map(move |m| (i, m)).boxed());
        }
        let mut merged = futures::stream::select_all(subs);
        let delay = Duration::from_millis(self.cfg.limits.batch_max_delay_ms);
        let mut flush_at: Option<tokio::time::Instant> = None;
        let mut seq: u64 = 0;
        let mut stopping = false;
        loop {
            let next = tokio::select! {
                _ = ctx.shutdown.cancelled(), if !stopping => { stopping = true; None }
                _ = async { tokio::time::sleep_until(flush_at.unwrap_or_else(tokio::time::Instant::now)).await }, if flush_at.is_some() => None,
                m = merged.next(), if !stopping => match m {
                    Some(m) => Some(m),
                    None => return Ok(Some("subscription closed".into())),
                },
            };
            match next {
                None => {
                    flush_at = None;
                    if let Flow::Stop = routes.flush_all().await? {
                        return Ok(None);
                    }
                    if stopping {
                        return Ok(None);
                    }
                }
                Some((via, msg)) => {
                    seq += 1;
                    let subject = msg.subject.to_string();
                    let headers = header_pairs(msg.headers.as_ref());
                    let message = NatsMessage {
                        subject: &subject,
                        payload: &msg.payload,
                        headers: &headers,
                        stream: None,
                        published: None,
                        receive_sequence: seq,
                    };
                    let now = ctx.clock.now();
                    let (route, record) = nats_record(&self.cfg, &message, now);
                    if route != Some(via) {
                        continue;
                    }
                    if let Some(r) = &routes.recorder {
                        r.record(&crate::capture::nats_line(&message, now));
                    }
                    let emitter = &mut routes.routes[via].2;
                    let p = record.prepare(&emitter.pipeline);
                    if let Flow::Stop = emitter.push(p).await {
                        return Ok(None);
                    }
                    flush_at.get_or_insert_with(|| tokio::time::Instant::now() + delay);
                    if routes.pending() >= self.cfg.limits.batch_max_events {
                        flush_at = None;
                        if let Flow::Stop = routes.flush_all().await? {
                            return Ok(None);
                        }
                    }
                }
            }
        }
    }

    async fn run_jetstream(
        &self,
        client: &async_nats::Client,
        js_cfg: &NatsJetStream,
        ctx: &SourceContext,
        routes: &mut Routes,
    ) -> Result<Option<String>, SourceError> {
        use async_nats::jetstream::{self, AckKind, consumer::pull};
        let js = jetstream::new(client.clone());
        let consumer: jetstream::consumer::PullConsumer = match js
            .get_consumer_from_stream(&js_cfg.consumer, &js_cfg.stream)
            .await
        {
            Ok(c) => c,
            Err(e)
                if js_cfg.create_consumer
                    && matches!(
                        e.kind(),
                        jetstream::stream::ConsumerErrorKind::JetStream(ref j)
                            if j.error_code() == jetstream::ErrorCode::CONSUMER_NOT_FOUND
                    ) =>
            {
                let filters: Vec<String> =
                    js_cfg.routes.iter().map(|r| r.subject.clone()).collect();
                let cfg = pull::Config {
                    durable_name: Some(js_cfg.consumer.clone()),
                    ack_policy: jetstream::consumer::AckPolicy::Explicit,
                    deliver_policy: jetstream::consumer::DeliverPolicy::All,
                    filter_subjects: filters,
                    ..Default::default()
                };
                match js
                    .create_consumer_strict_on_stream(cfg, &js_cfg.stream)
                    .await
                {
                    Ok(c) => c,
                    Err(e) => return Ok(Some(format!("create consumer: {e}"))),
                }
            }
            Err(e) => return Ok(Some(format!("consumer {}: {e}", js_cfg.consumer))),
        };
        if consumer.cached_info().config.ack_policy != jetstream::consumer::AckPolicy::Explicit {
            return Err(SourceError::Config(format!(
                "nats.jetstream.consumer {} must use explicit acks (the source never modifies it)",
                js_cfg.consumer
            )));
        }
        let lag_name = format!("nats:{}:{}", js_cfg.stream, js_cfg.consumer);
        let progress = Duration::from_millis(self.cfg.limits.progress_interval_ms);
        loop {
            if ctx.shutdown.is_cancelled() {
                return Ok(None);
            }
            let batch = tokio::select! {
                _ = ctx.shutdown.cancelled() => return Ok(None),
                b = consumer
                    .fetch()
                    .max_messages(self.cfg.limits.fetch_batch)
                    .expires(Duration::from_millis(self.cfg.limits.fetch_expires_ms))
                    .messages() => b,
            };
            let mut batch = match batch {
                Ok(b) => b,
                Err(e) => return Ok(Some(format!("fetch: {e}"))),
            };
            let mut msgs = Vec::new();
            loop {
                let next = tokio::select! {
                    _ = ctx.shutdown.cancelled() => return Ok(None),
                    m = batch.next() => m,
                };
                match next {
                    None => break,
                    Some(Ok(m)) => msgs.push(m),
                    Some(Err(e)) => return Ok(Some(format!("fetch: {e}"))),
                }
            }
            if msgs.is_empty() {
                if let Ok(info) = consumer.get_info().await {
                    self.health.set_lag(&lag_name, info.num_pending);
                }
                continue;
            }
            for m in &msgs {
                let (seq, published) = match m.info() {
                    Ok(i) => (
                        i.stream_sequence,
                        i64::try_from(i.published.unix_timestamp_nanos())
                            .ok()
                            .map(DateTime::<Utc>::from_timestamp_nanos),
                    ),
                    Err(_) => (0, None),
                };
                let subject = m.subject.to_string();
                let headers = header_pairs(m.headers.as_ref());
                let message = NatsMessage {
                    subject: &subject,
                    payload: &m.payload,
                    headers: &headers,
                    stream: Some((&js_cfg.stream, seq)),
                    published,
                    receive_sequence: seq,
                };
                let now = ctx.clock.now();
                if let Some(r) = &routes.recorder {
                    r.record(&crate::capture::nats_line(&message, now));
                }
                let (route, record) = nats_record(&self.cfg, &message, now);
                let emitter = &mut routes.routes[route.unwrap_or(0)].2;
                let p = record.prepare(&emitter.pipeline);
                if let Flow::Stop = emitter.push(p).await {
                    return Ok(None);
                }
            }
            let flushed = {
                let flush = routes.flush_all();
                tokio::pin!(flush);
                let mut tick = tokio::time::interval(progress);
                tick.tick().await;
                loop {
                    tokio::select! {
                        r = &mut flush => break r,
                        _ = tick.tick() => {
                            for m in &msgs {
                                let _ = m.ack_with(AckKind::Progress).await;
                            }
                        }
                    }
                }
            };
            match flushed? {
                Flow::Stop => return Ok(None),
                Flow::Continue => {
                    for m in &msgs {
                        if let Err(e) = m.ack().await {
                            tracing::warn!(error = %e, "jetstream ack failed; message will be redelivered");
                        }
                    }
                    let _ = client.flush().await;
                }
            }
            if let Ok(info) = consumer.get_info().await {
                self.health.set_lag(&lag_name, info.num_pending);
            }
            self.health.running();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn subjects() {
        assert!(subject_matches("a.b", "a.b"));
        assert!(subject_matches("a.*", "a.b"));
        assert!(!subject_matches("a.*", "a.b.c"));
        assert!(subject_matches("a.>", "a.b.c"));
        assert!(!subject_matches("a.>", "a"));
        assert!(!subject_matches("a.b", "a.c"));
        assert!(valid_subject_pattern("a.*.>"));
        assert!(!valid_subject_pattern("a.>.b"));
        assert!(!valid_subject_pattern("a..b"));
        assert!(!valid_subject_pattern("a.b*"));
    }

    #[test]
    fn servers_and_validation() {
        assert_eq!(host_port("nats://h:4333"), Some(("h".into(), 4333)));
        assert_eq!(host_port("tls://h"), Some(("h".into(), 4222)));
        assert_eq!(host_port("nats://[::1]:4222"), Some(("::1".into(), 4222)));
        let base = json!({
            "servers": ["nats://127.0.0.1:4222"],
            "core": {"routes": [{"subject": "a.>", "format": {"text": {"kind": "a.b", "event_time": {"field": "t"}}}}]}
        });
        let c: NatsConfig = serde_json::from_value(base.clone()).unwrap();
        c.validate().unwrap();
        let mut both = base.clone();
        both["jetstream"] = json!({"stream": "S", "consumer": "c", "routes": []});
        assert!(
            serde_json::from_value::<NatsConfig>(both)
                .unwrap()
                .validate()
                .is_err()
        );
        let mut creds_in_url = base.clone();
        creds_in_url["servers"] = json!(["nats://user:pw@h:4222"]);
        assert!(
            serde_json::from_value::<NatsConfig>(creds_in_url)
                .unwrap()
                .validate()
                .is_err()
        );
        let mut plain_pw = base.clone();
        plain_pw["auth"] = json!({"user": "u", "password": "hunter2"});
        assert!(
            serde_json::from_value::<NatsConfig>(plain_pw).is_err(),
            "passwords must be secret refs"
        );
        let mut two = base;
        two["auth"] = json!({"token": "secret://a", "nkey_seed": "secret://b"});
        assert!(
            serde_json::from_value::<NatsConfig>(two)
                .unwrap()
                .validate()
                .is_err()
        );
    }
}
