//! Syslog source (spec 8.1: network and system events, preferably via collectors): UDP, TCP and TCP
//! with TLS (RFC 5425), RFC 6587 framing, RFC 5424 and RFC 3164 parsing.

pub mod framing;
pub mod parse;

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sfd_connectors::secret::{SecretRef, SecretResolver};
use sfd_contracts::SourceId;
use sfd_core::source::{SharedEventSink, Source, SourceContext, SourceError};
use tokio::sync::{Semaphore, mpsc};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::delivery::RetryPolicy;
use crate::health::SourceHealth;
use crate::loop_guard::{Arrival, LoopGuard};
use crate::metrics::{IngestMetrics, RecordLocation, RecordRejection};
use crate::netpolicy::{
    BindRequest, ConfiguredPeerPolicy, PeerAuthorizer, PeerInfo, SyslogTransport,
};
use crate::normalise::MappingConfig;
use crate::pipeline::RecordPipeline;
use crate::stream_input::{Emitter, Flow, RecordBody, TransportRecord};
use framing::{Frame, FrameError, Framer};
pub use parse::{HostnamePolicy, ParseOptions, Rfc3164Options, parse_message};

fn is_default<T: Default + PartialEq>(v: &T) -> bool {
    *v == T::default()
}

pub fn default_mapping() -> MappingConfig {
    serde_json::from_value(json!({
        "kind": "syslog.message",
        "event_time": {"field": "timestamp", "formats": ["rfc3339"], "missing": "ingest_time"},
        "entities": [{"type": "host", "field": "hostname"}],
        "payload": "reference"
    }))
    .expect("valid built-in syslog mapping")
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, schemars::JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum SyslogIdentity {
    /// Content plus a per-second occurrence number (see the module docs).
    #[schemars(
        description = "Content identity plus a repeat number within the event-time second, so identical repeats stay distinct events."
    )]
    #[default]
    Occurrence,
    /// Pure content identity: byte-identical records of one event-time second collapse.
    Content,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SyslogTlsConfig {
    /// Listen address for syslog over TLS.
    #[schemars(schema_with = "crate::schema::socket_addr")]
    pub listen: SocketAddr,
    /// PEM certificate chain (server certificate first). Not secret.
    pub cert_chain_file: PathBuf,
    /// PEM private key, as a secret reference.
    pub private_key: SecretRef,
    /// PEM CA bundle for verifying client certificates.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_ca_file: Option<PathBuf>,
    /// Reject clients without a certificate signed by `client_ca_file`.
    #[schemars(!skip_serializing_if)]
    #[serde(default, skip_serializing_if = "is_default")]
    pub require_client_cert: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct SyslogLimits {
    /// Largest message; larger TCP frames are rejected or close the connection, larger
    /// datagrams are dropped and counted.
    #[schemars(range(min = 1))]
    pub max_message_bytes: usize,
    /// Messages buffered between the listeners and the pipeline.
    #[schemars(range(min = 1))]
    pub buffer_messages: usize,
    /// Concurrent TCP and TLS connections; more are refused and counted.
    #[schemars(range(min = 1))]
    pub max_connections: usize,
    /// A TCP connection with no data for this long is closed.
    #[schemars(range(min = 1))]
    pub idle_timeout_ms: u64,
    /// A frame started but not completed within this long closes the connection
    /// (slow-loris defence).
    #[schemars(range(min = 1))]
    pub frame_timeout_ms: u64,
    /// Time allowed for a TLS handshake.
    #[schemars(range(min = 1))]
    pub tls_handshake_timeout_ms: u64,
    /// Messages per second per peer IP (0: unlimited).
    pub per_peer_rate: u32,
    /// Messages per second for the whole source (0: unlimited).
    pub global_rate: u32,
    /// Events per batch handed to the pipeline.
    #[schemars(range(min = 1))]
    pub batch_max_events: usize,
    /// Longest a received message waits before its batch is delivered.
    #[schemars(range(min = 1))]
    pub batch_max_delay_ms: u64,
    /// At shutdown, how long already-received messages are retried before they are counted as
    /// dropped.
    pub drain_timeout_ms: u64,
    /// TLS handshakes in progress at once. Handshakes take their own slots, so peers that
    /// connect and never finish cannot use up `max_connections`.
    #[serde(skip_serializing_if = "is_default_handshakes")]
    #[schemars(!skip_serializing_if, range(min = 1))]
    pub max_handshakes: usize,
    /// Concurrent TCP and TLS connections (and handshakes) from one peer IP address.
    #[serde(skip_serializing_if = "is_default_per_peer")]
    #[schemars(!skip_serializing_if, range(min = 1))]
    pub max_connections_per_peer: usize,
}

fn is_default_handshakes(v: &usize) -> bool {
    *v == 64
}

fn is_default_per_peer(v: &usize) -> bool {
    *v == 32
}

impl Default for SyslogLimits {
    fn default() -> Self {
        Self {
            max_message_bytes: 64 * 1024,
            buffer_messages: 10_000,
            max_connections: 256,
            idle_timeout_ms: 300_000,
            frame_timeout_ms: 30_000,
            tls_handshake_timeout_ms: 10_000,
            per_peer_rate: 5_000,
            global_rate: 50_000,
            batch_max_events: 1_000,
            batch_max_delay_ms: 200,
            drain_timeout_ms: 5_000,
            max_handshakes: 64,
            max_connections_per_peer: 32,
        }
    }
}

/// Syslog source configuration. Every field has a default except that at least one listener
/// must be configured.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("anyOf" = [
    {"required": ["udp"], "properties": {"udp": {"type": "string"}}},
    {"required": ["tcp"], "properties": {"tcp": {"type": "string"}}},
    {"required": ["tls"], "properties": {"tls": {"type": "object"}}}
]))]
#[schemars(
    title = "Syslog source",
    description = "At least one of udp, tcp and tls is required (expressed as anyOf). A listener on a non-loopback address must also restrict peers: allow_peers, TLS with require_client_cert, or insecure_accept_any_peer."
)]
#[serde(deny_unknown_fields)]
pub struct SyslogConfig {
    /// Listen for syslog datagrams here. Lossy by nature: datagrams beyond the buffer or rate
    /// limits are dropped and counted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "crate::schema::opt_socket_addr")]
    pub udp: Option<SocketAddr>,
    /// Listen for syslog over TCP here (RFC 6587 octet-counting or LF framing, detected per
    /// connection).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "crate::schema::opt_socket_addr")]
    pub tcp: Option<SocketAddr>,
    /// Listen for syslog over TLS (RFC 5425).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<SyslogTlsConfig>,
    /// How each parsed syslog record becomes an event (default: kind syslog.message, host from
    /// the hostname).
    #[serde(
        default = "default_mapping",
        deserialize_with = "crate::presets::deserialize_mapping"
    )]
    #[schemars(schema_with = "crate::presets::mapping_schema")]
    pub mapping: MappingConfig,
    /// occurrence (default): content identity plus a per-second repeat number, so identical
    /// repeats stay distinct. content: identical records in one second collapse.
    #[schemars(!skip_serializing_if)]
    #[serde(default, skip_serializing_if = "is_default")]
    pub identity: SyslogIdentity,
    /// How BSD (RFC 3164) timestamps without year or zone are read.
    #[schemars(!skip_serializing_if)]
    #[serde(default, skip_serializing_if = "is_default")]
    pub rfc3164: Rfc3164Options,
    /// Only these peer networks (CIDR) are accepted. A non-loopback listener needs this list,
    /// TLS with required client certificates, or insecure_accept_any_peer.
    #[schemars(!skip_serializing_if)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(schema_with = "crate::schema::cidrs")]
    pub allow_peers: Vec<IpNet>,
    /// Accept unauthenticated syslog from any peer on a non-loopback listener. Logged as a
    /// warning on every start.
    #[schemars(!skip_serializing_if)]
    #[serde(default, skip_serializing_if = "is_default")]
    pub insecure_accept_any_peer: bool,
    /// Size, buffer, connection, timeout and rate limits.
    #[schemars(!skip_serializing_if)]
    #[serde(default, skip_serializing_if = "is_default")]
    pub limits: SyslogLimits,
    /// Backoff while the pipeline is overloaded or unavailable (TCP senders are not read
    /// meanwhile).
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
pub struct SyslogParsing {
    pub rfc3164: Rfc3164Options,
    pub identity: SyslogIdentity,
}

/// The pipeline the live source builds from `cfg.mapping` (shared with replay).
pub fn syslog_pipeline(
    cfg: &SyslogConfig,
    tenant: sfd_contracts::TenantId,
    source_id: SourceId,
    default_classification: sfd_contracts::Classification,
    guard: Option<LoopGuard>,
) -> Result<RecordPipeline, crate::normalise::MappingError> {
    RecordPipeline::json(
        tenant,
        source_id,
        cfg.mapping.clone(),
        default_classification,
        guard,
    )
}

impl SyslogConfig {
    pub fn parsing(&self) -> SyslogParsing {
        SyslogParsing {
            rfc3164: self.rfc3164.clone(),
            identity: self.identity,
        }
    }

    pub fn new() -> Self {
        Self {
            udp: None,
            tcp: None,
            tls: None,
            mapping: default_mapping(),
            identity: SyslogIdentity::default(),
            rfc3164: Rfc3164Options::default(),
            allow_peers: Vec::new(),
            insecure_accept_any_peer: false,
            limits: SyslogLimits::default(),
            retry: RetryPolicy::default(),
            capture: None,
        }
    }

    pub fn validate(&self) -> Result<(), SourceError> {
        let c = |s: String| SourceError::Config(s);
        if self.udp.is_none() && self.tcp.is_none() && self.tls.is_none() {
            return Err(c("syslog: configure at least one of udp, tcp, tls".into()));
        }
        self.mapping
            .validate()
            .map_err(|e| c(format!("syslog.mapping: {e}")))?;
        ParseOptions::try_from(&self.rfc3164).map_err(|e| c(format!("syslog.{e}")))?;
        let l = &self.limits;
        for (name, v) in [
            ("max_message_bytes", l.max_message_bytes as u64),
            ("buffer_messages", l.buffer_messages as u64),
            ("max_connections", l.max_connections as u64),
            ("max_handshakes", l.max_handshakes as u64),
            (
                "max_connections_per_peer",
                l.max_connections_per_peer as u64,
            ),
            ("idle_timeout_ms", l.idle_timeout_ms),
            ("frame_timeout_ms", l.frame_timeout_ms),
            ("tls_handshake_timeout_ms", l.tls_handshake_timeout_ms),
            ("batch_max_events", l.batch_max_events as u64),
            ("batch_max_delay_ms", l.batch_max_delay_ms),
        ] {
            if v == 0 {
                return Err(c(format!("syslog.limits.{name} must be greater than zero")));
            }
        }
        if let Some(t) = &self.tls
            && t.require_client_cert
            && t.client_ca_file.is_none()
        {
            return Err(c(
                "syslog.tls.require_client_cert needs syslog.tls.client_ca_file".into(),
            ));
        }
        if let Some(cap) = &self.capture {
            cap.validate().map_err(|e| c(format!("syslog.{e}")))?;
        }
        self.retry.validate().map_err(|e| c(format!("syslog.{e}")))
    }
}

impl Default for SyslogConfig {
    fn default() -> Self {
        Self::new()
    }
}

/// Numbers identical records within one event-time second (see the module docs).
#[derive(Debug)]
pub struct RepeatCounter {
    seconds: BTreeMap<i64, HashMap<String, u64>>,
    entries: usize,
    max_entries: usize,
    window_secs: i64,
}

impl Default for RepeatCounter {
    fn default() -> Self {
        Self::new(100_000, 120)
    }
}

impl RepeatCounter {
    pub fn new(max_entries: usize, window_secs: i64) -> Self {
        Self {
            seconds: BTreeMap::new(),
            entries: 0,
            max_entries: max_entries.max(1),
            window_secs,
        }
    }

    /// Adds `"occurrence": n` to a parsed record that has a `timestamp`.
    pub fn annotate(&mut self, record: &mut Value) {
        let Some(obj) = record.as_object_mut() else {
            return;
        };
        obj.remove("occurrence");
        let Some(second) = obj
            .get("timestamp")
            .and_then(Value::as_str)
            .and_then(|t| DateTime::parse_from_rfc3339(t).ok())
            .map(|t| t.timestamp())
        else {
            return;
        };
        let key = sfd_contracts::canonical::sha256_hex(
            sfd_contracts::canonical::canonical_json(&Value::Object(obj.clone())).as_bytes(),
        );
        let newest = self.seconds.keys().next_back().copied().unwrap_or(second);
        while let Some((&oldest, _)) = self.seconds.first_key_value() {
            if oldest < newest.max(second) - self.window_secs || self.entries >= self.max_entries {
                if let Some(m) = self.seconds.remove(&oldest) {
                    self.entries -= m.len();
                }
            } else {
                break;
            }
        }
        let bucket = self.seconds.entry(second).or_default();
        let n = bucket.entry(key).or_insert_with(|| 0);
        if *n == 0 {
            self.entries += 1;
        }
        *n += 1;
        obj.insert("occurrence".into(), (*n).into());
    }
}

/// One syslog message as received: a datagram or a de-framed TCP/TLS message.
#[derive(Debug, Clone, Copy)]
pub struct SyslogFrame<'a> {
    pub data: &'a [u8],
    pub transport: SyslogTransport,
    pub peer: SocketAddr,
    pub sequence: u64,
    pub received_at: DateTime<Utc>,
}

pub fn syslog_record(
    frame: &SyslogFrame<'_>,
    opts: &ParseOptions,
    identity: SyslogIdentity,
    repeats: &mut RepeatCounter,
) -> TransportRecord {
    let mut record = parse_message(frame.data, frame.received_at, opts);
    if identity == SyslogIdentity::Occurrence {
        repeats.annotate(&mut record);
    }
    TransportRecord {
        ingest_time: frame.received_at,
        arrival: Arrival::Syslog,
        location: RecordLocation::Stream {
            partition: location(frame.transport, frame.peer),
            offset: frame.sequence,
        },
        offset: None,
        body: RecordBody::Record(record),
    }
}

#[derive(Debug)]
struct Bucket {
    tokens: f64,
    last: Instant,
}

#[derive(Debug)]
struct RateLimiter {
    per_peer: u32,
    global: u32,
    max_peers: usize,
    peers: Mutex<HashMap<IpAddr, Bucket>>,
    swept: Mutex<Instant>,
    all: Mutex<Bucket>,
}

impl RateLimiter {
    fn new(per_peer: u32, global: u32) -> Self {
        Self::with_max_peers(per_peer, global, 100_000)
    }

    fn with_max_peers(per_peer: u32, global: u32, max_peers: usize) -> Self {
        Self {
            per_peer,
            global,
            max_peers,
            peers: Mutex::new(HashMap::new()),
            swept: Mutex::new(Instant::now()),
            all: Mutex::new(Bucket {
                tokens: f64::from(global),
                last: Instant::now(),
            }),
        }
    }

    fn refill(b: &mut Bucket, rate: u32, now: Instant) {
        let rate = f64::from(rate);
        b.tokens = (b.tokens + now.duration_since(b.last).as_secs_f64() * rate).min(rate);
        b.last = now;
    }

    fn take(&self, ip: IpAddr) -> Result<(), Duration> {
        let now = Instant::now();
        let mut wait = Duration::ZERO;
        let mut peers = self.peers.lock().unwrap_or_else(|e| e.into_inner());
        if self.per_peer > 0 {
            if peers.len() >= self.max_peers && !peers.contains_key(&ip) {
                let mut swept = self.swept.lock().unwrap_or_else(|e| e.into_inner());
                if now.duration_since(*swept) >= Duration::from_secs(1) {
                    *swept = now;
                    let rate = self.per_peer;
                    peers.retain(|_, b| {
                        Self::refill(b, rate, now);
                        b.tokens < f64::from(rate)
                    });
                }
                if peers.len() >= self.max_peers {
                    return Err(Duration::from_secs(1));
                }
            }
            let b = peers.entry(ip).or_insert(Bucket {
                tokens: f64::from(self.per_peer),
                last: now,
            });
            Self::refill(b, self.per_peer, now);
            if b.tokens < 1.0 {
                wait = Duration::from_secs_f64((1.0 - b.tokens) / f64::from(self.per_peer));
            }
        }
        let mut all = self.all.lock().unwrap_or_else(|e| e.into_inner());
        if self.global > 0 {
            Self::refill(&mut all, self.global, now);
            if all.tokens < 1.0 {
                wait = wait.max(Duration::from_secs_f64(
                    (1.0 - all.tokens) / f64::from(self.global),
                ));
            }
        }
        if !wait.is_zero() {
            return Err(wait);
        }
        if self.per_peer > 0
            && let Some(b) = peers.get_mut(&ip)
        {
            b.tokens -= 1.0;
        }
        if self.global > 0 {
            all.tokens -= 1.0;
        }
        Ok(())
    }
}

struct Inbound {
    data: Vec<u8>,
    peer: SocketAddr,
    transport: SyslogTransport,
}

/// A syslog source with its listeners bound.
pub struct SyslogSource {
    id: SourceId,
    cfg: SyslogConfig,
    policy: Arc<dyn PeerAuthorizer>,
    metrics: Arc<IngestMetrics>,
    health: Arc<SourceHealth>,
    guard: Option<LoopGuard>,
    udp: Option<std::net::UdpSocket>,
    tcp: Option<std::net::TcpListener>,
    tls: Option<(std::net::TcpListener, Arc<rustls::ServerConfig>)>,
}

impl SyslogSource {
    pub async fn bind(
        id: SourceId,
        cfg: SyslogConfig,
        policy: Option<Arc<dyn PeerAuthorizer>>,
        secrets: Option<Arc<dyn SecretResolver>>,
    ) -> Result<Self, SourceError> {
        cfg.validate()?;
        let policy: Arc<dyn PeerAuthorizer> =
            policy.unwrap_or_else(|| Arc::new(ConfiguredPeerPolicy::new(cfg.allow_peers.clone())));
        let check = |transport, addr: SocketAddr, client_cert_required| {
            policy
                .check_bind(&BindRequest {
                    source_id: &id,
                    transport,
                    addr,
                    client_cert_required,
                    peer_allowlist: !cfg.allow_peers.is_empty(),
                    insecure_accept_any_peer: cfg.insecure_accept_any_peer,
                })
                .map_err(SourceError::Config)
        };
        let io = |addr: SocketAddr, e: std::io::Error| SourceError::Io(format!("bind {addr}: {e}"));
        let udp = match cfg.udp {
            Some(addr) => {
                check(SyslogTransport::Udp, addr, false)?;
                let s = std::net::UdpSocket::bind(addr).map_err(|e| io(addr, e))?;
                s.set_nonblocking(true).map_err(|e| io(addr, e))?;
                Some(s)
            }
            None => None,
        };
        let listen = |addr: SocketAddr| -> Result<std::net::TcpListener, SourceError> {
            let l = std::net::TcpListener::bind(addr).map_err(|e| io(addr, e))?;
            l.set_nonblocking(true).map_err(|e| io(addr, e))?;
            Ok(l)
        };
        let tcp = match cfg.tcp {
            Some(addr) => {
                check(SyslogTransport::Tcp, addr, false)?;
                Some(listen(addr)?)
            }
            None => None,
        };
        let tls = match &cfg.tls {
            Some(t) => {
                check(SyslogTransport::Tls, t.listen, t.require_client_cert)?;
                let secrets = secrets.ok_or_else(|| {
                    SourceError::Config("syslog.tls.private_key needs a secret resolver".into())
                })?;
                let server = tls_server_config(t, &*secrets, &id).await?;
                Some((listen(t.listen)?, Arc::new(server)))
            }
            None => None,
        };
        Ok(Self {
            id,
            cfg,
            policy,
            metrics: Arc::new(IngestMetrics::new()),
            health: Arc::new(SourceHealth::new()),
            guard: None,
            udp,
            tcp,
            tls,
        })
    }

    pub fn udp_addr(&self) -> Option<SocketAddr> {
        self.udp.as_ref().and_then(|s| s.local_addr().ok())
    }

    pub fn tcp_addr(&self) -> Option<SocketAddr> {
        self.tcp.as_ref().and_then(|s| s.local_addr().ok())
    }

    pub fn tls_addr(&self) -> Option<SocketAddr> {
        self.tls.as_ref().and_then(|(s, _)| s.local_addr().ok())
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
}

async fn tls_server_config(
    t: &SyslogTlsConfig,
    secrets: &dyn SecretResolver,
    source_id: &SourceId,
) -> Result<rustls::ServerConfig, SourceError> {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    let c = |s: String| SourceError::Config(s);
    let provider = sfd_connectors::tls::crypto_provider();
    let chain = crate::files::read_config_file(&t.cert_chain_file).map_err(|e| {
        c(format!(
            "syslog.tls.cert_chain_file {}: {e}",
            t.cert_chain_file.display()
        ))
    })?;
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&chain)
        .collect::<Result<_, _>>()
        .map_err(|e| c(format!("syslog.tls.cert_chain_file is not PEM: {e}")))?;
    if certs.is_empty() {
        return Err(c("syslog.tls.cert_chain_file has no certificates".into()));
    }
    // The listener's own key: it never leaves the process (no destination).
    let key = secrets
        .resolve_for(
            &t.private_key,
            &sfd_connectors::secret::SecretUse::new("source", source_id.as_str(), None),
        )
        .await
        .map_err(|e| c(format!("syslog.tls.private_key: {e}")))?;
    let key = PrivateKeyDer::from_pem_slice(key.expose()).map_err(|_| {
        c(format!(
            "syslog.tls.private_key {} is not a PEM private key",
            t.private_key
        ))
    })?;
    let builder = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|e| c(format!("syslog.tls: {e}")))?;
    let builder = match &t.client_ca_file {
        Some(path) => {
            crate::files::read_config_file(path)
                .map_err(|e| c(format!("syslog.tls.client_ca_file {}: {e}", path.display())))?;
            let roots = sfd_connectors::tls::load_ca_bundle(path)
                .map_err(|e| c(format!("syslog.tls.client_ca_file: {e}")))?;
            let mut store = rustls::RootCertStore::empty();
            for r in roots {
                store
                    .add(r)
                    .map_err(|e| c(format!("syslog.tls.client_ca_file: {e}")))?;
            }
            let v = rustls::server::WebPkiClientVerifier::builder_with_provider(
                Arc::new(store),
                provider,
            );
            let v = if t.require_client_cert {
                v.build()
            } else {
                v.allow_unauthenticated().build()
            }
            .map_err(|e| c(format!("syslog.tls.client_ca_file: {e}")))?;
            builder.with_client_cert_verifier(v)
        }
        None => builder.with_no_client_auth(),
    };
    builder
        .with_single_cert(certs, key)
        .map_err(|e| c(format!("syslog.tls: {e}")))
}

struct Shared {
    id: SourceId,
    cfg: SyslogConfig,
    policy: Arc<dyn PeerAuthorizer>,
    metrics: Arc<IngestMetrics>,
    health: Arc<SourceHealth>,
    limiter: RateLimiter,
    connections: Arc<Semaphore>,
    handshakes: Arc<Semaphore>,
    per_peer: Mutex<HashMap<IpAddr, usize>>,
    stop: CancellationToken,
    seq: std::sync::atomic::AtomicU64,
}

struct PeerSlot {
    shared: Arc<Shared>,
    ip: IpAddr,
}

impl Drop for PeerSlot {
    fn drop(&mut self) {
        let mut m = self
            .shared
            .per_peer
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(n) = m.get_mut(&self.ip) {
            *n -= 1;
            if *n == 0 {
                m.remove(&self.ip);
            }
        }
    }
}

impl Shared {
    fn peer_slot(self: &Arc<Self>, ip: IpAddr) -> Option<PeerSlot> {
        let mut m = self.per_peer.lock().unwrap_or_else(|e| e.into_inner());
        let n = m.entry(ip).or_insert(0);
        if *n >= self.cfg.limits.max_connections_per_peer {
            return None;
        }
        *n += 1;
        Some(PeerSlot {
            shared: self.clone(),
            ip,
        })
    }
}

impl Shared {
    fn admit(&self, transport: SyslogTransport, addr: SocketAddr, cert: Option<&str>) -> bool {
        let ok = self.policy.admit(&PeerInfo {
            source_id: &self.id,
            transport,
            addr,
            client_cert_sha256: cert,
        });
        if !ok {
            self.metrics.connection_refused();
        }
        ok
    }

    fn reject(&self, transport: SyslogTransport, peer: SocketAddr, reason: String) {
        self.metrics.received(1);
        self.metrics.reject(RecordRejection {
            source_id: self.id.clone(),
            location: RecordLocation::Stream {
                partition: location(transport, peer),
                offset: self.seq.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            },
            reason,
        });
    }
}

fn location(transport: SyslogTransport, peer: SocketAddr) -> String {
    let t = match transport {
        SyslogTransport::Udp => "udp",
        SyslogTransport::Tcp => "tcp",
        SyslogTransport::Tls => "tls",
    };
    format!("syslog:{t}:{peer}")
}

#[async_trait]
impl Source for SyslogSource {
    fn id(&self) -> &SourceId {
        &self.id
    }

    async fn run(
        self: Box<Self>,
        ctx: SourceContext,
        sink: SharedEventSink,
    ) -> Result<(), SourceError> {
        let this = *self;
        let pipeline = syslog_pipeline(
            &this.cfg,
            ctx.tenant_id.clone(),
            this.id.clone(),
            ctx.default_classification,
            this.guard.clone(),
        )
        .map_err(|e| SourceError::Config(e.to_string()))?;
        let opts = ParseOptions::try_from(&this.cfg.rfc3164).map_err(SourceError::Config)?;
        let limits = this.cfg.limits.clone();
        let (tx, rx) = mpsc::channel::<Inbound>(limits.buffer_messages);
        let shared = Arc::new(Shared {
            id: this.id.clone(),
            cfg: this.cfg.clone(),
            policy: this.policy.clone(),
            metrics: this.metrics.clone(),
            health: this.health.clone(),
            limiter: RateLimiter::new(limits.per_peer_rate, limits.global_rate),
            connections: Arc::new(Semaphore::new(limits.max_connections)),
            handshakes: Arc::new(Semaphore::new(limits.max_handshakes)),
            per_peer: Mutex::new(HashMap::new()),
            stop: ctx.shutdown.child_token(),
            seq: std::sync::atomic::AtomicU64::new(0),
        });
        let io = |e: std::io::Error| SourceError::Io(e.to_string());
        let mut listeners = tokio::task::JoinSet::new();
        if let Some(s) = this.udp {
            let s = tokio::net::UdpSocket::from_std(s).map_err(io)?;
            this.health
                .add_endpoint(format!("udp://{}", s.local_addr().map_err(io)?));
            listeners.spawn(udp_loop(shared.clone(), s, tx.clone()));
        }
        if let Some(l) = this.tcp {
            let l = tokio::net::TcpListener::from_std(l).map_err(io)?;
            this.health
                .add_endpoint(format!("tcp://{}", l.local_addr().map_err(io)?));
            listeners.spawn(accept_loop(shared.clone(), l, None, tx.clone()));
        }
        if let Some((l, server)) = this.tls {
            let l = tokio::net::TcpListener::from_std(l).map_err(io)?;
            this.health
                .add_endpoint(format!("tls://{}", l.local_addr().map_err(io)?));
            let acceptor = tokio_rustls::TlsAcceptor::from(server);
            listeners.spawn(accept_loop(shared.clone(), l, Some(acceptor), tx.clone()));
        }
        drop(tx);
        this.health.running();

        let drain = CancellationToken::new();
        {
            let (stop, drain, deadline) = (
                ctx.shutdown.clone(),
                drain.clone(),
                Duration::from_millis(limits.drain_timeout_ms),
            );
            tokio::spawn(async move {
                stop.cancelled().await;
                tokio::time::sleep(deadline).await;
                drain.cancel();
            });
        }
        let emitter = Emitter::new(
            pipeline,
            sink,
            this.metrics.clone(),
            this.cfg.retry.clone(),
            drain.clone(),
            limits.batch_max_events,
        );
        let recorder = this.cfg.capture.as_ref().map(|cap| {
            crate::capture::CaptureRecorder::start(
                cap,
                crate::capture::header(
                    crate::capture::CaptureTransport::Syslog,
                    &this.id,
                    crate::capture::parsing_hash(&this.cfg.parsing()),
                    cap,
                    ctx.default_classification,
                ),
                &this.health,
                this.metrics.clone(),
            )
        });
        let result = worker(
            emitter,
            rx,
            opts,
            this.cfg.identity,
            &ctx,
            &this.metrics,
            &limits,
            recorder.as_ref(),
        )
        .await;
        if let Some(r) = recorder {
            r.close().await;
        }
        shared.stop.cancel();
        while listeners.join_next().await.is_some() {}
        this.health.stopped();
        result
    }
}

#[allow(clippy::too_many_arguments)]
async fn worker(
    mut emitter: Emitter,
    mut rx: mpsc::Receiver<Inbound>,
    opts: ParseOptions,
    identity: SyslogIdentity,
    ctx: &SourceContext,
    metrics: &IngestMetrics,
    limits: &SyslogLimits,
    recorder: Option<&crate::capture::CaptureRecorder>,
) -> Result<(), SourceError> {
    let mut repeats = RepeatCounter::default();
    let mut seq: u64 = 0;
    let delay = Duration::from_millis(limits.batch_max_delay_ms);
    let mut flush_at: Option<Instant> = None;
    loop {
        let next = match flush_at {
            Some(at) => tokio::select! {
                m = rx.recv() => Some(m),
                _ = tokio::time::sleep_until(at) => None,
            },
            None => Some(rx.recv().await),
        };
        match next {
            None => {
                flush_at = None;
                if let Flow::Stop = emitter.flush(None).await? {
                    break;
                }
            }
            Some(None) => break,
            Some(Some(m)) => {
                seq += 1;
                let frame = SyslogFrame {
                    data: &m.data,
                    transport: m.transport,
                    peer: m.peer,
                    sequence: seq,
                    received_at: ctx.clock.now(),
                };
                if let Some(r) = recorder {
                    r.record(&crate::capture::syslog_line(&frame));
                }
                let prepared =
                    syslog_record(&frame, &opts, identity, &mut repeats).prepare(&emitter.pipeline);
                if let Flow::Stop = emitter.push(prepared).await {
                    break;
                }
                flush_at.get_or_insert_with(|| Instant::now() + delay);
                if emitter.pending() >= limits.batch_max_events {
                    flush_at = None;
                    if let Flow::Stop = emitter.flush(None).await? {
                        break;
                    }
                }
            }
        }
    }
    let flushed = match emitter.flush(None).await {
        Ok(Flow::Continue) => 0,
        _ => emitter.undelivered(),
    };
    rx.close();
    let mut left = flushed as u64;
    while rx.try_recv().is_ok() {
        left += 1;
    }
    if left > 0 {
        metrics.dropped_on_shutdown(left);
        tracing::warn!(
            dropped = left,
            "syslog messages not delivered before shutdown"
        );
    }
    Ok(())
}

async fn udp_loop(shared: Arc<Shared>, socket: tokio::net::UdpSocket, tx: mpsc::Sender<Inbound>) {
    let max = shared.cfg.limits.max_message_bytes;
    let mut buf = vec![0u8; max.max(65_535) + 1];
    loop {
        let (n, peer) = tokio::select! {
            _ = shared.stop.cancelled() => return,
            r = socket.recv_from(&mut buf) => match r {
                Ok(v) => v,
                Err(e) => {
                    shared.health.degraded(format!("udp receive: {}", e.kind()));
                    continue;
                }
            },
        };
        if !shared.admit(SyslogTransport::Udp, peer, None) {
            continue;
        }
        if n > max {
            shared.reject(
                SyslogTransport::Udp,
                peer,
                format!("datagram exceeds max_message_bytes {max}"),
            );
            continue;
        }
        if shared.limiter.take(peer.ip()).is_err() {
            shared.metrics.dropped_rate_limited();
            continue;
        }
        let msg = Inbound {
            data: buf[..n].to_vec(),
            peer,
            transport: SyslogTransport::Udp,
        };
        match tx.try_send(msg) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(_)) => shared.metrics.dropped_buffer_full(1),
            Err(mpsc::error::TrySendError::Closed(_)) => return,
        }
    }
}

async fn accept_loop(
    shared: Arc<Shared>,
    listener: tokio::net::TcpListener,
    tls: Option<tokio_rustls::TlsAcceptor>,
    tx: mpsc::Sender<Inbound>,
) {
    let mut conns = tokio::task::JoinSet::new();
    loop {
        let (stream, peer) = tokio::select! {
            _ = shared.stop.cancelled() => break,
            r = listener.accept() => match r {
                Ok(v) => v,
                Err(e) => {
                    shared.health.degraded(format!("accept: {}", e.kind()));
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            },
            Some(_) = conns.join_next(), if !conns.is_empty() => continue,
        };
        let transport = if tls.is_some() {
            SyslogTransport::Tls
        } else {
            SyslogTransport::Tcp
        };
        // Address checks first: nothing is held for a peer that cannot be admitted.
        let admissible = match tls {
            None => shared.admit(transport, peer, None),
            Some(_) => {
                let ok = shared.policy.may_admit_address(&PeerInfo {
                    source_id: &shared.id,
                    transport,
                    addr: peer,
                    client_cert_sha256: None,
                });
                if !ok {
                    shared.metrics.connection_refused();
                }
                ok
            }
        };
        if !admissible {
            continue;
        }
        let Some(peer_slot) = shared.peer_slot(peer.ip()) else {
            shared.metrics.connection_refused();
            continue;
        };
        let (shared, tx, tls) = (shared.clone(), tx.clone(), tls.clone());
        match tls {
            None => {
                let Ok(permit) = shared.connections.clone().try_acquire_owned() else {
                    shared.metrics.connection_refused();
                    continue;
                };
                conns.spawn(async move {
                    shared.health.add_connections(1);
                    let outcome = connection(&shared, stream, peer, transport, &tx).await;
                    finish_connection(&shared, peer, outcome);
                    shared.health.add_connections(-1);
                    drop((permit, peer_slot));
                });
            }
            Some(acceptor) => {
                let Ok(handshake) = shared.handshakes.clone().try_acquire_owned() else {
                    shared.metrics.connection_refused();
                    continue;
                };
                conns.spawn(async move {
                    let timeout = Duration::from_millis(shared.cfg.limits.tls_handshake_timeout_ms);
                    let s = match tokio::time::timeout(timeout, acceptor.accept(stream)).await {
                        Ok(Ok(s)) => s,
                        Ok(Err(e)) => {
                            finish_connection(
                                &shared,
                                peer,
                                Err(format!("TLS handshake failed: {e}")),
                            );
                            return;
                        }
                        Err(_) => {
                            finish_connection(&shared, peer, Err("TLS handshake timed out".into()));
                            return;
                        }
                    };
                    drop(handshake);
                    let cert = s
                        .get_ref()
                        .1
                        .peer_certificates()
                        .and_then(|c| c.first())
                        .map(|c| sfd_contracts::canonical::sha256_hex(c.as_ref()));
                    if !shared.admit(transport, peer, cert.as_deref()) {
                        return;
                    }
                    let Ok(permit) = shared.connections.clone().try_acquire_owned() else {
                        shared.metrics.connection_refused();
                        return;
                    };
                    shared.health.add_connections(1);
                    let outcome = connection(&shared, s, peer, transport, &tx).await;
                    finish_connection(&shared, peer, outcome);
                    shared.health.add_connections(-1);
                    drop((permit, peer_slot));
                });
            }
        }
    }
    while conns.join_next().await.is_some() {}
}

fn finish_connection(shared: &Shared, peer: SocketAddr, outcome: Result<(), String>) {
    if let Err(reason) = outcome {
        shared.metrics.connection_closed_abnormally();
        tracing::debug!(source_id = %shared.id, %peer, %reason, "syslog connection closed");
    }
}

async fn connection<S: tokio::io::AsyncRead + Unpin>(
    shared: &Shared,
    mut stream: S,
    peer: SocketAddr,
    transport: SyslogTransport,
    tx: &mpsc::Sender<Inbound>,
) -> Result<(), String> {
    let l = &shared.cfg.limits;
    let mut framer = Framer::new(
        l.max_message_bytes,
        Duration::from_millis(l.idle_timeout_ms),
        Duration::from_millis(l.frame_timeout_ms),
    );
    loop {
        let frame = tokio::select! {
            _ = shared.stop.cancelled() => return Ok(()),
            f = framer.next(&mut stream) => f,
        };
        let data = match frame {
            Ok(None) => return Ok(()),
            Ok(Some(Frame::Oversized)) => {
                shared.reject(
                    transport,
                    peer,
                    format!("message exceeds max_message_bytes {}", l.max_message_bytes),
                );
                continue;
            }
            Ok(Some(Frame::Message(m))) => m,
            Err(FrameError::Idle(_)) => return Ok(()),
            Err(e) => return Err(e.to_string()),
        };
        while let Err(wait) = shared.limiter.take(peer.ip()) {
            tokio::select! {
                _ = shared.stop.cancelled() => return Ok(()),
                _ = tokio::time::sleep(wait) => {}
            }
        }
        let msg = Inbound {
            data,
            peer,
            transport,
        };
        tokio::select! {
            _ = shared.stop.cancelled() => return Ok(()),
            r = tx.send(msg) => if r.is_err() { return Ok(()) },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_full_peer_table_never_resets_busy_peers() {
        let l = RateLimiter::with_max_peers(1, 0, 2);
        let ip = |n: u8| IpAddr::from([10, 0, 0, n]);
        assert!(l.take(ip(1)).is_ok());
        assert!(l.take(ip(2)).is_ok());
        for n in 3..50 {
            assert!(l.take(ip(n)).is_err());
        }
        assert!(l.take(ip(1)).is_err());
        assert!(l.take(ip(2)).is_err());
    }

    #[test]
    fn repeat_counter_numbers_identical_records_per_second() {
        let rec = |ts: &str, m: &str| json!({"timestamp": ts, "message": m});
        let mut c = RepeatCounter::default();
        let mut out = Vec::new();
        for (ts, m) in [
            ("2026-12-12T06:00:00Z", "a"),
            ("2026-12-12T06:00:00Z", "a"),
            ("2026-12-12T06:00:00Z", "b"),
            ("2026-12-12T06:00:01Z", "a"),
            ("2026-12-12T06:00:00Z", "a"),
        ] {
            let mut r = rec(ts, m);
            c.annotate(&mut r);
            out.push(r["occurrence"].as_u64().unwrap());
        }
        assert_eq!(out, vec![1, 2, 1, 1, 3]);
        let mut unparsed = json!({"message": "x"});
        c.annotate(&mut unparsed);
        assert!(unparsed.get("occurrence").is_none());
        let mut r = rec("2026-12-12T06:00:05Z", "z");
        c.annotate(&mut r);
        assert_eq!(r["occurrence"], json!(1));
    }

    #[test]
    fn repeat_counter_is_bounded() {
        let mut c = RepeatCounter::new(10, 5);
        for i in 0..1000 {
            let mut r = json!({"timestamp": format!("2026-12-12T06:{:02}:{:02}Z", i / 60 % 60, i % 60), "message": i});
            c.annotate(&mut r);
        }
        assert!(c.entries <= 10, "{}", c.entries);
    }

    #[test]
    fn config_defaults_and_validation() {
        let cfg: SyslogConfig = serde_json::from_value(json!({"udp": "127.0.0.1:5514"})).unwrap();
        cfg.validate().unwrap();
        assert_eq!(cfg.mapping, default_mapping());
        assert_eq!(
            serde_json::to_value(&cfg).unwrap(),
            json!({"udp": "127.0.0.1:5514", "mapping": serde_json::to_value(default_mapping()).unwrap()})
        );
        let err = serde_json::from_value::<SyslogConfig>(json!({"udp": "127.0.0.1:1", "tpc": 1}))
            .unwrap_err()
            .to_string();
        assert!(err.contains("tpc"), "{err}");
        assert!(SyslogConfig::new().validate().is_err());
        let bad: SyslogConfig = serde_json::from_value(
            json!({"udp": "127.0.0.1:1", "rfc3164": {"timezone": "Europe/Paris"}}),
        )
        .unwrap();
        assert!(
            bad.validate()
                .unwrap_err()
                .to_string()
                .contains("rfc3164.timezone")
        );
    }
}
