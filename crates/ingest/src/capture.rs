use std::fs::File;
use std::io::{BufRead, BufReader, BufWriter, Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sfd_contracts::{Classification, ContentHash};
use tokio::sync::mpsc;

use crate::health::SourceHealth;
use crate::kafka::{KafkaConfig, KafkaMessage, kafka_record, topic_pipeline};
use crate::loop_guard::LoopGuard;
use crate::metrics::IngestMetrics;
use crate::nats::{NatsConfig, NatsMessage, nats_record, route_pipelines};
use crate::netpolicy::SyslogTransport;
use crate::normalise::MappingError;
use crate::pipeline::RecordPipeline;
use crate::stream_input::TransportRecord;
use crate::syslog::{ParseOptions, RepeatCounter, SyslogConfig, SyslogFrame, syslog_record};

/// The capture format version this crate writes and reads.
pub const CAPTURE_FORMAT_VERSION: u32 = 1;

/// The note every header carries.
pub const CAPTURE_NOTE: &str = "raw telemetry: message bytes as received, before mapping, \
    redaction or classification; handle at least under the stated classification and delete \
    after use";

/// The `capture` block of a syslog, Kafka or NATS source.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(
    title = "Capture (raw telemetry)",
    description = "Records every accepted message, as received and before mapping, to a JSON-lines file for replay. Off unless configured. The file is raw telemetry (credentials or personal data in log lines included): store it encrypted, restrict access to readers of the source's raw data, delete it after use. Recording never slows ingestion: when the queue is full or the disk fails, messages are left out of the capture and counted (health: capture.dropped)."
)]
pub struct CaptureConfig {
    /// The capture file. Rotated files are `<path>.1` (newest) to `<path>.<keep_files>`.
    #[schemars(extend("examples" = ["/var/lib/sfd/captures/syslog-edge.jsonl"]))]
    pub path: PathBuf,
    /// Rotate when the file reaches this size.
    #[serde(default = "default_max_file_bytes")]
    #[schemars(range(min = 4096))]
    pub max_file_bytes: u64,
    /// Rotated files kept besides the current one; older ones are deleted.
    #[serde(default = "default_keep_files")]
    #[schemars(range(max = 1000))]
    pub keep_files: u32,
    /// Messages waiting to be written; when full, messages are left out of the capture (and
    /// counted), never delayed.
    #[serde(default = "default_queue_capacity")]
    #[schemars(range(min = 1))]
    pub queue_capacity: usize,
    /// The classification the capture is to be handled under, recorded in its header.
    /// Default: the source's default classification. It cannot be lower than that.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "crate::schema::opt_classification")]
    pub classification: Option<Classification>,
}

fn default_max_file_bytes() -> u64 {
    256 * 1024 * 1024
}
fn default_keep_files() -> u32 {
    4
}
fn default_queue_capacity() -> usize {
    10_000
}

impl CaptureConfig {
    pub(crate) fn validate(&self) -> Result<(), String> {
        if self.path.as_os_str().is_empty() {
            return Err("capture.path must not be empty".into());
        }
        if self.max_file_bytes < 4096 {
            return Err("capture.max_file_bytes must be at least 4096".into());
        }
        if self.keep_files > 1000 {
            return Err("capture.keep_files must be at most 1000".into());
        }
        if self.queue_capacity == 0 {
            return Err("capture.queue_capacity must be greater than zero".into());
        }
        Ok(())
    }
}

/// Which transport a capture holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaptureTransport {
    Syslog,
    Kafka,
    Nats,
}

/// Line 1 of a capture file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaptureHeader {
    pub sfd_capture: u32,
    pub transport: CaptureTransport,
    pub source_id: String,
    pub config_hash: String,
    pub classification: Classification,
    pub note: String,
}

/// A recorded syslog message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyslogCaptured {
    pub data: Vec<u8>,
    pub transport: SyslogTransport,
    pub peer: SocketAddr,
    pub sequence: u64,
    pub received_at: DateTime<Utc>,
}

impl SyslogCaptured {
    pub fn frame(&self) -> SyslogFrame<'_> {
        SyslogFrame {
            data: &self.data,
            transport: self.transport,
            peer: self.peer,
            sequence: self.sequence,
            received_at: self.received_at,
        }
    }
}

/// A recorded Kafka record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KafkaCaptured {
    pub topic: String,
    pub partition: i32,
    pub offset: i64,
    pub key: Option<Vec<u8>>,
    pub value: Option<Vec<u8>>,
    pub headers: Vec<(String, Option<Vec<u8>>)>,
    pub timestamp_ms: i64,
    pub received_at: DateTime<Utc>,
}

impl KafkaCaptured {
    pub fn message(&self) -> KafkaMessage<'_> {
        KafkaMessage {
            topic: &self.topic,
            partition: self.partition,
            offset: self.offset,
            key: self.key.as_deref(),
            value: self.value.as_deref(),
            headers: &self.headers,
            timestamp_ms: self.timestamp_ms,
        }
    }
}

/// A recorded NATS message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NatsCaptured {
    pub subject: String,
    pub payload: Vec<u8>,
    pub headers: Vec<(String, String)>,
    pub stream: Option<(String, u64)>,
    pub published: Option<DateTime<Utc>>,
    pub receive_sequence: u64,
    pub received_at: DateTime<Utc>,
}

impl NatsCaptured {
    pub fn message(&self) -> NatsMessage<'_> {
        NatsMessage {
            subject: &self.subject,
            payload: &self.payload,
            headers: &self.headers,
            stream: self.stream.as_ref().map(|(s, n)| (s.as_str(), *n)),
            published: self.published,
            receive_sequence: self.receive_sequence,
        }
    }
}

/// One recorded message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CapturedMessage {
    Syslog(SyslogCaptured),
    Kafka(KafkaCaptured),
    Nats(NatsCaptured),
}

fn b64(b: &[u8]) -> Value {
    Value::String(B64.encode(b))
}

fn opt_b64(b: Option<&[u8]>) -> Value {
    b.map_or(Value::Null, b64)
}

pub(crate) fn syslog_line(f: &SyslogFrame<'_>) -> Value {
    json!({
        "data": b64(f.data),
        "transport": f.transport,
        "peer": f.peer.to_string(),
        "sequence": f.sequence,
        "received_at": f.received_at,
    })
}

pub(crate) fn kafka_line(m: &KafkaMessage<'_>, received_at: DateTime<Utc>) -> Value {
    json!({
        "topic": m.topic,
        "partition": m.partition,
        "offset": m.offset,
        "key": opt_b64(m.key),
        "value": opt_b64(m.value),
        "headers": m.headers.iter().map(|(k, v)| json!([k, opt_b64(v.as_deref())])).collect::<Vec<_>>(),
        "timestamp_ms": m.timestamp_ms,
        "received_at": received_at,
    })
}

pub(crate) fn nats_line(m: &NatsMessage<'_>, received_at: DateTime<Utc>) -> Value {
    json!({
        "subject": m.subject,
        "payload": b64(m.payload),
        "headers": m.headers.iter().map(|(k, v)| json!([k, v])).collect::<Vec<_>>(),
        "stream": m.stream.map(|(s, _)| s),
        "stream_sequence": m.stream.map(|(_, n)| n),
        "published": m.published,
        "receive_sequence": m.receive_sequence,
        "received_at": received_at,
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SyslogLine {
    data: String,
    transport: SyslogTransport,
    peer: SocketAddr,
    sequence: u64,
    received_at: DateTime<Utc>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KafkaLine {
    topic: String,
    partition: i32,
    offset: i64,
    key: Option<String>,
    value: Option<String>,
    headers: Vec<(String, Option<String>)>,
    timestamp_ms: i64,
    received_at: DateTime<Utc>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NatsLine {
    subject: String,
    payload: String,
    headers: Vec<(String, String)>,
    stream: Option<String>,
    stream_sequence: Option<u64>,
    published: Option<DateTime<Utc>>,
    receive_sequence: u64,
    received_at: DateTime<Utc>,
}

/// Errors reading a capture.
#[derive(Debug, thiserror::Error)]
pub enum CaptureError {
    #[error("capture {path}: {error}")]
    Io { path: String, error: String },
    #[error("capture line {line}: {reason}")]
    Format { line: u64, reason: String },
    #[error("capture is format version {0}; this build reads version {CAPTURE_FORMAT_VERSION}")]
    Version(u32),
    #[error("capture holds {found:?} messages, the configuration is for {expected:?}")]
    Transport {
        expected: CaptureTransport,
        found: CaptureTransport,
    },
    #[error(
        "capture was recorded with parsing configuration {recorded}, the configuration given \
         hashes to {current}: replaying it would not reproduce the live events"
    )]
    ConfigMismatch { recorded: String, current: String },
    #[error("capture {path} line {line} is longer than {max} bytes")]
    LineTooLong { path: String, line: u64, max: usize },
}

pub const DEFAULT_MAX_LINE_BYTES: usize = 8 * 1024 * 1024;

fn read_bounded_line<R: BufRead + ?Sized>(
    r: &mut R,
    buf: &mut Vec<u8>,
    max: usize,
) -> Result<bool, Option<std::io::Error>> {
    buf.clear();
    let mut any = false;
    loop {
        let avail = match r.fill_buf() {
            Ok(a) => a,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(Some(e)),
        };
        if avail.is_empty() {
            return Ok(any);
        }
        any = true;
        let (take, done) = match avail.iter().position(|b| *b == b'\n') {
            Some(i) => (i, true),
            None => (avail.len(), false),
        };
        if buf.len() + take > max {
            return Err(None);
        }
        buf.extend_from_slice(&avail[..take]);
        r.consume(if done { take + 1 } else { take });
        if done {
            return Ok(true);
        }
    }
}

fn decode(s: &str, line: u64, what: &str) -> Result<Vec<u8>, CaptureError> {
    B64.decode(s).map_err(|e| CaptureError::Format {
        line,
        reason: format!("{what}: {e}"),
    })
}

fn parse_line(
    transport: CaptureTransport,
    text: &str,
    line: u64,
) -> Result<CapturedMessage, CaptureError> {
    let fmt = |e: serde_json::Error| CaptureError::Format {
        line,
        reason: e.to_string(),
    };
    Ok(match transport {
        CaptureTransport::Syslog => {
            let l: SyslogLine = serde_json::from_str(text).map_err(fmt)?;
            CapturedMessage::Syslog(SyslogCaptured {
                data: decode(&l.data, line, "data")?,
                transport: l.transport,
                peer: l.peer,
                sequence: l.sequence,
                received_at: l.received_at,
            })
        }
        CaptureTransport::Kafka => {
            let l: KafkaLine = serde_json::from_str(text).map_err(fmt)?;
            let opt =
                |v: &Option<String>, what| v.as_deref().map(|s| decode(s, line, what)).transpose();
            let mut headers = Vec::with_capacity(l.headers.len());
            for (k, v) in &l.headers {
                headers.push((k.clone(), opt(v, "header")?));
            }
            CapturedMessage::Kafka(KafkaCaptured {
                key: opt(&l.key, "key")?,
                value: opt(&l.value, "value")?,
                topic: l.topic,
                partition: l.partition,
                offset: l.offset,
                headers,
                timestamp_ms: l.timestamp_ms,
                received_at: l.received_at,
            })
        }
        CaptureTransport::Nats => {
            let l: NatsLine = serde_json::from_str(text).map_err(fmt)?;
            let stream = match (l.stream, l.stream_sequence) {
                (Some(s), Some(n)) => Some((s, n)),
                (None, None) => None,
                _ => {
                    return Err(CaptureError::Format {
                        line,
                        reason: "stream and stream_sequence go together".into(),
                    });
                }
            };
            CapturedMessage::Nats(NatsCaptured {
                payload: decode(&l.payload, line, "payload")?,
                subject: l.subject,
                headers: l.headers,
                stream,
                published: l.published,
                receive_sequence: l.receive_sequence,
                received_at: l.received_at,
            })
        }
    })
}

/// Reads one capture stream (one file): the header, then messages.
pub struct CaptureReader<R> {
    header: CaptureHeader,
    lines: R,
    line: u64,
    max_line: usize,
    path: String,
    buf: Vec<u8>,
}

impl<R: BufRead> CaptureReader<R> {
    /// Reads and checks the header (version), with the default line bound.
    pub fn new(lines: R) -> Result<Self, CaptureError> {
        Self::with_max_line(lines, DEFAULT_MAX_LINE_BYTES)
    }

    /// Reads and checks the header; no line longer than `max_line_bytes` is read.
    pub fn with_max_line(lines: R, max_line_bytes: usize) -> Result<Self, CaptureError> {
        Self::open_stream(lines, max_line_bytes, "<stream>".into())
    }

    fn open_stream(mut lines: R, max_line: usize, path: String) -> Result<Self, CaptureError> {
        let mut buf = Vec::new();
        match read_bounded_line(&mut lines, &mut buf, max_line) {
            Ok(_) => {}
            Err(None) => {
                return Err(CaptureError::LineTooLong {
                    path,
                    line: 1,
                    max: max_line,
                });
            }
            Err(Some(e)) => {
                return Err(CaptureError::Format {
                    line: 1,
                    reason: e.to_string(),
                });
            }
        }
        let v: Value =
            serde_json::from_slice(trim_eol(&buf)).map_err(|e| CaptureError::Format {
                line: 1,
                reason: format!("header: {e}"),
            })?;
        if let Some(n) = v.get("sfd_capture").and_then(Value::as_u64)
            && n != u64::from(CAPTURE_FORMAT_VERSION)
        {
            return Err(CaptureError::Version(u32::try_from(n).unwrap_or(u32::MAX)));
        }
        let header: CaptureHeader =
            serde_json::from_value(v).map_err(|e| CaptureError::Format {
                line: 1,
                reason: format!("header: {e}"),
            })?;
        Ok(Self {
            header,
            lines,
            line: 1,
            max_line,
            path,
            buf,
        })
    }

    pub fn header(&self) -> &CaptureHeader {
        &self.header
    }

    /// The next message; `None` at the end.
    pub fn next_message(&mut self) -> Result<Option<CapturedMessage>, CaptureError> {
        loop {
            self.line += 1;
            match read_bounded_line(&mut self.lines, &mut self.buf, self.max_line) {
                Ok(false) => return Ok(None),
                Ok(true) => {}
                Err(None) => {
                    return Err(CaptureError::LineTooLong {
                        path: self.path.clone(),
                        line: self.line,
                        max: self.max_line,
                    });
                }
                Err(Some(e)) => {
                    return Err(CaptureError::Format {
                        line: self.line,
                        reason: e.to_string(),
                    });
                }
            }
            let text =
                std::str::from_utf8(trim_eol(&self.buf)).map_err(|e| CaptureError::Format {
                    line: self.line,
                    reason: e.to_string(),
                })?;
            if text.is_empty() {
                continue;
            }
            return parse_line(self.header.transport, text, self.line).map(Some);
        }
    }
}

fn trim_eol(b: &[u8]) -> &[u8] {
    b.strip_suffix(b"\r").unwrap_or(b)
}

/// The files of a capture, oldest first: `<path>.<n>` ...
pub fn capture_files(path: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut n = 1u32;
    while rotated(path, n).exists() {
        n += 1;
    }
    for i in (1..n).rev() {
        out.push(rotated(path, i));
    }
    if path.exists() {
        out.push(path.to_path_buf());
    }
    out
}

fn rotated(path: &Path, n: u32) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(format!(".{n}"));
    PathBuf::from(s)
}

/// The source configuration a capture is replayed with.
#[derive(Debug, Clone)]
// Built once per replay: variant size is moot (as for `PayloadFormat`).
#[allow(clippy::large_enum_variant)]
pub enum ReplayConfig {
    Syslog(SyslogConfig),
    Kafka(KafkaConfig),
    Nats(NatsConfig),
}

impl ReplayConfig {
    pub fn transport(&self) -> CaptureTransport {
        match self {
            Self::Syslog(_) => CaptureTransport::Syslog,
            Self::Kafka(_) => CaptureTransport::Kafka,
            Self::Nats(_) => CaptureTransport::Nats,
        }
    }

    /// The hash recorded in capture headers for this configuration.
    pub fn config_hash(&self) -> String {
        match self {
            Self::Syslog(c) => parsing_hash(&c.parsing()),
            Self::Kafka(c) => parsing_hash(&c.parsing()),
            Self::Nats(c) => parsing_hash(&c.parsing()),
        }
    }

    /// The pipelines the live source would build, by [`ReplayItem::route`].
    pub fn pipelines(
        &self,
        tenant: sfd_contracts::TenantId,
        source_id: sfd_contracts::SourceId,
        default_classification: Classification,
        guard: Option<LoopGuard>,
    ) -> Result<ReplayPipelines, MappingError> {
        Ok(match self {
            Self::Syslog(c) => ReplayPipelines(vec![(
                RouteKey::Syslog,
                crate::syslog::syslog_pipeline(
                    c,
                    tenant,
                    source_id,
                    default_classification,
                    guard,
                )?,
            )]),
            Self::Kafka(c) => {
                let mut v = Vec::new();
                for t in &c.topics {
                    if let Some(p) = topic_pipeline(
                        c,
                        &t.name,
                        tenant.clone(),
                        source_id.clone(),
                        default_classification,
                        guard.clone(),
                    ) {
                        v.push((RouteKey::KafkaTopic(t.name.clone()), p?));
                    }
                }
                ReplayPipelines(v)
            }
            Self::Nats(c) => ReplayPipelines(
                route_pipelines(c, tenant, source_id, default_classification, guard)?
                    .into_iter()
                    .enumerate()
                    .map(|(i, p)| (RouteKey::NatsRoute(i), p))
                    .collect(),
            ),
        })
    }
}

pub(crate) fn parsing_hash<T: Serialize>(parsing: &T) -> String {
    let v = serde_json::to_value(parsing).unwrap_or(Value::Null);
    ContentHash::of_json(&v).to_string()
}

/// Which of the source's pipelines a replayed record goes through.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum RouteKey {
    Syslog,
    KafkaTopic(String),
    NatsRoute(usize),
}

/// The live source's pipelines, keyed by [`RouteKey`].
pub struct ReplayPipelines(Vec<(RouteKey, RecordPipeline)>);

impl ReplayPipelines {
    /// The pipeline for a route.
    pub fn get(&self, route: &RouteKey) -> &RecordPipeline {
        self.0
            .iter()
            .find(|(k, _)| k == route)
            .or_else(|| self.0.first())
            .map(|(_, p)| p)
            .expect("a source has at least one pipeline")
    }
}

/// One replayed message: the record the live source handed to its pipeline, and which pipeline.
#[derive(Debug, Clone)]
pub struct ReplayItem {
    pub route: RouteKey,
    pub record: TransportRecord,
}

/// Replays a capture (every file of it, oldest first) as the live source would have processed it.
pub struct CaptureReplay {
    cfg: ReplayConfig,
    files: std::vec::IntoIter<PathBuf>,
    current: Option<CaptureReader<Box<dyn BufRead + Send>>>,
    hash: String,
    syslog: Option<(ParseOptions, RepeatCounter)>,
    max_line: usize,
}

impl CaptureReplay {
    pub fn open(path: &Path, cfg: ReplayConfig) -> Result<Self, CaptureError> {
        Self::open_limited(path, cfg, DEFAULT_MAX_LINE_BYTES)
    }

    /// As [`Self::open`], with lines bounded by `max_line_bytes`.
    pub fn open_limited(
        path: &Path,
        cfg: ReplayConfig,
        max_line_bytes: usize,
    ) -> Result<Self, CaptureError> {
        let files = capture_files(path);
        if files.is_empty() {
            return Err(CaptureError::Io {
                path: path.display().to_string(),
                error: "not found".into(),
            });
        }
        Self::build(files, None, cfg, max_line_bytes)
    }

    /// One capture stream (e.g. a single file or an in-memory buffer).
    pub fn from_reader(
        reader: impl BufRead + Send + 'static,
        cfg: ReplayConfig,
    ) -> Result<Self, CaptureError> {
        let r = CaptureReader::new(Box::new(reader) as Box<dyn BufRead + Send>)?;
        Self::build(Vec::new(), Some(r), cfg, DEFAULT_MAX_LINE_BYTES)
    }

    fn build(
        files: Vec<PathBuf>,
        current: Option<CaptureReader<Box<dyn BufRead + Send>>>,
        cfg: ReplayConfig,
        max_line: usize,
    ) -> Result<Self, CaptureError> {
        let syslog = match &cfg {
            ReplayConfig::Syslog(c) => Some((
                ParseOptions::try_from(&c.rfc3164)
                    .map_err(|e| CaptureError::Format { line: 0, reason: e })?,
                RepeatCounter::default(),
            )),
            _ => None,
        };
        let mut s = Self {
            hash: cfg.config_hash(),
            cfg,
            files: files.into_iter(),
            current: None,
            syslog,
            max_line,
        };
        match current {
            Some(r) => {
                s.check(r.header())?;
                s.current = Some(r);
            }
            None => s.open_next()?,
        }
        Ok(s)
    }

    fn open_next(&mut self) -> Result<(), CaptureError> {
        self.current = None;
        let Some(path) = self.files.next() else {
            return Ok(());
        };
        let name = path.display().to_string();
        let io = |e: String| CaptureError::Io {
            path: name.clone(),
            error: e,
        };
        // Regular files only, checked before the open and again on the handle (a device such as
        // /dev/zero would never end; a FIFO could block the open's reader forever).
        let regular = |m: std::fs::Metadata| {
            if m.is_file() {
                Ok(())
            } else {
                Err(io("not a regular file".into()))
            }
        };
        regular(std::fs::metadata(&path).map_err(|e| io(e.to_string()))?)?;
        let f = File::open(&path).map_err(|e| io(e.to_string()))?;
        regular(f.metadata().map_err(|e| io(e.to_string()))?)?;
        let r = CaptureReader::open_stream(
            Box::new(BufReader::new(f)) as Box<dyn BufRead + Send>,
            self.max_line,
            name.clone(),
        )?;
        self.check(r.header())?;
        self.current = Some(r);
        Ok(())
    }

    fn check(&self, h: &CaptureHeader) -> Result<(), CaptureError> {
        if h.transport != self.cfg.transport() {
            return Err(CaptureError::Transport {
                expected: self.cfg.transport(),
                found: h.transport,
            });
        }
        if h.config_hash != self.hash {
            return Err(CaptureError::ConfigMismatch {
                recorded: h.config_hash.clone(),
                current: self.hash.clone(),
            });
        }
        Ok(())
    }

    fn next_message(&mut self) -> Result<Option<CapturedMessage>, CaptureError> {
        loop {
            let Some(r) = &mut self.current else {
                return Ok(None);
            };
            if let Some(m) = r.next_message()? {
                return Ok(Some(m));
            }
            self.open_next()?;
        }
    }

    /// The next record, converted exactly as the live source converts it.
    pub fn next_item(&mut self) -> Result<Option<ReplayItem>, CaptureError> {
        let Some(m) = self.next_message()? else {
            return Ok(None);
        };
        Ok(Some(match (m, &self.cfg) {
            (CapturedMessage::Syslog(s), ReplayConfig::Syslog(c)) => {
                let (opts, repeats) = self.syslog.as_mut().expect("syslog state");
                ReplayItem {
                    route: RouteKey::Syslog,
                    record: syslog_record(&s.frame(), opts, c.identity, repeats),
                }
            }
            (CapturedMessage::Kafka(k), ReplayConfig::Kafka(c)) => ReplayItem {
                route: RouteKey::KafkaTopic(k.topic.clone()),
                record: kafka_record(c, &k.message(), k.received_at),
            },
            (CapturedMessage::Nats(n), ReplayConfig::Nats(c)) => {
                let (route, record) = nats_record(c, &n.message(), n.received_at);
                ReplayItem {
                    route: RouteKey::NatsRoute(route.unwrap_or(0)),
                    record,
                }
            }
            _ => unreachable!("transport checked"),
        }))
    }
}

impl Iterator for CaptureReplay {
    type Item = Result<ReplayItem, CaptureError>;

    fn next(&mut self) -> Option<Self::Item> {
        self.next_item().transpose()
    }
}

/// What the health snapshot shows about a recorder.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct CaptureHealth {
    pub path: String,
    pub records_written: u64,
    pub records_dropped: u64,
    pub files_rotated: u64,
    pub last_error: Option<String>,
}

#[derive(Debug, Default)]
pub(crate) struct CaptureStats {
    pub(crate) path: String,
    pub(crate) written: AtomicU64,
    pub(crate) dropped: AtomicU64,
    pub(crate) rotated: AtomicU64,
    pub(crate) last_error: std::sync::Mutex<Option<String>>,
}

impl CaptureStats {
    pub(crate) fn snapshot(&self) -> CaptureHealth {
        CaptureHealth {
            path: self.path.clone(),
            records_written: self.written.load(Ordering::Relaxed),
            records_dropped: self.dropped.load(Ordering::Relaxed),
            files_rotated: self.rotated.load(Ordering::Relaxed),
            last_error: self.last_error.lock().map(|e| e.clone()).unwrap_or(None),
        }
    }

    fn error(&self, e: String) {
        if let Ok(mut g) = self.last_error.lock() {
            *g = Some(e);
        }
    }
}

/// The recorder of one running source.
pub(crate) struct CaptureRecorder {
    tx: mpsc::Sender<Vec<u8>>,
    writer: tokio::task::JoinHandle<()>,
    stats: Arc<CaptureStats>,
    metrics: Arc<IngestMetrics>,
}

impl CaptureRecorder {
    /// Starts recording (rotating an existing file).
    pub(crate) fn start(
        cfg: &CaptureConfig,
        header: CaptureHeader,
        health: &SourceHealth,
        metrics: Arc<IngestMetrics>,
    ) -> Self {
        let stats = Arc::new(CaptureStats {
            path: cfg.path.display().to_string(),
            ..Default::default()
        });
        health.set_capture(stats.clone());
        tracing::warn!(source_id = %header.source_id, path = %cfg.path.display(),
            "capture enabled: raw telemetry is being written to disk");
        let (tx, rx) = mpsc::channel::<Vec<u8>>(cfg.queue_capacity);
        let w = Writer {
            path: cfg.path.clone(),
            max_bytes: cfg.max_file_bytes,
            keep: cfg.keep_files,
            header: serde_json::to_vec(&header).unwrap_or_default(),
            stats: stats.clone(),
            metrics: metrics.clone(),
            out: None,
            bytes: 0,
        };
        let writer = tokio::task::spawn_blocking(move || w.run(rx));
        Self {
            tx,
            writer,
            stats,
            metrics,
        }
    }

    /// Queues one line; drops (counted) when the queue is full.
    pub(crate) fn record(&self, line: &Value) {
        let mut bytes = match serde_json::to_vec(line) {
            Ok(b) => b,
            Err(_) => return self.dropped(),
        };
        bytes.push(b'\n');
        if self.tx.try_send(bytes).is_err() {
            self.dropped();
        }
    }

    fn dropped(&self) {
        self.stats.dropped.fetch_add(1, Ordering::Relaxed);
        self.metrics.capture_dropped(1);
    }

    /// Writes what is queued and closes the file.
    pub(crate) async fn close(self) {
        drop(self.tx);
        let _ = self.writer.await;
    }
}

struct Writer {
    path: PathBuf,
    max_bytes: u64,
    keep: u32,
    header: Vec<u8>,
    stats: Arc<CaptureStats>,
    metrics: Arc<IngestMetrics>,
    out: Option<BufWriter<File>>,
    bytes: u64,
}

impl Writer {
    fn run(mut self, mut rx: mpsc::Receiver<Vec<u8>>) {
        if let Err(e) = self.open(true) {
            self.stats.error(format!("open: {e}"));
        }
        while let Some(line) = rx.blocking_recv() {
            self.write(&line);
            if rx.is_empty()
                && let Some(o) = &mut self.out
                && let Err(e) = o.flush()
            {
                self.stats.error(format!("flush: {e}"));
            }
        }
        if let Some(o) = &mut self.out {
            let _ = o.flush();
        }
    }

    fn write(&mut self, line: &[u8]) {
        if self.out.is_some()
            && self.bytes > 0
            && self.bytes + line.len() as u64 > self.max_bytes
            && let Err(e) = self.open(true)
        {
            self.stats.error(format!("rotate: {e}"));
        }
        if self.out.is_none()
            && let Err(e) = self.open(false)
        {
            self.stats.error(format!("open: {e}"));
        }
        let Some(o) = &mut self.out else {
            self.stats.dropped.fetch_add(1, Ordering::Relaxed);
            self.metrics.capture_dropped(1);
            return;
        };
        match o.write_all(line) {
            Ok(()) => {
                self.bytes += line.len() as u64;
                self.stats.written.fetch_add(1, Ordering::Relaxed);
            }
            Err(e) => {
                self.stats.error(format!("write: {e}"));
                self.stats.dropped.fetch_add(1, Ordering::Relaxed);
                self.metrics.capture_dropped(1);
                self.out = None;
            }
        }
    }

    fn open(&mut self, rotate: bool) -> std::io::Result<()> {
        if let Some(mut o) = self.out.take() {
            o.flush()?;
        }
        let exists = std::fs::symlink_metadata(&self.path).is_ok();
        if rotate || exists {
            self.rotate()?;
        }
        regular_or_absent(&self.path)?;
        let mut opts = std::fs::OpenOptions::new();
        // `create_new`: the file was rotated away (or never existed), so it must not exist now; a
        // file or link planted in between is refused rather than written through.
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = BufWriter::new(opts.open(&self.path)?);
        f.write_all(&self.header)?;
        f.write_all(b"\n")?;
        self.bytes = self.header.len() as u64 + 1;
        self.out = Some(f);
        Ok(())
    }

    fn rotate(&mut self) -> std::io::Result<()> {
        regular_or_absent(&self.path)?;
        for i in 1..=self.keep {
            regular_or_absent(&rotated(&self.path, i))?;
        }
        if !self.path.exists() {
            return Ok(());
        }
        if self.keep == 0 {
            std::fs::remove_file(&self.path)?;
        } else {
            let _ = std::fs::remove_file(rotated(&self.path, self.keep));
            for i in (1..self.keep).rev() {
                let from = rotated(&self.path, i);
                if from.exists() {
                    std::fs::rename(&from, rotated(&self.path, i + 1))?;
                }
            }
            std::fs::rename(&self.path, rotated(&self.path, 1))?;
        }
        self.stats.rotated.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
}

fn regular_or_absent(path: &Path) -> std::io::Result<()> {
    let refuse = |why: &str| {
        Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "{} {why}; refusing to write, rotate or delete it",
                path.display()
            ),
        ))
    };
    match std::fs::symlink_metadata(path) {
        Err(_) => Ok(()),
        Ok(m) if !m.file_type().is_file() => refuse("is not a regular file (links are refused)"),
        Ok(m) if m.len() == 0 => Ok(()),
        Ok(_) => {
            let mut first = Vec::new();
            let f = File::open(path)?;
            std::io::Read::take(f, 4096).read_to_end(&mut first)?;
            let line = first.split(|b| *b == b'\n').next().unwrap_or(&[]);
            match serde_json::from_slice::<Value>(line) {
                Ok(v) if v.get("sfd_capture").is_some() => Ok(()),
                _ => refuse("is not a capture file"),
            }
        }
    }
}

/// The header for a source's capture.
pub(crate) fn header(
    transport: CaptureTransport,
    source_id: &sfd_contracts::SourceId,
    config_hash: String,
    cfg: &CaptureConfig,
    default_classification: Classification,
) -> CaptureHeader {
    // Never below the source's default.
    let classification = cfg
        .classification
        .map_or(default_classification, |c| default_classification.join(c));
    CaptureHeader {
        sfd_capture: CAPTURE_FORMAT_VERSION,
        transport,
        source_id: source_id.to_string(),
        config_hash,
        classification,
        note: CAPTURE_NOTE.to_owned(),
    }
}
