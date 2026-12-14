//! JSONL file source.

use std::io::SeekFrom;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use sfd_contracts::canonical::sha256_hex;
use sfd_contracts::{Event, SourceId};
use sfd_core::source::{
    EventBatch, SharedEventSink, Source, SourceContext, SourceError, SourcePosition,
};
use tokio::io::{AsyncReadExt, AsyncSeekExt};

use crate::delivery::{Delivered, RetryPolicy, deliver_with_retry};
use crate::loop_guard::{Arrival, ExternalRefLookup, LoopGuard, ReturnedFinding, with_backoff};
use crate::metrics::{IngestMetrics, RecordLocation, RecordRejection};
use crate::normalise::{MappingConfig, RecordOffset};
use crate::otlp::OtlpMappingConfig;
use crate::pipeline::{RecordInput, RecordPipeline};
use crate::stream_input::RetryingLookup;

const HEAD_BYTES: usize = 256;
const MAX_DIR_SCAN: usize = 10_000;

/// JSONL source configuration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(
    title = "JSONL file source",
    description = "format is a single-key object: {json: <mapping>} or {otlp_json: <OTLP mapping>}."
)]
#[serde(deny_unknown_fields)]
pub struct JsonlConfig {
    /// The file to read.
    #[schemars(extend("examples" = ["/var/log/zeek/conn.log"]))]
    pub path: PathBuf,
    /// bounded: read to the end and stop (replay, fixtures). follow: keep reading as the file
    /// grows, across truncation and rotation.
    #[serde(default)]
    pub mode: JsonlMode,
    /// Follow mode: how often to look for new data, truncation and rotation.
    #[serde(default = "default_poll")]
    #[schemars(range(min = 1))]
    pub poll_interval_ms: u64,
    /// What each line holds: json (a record, mapped by a mapping) or otlp_json (an OTLP/JSON
    /// export request, as the Collector file exporter writes).
    pub format: RecordFormat,
    /// Line and batch limits.
    #[serde(default)]
    pub limits: FileLimits,
    /// Backoff while the pipeline is overloaded or unavailable.
    #[serde(default)]
    pub retry: RetryPolicy,
    /// What each line is for a JSON mapping: json (default) or text (the record is
    /// `{"message": <line>}`, for CEF/LEEF or other text logs).
    #[serde(default, skip_serializing_if = "LineFormat::is_json")]
    pub lines: LineFormat,
    /// Sets this key on every record that lacks it to the file name's first dot-separated
    /// part (Zeek writes `conn.log`, `dns.log`: use `_path` with the zeek preset).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_type_field: Option<String>,
}

/// What a JSONL source's lines hold (for JSON mappings).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, schemars::JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum LineFormat {
    /// One JSON object per line.
    #[default]
    Json,
    /// Text lines: the record is `{"message": <line>}`.
    Text,
}

impl LineFormat {
    fn is_json(&self) -> bool {
        *self == LineFormat::Json
    }
}

impl JsonlConfig {
    /// How lines become records.
    pub fn line_shape(&self) -> crate::pipeline::LineShape {
        let inject = self.log_type_field.as_ref().and_then(|k| {
            let name = self.path.file_name()?.to_str()?;
            let first = name.split('.').next().filter(|s| !s.is_empty())?;
            Some((k.clone(), first.to_owned()))
        });
        crate::pipeline::LineShape {
            text: self.lines == LineFormat::Text,
            inject,
        }
    }
}

fn default_poll() -> u64 {
    250
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, schemars::JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum JsonlMode {
    #[default]
    Bounded,
    Follow,
}

/// What each line holds.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
// Not boxed: other crates construct `OtlpJson(config)` directly; a config is built once per source,
// so the size difference costs nothing.
#[allow(clippy::large_enum_variant)]
pub enum RecordFormat {
    /// One JSON object per line, mapped by a [`MappingConfig`].
    Json(
        #[serde(deserialize_with = "crate::presets::deserialize_boxed_mapping")]
        #[schemars(schema_with = "crate::presets::mapping_schema")]
        Box<MappingConfig>,
    ),
    /// One OTLP/JSON export request per line.
    OtlpJson(OtlpMappingConfig),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct FileLimits {
    /// Longer lines are rejected (counted, reported with their offset) and skipped.
    #[schemars(range(min = 1))]
    pub max_line_bytes: usize,
    /// Events per batch handed to the pipeline.
    #[schemars(range(min = 1))]
    pub batch_max_events: usize,
    /// Bytes of input lines per batch.
    #[schemars(range(min = 1))]
    pub batch_max_bytes: usize,
    /// Bytes read from the file at a time.
    #[schemars(range(min = 1))]
    pub read_chunk_bytes: usize,
}

impl Default for FileLimits {
    fn default() -> Self {
        Self {
            max_line_bytes: 1024 * 1024,
            batch_max_events: 1_000,
            batch_max_bytes: 4 * 1024 * 1024,
            read_chunk_bytes: 64 * 1024,
        }
    }
}

/// The value of a JSONL [`SourcePosition`] (JSON-encoded).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilePosition {
    pub v: u32,
    pub dev: u64,
    pub ino: u64,
    pub offset: u64,
    pub head_len: u64,
    pub head_sha256: String,
}

impl FilePosition {
    pub fn decode(p: &SourcePosition) -> Result<Self, String> {
        let fp: FilePosition = serde_json::from_slice(&p.value)
            .map_err(|e| format!("undecodable file position: {e}"))?;
        if fp.v != 1 || fp.head_len > HEAD_BYTES as u64 || fp.head_len > fp.offset {
            return Err("unsupported or inconsistent file position".to_owned());
        }
        Ok(fp)
    }

    pub fn encode(&self, partition: &str) -> SourcePosition {
        SourcePosition {
            partition: partition.to_owned(),
            value: serde_json::to_vec(self).unwrap_or_default(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileIdentity {
    dev: u64,
    ino: u64,
}

#[cfg(unix)]
fn identity(meta: &std::fs::Metadata) -> FileIdentity {
    use std::os::unix::fs::MetadataExt;
    FileIdentity {
        dev: meta.dev(),
        ino: meta.ino(),
    }
}

#[cfg(not(unix))]
fn identity(_meta: &std::fs::Metadata) -> FileIdentity {
    FileIdentity { dev: 0, ino: 0 }
}

/// A pull source over one JSONL file.
pub struct JsonlSource {
    id: SourceId,
    cfg: JsonlConfig,
    metrics: Arc<IngestMetrics>,
    guard: Option<LoopGuard>,
}

impl JsonlSource {
    /// Validates the configuration (mapping, limits, retry policy).
    pub fn new(id: SourceId, cfg: JsonlConfig) -> Result<Self, SourceError> {
        let c = |e: String| SourceError::Config(e);
        match &cfg.format {
            RecordFormat::Json(m) => m.validate().map_err(|e| c(e.to_string()))?,
            RecordFormat::OtlpJson(m) => m.validate().map_err(|e| c(e.to_string()))?,
        }
        let l = &cfg.limits;
        if l.max_line_bytes == 0
            || l.batch_max_events == 0
            || l.batch_max_bytes == 0
            || l.read_chunk_bytes == 0
            || cfg.poll_interval_ms == 0
        {
            return Err(c(
                "jsonl limits and poll interval must be greater than zero".into(),
            ));
        }
        cfg.retry.validate().map_err(c)?;
        Ok(Self {
            id,
            cfg,
            metrics: Arc::new(IngestMetrics::new()),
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

    pub fn metrics(&self) -> Arc<IngestMetrics> {
        self.metrics.clone()
    }

    /// The partition name of this source's positions: `file:<configured path>`.
    pub fn partition(&self) -> String {
        partition_for(&self.cfg.path)
    }
}

fn partition_for(path: &Path) -> String {
    format!("file:{}", path.display())
}

#[async_trait]
impl Source for JsonlSource {
    fn id(&self) -> &SourceId {
        &self.id
    }

    async fn run(
        self: Box<Self>,
        ctx: SourceContext,
        sink: SharedEventSink,
    ) -> Result<(), SourceError> {
        let pipeline = RecordPipeline::new(
            ctx.tenant_id.clone(),
            self.id.clone(),
            &self.cfg.format,
            ctx.default_classification,
            self.guard.clone(),
        )
        .map_err(|e| SourceError::Config(e.to_string()))?
        .with_line_shape(self.cfg.line_shape());
        // Lookups wait (with the source's backoff) instead of failing: a pull source applies
        // backpressure rather than dropping the record into detection.
        let lookup = self
            .guard
            .as_ref()
            .and_then(|g| g.external_refs().cloned())
            .map(|inner| RetryingLookup {
                inner,
                policy: self.cfg.retry.clone(),
                shutdown: ctx.shutdown.clone(),
            });
        let mut reader = Reader {
            partition: self.partition(),
            cfg: &self.cfg,
            id: &self.id,
            metrics: &self.metrics,
            ctx: &ctx,
            sink: &sink,
            pipeline,
            lookup,
            pending: Vec::new(),
            pending_bytes: 0,
            last_sent: None,
            pending_returned: Vec::new(),
        };
        reader.run().await
    }
}

struct Tail {
    path: PathBuf,
    file: tokio::fs::File,
    ident: FileIdentity,
    read_offset: u64,
    consumed: u64,
    /// Unhandled bytes `[consumed, read_offset)` from index `cursor` (unless discarding).
    buf: Vec<u8>,
    cursor: usize,
    discarding: bool,
    head: Vec<u8>,
    draining: bool,
}

enum Next {
    Line { start: u64, bytes: Vec<u8> },
    Oversized { start: u64 },
}

impl Tail {
    async fn open(path: &Path, offset: u64) -> std::io::Result<Self> {
        let mut file = tokio::fs::File::open(path).await?;
        let meta = file.metadata().await?;
        // Regular files only: a device such as /dev/zero never ends, and a FIFO is not a file that
        // can be checkpointed.
        if !meta.is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("{} is not a regular file", path.display()),
            ));
        }
        let head_len = (offset.min(HEAD_BYTES as u64)) as usize;
        let mut head = vec![0; head_len];
        if head_len > 0 {
            file.read_exact(&mut head).await?;
        }
        file.seek(SeekFrom::Start(offset)).await?;
        Ok(Self {
            path: path.to_owned(),
            file,
            ident: identity(&meta),
            read_offset: offset,
            consumed: offset,
            buf: Vec::new(),
            cursor: 0,
            discarding: false,
            head,
            draining: false,
        })
    }

    async fn fill(&mut self, chunk: usize) -> std::io::Result<usize> {
        if self.cursor > 0 {
            self.buf.drain(..self.cursor);
            self.cursor = 0;
        }
        let start = self.buf.len();
        self.buf.resize(start + chunk, 0);
        let n = self.file.read(&mut self.buf[start..]).await?;
        self.buf.truncate(start + n);
        if self.head.len() < HEAD_BYTES && self.read_offset == self.head.len() as u64 {
            let take = n.min(HEAD_BYTES - self.head.len());
            self.head.extend_from_slice(&self.buf[start..start + take]);
        }
        self.read_offset += n as u64;
        Ok(n)
    }

    fn next_line(&mut self, max_line: usize) -> Option<Next> {
        if self.discarding {
            match self.buf[self.cursor..].iter().position(|b| *b == b'\n') {
                Some(i) => {
                    self.cursor += i + 1;
                    self.discarding = false;
                    self.consumed = self.read_offset - (self.buf.len() - self.cursor) as u64;
                }
                None => {
                    self.buf.clear();
                    self.cursor = 0;
                    return None;
                }
            }
        }
        let rest = &self.buf[self.cursor..];
        match rest.iter().position(|b| *b == b'\n') {
            Some(i) if i <= max_line => {
                let mut line = &rest[..i];
                if let Some(l) = line.strip_suffix(b"\r") {
                    line = l;
                }
                let next = Next::Line {
                    start: self.consumed,
                    bytes: line.to_vec(),
                };
                self.cursor += i + 1;
                self.consumed += i as u64 + 1;
                Some(next)
            }
            Some(i) => {
                let next = Next::Oversized {
                    start: self.consumed,
                };
                self.cursor += i + 1;
                self.consumed += i as u64 + 1;
                Some(next)
            }
            None if rest.len() > max_line => {
                let next = Next::Oversized {
                    start: self.consumed,
                };
                self.discarding = true;
                self.buf.clear();
                self.cursor = 0;
                Some(next)
            }
            None => None,
        }
    }

    fn take_final(&mut self) -> Option<Next> {
        if self.discarding {
            self.discarding = false;
            self.consumed = self.read_offset;
            self.buf.clear();
            self.cursor = 0;
            return None;
        }
        let rest = &self.buf[self.cursor..];
        if rest.is_empty() {
            return None;
        }
        let mut line = rest;
        if let Some(l) = line.strip_suffix(b"\r") {
            line = l;
        }
        let next = Next::Line {
            start: self.consumed,
            bytes: line.to_vec(),
        };
        self.consumed = self.read_offset;
        self.buf.clear();
        self.cursor = 0;
        Some(next)
    }

    fn position(&self) -> FilePosition {
        let head_len = (self.consumed.min(HEAD_BYTES as u64)) as usize;
        FilePosition {
            v: 1,
            dev: self.ident.dev,
            ino: self.ident.ino,
            offset: self.consumed,
            head_len: head_len as u64,
            head_sha256: sha256_hex(&self.head[..head_len.min(self.head.len())]),
        }
    }

    fn unhandled(&self) -> u64 {
        self.read_offset - self.consumed
    }

    async fn head_matches(&mut self) -> std::io::Result<bool> {
        let n = self.head.len();
        if n == 0 {
            return Ok(true);
        }
        let mut now = vec![0; n];
        self.file.seek(SeekFrom::Start(0)).await?;
        let r = self.file.read_exact(&mut now).await;
        self.file.seek(SeekFrom::Start(self.read_offset)).await?;
        match r {
            Ok(_) => Ok(now == self.head),
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => Ok(false),
            Err(e) => Err(e),
        }
    }
}

enum PathState {
    Same,
    Truncated,
    Replaced,
    Missing,
}

struct Reader<'a> {
    partition: String,
    cfg: &'a JsonlConfig,
    id: &'a SourceId,
    metrics: &'a IngestMetrics,
    ctx: &'a SourceContext,
    sink: &'a SharedEventSink,
    pipeline: RecordPipeline,
    lookup: Option<RetryingLookup>,
    pending: Vec<Event>,
    pending_bytes: usize,
    last_sent: Option<FilePosition>,
    pending_returned: Vec<ReturnedFinding>,
}

fn io_err(path: &Path, e: std::io::Error) -> SourceError {
    SourceError::Io(format!("{}: {e}", path.display()))
}

enum Flow {
    Continue,
    Stop,
}

impl Reader<'_> {
    async fn run(&mut self) -> Result<(), SourceError> {
        let path = self.cfg.path.clone();
        let mut tail = match self.open_initial().await? {
            Some(t) => t,
            None => return Ok(()),
        };
        let follow = self.cfg.mode == JsonlMode::Follow;
        loop {
            if self.ctx.shutdown.is_cancelled() {
                return Ok(());
            }
            while let Some(next) = tail.next_line(self.cfg.limits.max_line_bytes) {
                if let Flow::Stop = self.handle(&tail, next).await {
                    return Ok(());
                }
                if self.batch_full()
                    && let Flow::Stop = self.flush(&tail).await?
                {
                    return Ok(());
                }
            }
            let n = tail
                .fill(self.cfg.limits.read_chunk_bytes)
                .await
                .map_err(|e| io_err(&tail.path, e))?;
            if n > 0 {
                continue;
            }
            let state = self.path_state(&mut tail).await?;
            match state {
                PathState::Replaced if !tail.draining => {
                    tail.draining = true;
                    continue;
                }
                PathState::Replaced => {
                    if let Some(next) = tail.take_final()
                        && let Flow::Stop = self.handle(&tail, next).await
                    {
                        return Ok(());
                    }
                    if let Flow::Stop = self.flush(&tail).await? {
                        return Ok(());
                    }
                    match Tail::open(&path, 0).await {
                        Ok(t) => {
                            tracing::info!(source_id = %self.id, path = %path.display(),
                                old = %tail.path.display(), "following rotated file");
                            self.metrics.rotation();
                            tail = t;
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                            tail.draining = false;
                        }
                        Err(e) => return Err(io_err(&path, e)),
                    }
                    continue;
                }
                PathState::Truncated => {
                    if let Flow::Stop = self.flush(&tail).await? {
                        return Ok(());
                    }
                    self.metrics.truncation();
                    tracing::warn!(source_id = %self.id, path = %path.display(),
                        offset = tail.consumed, discarded_partial_bytes = tail.unhandled(),
                        "file truncated or rewritten; reading from the start");
                    tail = Tail::open(&tail.path.clone(), 0)
                        .await
                        .map_err(|e| io_err(&path, e))?;
                    continue;
                }
                PathState::Same | PathState::Missing => {}
            }
            if !follow {
                if let Some(next) = tail.take_final()
                    && let Flow::Stop = self.handle(&tail, next).await
                {
                    return Ok(());
                }
                self.flush(&tail).await?;
                return Ok(());
            }
            if let Flow::Stop = self.flush(&tail).await? {
                return Ok(());
            }
            if let Flow::Stop = self.sleep().await {
                return Ok(());
            }
        }
    }

    async fn sleep(&self) -> Flow {
        tokio::select! {
            _ = self.ctx.shutdown.cancelled() => Flow::Stop,
            _ = tokio::time::sleep(Duration::from_millis(self.cfg.poll_interval_ms)) => Flow::Continue,
        }
    }

    async fn path_state(&self, tail: &mut Tail) -> Result<PathState, SourceError> {
        if tail.path != self.cfg.path {
            return Ok(match tokio::fs::metadata(&self.cfg.path).await {
                Ok(_) => PathState::Replaced,
                Err(_) if self.cfg.mode == JsonlMode::Follow => PathState::Missing,
                Err(_) => PathState::Same,
            });
        }
        match tokio::fs::metadata(&self.cfg.path).await {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(PathState::Missing),
            Err(e) => Err(io_err(&self.cfg.path, e)),
            Ok(meta) if identity(&meta) != tail.ident => Ok(PathState::Replaced),
            Ok(meta) => {
                if meta.len() < tail.read_offset {
                    return Ok(PathState::Truncated);
                }
                if self.cfg.mode == JsonlMode::Follow
                    && !tail
                        .head_matches()
                        .await
                        .map_err(|e| io_err(&tail.path, e))?
                {
                    return Ok(PathState::Truncated);
                }
                Ok(PathState::Same)
            }
        }
    }

    async fn open_initial(&mut self) -> Result<Option<Tail>, SourceError> {
        let path = self.cfg.path.clone();
        let resume = self
            .ctx
            .resume
            .iter()
            .find(|p| p.partition == self.partition)
            .map(FilePosition::decode);
        let pos = match resume {
            None => None,
            Some(Ok(p)) => Some(p),
            Some(Err(e)) => {
                self.metrics.data_gap();
                tracing::warn!(source_id = %self.id, error = %e,
                    "ignoring undecodable checkpoint; reading from the start");
                None
            }
        };
        if let Some(pos) = pos {
            if let Ok(meta) = tokio::fs::metadata(&path).await
                && identity(&meta)
                    == (FileIdentity {
                        dev: pos.dev,
                        ino: pos.ino,
                    })
            {
                if meta.len() >= pos.offset && head_matches_file(&path, &pos).await {
                    let t = Tail::open(&path, pos.offset)
                        .await
                        .map_err(|e| io_err(&path, e))?;
                    self.last_sent = Some(t.position());
                    return Ok(Some(t));
                }
                if cfg!(unix) {
                    self.metrics.truncation();
                    tracing::warn!(source_id = %self.id, path = %path.display(),
                            offset = pos.offset,
                            "checkpointed file was truncated or rewritten; reading from the start");
                    return self.open_or_wait(&path).await;
                }
            }
            if let Some(old) = find_rotated(&path, &pos).await {
                tracing::info!(source_id = %self.id, rotated = %old.display(),
                    offset = pos.offset, "resuming in rotated file before the current one");
                let t = Tail::open(&old, pos.offset)
                    .await
                    .map_err(|e| io_err(&old, e))?;
                return Ok(Some(t));
            }
            self.metrics.data_gap();
            tracing::warn!(source_id = %self.id, path = %path.display(), offset = pos.offset,
                dev = pos.dev, ino = pos.ino,
                "checkpointed file is gone; data after its offset was not read (data gap)");
        }
        self.open_or_wait(&path).await
    }

    async fn open_or_wait(&self, path: &Path) -> Result<Option<Tail>, SourceError> {
        loop {
            match Tail::open(path, 0).await {
                Ok(t) => return Ok(Some(t)),
                Err(e)
                    if e.kind() == std::io::ErrorKind::NotFound
                        && self.cfg.mode == JsonlMode::Follow =>
                {
                    if let Flow::Stop = self.sleep().await {
                        return Ok(None);
                    }
                }
                Err(e) => return Err(io_err(path, e)),
            }
        }
    }

    fn batch_full(&self) -> bool {
        self.pending.len() >= self.cfg.limits.batch_max_events
            || self.pending_bytes >= self.cfg.limits.batch_max_bytes
    }

    fn reject(&self, location: RecordLocation, reason: String) {
        self.metrics.reject(RecordRejection {
            source_id: self.id.clone(),
            location,
            reason,
        });
    }

    async fn handle(&mut self, tail: &Tail, next: Next) -> Flow {
        let (start, bytes) = match next {
            Next::Oversized { start } => {
                self.metrics.received(1);
                self.reject(
                    RecordLocation::File {
                        path: tail.path.display().to_string(),
                        offset: start,
                    },
                    format!(
                        "line exceeds max_line_bytes {}",
                        self.cfg.limits.max_line_bytes
                    ),
                );
                return Flow::Continue;
            }
            Next::Line { start, bytes } => (start, bytes),
        };
        if bytes.iter().all(u8::is_ascii_whitespace) {
            return Flow::Continue;
        }
        self.pending_bytes += bytes.len();
        let ingest_time = self.ctx.clock.now();
        let id_partition = format!("{}#{}:{}", self.partition, tail.ident.dev, tail.ident.ino);
        let input = RecordInput {
            ingest_time,
            arrival: Arrival::JsonlFile,
            location: RecordLocation::File {
                path: tail.path.display().to_string(),
                offset: start,
            },
            offset: Some(RecordOffset {
                partition: &id_partition,
                offset: start,
            }),
        };
        let prepared = self.pipeline.prepare_line(&bytes, &input);
        let lookup = self.lookup.as_ref().map(|l| l as &dyn ExternalRefLookup);
        let outcome = match self.pipeline.finish(prepared, lookup).await {
            Ok(o) => o,
            Err(_) => return Flow::Stop,
        };
        self.metrics.record_outcome(self.id, &outcome);
        self.pending.extend(outcome.events);
        self.pending_returned.extend(outcome.returned);
        Flow::Continue
    }

    async fn reconcile_pending(&mut self) -> Flow {
        while let Some(r) = self.pending_returned.first().cloned() {
            let pipeline = &self.pipeline;
            let metrics = self.metrics;
            let done = with_backoff(&self.cfg.retry, &self.ctx.shutdown, || {
                pipeline.reconcile(r.clone(), metrics)
            })
            .await;
            if done.is_none() {
                return Flow::Stop;
            }
            self.pending_returned.remove(0);
        }
        Flow::Continue
    }

    async fn flush(&mut self, tail: &Tail) -> Result<Flow, SourceError> {
        if let Flow::Stop = self.reconcile_pending().await {
            return Ok(Flow::Stop);
        }
        let position = tail.position();
        if self.pending.is_empty() && self.last_sent.as_ref() == Some(&position) {
            return Ok(Flow::Continue);
        }
        if self.pending.is_empty() && position.offset == 0 {
            return Ok(Flow::Continue);
        }
        let max = self.cfg.limits.batch_max_events;
        let mut events = std::mem::take(&mut self.pending);
        self.pending_bytes = 0;
        loop {
            let rest = if events.len() > max {
                events.split_off(max)
            } else {
                Vec::new()
            };
            let last = rest.is_empty();
            let batch = EventBatch {
                source_id: self.id.clone(),
                events,
                position: last.then(|| position.encode(&self.partition)),
            };
            match deliver_with_retry(
                self.sink,
                batch,
                &self.cfg.retry,
                &self.ctx.shutdown,
                self.metrics,
            )
            .await?
            {
                Delivered::Accepted => {}
                Delivered::Cancelled => return Ok(Flow::Stop),
            }
            if last {
                break;
            }
            events = rest;
        }
        self.last_sent = Some(position);
        if self.ctx.shutdown.is_cancelled() {
            return Ok(Flow::Stop);
        }
        Ok(Flow::Continue)
    }
}

async fn head_matches_file(path: &Path, pos: &FilePosition) -> bool {
    let Ok(mut f) = tokio::fs::File::open(path).await else {
        return false;
    };
    let mut head = vec![0; pos.head_len as usize];
    if f.read_exact(&mut head).await.is_err() {
        return false;
    }
    sha256_hex(&head) == pos.head_sha256
}

async fn find_rotated(path: &Path, pos: &FilePosition) -> Option<PathBuf> {
    if !cfg!(unix) || (pos.dev == 0 && pos.ino == 0) {
        return None;
    }
    let dir = match path.parent() {
        Some(d) if !d.as_os_str().is_empty() => d.to_owned(),
        _ => PathBuf::from("."),
    };
    let want = FileIdentity {
        dev: pos.dev,
        ino: pos.ino,
    };
    let mut entries = tokio::fs::read_dir(&dir).await.ok()?;
    let mut scanned = 0;
    while let Ok(Some(entry)) = entries.next_entry().await {
        scanned += 1;
        if scanned > MAX_DIR_SCAN {
            break;
        }
        let p = entry.path();
        let Ok(meta) = tokio::fs::metadata(&p).await else {
            continue;
        };
        if meta.is_file()
            && identity(&meta) == want
            && meta.len() >= pos.offset
            && head_matches_file(&p, pos).await
        {
            return Some(p);
        }
    }
    None
}
