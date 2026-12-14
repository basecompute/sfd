//! The replay manifest: everything that defines a run (spec 17.1 "Pin pack versions, model
//! versions, configuration, data fixtures and initial state").

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sfd_contracts::canonical::canonical_json;
use sfd_contracts::{Classification, SourceId, TenantId};
use sfd_core::{LatenessPolicy, WatermarkConfig};
use sfd_ingest::capture::{ReplayConfig, capture_files};
use sfd_ingest::kafka::KafkaConfig;
use sfd_ingest::nats::NatsConfig;
use sfd_ingest::syslog::SyslogConfig;
use sfd_ingest::{MappingConfig, OtlpMappingConfig};
use sha2::{Digest, Sha256};

use crate::error::ReplayError;
use crate::guard::LoopGuardSpec;
use crate::recorder::HoldoutBoundary;

/// The only manifest format this crate reads.
pub const MANIFEST_FORMAT: u32 = 1;

/// What defines a replay run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplayManifest {
    /// Must be [`MANIFEST_FORMAT`].
    pub format: u32,
    #[serde(default)]
    pub label: String,
    pub tenant: TenantId,
    #[serde(default = "default_consumer")]
    pub consumer: String,
    pub inputs: Vec<ReplayInput>,
    #[serde(default)]
    pub lateness: WatermarkConfig,
    #[serde(default)]
    pub clock: ClockPolicy,
    #[serde(default)]
    pub pipeline: PipelineSpec,
    #[serde(default)]
    pub processors: Vec<ProcessorPin>,
    #[serde(default)]
    pub holdout_boundary: Option<DateTime<Utc>>,
    #[serde(default)]
    pub digest_namespaces: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loop_guard: Option<LoopGuardSpec>,
    #[serde(default, skip_serializing_if = "RecordedClock::is_default")]
    pub recorded_clock: RecordedClock,
    #[serde(default, skip_serializing_if = "PipelinePolicySpec::is_default")]
    pub pipeline_policy: PipelinePolicySpec,
    #[serde(default, skip_serializing_if = "InputLimitsSpec::is_default")]
    pub input_limits: InputLimitsSpec,
    #[serde(default, skip_serializing_if = "ProcessorBudgetsSpec::is_default")]
    pub processor_budgets: ProcessorBudgetsSpec,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub workers: Vec<ProcessorPin>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub pinned_files: BTreeMap<String, PinnedFile>,
    #[serde(skip)]
    base_dir: Option<PathBuf>,
}

fn default_consumer() -> String {
    "pipeline".to_owned()
}

pub type LatenessSpec = WatermarkConfig;
/// One lateness policy under its former name (now `sfd_core`'s own type, same serde form).
pub type PolicySpec = LatenessPolicy;

/// One input of a run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum ReplayInput {
    RawFixture(Box<RawFixtureInput>),
    RecordedEvents(RecordedEventsInput),
    OtlpJson(Box<OtlpJsonInput>),
    Capture(Box<CaptureInput>),
}

impl ReplayInput {
    pub fn file(&self) -> &PinnedFile {
        match self {
            ReplayInput::RawFixture(r) => &r.fixture,
            ReplayInput::RecordedEvents(r) => &r.archive,
            ReplayInput::OtlpJson(r) => &r.fixture,
            ReplayInput::Capture(r) => &r.capture,
        }
    }

    /// Every pinned file of the input (a capture's rotated files first, oldest first).
    pub fn files(&self) -> Vec<&PinnedFile> {
        match self {
            ReplayInput::Capture(r) => r.rotated.iter().chain([&r.capture]).collect(),
            other => vec![other.file()],
        }
    }

    /// True for inputs normalised during the replay (`raw_fixture`, `otlp_json`).
    pub fn is_raw(&self) -> bool {
        !matches!(self, ReplayInput::RecordedEvents(_))
    }

    /// The source id of a raw input.
    pub fn source_id(&self) -> Option<&SourceId> {
        match self {
            ReplayInput::RawFixture(r) => Some(&r.source_id),
            ReplayInput::OtlpJson(r) => Some(&r.source_id),
            ReplayInput::Capture(r) => Some(&r.source_id),
            ReplayInput::RecordedEvents(_) => None,
        }
    }

    /// The manifest tag of the input's mode.
    pub fn mode(&self) -> &'static str {
        match self {
            ReplayInput::RawFixture(_) => "raw_fixture",
            ReplayInput::RecordedEvents(_) => "recorded_events",
            ReplayInput::OtlpJson(_) => "otlp_json",
            ReplayInput::Capture(_) => "capture",
        }
    }
}

/// A transport capture (see [`ReplayInput::Capture`]).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaptureInput {
    pub source_id: SourceId,
    pub capture: PinnedFile,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rotated: Vec<PinnedFile>,
    pub config: CaptureSourceConfig,
    #[serde(default)]
    pub default_classification: Classification,
}

/// The source configuration a capture was recorded under.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)]
pub enum CaptureSourceConfig {
    Syslog(SyslogConfig),
    Kafka(KafkaConfig),
    Nats(NatsConfig),
}

impl CaptureSourceConfig {
    pub fn to_replay_config(&self) -> ReplayConfig {
        match self {
            Self::Syslog(c) => ReplayConfig::Syslog(c.clone()),
            Self::Kafka(c) => ReplayConfig::Kafka(c.clone()),
            Self::Nats(c) => ReplayConfig::Nats(c.clone()),
        }
    }
}

impl CaptureInput {
    /// Pins every file of the capture at `path` (rotated files included).
    pub fn pin(
        source_id: SourceId,
        path: impl Into<PathBuf>,
        config: CaptureSourceConfig,
    ) -> Result<Self, ReplayError> {
        let path = path.into();
        let mut files = capture_files(&path);
        if files.last() != Some(&path) {
            return Err(ReplayError::Manifest(format!(
                "{}: no capture file at that path",
                path.display()
            )));
        }
        files.pop();
        Ok(Self {
            source_id,
            capture: PinnedFile::pin(path)?,
            rotated: files
                .into_iter()
                .map(PinnedFile::pin)
                .collect::<Result<_, _>>()?,
            config,
            default_classification: Classification::default(),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OtlpJsonInput {
    pub source_id: SourceId,
    pub fixture: PinnedFile,
    #[serde(default)]
    pub mapping: OtlpMappingConfig,
    #[serde(default)]
    pub default_classification: Classification,
    #[serde(default)]
    pub ingest_delay_ms: Option<u64>,
    #[serde(default = "default_max_line_bytes")]
    pub max_line_bytes: usize,
}

impl OtlpJsonInput {
    /// An input with the default mapping and limits.
    pub fn new(source_id: SourceId, fixture: PinnedFile, mapping: OtlpMappingConfig) -> Self {
        Self {
            source_id,
            fixture,
            mapping,
            default_classification: Classification::default(),
            ingest_delay_ms: None,
            max_line_bytes: default_max_line_bytes(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawFixtureInput {
    pub source_id: SourceId,
    pub fixture: PinnedFile,
    pub mapping: MappingConfig,
    #[serde(default)]
    pub default_classification: Classification,
    #[serde(default)]
    pub ingest_delay_ms: Option<u64>,
    #[serde(default = "default_max_line_bytes")]
    pub max_line_bytes: usize,
}

fn default_max_line_bytes() -> usize {
    1024 * 1024
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordedEventsInput {
    pub archive: PinnedFile,
}

/// A file and the SHA-256 of its content.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PinnedFile {
    pub path: PathBuf,
    pub sha256: String,
}

impl PinnedFile {
    /// Pins `path` at its current content.
    pub fn pin(path: impl Into<PathBuf>) -> Result<Self, ReplayError> {
        let path = path.into();
        let sha256 = file_sha256(&path)?;
        Ok(Self { path, sha256 })
    }
}

/// Streams a file through SHA-256.
pub fn file_sha256(path: &Path) -> Result<String, ReplayError> {
    file_sha256_lines(path, None)
}

pub fn file_sha256_lines(path: &Path, max_line: Option<usize>) -> Result<String, ReplayError> {
    let io = |e| ReplayError::io(path, e);
    let mut f = crate::input::open_regular(path)?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    let (mut line, mut len) = (1u64, 0usize);
    loop {
        let n = f.read(&mut buf).map_err(io)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
        if let Some(max) = max_line {
            for b in &buf[..n] {
                if *b == b'\n' {
                    line += 1;
                    len = 0;
                } else {
                    len += 1;
                    if len > max {
                        return Err(ReplayError::Manifest(format!(
                            "{} line {line}: longer than {max} bytes",
                            path.display()
                        )));
                    }
                }
            }
        }
    }
    Ok(hex::encode(h.finalize()))
}

/// The virtual-clock policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClockPolicy {
    #[serde(default = "default_delay")]
    pub ingest_delay_ms: u64,
    #[serde(default)]
    pub start: Option<DateTime<Utc>>,
    #[serde(default)]
    pub end: RunEnd,
}

fn default_delay() -> u64 {
    1000
}

impl Default for ClockPolicy {
    fn default() -> Self {
        Self {
            ingest_delay_ms: default_delay(),
            start: None,
            end: RunEnd::default(),
        }
    }
}

/// How far the virtual clock runs after the input is exhausted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum RunEnd {
    #[default]
    LastInput,
    AllIdle,
    At {
        time: DateTime<Utc>,
    },
    Complete {
        #[serde(default = "default_flush_horizon")]
        flush_horizon_ms: u64,
    },
}

fn default_flush_horizon() -> u64 {
    24 * 3600 * 1000
}

impl RunEnd {
    /// [`RunEnd::Complete`] with the default horizon.
    pub fn complete() -> Self {
        RunEnd::Complete {
            flush_horizon_ms: default_flush_horizon(),
        }
    }
}

/// Pipeline settings that can change results.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PipelineSpec {
    #[serde(default = "default_max_batch")]
    pub max_batch: usize,
    #[serde(default = "default_max_deliver")]
    pub max_deliver: u32,
    #[serde(default = "default_dedupe_horizon")]
    pub dedupe_horizon_secs: u64,
    #[serde(default = "default_dedupe_window")]
    pub stream_dedupe_window_secs: u64,
    #[serde(default = "default_max_batch")]
    pub publish_batch: usize,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub expected_sources: BTreeSet<SourceId>,
    #[serde(
        default = "default_idle_flush_step",
        skip_serializing_if = "is_default_idle_flush_step"
    )]
    pub idle_flush_step_ms: u64,
}

fn default_idle_flush_step() -> u64 {
    60_000
}

fn is_default_idle_flush_step(v: &u64) -> bool {
    *v == default_idle_flush_step()
}

fn default_max_batch() -> usize {
    256
}
fn default_max_deliver() -> u32 {
    5
}
fn default_dedupe_horizon() -> u64 {
    7 * 24 * 3600
}
fn default_dedupe_window() -> u64 {
    120
}

impl Default for PipelineSpec {
    fn default() -> Self {
        Self {
            max_batch: default_max_batch(),
            max_deliver: default_max_deliver(),
            dedupe_horizon_secs: default_dedupe_horizon(),
            stream_dedupe_window_secs: default_dedupe_window(),
            publish_batch: default_max_batch(),
            expected_sources: BTreeSet::new(),
            idle_flush_step_ms: default_idle_flush_step(),
        }
    }
}

/// The virtual clock of a run whose inputs are all archives (`recorded_events`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecordedClock {
    #[default]
    IngestTime,
    Markers,
}

impl RecordedClock {
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PipelinePolicySpec {
    #[serde(
        default = "default_max_future_skew",
        skip_serializing_if = "is_default_max_future_skew"
    )]
    pub max_future_skew_ms: u64,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub max_future_skew_per_source_ms: BTreeMap<SourceId, u64>,
    #[serde(default, skip_serializing_if = "DuplicateSuppressionSpec::is_default")]
    pub duplicate_suppression: DuplicateSuppressionSpec,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id_dedupe_default_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub id_dedupe_per_source_secs: BTreeMap<SourceId, u64>,
}

/// sfd-core's real-time bounds on processor calls, which should match the deployment's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessorBudgetsSpec {
    #[serde(
        default = "default_processor_budget",
        skip_serializing_if = "is_default_processor_budget"
    )]
    pub processor_time_budget_ms: u64,
    #[serde(
        default = "default_batch_budget",
        skip_serializing_if = "is_default_batch_budget"
    )]
    pub batch_time_budget_ms: u64,
    #[serde(
        default = "default_hard_ceiling",
        skip_serializing_if = "is_default_hard_ceiling"
    )]
    pub processor_hard_ceiling_ms: u64,
}

impl Default for ProcessorBudgetsSpec {
    fn default() -> Self {
        Self {
            processor_time_budget_ms: default_processor_budget(),
            batch_time_budget_ms: default_batch_budget(),
            processor_hard_ceiling_ms: default_hard_ceiling(),
        }
    }
}

impl ProcessorBudgetsSpec {
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }

    /// Sets these on a pipeline configuration, with the hard ceiling only reporting.
    pub fn apply(&self, c: &mut sfd_core::PipelineConfig) {
        let ms = |v: u64| (v > 0).then(|| std::time::Duration::from_millis(v));
        c.processor_time_budget = ms(self.processor_time_budget_ms);
        c.batch_time_budget = ms(self.batch_time_budget_ms);
        c.processor_hard_ceiling = ms(self.processor_hard_ceiling_ms);
        c.hard_ceiling_action = sfd_core::HardCeilingAction::Report;
    }
}

fn default_processor_budget() -> u64 {
    10_000
}
fn is_default_processor_budget(v: &u64) -> bool {
    *v == default_processor_budget()
}
fn default_batch_budget() -> u64 {
    30_000
}
fn is_default_batch_budget(v: &u64) -> bool {
    *v == default_batch_budget()
}
fn default_hard_ceiling() -> u64 {
    120_000
}
fn is_default_hard_ceiling(v: &u64) -> bool {
    *v == default_hard_ceiling()
}

fn default_max_future_skew() -> u64 {
    u64::try_from(sfd_core::watermark::DEFAULT_MAX_FUTURE_SKEW.as_millis()).unwrap_or(u64::MAX)
}

fn is_default_max_future_skew(v: &u64) -> bool {
    *v == default_max_future_skew()
}

impl PipelinePolicySpec {
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }

    /// The future-event bound of `source`.
    pub fn future_skew(&self, source: &SourceId) -> std::time::Duration {
        std::time::Duration::from_millis(
            *self
                .max_future_skew_per_source_ms
                .get(source)
                .unwrap_or(&self.max_future_skew_ms),
        )
    }

    /// Sets these on a pipeline configuration.
    pub fn apply(&self, c: &mut sfd_core::PipelineConfig) {
        use std::time::Duration;
        c.max_future_skew = Duration::from_millis(self.max_future_skew_ms);
        c.max_future_skew_per_source = self
            .max_future_skew_per_source_ms
            .iter()
            .map(|(s, ms)| (s.clone(), Duration::from_millis(*ms)))
            .collect();
        c.duplicate_suppression = match self.duplicate_suppression {
            DuplicateSuppressionSpec::StreamPosition => {
                sfd_core::DuplicateSuppression::StreamPosition
            }
            DuplicateSuppressionSpec::PerEventIds => sfd_core::DuplicateSuppression::PerEventIds,
        };
        c.id_dedupe_default = self.id_dedupe_default_secs.map(Duration::from_secs);
        c.id_dedupe_per_source = self
            .id_dedupe_per_source_secs
            .iter()
            .map(|(s, secs)| (s.clone(), Duration::from_secs(*secs)))
            .collect();
    }
}

/// Serde form of `sfd_core::DuplicateSuppression`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DuplicateSuppressionSpec {
    #[default]
    StreamPosition,
    PerEventIds,
}

impl DuplicateSuppressionSpec {
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

impl Default for PipelinePolicySpec {
    fn default() -> Self {
        Self {
            max_future_skew_ms: default_max_future_skew(),
            max_future_skew_per_source_ms: BTreeMap::new(),
            duplicate_suppression: DuplicateSuppressionSpec::default(),
            id_dedupe_default_secs: None,
            id_dedupe_per_source_secs: BTreeMap::new(),
        }
    }
}

/// Per-line bounds of the files a replay reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InputLimitsSpec {
    #[serde(default = "default_line_limit")]
    pub max_archive_line_bytes: usize,
    #[serde(default = "default_line_limit")]
    pub max_capture_line_bytes: usize,
}

fn default_line_limit() -> usize {
    8 * 1024 * 1024
}

impl Default for InputLimitsSpec {
    fn default() -> Self {
        Self {
            max_archive_line_bytes: default_line_limit(),
            max_capture_line_bytes: default_line_limit(),
        }
    }
}

impl InputLimitsSpec {
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// Largest manifest [`ReplayManifest::load`] reads (16 MiB).
pub const MAX_MANIFEST_BYTES: u64 = 16 * 1024 * 1024;

/// A processor as reported by the caller.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessorPin {
    /// Must equal the processor's `EventProcessor::name()`.
    pub name: String,
    pub version: String,
}

impl ProcessorPin {
    pub fn new(name: impl Into<String>, version: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            version: version.into(),
        }
    }
}

impl ReplayManifest {
    /// A manifest with defaults for everything but the tenant and inputs.
    pub fn new(tenant: TenantId, inputs: Vec<ReplayInput>) -> Self {
        Self {
            format: MANIFEST_FORMAT,
            label: String::new(),
            tenant,
            consumer: default_consumer(),
            inputs,
            lateness: WatermarkConfig::default(),
            clock: ClockPolicy::default(),
            pipeline: PipelineSpec::default(),
            processors: Vec::new(),
            holdout_boundary: None,
            digest_namespaces: Vec::new(),
            loop_guard: None,
            recorded_clock: RecordedClock::default(),
            pipeline_policy: PipelinePolicySpec::default(),
            input_limits: InputLimitsSpec::default(),
            processor_budgets: ProcessorBudgetsSpec::default(),
            workers: Vec::new(),
            pinned_files: BTreeMap::new(),
            base_dir: None,
        }
    }

    /// Loads a manifest from a JSON file.
    pub fn load(path: impl AsRef<Path>) -> Result<Self, ReplayError> {
        Self::load_limited(path, MAX_MANIFEST_BYTES)
    }

    /// [`ReplayManifest::load`] with a size bound of `max_bytes`.
    pub fn load_limited(path: impl AsRef<Path>, max_bytes: u64) -> Result<Self, ReplayError> {
        let path = path.as_ref();
        let f = crate::input::open_regular(path)?;
        let mut bytes = Vec::new();
        f.take(max_bytes.saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(|e| ReplayError::io(path, e))?;
        if bytes.len() as u64 > max_bytes {
            return Err(ReplayError::Manifest(format!(
                "{}: larger than {max_bytes} bytes",
                path.display()
            )));
        }
        let mut m = Self::from_json(&bytes)?;
        m.base_dir = path.parent().map(Path::to_path_buf);
        Ok(m)
    }

    /// Parses and validates a manifest.
    pub fn from_json(bytes: &[u8]) -> Result<Self, ReplayError> {
        let m: Self = serde_json::from_slice(bytes)
            .map_err(|e| ReplayError::Manifest(format!("invalid manifest JSON: {e}")))?;
        m.validate()?;
        Ok(m)
    }

    /// Sets the directory relative input paths are resolved against.
    pub fn with_base_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.base_dir = Some(dir.into());
        self
    }

    pub fn base_dir(&self) -> Option<&Path> {
        self.base_dir.as_deref()
    }

    /// The path an input file is read from.
    pub fn resolve(&self, path: &Path) -> PathBuf {
        match &self.base_dir {
            Some(base) if path.is_relative() => base.join(path),
            _ => path.to_path_buf(),
        }
    }

    pub fn holdout(&self) -> Option<HoldoutBoundary> {
        self.holdout_boundary.map(HoldoutBoundary::new)
    }

    /// Lowercase hex SHA-256 of the canonical JSON of the manifest (module docs).
    pub fn hash(&self) -> String {
        let value = serde_json::to_value(self).unwrap_or(serde_json::Value::Null);
        hex::encode(Sha256::digest(canonical_json(&value).as_bytes()))
    }

    pub fn is_raw(&self) -> bool {
        self.inputs.iter().any(ReplayInput::is_raw)
    }

    pub fn validate(&self) -> Result<(), ReplayError> {
        let bad = |m: String| Err(ReplayError::Manifest(m));
        if self.format != MANIFEST_FORMAT {
            return bad(format!(
                "unsupported manifest format {} (expected {MANIFEST_FORMAT})",
                self.format
            ));
        }
        if self.inputs.is_empty() {
            return bad("a manifest needs at least one input".into());
        }
        if let Err(e) = serde_json::to_value(self) {
            return bad(format!("manifest cannot be serialised: {e}"));
        }
        sfd_stream::ConsumerName::new(self.consumer.clone())
            .map_err(|e| ReplayError::Manifest(format!("consumer: {e}")))?;
        for ns in &self.digest_namespaces {
            sfd_state::validate_namespace(ns)
                .map_err(|e| ReplayError::Manifest(format!("digest namespace: {e}")))?;
        }
        for f in self.pinned_files.values() {
            if f.sha256.len() != 64 || !f.sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
                return bad(format!(
                    "pinned file {}: sha256 must be 64 hex digits",
                    f.path.display()
                ));
            }
        }
        for f in self.inputs.iter().flat_map(ReplayInput::files) {
            if f.sha256.len() != 64 || !f.sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
                return bad(format!(
                    "{}: sha256 must be 64 hex digits",
                    f.path.display()
                ));
            }
        }
        for input in &self.inputs {
            match input {
                ReplayInput::RawFixture(r) => {
                    r.mapping
                        .validate()
                        .map_err(|e| ReplayError::Manifest(format!("{}: {e}", r.source_id)))?;
                    if r.max_line_bytes == 0 {
                        return bad(format!("{}: max_line_bytes must be > 0", r.source_id));
                    }
                }
                ReplayInput::OtlpJson(r) => {
                    r.mapping
                        .validate()
                        .map_err(|e| ReplayError::Manifest(format!("{}: {e}", r.source_id)))?;
                    if r.max_line_bytes == 0 {
                        return bad(format!("{}: max_line_bytes must be > 0", r.source_id));
                    }
                }
                ReplayInput::RecordedEvents(_) | ReplayInput::Capture(_) => {}
            }
        }
        if let Some(g) = &self.loop_guard {
            g.validate().map_err(ReplayError::Manifest)?;
            for s in &g.sources {
                if !self.inputs.iter().any(|i| i.source_id() == Some(s)) {
                    return bad(format!(
                        "loop_guard.sources names {s}, which is no raw_fixture or otlp_json \
                         input (archives are never guarded)"
                    ));
                }
            }
        }
        let p = &self.pipeline;
        if p.max_batch == 0 || p.max_deliver == 0 || p.publish_batch == 0 {
            return bad("pipeline.max_batch, max_deliver and publish_batch must be > 0".into());
        }
        if p.stream_dedupe_window_secs == 0 {
            return bad("pipeline.stream_dedupe_window_secs must be > 0".into());
        }
        if let (Some(start), RunEnd::At { time }) = (self.clock.start, self.clock.end)
            && time < start
        {
            return bad("clock.end.time is before clock.start".into());
        }
        Ok(())
    }
}
