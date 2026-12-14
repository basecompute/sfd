//! Runtime configuration: the YAML file of spec section 16, as far as this build can honour it.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{Map, Value};
use sfd_contracts::{Classification, SourceId, TenantId};
use sfd_core::{LatenessPolicy, PipelineConfig, WatermarkConfig};
use sfd_ingest::{HttpIngestConfig, JsonlConfig, JsonlSource, OtlpReceiverConfig};
use sfd_stream::{ConsumerName, RetentionLimits};

pub use crate::sections::{
    DeliveryConfig, EgressConfig, OutputConfig, PackEntry, PacksConfig, SecretsConfig, WebConfig,
};

/// Durable consumer name of the event pipeline.
pub const PIPELINE_CONSUMER: &str = "pipeline";

/// Source types this build can run.
pub const SUPPORTED_SOURCE_TYPES: &[&str] = &[
    "jsonl",
    "http",
    "otlp",
    "prometheus",
    "syslog",
    "kafka",
    "nats",
];

pub const INACTIVE_SECTIONS: &[&str] = &["response"];

/// Why a configuration could not be loaded.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("cannot read configuration file {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("{file}: {message}")]
    Parse { file: PathBuf, message: String },
    #[error("{file}: configuration is invalid:\n  - {}", .errors.join("\n  - "))]
    Invalid { file: PathBuf, errors: Vec<String> },
}

impl ConfigError {
    /// The individual problems (one for I/O and parse errors).
    pub fn problems(&self) -> Vec<String> {
        match self {
            ConfigError::Invalid { errors, .. } => errors.clone(),
            other => vec![other.to_string()],
        }
    }
}

/// A duration written with a unit (`250ms`, `30s`, `5m`, `2h`, `7d`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct DurationSetting(pub Duration);

impl DurationSetting {
    pub const fn secs(s: u64) -> Self {
        Self(Duration::from_secs(s))
    }

    pub const fn millis(ms: u64) -> Self {
        Self(Duration::from_millis(ms))
    }

    pub fn get(self) -> Duration {
        self.0
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        let s = s.trim();
        let split = s
            .find(|c: char| !c.is_ascii_digit())
            .ok_or_else(|| format!("duration {s:?} has no unit (use ms, s, m, h or d)"))?;
        let (num, unit) = s.split_at(split);
        let n: u64 = num
            .parse()
            .map_err(|_| format!("duration {s:?} must start with a whole number"))?;
        let ms_per = match unit {
            "ms" => 1,
            "s" => 1_000,
            "m" => 60_000,
            "h" => 3_600_000,
            "d" => 86_400_000,
            _ => {
                return Err(format!(
                    "duration {s:?} has unknown unit {unit:?} (use ms, s, m, h or d)"
                ));
            }
        };
        let ms = n
            .checked_mul(ms_per)
            .ok_or_else(|| format!("duration {s:?} is too large"))?;
        Ok(Self(Duration::from_millis(ms)))
    }
}

impl fmt::Display for DurationSetting {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let ms = self.0.as_millis();
        for (unit, per) in [
            ("d", 86_400_000u128),
            ("h", 3_600_000),
            ("m", 60_000),
            ("s", 1_000),
        ] {
            if ms > 0 && ms.is_multiple_of(per) {
                return write!(f, "{}{unit}", ms / per);
            }
        }
        write!(f, "{ms}ms")
    }
}

impl Serialize for DurationSetting {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for DurationSetting {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let v = Value::deserialize(d)?;
        match v {
            Value::String(s) => Self::parse(&s).map_err(D::Error::custom),
            other => Err(D::Error::custom(format!(
                "expected a duration string with a unit such as \"30s\", found {other}"
            ))),
        }
    }
}

/// An idle timeout, or `none` to disable idle (data gap) detection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdleTimeout {
    Disabled,
    After(DurationSetting),
}

impl IdleTimeout {
    pub fn get(self) -> Option<Duration> {
        match self {
            IdleTimeout::Disabled => None,
            IdleTimeout::After(d) => Some(d.get()),
        }
    }
}

impl Serialize for IdleTimeout {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            IdleTimeout::Disabled => s.serialize_str("none"),
            IdleTimeout::After(d) => d.serialize(s),
        }
    }
}

impl<'de> Deserialize<'de> for IdleTimeout {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        match Value::deserialize(d)? {
            Value::String(s) if s == "none" => Ok(IdleTimeout::Disabled),
            Value::String(s) => DurationSetting::parse(&s)
                .map(IdleTimeout::After)
                .map_err(D::Error::custom),
            other => Err(D::Error::custom(format!(
                "expected a duration such as \"15m\" or \"none\", found {other}"
            ))),
        }
    }
}

/// A duration, or `none` (the same spelling as [`IdleTimeout`]).
pub type DurationOrNone = IdleTimeout;

/// The whole configuration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DaemonConfig {
    pub runtime: RuntimeConfig,
    pub state: StateConfig,
    pub stream: StreamConfig,
    #[serde(default)]
    pub pipeline: PipelineSettings,
    #[serde(default)]
    pub sources: Vec<SourceConfig>,
    #[serde(default)]
    pub outputs: Vec<OutputConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub packs: Option<PacksConfig>,
    #[serde(default)]
    pub egress: EgressConfig,
    #[serde(default)]
    pub secrets: SecretsConfig,
    #[serde(default)]
    pub delivery: DeliveryConfig,
    #[serde(default)]
    pub web: WebConfig,
    #[serde(default)]
    pub live_view: crate::sections::LiveViewConfig,
    #[serde(default, skip_serializing_if = "WorkersTiming::is_default")]
    pub workers_timing: WorkersTiming,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub workers: Vec<sfd_worker::WorkerConfig>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub worker_detectors: Vec<crate::workers::WorkerDetectorConfig>,
    #[serde(
        default,
        skip_serializing_if = "crate::state_config::RetentionConfig::is_default"
    )]
    pub retention: crate::state_config::RetentionConfig,
    #[serde(
        default,
        skip_serializing_if = "crate::state_config::StorageConfig::is_default"
    )]
    pub storage: crate::state_config::StorageConfig,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub knowledge: Option<sfd_knowledge::KnowledgeConfig>,
    #[serde(
        default,
        skip_serializing_if = "crate::sections::IncidentsConfig::is_default"
    )]
    pub incidents: crate::sections::IncidentsConfig,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inference: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub investigations: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response: Option<Value>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum Deployment {
    #[default]
    #[serde(rename = "single-node")]
    SingleNode,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum NetworkMode {
    #[default]
    LocalOnly,
    External,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeConfig {
    pub tenant: String,
    #[serde(default)]
    pub deployment: Deployment,
    #[serde(default)]
    pub network_mode: NetworkMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deployment_id: Option<String>,
    #[serde(default = "default_drain")]
    pub shutdown_drain: DurationSetting,
    #[serde(default = "default_health_interval")]
    pub health_log_interval: DurationSetting,
    #[serde(default)]
    pub supervisor: SupervisorConfig,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub allow_unauthenticated_syslog: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub acknowledge_evaluation_escalation_mode: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub capture_directories: Vec<PathBuf>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub source_directories: Vec<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub push_decode_budget_bytes: Option<u64>,
}

fn default_drain() -> DurationSetting {
    DurationSetting::secs(10)
}
fn default_health_interval() -> DurationSetting {
    DurationSetting::secs(60)
}

/// Restart policy of supervised tasks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SupervisorConfig {
    pub source_restart_initial: DurationSetting,
    pub source_restart_max: DurationSetting,
    pub source_failing_after: u32,
    pub pipeline_max_restarts: u32,
    pub companion_max_restarts: u32,
}

impl Default for SupervisorConfig {
    fn default() -> Self {
        Self {
            source_restart_initial: DurationSetting::secs(1),
            source_restart_max: DurationSetting::secs(60),
            source_failing_after: 5,
            pipeline_max_restarts: 5,
            companion_max_restarts: 10,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StateProvider {
    Sqlite,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DurabilitySetting {
    #[default]
    Full,
    Normal,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StateConfig {
    pub provider: StateProvider,
    pub path: PathBuf,
    #[serde(default)]
    pub durability: DurabilitySetting,
    #[serde(default)]
    pub full_fsync: bool,
    #[serde(default)]
    pub maintenance: crate::maintenance::MaintenanceConfig,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub allow_insecure_data_directory: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wal_size_limit: Option<u64>,
    #[serde(
        default,
        skip_serializing_if = "crate::disk::DiskSpaceConfig::is_default"
    )]
    pub disk_space: crate::disk::DiskSpaceConfig,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup: Option<crate::state_config::BackupConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit: Option<crate::state_config::AuditConfig>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum StreamProvider {
    NatsJetstream,
    InProcess,
}

impl fmt::Display for StreamProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            StreamProvider::NatsJetstream => "nats-jetstream",
            StreamProvider::InProcess => "in-process",
        })
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StreamConfig {
    pub provider: StreamProvider,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    #[serde(default)]
    pub managed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nkey_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub creds_file: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<StreamTlsConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server: Option<ManagedServerConfig>,
    #[serde(default = "default_connect_timeout")]
    pub connect_timeout: DurationSetting,
    #[serde(default = "default_request_timeout")]
    pub request_timeout: DurationSetting,
    #[serde(default)]
    pub events: EventsStreamConfig,
}

/// TLS to an external event-stream server.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct StreamTlsConfig {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub ca_files: Vec<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cert_file: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_file: Option<PathBuf>,
    /// Name the server certificate must carry.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_name: Option<String>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub handshake_first: bool,
}

fn default_connect_timeout() -> DurationSetting {
    DurationSetting::secs(30)
}
fn default_request_timeout() -> DurationSetting {
    DurationSetting::secs(5)
}

/// JetStream file-store sync policy of the managed server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NatsSync {
    #[default]
    Interval,
    Always,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ManagedServerConfig {
    pub binary: PathBuf,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub store_dir: Option<PathBuf>,
    pub sync: NatsSync,
    pub startup_timeout: DurationSetting,
}

impl Default for ManagedServerConfig {
    fn default() -> Self {
        Self {
            binary: PathBuf::from("nats-server"),
            store_dir: None,
            sync: NatsSync::Interval,
            startup_timeout: DurationSetting::secs(15),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct EventsStreamConfig {
    pub max_age: DurationSetting,
    pub max_bytes: u64,
    pub max_messages: u64,
    pub max_message_bytes: u32,
    pub dedupe_window: DurationSetting,
}

impl Default for EventsStreamConfig {
    fn default() -> Self {
        let l = RetentionLimits::default();
        Self {
            max_age: DurationSetting(l.max_age.unwrap_or(Duration::from_secs(7 * 86_400))),
            max_bytes: l.max_bytes.unwrap_or(1 << 30),
            max_messages: l.max_messages.unwrap_or(1_000_000),
            max_message_bytes: l.max_message_bytes.unwrap_or(1 << 20),
            dedupe_window: DurationSetting(sfd_stream::StreamSpec::DEFAULT_DEDUPE_WINDOW),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LatenessConfig {
    pub allowed_lateness: DurationSetting,
    pub idle_timeout: IdleTimeout,
}

impl Default for LatenessConfig {
    fn default() -> Self {
        let d = LatenessPolicy::DEFAULT;
        Self {
            allowed_lateness: DurationSetting(d.allowed_lateness),
            idle_timeout: d.idle_timeout.map_or(IdleTimeout::Disabled, |t| {
                IdleTimeout::After(DurationSetting(t))
            }),
        }
    }
}

impl LatenessConfig {
    pub fn policy(&self) -> LatenessPolicy {
        LatenessPolicy {
            allowed_lateness: self.allowed_lateness.get(),
            idle_timeout: self.idle_timeout.get(),
        }
    }
}

/// Per-source override; unset fields take the pipeline default.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LatenessOverride {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allowed_lateness: Option<DurationSetting>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub idle_timeout: Option<IdleTimeout>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PipelineSettings {
    pub lateness: LatenessConfig,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dedupe_horizon: Option<DurationSetting>,
    pub max_batch: usize,
    pub ack_wait: DurationSetting,
    pub max_deliver: u32,
    pub health_check_interval: DurationSetting,
    pub idle_flush_step: DurationSetting,
    pub held_alert_after: DurationSetting,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_future_skew: Option<DurationSetting>,
    #[serde(skip_serializing_if = "is_default_processor_budget")]
    pub processor_time_budget: DurationOrNone,
    #[serde(skip_serializing_if = "is_default_batch_budget")]
    pub batch_time_budget: DurationOrNone,
    #[serde(skip_serializing_if = "is_default_hard_ceiling")]
    pub processor_hard_ceiling: DurationOrNone,
    #[serde(skip_serializing_if = "is_default_ceiling_action")]
    pub hard_ceiling_action: HardCeilingActionSetting,
    #[serde(skip_serializing_if = "IdDedupeDefaults::is_default")]
    pub id_dedupe: IdDedupeDefaults,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct WorkersTiming {
    pub call_ceiling: DurationSetting,
    pub slow_call: DurationSetting,
    pub slow_calls_to_trip: u32,
    pub stage_budget: DurationSetting,
    pub busy_per_minute: DurationSetting,
}

impl Default for WorkersTiming {
    fn default() -> Self {
        Self {
            call_ceiling: DurationSetting::secs(2),
            slow_call: DurationSetting(Duration::from_millis(500)),
            slow_calls_to_trip: 3,
            stage_budget: DurationSetting::secs(5),
            busy_per_minute: DurationSetting::secs(10),
        }
    }
}

impl WorkersTiming {
    fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// Default horizon of per-source event-id dedupe for push sources.
pub const DEFAULT_PUSH_ID_DEDUPE: DurationSetting = DurationSetting(Duration::from_secs(3600));
const DEFAULT_FUTURE_SKEW: DurationSetting = DurationSetting(Duration::from_secs(300));
const DEFAULT_PROCESSOR_BUDGET: DurationOrNone =
    IdleTimeout::After(DurationSetting(Duration::from_secs(10)));
const DEFAULT_BATCH_BUDGET: DurationOrNone =
    IdleTimeout::After(DurationSetting(Duration::from_secs(30)));

const DEFAULT_HARD_CEILING: DurationOrNone =
    IdleTimeout::After(DurationSetting(Duration::from_secs(120)));

fn is_default_hard_ceiling(d: &DurationOrNone) -> bool {
    *d == DEFAULT_HARD_CEILING
}

fn is_default_ceiling_action(a: &HardCeilingActionSetting) -> bool {
    *a == HardCeilingActionSetting::Abort
}

/// `pipeline.hard_ceiling_action` (core's `HardCeilingAction`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HardCeilingActionSetting {
    #[default]
    Abort,
    Report,
}

fn is_default_processor_budget(d: &DurationOrNone) -> bool {
    *d == DEFAULT_PROCESSOR_BUDGET
}
fn is_default_batch_budget(d: &DurationOrNone) -> bool {
    *d == DEFAULT_BATCH_BUDGET
}

/// Per-event id dedupe (`sfd_core`'s per-source processed-id rows), by source kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct IdDedupeDefaults {
    pub push: DurationOrNone,
    pub pull: DurationOrNone,
}

impl Default for IdDedupeDefaults {
    fn default() -> Self {
        Self {
            push: IdleTimeout::After(DEFAULT_PUSH_ID_DEDUPE),
            pull: IdleTimeout::Disabled,
        }
    }
}

impl IdDedupeDefaults {
    fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

impl PipelineSettings {
    /// The effective future-event bound of ingest and the pipeline (default 5 minutes).
    pub fn future_skew(&self) -> DurationSetting {
        self.max_future_skew.unwrap_or(DEFAULT_FUTURE_SKEW)
    }
}

impl Default for PipelineSettings {
    fn default() -> Self {
        Self {
            lateness: LatenessConfig::default(),
            dedupe_horizon: None,
            max_batch: 256,
            ack_wait: DurationSetting::secs(30),
            max_deliver: 5,
            health_check_interval: DurationSetting::secs(10),
            idle_flush_step: DurationSetting::secs(60),
            held_alert_after: DurationSetting::secs(120),
            max_future_skew: None,
            processor_time_budget: DEFAULT_PROCESSOR_BUDGET,
            batch_time_budget: DEFAULT_BATCH_BUDGET,
            processor_hard_ceiling: DEFAULT_HARD_CEILING,
            hard_ceiling_action: HardCeilingActionSetting::Abort,
            id_dedupe: IdDedupeDefaults::default(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ClassificationSetting {
    Public,
    Internal,
    Confidential,
    Restricted,
    #[default]
    Unknown,
}

impl From<ClassificationSetting> for Classification {
    fn from(c: ClassificationSetting) -> Self {
        match c {
            ClassificationSetting::Public => Classification::Public,
            ClassificationSetting::Internal => Classification::Internal,
            ClassificationSetting::Confidential => Classification::Confidential,
            ClassificationSetting::Restricted => Classification::Restricted,
            ClassificationSetting::Unknown => Classification::Unknown,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct SourceConfig {
    pub id: String,
    pub default_classification: ClassificationSetting,
    pub lateness: Option<LatenessOverride>,
    pub expected: bool,
    pub event_kinds: Vec<String>,
    pub enabled: bool,
    pub authentication: PushAuthentication,
    pub api_listener: bool,
    pub otlp_preset: Option<String>,
    pub live_view: bool,
    pub accept_external_status: bool,
    pub trusted_for_context: bool,
    pub max_future_skew: Option<DurationSetting>,
    pub id_dedupe: Option<DurationOrNone>,
    pub transport: SourceTransport,
}

/// Push-source authentication.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PushAuthentication {
    None,
    #[default]
    ServiceToken,
}

impl SourceConfig {
    /// Whether the source produces events (a federated query source does not).
    pub fn is_event_source(&self) -> bool {
        !matches!(self.transport, SourceTransport::Prometheus(_))
    }

    pub fn is_push(&self) -> bool {
        match &self.transport {
            SourceTransport::Http(_) | SourceTransport::Otlp(_) | SourceTransport::Syslog(_) => {
                true
            }
            SourceTransport::Nats(n) => n.core.is_some(),
            _ => false,
        }
    }

    /// The effective per-event id dedupe horizon (`None`: off).
    pub fn id_dedupe_horizon(&self, defaults: &IdDedupeDefaults) -> Option<Duration> {
        if !self.is_event_source() {
            return None;
        }
        self.id_dedupe
            .unwrap_or(if self.is_push() {
                defaults.push
            } else {
                defaults.pull
            })
            .get()
            .filter(|d| !d.is_zero())
    }

    /// The effective future-event bound of this source.
    pub fn future_skew(&self, pipeline: &PipelineSettings) -> Duration {
        self.max_future_skew
            .unwrap_or_else(|| pipeline.future_skew())
            .get()
    }
}

impl SourceTransport {
    pub fn record_limits_mut(&mut self) -> Vec<&mut sfd_ingest::RecordLimits> {
        use sfd_ingest::stream_input::PayloadFormat;
        fn of(f: &mut PayloadFormat) -> &mut sfd_ingest::RecordLimits {
            match f {
                PayloadFormat::Json(m) | PayloadFormat::Text(m) => &mut m.limits,
                PayloadFormat::OtlpJson(m) => &mut m.limits.record,
            }
        }
        match self {
            SourceTransport::Jsonl(c) => match &mut c.format {
                sfd_ingest::RecordFormat::Json(m) => vec![&mut m.limits],
                sfd_ingest::RecordFormat::OtlpJson(m) => vec![&mut m.limits.record],
            },
            SourceTransport::Http(c) => vec![&mut c.mapping.limits],
            SourceTransport::Otlp(c) => vec![&mut c.mapping.limits.record],
            SourceTransport::Syslog(c) => vec![&mut c.mapping.limits],
            SourceTransport::Kafka(c) => c.topics.iter_mut().map(|t| of(&mut t.format)).collect(),
            SourceTransport::Nats(c) => {
                let mut out = Vec::new();
                if let Some(core) = &mut c.core {
                    out.extend(core.routes.iter_mut().map(|r| of(&mut r.format)));
                }
                if let Some(js) = &mut c.jetstream {
                    out.extend(js.routes.iter_mut().map(|r| of(&mut r.format)));
                }
                out
            }
            SourceTransport::Prometheus(_) => Vec::new(),
        }
    }

    /// Read-only [`Self::record_limits_mut`].
    pub fn record_limits(&self) -> Vec<sfd_ingest::RecordLimits> {
        self.clone()
            .record_limits_mut()
            .into_iter()
            .map(|l| l.clone())
            .collect()
    }
}

/// Configuration values exist once per source, so variant sizes do not matter.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq)]
pub enum SourceTransport {
    Jsonl(JsonlConfig),
    Http(HttpIngestConfig),
    Otlp(OtlpReceiverConfig),
    Prometheus(Value),
    Syslog(sfd_ingest::syslog::SyslogConfig),
    Kafka(sfd_ingest::kafka::KafkaConfig),
    Nats(sfd_ingest::nats::NatsConfig),
}

impl SourceTransport {
    /// The transport capture block (syslog, Kafka, NATS), if configured.
    pub fn capture(&self) -> Option<&sfd_ingest::capture::CaptureConfig> {
        match self {
            SourceTransport::Syslog(c) => c.capture.as_ref(),
            SourceTransport::Kafka(c) => c.capture.as_ref(),
            SourceTransport::Nats(c) => c.capture.as_ref(),
            _ => None,
        }
    }

    /// Mutable [`Self::capture`].
    pub fn capture_mut(&mut self) -> Option<&mut sfd_ingest::capture::CaptureConfig> {
        match self {
            SourceTransport::Syslog(c) => c.capture.as_mut(),
            SourceTransport::Kafka(c) => c.capture.as_mut(),
            SourceTransport::Nats(c) => c.capture.as_mut(),
            _ => None,
        }
    }
    pub fn type_name(&self) -> &'static str {
        match self {
            SourceTransport::Jsonl(_) => "jsonl",
            SourceTransport::Http(_) => "http",
            SourceTransport::Otlp(_) => "otlp",
            SourceTransport::Prometheus(_) => "prometheus",
            SourceTransport::Syslog(_) => "syslog",
            SourceTransport::Kafka(_) => "kafka",
            SourceTransport::Nats(_) => "nats",
        }
    }

    /// Socket addresses a push source listens on.
    pub fn listen_addrs(&self) -> Vec<(&'static str, SocketAddr)> {
        match self {
            SourceTransport::Jsonl(_)
            | SourceTransport::Prometheus(_)
            | SourceTransport::Kafka(_)
            | SourceTransport::Nats(_) => vec![],
            SourceTransport::Syslog(_) => vec![],
            SourceTransport::Http(c) => vec![("listen", c.listen)],
            SourceTransport::Otlp(c) => c
                .grpc_listen
                .map(|a| ("grpc_listen", a))
                .into_iter()
                .chain(c.http_listen.map(|a| ("http_listen", a)))
                .collect(),
        }
    }

    /// A one-line description for startup reports.
    pub fn describe(&self) -> String {
        match self {
            SourceTransport::Jsonl(c) => {
                format!("jsonl {} ({})", c.path.display(), setting_name(&c.mode))
            }
            SourceTransport::Http(c) => format!("http POST http://{}/v1/events", c.listen),
            SourceTransport::Otlp(c) => {
                let mut parts = vec![];
                if let Some(a) = c.grpc_listen {
                    parts.push(format!("grpc {a}"));
                }
                if let Some(a) = c.http_listen {
                    parts.push(format!("http {a}"));
                }
                format!("otlp {}", parts.join(", "))
            }
            SourceTransport::Syslog(c) => {
                let mut parts = vec![];
                if let Some(a) = c.udp {
                    parts.push(format!("udp {a}"));
                }
                if let Some(a) = c.tcp {
                    parts.push(format!("tcp {a}"));
                }
                if let Some(t) = &c.tls {
                    parts.push(format!("tls {}", t.listen));
                }
                format!("syslog {}", parts.join(", "))
            }
            SourceTransport::Kafka(c) => format!(
                "kafka (experimental: not verified against a real broker) {} topics from {}",
                c.topics.len(),
                c.bootstrap.join(", ")
            ),
            SourceTransport::Nats(c) => format!(
                "nats {} ({})",
                c.servers.join(", "),
                if c.jetstream.is_some() {
                    "jetstream"
                } else {
                    "core"
                }
            ),
            SourceTransport::Prometheus(v) => format!(
                "prometheus {} (federated query source; produces no events)",
                v.get("endpoint")
                    .and_then(Value::as_str)
                    .and_then(url_origin)
                    .unwrap_or_else(|| "<endpoint>".into())
            ),
        }
    }
}

const COMMON_SOURCE_KEYS: &[&str] = &[
    "id",
    "type",
    "default_classification",
    "lateness",
    "expected",
    "event_kinds",
    "enabled",
    "authentication",
    "preset",
    "live_view",
    "accept_external_status",
    "trusted_for_context",
    "max_future_skew",
    "id_dedupe",
];

fn plaintext_secret_fields(kind: &str, d: &Value) -> Vec<String> {
    let not_ref = |v: &Value| !v.as_str().is_some_and(|s| s.starts_with("secret://"));
    let mut out = Vec::new();
    match kind {
        "webhook" => {
            if let Some(a) = d.get("signing_secrets").and_then(Value::as_array) {
                for (i, v) in a.iter().enumerate() {
                    if not_ref(v) {
                        out.push(format!("signing_secrets[{i}]"));
                    }
                }
            }
        }
        "slack" => {
            if let Some(v) = d.get("token")
                && not_ref(v)
            {
                out.push("token".into());
            }
        }
        "otlp" => {
            if let Some(m) = d.get("headers").and_then(Value::as_object) {
                for (k, v) in m {
                    if not_ref(v) {
                        out.push(format!("headers.{k}"));
                    }
                }
            }
        }
        _ => {}
    }
    out
}

/// The bundled OTLP mapping presets (`sfd_ingest::otlp::presets`).
pub const OTLP_PRESETS: &[&str] = &[
    "packs",
    "ai_operations",
    "compute_infrastructure",
    "network_security",
];

/// The mapping of a bundled OTLP preset.
pub fn otlp_preset_mapping(name: &str) -> Option<sfd_ingest::OtlpMappingConfig> {
    use sfd_ingest::otlp::presets;
    Some(match name {
        "packs" => presets::packs(),
        "ai_operations" => presets::ai_operations(),
        "compute_infrastructure" => presets::compute_infrastructure(),
        "network_security" => presets::network_security(),
        _ => return None,
    })
}

pub fn otlp_kinds(
    m: &sfd_ingest::OtlpMappingConfig,
    candidates: &BTreeSet<sfd_contracts::EventKind>,
) -> BTreeSet<sfd_contracts::EventKind> {
    use sfd_ingest::otlp::rules::{KindSource, KindSpec};
    let mut out = BTreeSet::new();
    for k in ["otel.log", "otel.span", "otel.metric"] {
        if let Ok(k) = sfd_contracts::EventKind::new(k) {
            out.insert(k);
        }
    }
    for r in m
        .kind_rules
        .logs
        .iter()
        .chain(&m.kind_rules.spans)
        .chain(&m.kind_rules.metrics)
    {
        match &r.kind {
            KindSpec::Fixed(k) => {
                out.insert(k.clone());
            }
            KindSpec::Derived(d) => {
                if let Some(f) = &d.fallback {
                    out.insert(f.clone());
                }
                let exact = match d.from {
                    KindSource::MetricName => r.when.metric_name.as_deref(),
                    KindSource::SpanName => r.when.span_name.as_deref(),
                    KindSource::EventName => r.when.event_name.as_deref(),
                    KindSource::ScopeName => r.when.scope_name.as_deref(),
                    _ => None,
                };
                if let Some(name) = exact {
                    if let Some(k) = sfd_ingest::otlp::rules::normalise_kind_value(&d.prefix, name)
                    {
                        out.insert(k);
                    }
                    continue;
                }
                let mut stem = d.prefix.clone();
                if matches!(d.from, KindSource::MetricName)
                    && let Some(p) = &r.when.metric_name_prefix
                {
                    stem.push_str(&p.to_ascii_lowercase());
                }
                if stem.is_empty() {
                    continue;
                }
                out.extend(
                    candidates
                        .iter()
                        .filter(|c| c.as_str().starts_with(&stem))
                        .cloned(),
                );
            }
        }
    }
    out
}

/// `scheme://host:port` of a URL, never its path or query.
pub fn url_origin(u: &str) -> Option<String> {
    let rest = u.split_once("://")?;
    let host = rest.1.split(['/', '?', '#']).next()?;
    let host = host.rsplit('@').next()?;
    Some(format!("{}://{host}", rest.0))
}

fn from_json_with_path<T: serde::de::DeserializeOwned>(v: Value) -> Result<T, String> {
    serde_path_to_error::deserialize::<_, T>(v).map_err(|e| {
        let path = e.path().to_string();
        join_error_path(&path, e.into_inner().to_string())
    })
}

pub(crate) fn join_error_path(path: &str, msg: String) -> String {
    let outer = (path != "." && !path.is_empty()).then_some(path);
    let inner = msg
        .strip_prefix(sfd_ingest::presets::INNER_PATH_PREFIX)
        .and_then(|r| r.split_once(": "));
    match (outer, inner) {
        (Some(o), Some((i, rest))) => format!("{o}.{i}: {rest}"),
        (Some(o), None) => format!("{o}: {msg}"),
        (None, _) => msg,
    }
}

impl<'de> Deserialize<'de> for SourceConfig {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let mut map = Map::<String, Value>::deserialize(d)?;
        let id = match map.remove("id") {
            Some(Value::String(s)) => s,
            Some(other) => {
                return Err(D::Error::custom(format!(
                    "source id must be a string, found {other}"
                )));
            }
            None => return Err(D::Error::custom("source is missing `id`")),
        };
        let ctx = |m: String| D::Error::custom(format!("source {id:?}: {m}"));
        let ty = match map.remove("type") {
            Some(Value::String(s)) => s,
            Some(other) => return Err(ctx(format!("`type` must be a string, found {other}"))),
            None => {
                return Err(ctx(format!(
                    "missing `type` (one of {})",
                    SUPPORTED_SOURCE_TYPES.join(", ")
                )));
            }
        };
        if ty == "prometheus" && map.contains_key("default_classification") {
            return Err(ctx(
                "a federated (prometheus) source uses `classification`, not \
                 `default_classification`"
                    .into(),
            ));
        }
        let default_classification = match map.remove("default_classification") {
            None => ClassificationSetting::default(),
            Some(v) => {
                from_json_with_path(v).map_err(|e| ctx(format!("default_classification: {e}")))?
            }
        };
        let lateness = match map.remove("lateness") {
            None | Some(Value::Null) => None,
            Some(v) => Some(from_json_with_path(v).map_err(|e| ctx(format!("lateness: {e}")))?),
        };
        let expected_given = map.contains_key("expected");
        let expected = match map.remove("expected") {
            None => true,
            Some(Value::Bool(b)) => b,
            Some(other) => {
                return Err(ctx(format!(
                    "`expected` must be true or false, found {other}"
                )));
            }
        };
        let event_kinds: Vec<String> = match map.remove("event_kinds") {
            None | Some(Value::Null) => Vec::new(),
            Some(v) => from_json_with_path(v).map_err(|e| ctx(format!("event_kinds: {e}")))?,
        };
        let enabled = match map.remove("enabled") {
            None => true,
            Some(Value::Bool(b)) => b,
            Some(other) => {
                return Err(ctx(format!(
                    "`enabled` must be true or false, found {other}"
                )));
            }
        };
        let authentication: PushAuthentication = match map.remove("authentication") {
            None => PushAuthentication::default(),
            Some(v) => {
                if !matches!(ty.as_str(), "http" | "otlp") {
                    return Err(ctx(
                        "`authentication` applies to push sources (http, otlp) only".into(),
                    ));
                }
                from_json_with_path(v).map_err(|e| ctx(format!("authentication: {e}")))?
            }
        };
        let live_view = match map.remove("live_view") {
            None => true,
            Some(Value::Bool(b)) => b,
            Some(other) => {
                return Err(ctx(format!(
                    "`live_view` must be true or false, found {other}"
                )));
            }
        };
        let accept_external_status = match map.remove("accept_external_status") {
            None => false,
            Some(Value::Bool(b)) => b,
            Some(other) => {
                return Err(ctx(format!(
                    "`accept_external_status` must be true or false, found {other}"
                )));
            }
        };
        let trusted_for_context = match map.remove("trusted_for_context") {
            None => false,
            Some(Value::Bool(b)) => b,
            Some(other) => {
                return Err(ctx(format!(
                    "`trusted_for_context` must be true or false, found {other}"
                )));
            }
        };
        let max_future_skew: Option<DurationSetting> = match map.remove("max_future_skew") {
            None | Some(Value::Null) => None,
            Some(v) => {
                Some(from_json_with_path(v).map_err(|e| ctx(format!("max_future_skew: {e}")))?)
            }
        };
        let id_dedupe: Option<DurationOrNone> = match map.remove("id_dedupe") {
            None | Some(Value::Null) => None,
            Some(v) => Some(from_json_with_path(v).map_err(|e| ctx(format!("id_dedupe: {e}")))?),
        };
        let mut otlp_preset = None;
        if let Some(p) = map.remove("preset") {
            if ty != "otlp" {
                return Err(ctx("`preset` applies to otlp sources only".into()));
            }
            let name = p.as_str().unwrap_or("").to_owned();
            let Some(m) = otlp_preset_mapping(&name) else {
                return Err(ctx(format!(
                    "unknown OTLP preset {name:?} (known: {})",
                    OTLP_PRESETS.join(", ")
                )));
            };
            if !map.contains_key("mapping") {
                map.insert(
                    "mapping".into(),
                    serde_json::to_value(m).map_err(|e| ctx(e.to_string()))?,
                );
            }
            otlp_preset = Some(name);
        }
        let mut api_listener = false;
        if ty == "http" && map.get("listen") == Some(&Value::from("api")) {
            map.remove("listen");
            api_listener = true;
        }
        if ty == "prometheus"
            && (lateness.is_some()
                || expected_given
                || !expected
                || !event_kinds.is_empty()
                || max_future_skew.is_some()
                || id_dedupe.is_some())
        {
            return Err(ctx(
                "a federated (prometheus) source produces no events: `lateness`, `expected`, \
                 `event_kinds`, `max_future_skew` and `id_dedupe` do not apply"
                    .into(),
            ));
        }
        let rest = Value::Object(map);
        let transport = match ty.as_str() {
            "jsonl" => {
                let mut rest = rest;
                if let Value::Object(m) = &mut rest {
                    m.entry("mode").or_insert_with(|| Value::from("follow"));
                }
                SourceTransport::Jsonl(from_json_with_path(rest).map_err(ctx)?)
            }
            "http" => SourceTransport::Http(from_json_with_path(rest).map_err(ctx)?),
            "otlp" => SourceTransport::Otlp(from_json_with_path(rest).map_err(ctx)?),
            "syslog" => SourceTransport::Syslog(from_json_with_path(rest).map_err(ctx)?),
            "kafka" => SourceTransport::Kafka(from_json_with_path(rest).map_err(ctx)?),
            "nats" => SourceTransport::Nats(from_json_with_path(rest).map_err(ctx)?),
            "prometheus" => {
                let mut rest = rest;
                if let Value::Object(m) = &mut rest {
                    m.insert("id".into(), Value::from(id.clone()));
                    m.insert("type".into(), Value::from("prometheus"));
                    if let Some(mode) = m.get("mode").and_then(Value::as_str)
                        && mode != "federated"
                    {
                        return Err(ctx(format!(
                            "prometheus mode {mode:?} is not supported: only `federated` (a \
                             query source for evidence retrieval)"
                        )));
                    }
                }
                SourceTransport::Prometheus(rest)
            }
            other => {
                return Err(ctx(format!(
                    "unsupported source type {other:?} (this build supports: {})",
                    SUPPORTED_SOURCE_TYPES.join(", ")
                )));
            }
        };
        Ok(SourceConfig {
            id,
            default_classification,
            lateness,
            expected,
            event_kinds,
            enabled,
            authentication,
            api_listener,
            otlp_preset,
            live_view,
            accept_external_status,
            trusted_for_context,
            max_future_skew,
            id_dedupe,
            transport,
        })
    }
}

impl Serialize for SourceConfig {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::Error as _;
        let inner = match &self.transport {
            SourceTransport::Jsonl(c) => serde_json::to_value(c),
            SourceTransport::Http(c) => serde_json::to_value(c),
            SourceTransport::Otlp(c) => serde_json::to_value(c),
            SourceTransport::Syslog(c) => serde_json::to_value(c),
            SourceTransport::Kafka(c) => serde_json::to_value(c),
            SourceTransport::Nats(c) => serde_json::to_value(c),
            SourceTransport::Prometheus(v) => {
                let mut v = v.clone();
                if let Value::Object(m) = &mut v {
                    m.remove("id");
                    m.remove("type");
                }
                Ok(v)
            }
        }
        .map_err(S::Error::custom)?;
        let mut map = match inner {
            Value::Object(m) => m,
            _ => return Err(S::Error::custom("source settings must serialise to a map")),
        };
        if self.api_listener {
            map.insert("listen".into(), Value::from("api"));
        }
        for k in COMMON_SOURCE_KEYS {
            if map.contains_key(*k) {
                return Err(S::Error::custom(format!(
                    "source setting collides with `{k}`"
                )));
            }
        }
        if let Some(p) = &self.otlp_preset {
            map.insert("preset".into(), Value::from(p.clone()));
        }
        if !self.live_view {
            map.insert("live_view".into(), Value::Bool(false));
        }
        if self.accept_external_status {
            map.insert("accept_external_status".into(), Value::Bool(true));
        }
        if self.trusted_for_context {
            map.insert("trusted_for_context".into(), Value::Bool(true));
        }
        if let Some(d) = &self.max_future_skew {
            map.insert(
                "max_future_skew".into(),
                serde_json::to_value(d).map_err(S::Error::custom)?,
            );
        }
        if let Some(d) = &self.id_dedupe {
            map.insert(
                "id_dedupe".into(),
                serde_json::to_value(d).map_err(S::Error::custom)?,
            );
        }
        map.insert("id".into(), Value::from(self.id.clone()));
        map.insert("type".into(), Value::from(self.transport.type_name()));
        if self.is_event_source() {
            map.insert(
                "default_classification".into(),
                serde_json::to_value(self.default_classification).map_err(S::Error::custom)?,
            );
        }
        if let Some(l) = &self.lateness {
            map.insert(
                "lateness".into(),
                serde_json::to_value(l).map_err(S::Error::custom)?,
            );
        }
        if self.is_event_source() {
            map.insert("expected".into(), Value::Bool(self.expected));
        }
        if !self.enabled {
            map.insert("enabled".into(), Value::Bool(false));
        }
        if self.authentication != PushAuthentication::default() {
            map.insert(
                "authentication".into(),
                serde_json::to_value(self.authentication).map_err(S::Error::custom)?,
            );
        }
        if !self.event_kinds.is_empty() {
            map.insert(
                "event_kinds".into(),
                serde_json::to_value(&self.event_kinds).map_err(S::Error::custom)?,
            );
        }
        Value::Object(map).serialize(s)
    }
}

/// A validated configuration and where it came from.
#[derive(Debug, Clone)]
pub struct LoadedConfig {
    pub path: PathBuf,
    pub config: DaemonConfig,
}

impl LoadedConfig {
    /// Revision author: `file:<absolute path>`.
    pub fn author(&self) -> String {
        format!("file:{}", self.path.display())
    }
}

/// Reads, parses, resolves and validates a configuration file.
pub fn load(path: &Path) -> Result<LoadedConfig, ConfigError> {
    let text = std::fs::read_to_string(path).map_err(|source| ConfigError::Io {
        path: path.to_owned(),
        source,
    })?;
    let abs = std::path::absolute(path).unwrap_or_else(|_| path.to_owned());
    let base = abs.parent().map(Path::to_owned).unwrap_or_default();
    let mut config = parse_str(&text).map_err(|message| ConfigError::Parse {
        file: abs.clone(),
        message,
    })?;
    config.resolve_paths(&base);
    let errors = config.validate();
    if !errors.is_empty() {
        return Err(ConfigError::Invalid { file: abs, errors });
    }
    Ok(LoadedConfig { path: abs, config })
}

/// Parses YAML text (no path resolution, no validation).
pub fn parse_str(text: &str) -> Result<DaemonConfig, String> {
    let de = yaml_serde::Deserializer::from_str(text);
    serde_path_to_error::deserialize::<_, DaemonConfig>(de).map_err(|e| {
        let path = e.path().to_string();
        let mut msg = e.into_inner().to_string();
        if let Some((head, rest)) = msg.split_once(": ")
            && !head.contains(' ')
            && path.starts_with(head)
        {
            msg = rest.to_owned();
        }
        if path != "." && !path.is_empty() {
            msg = format!("at {}", join_error_path(&path, msg));
        }
        msg
    })
}

fn resolve(base: &Path, p: &Path) -> PathBuf {
    let joined = if p.as_os_str().is_empty() || p.is_absolute() {
        p.to_owned()
    } else {
        base.join(p)
    };
    // Lexically drop `.` components (`..` is kept: it may cross a symlink).
    joined
        .components()
        .filter(|c| !matches!(c, std::path::Component::CurDir))
        .collect()
}

/// The configuration-file spelling of a setting (its serde name), for reports.
pub fn setting_name<T: Serialize>(value: &T) -> String {
    match serde_json::to_value(value) {
        Ok(Value::String(s)) => s,
        Ok(other) => other.to_string(),
        Err(_) => "?".to_owned(),
    }
}

impl DaemonConfig {
    /// Makes every relative path absolute, relative to `base` (the config file's directory).
    pub fn resolve_paths(&mut self, base: &Path) {
        self.state.path = resolve(base, &self.state.path);
        if let Some(server) = &mut self.stream.server {
            if server.binary.components().count() > 1 {
                server.binary = resolve(base, &server.binary);
            }
            if let Some(dir) = &server.store_dir {
                server.store_dir = Some(resolve(base, dir));
            }
        }
        for s in &mut self.sources {
            if let SourceTransport::Jsonl(c) = &mut s.transport {
                c.path = resolve(base, &c.path);
            }
        }
        if let Some(p) = &mut self.packs {
            p.directory = resolve(base, &p.directory);
        }
        if let Some(f) = &self.stream.creds_file {
            self.stream.creds_file = Some(resolve(base, f));
        }
        if let Some(t) = &mut self.stream.tls {
            for f in &mut t.ca_files {
                *f = resolve(base, f);
            }
            if let Some(f) = &t.cert_file {
                t.cert_file = Some(resolve(base, f));
            }
            if let Some(f) = &t.key_file {
                t.key_file = Some(resolve(base, f));
            }
        }
        if let Some(d) = &self.secrets.directory {
            self.secrets.directory = Some(resolve(base, d));
        }
        if let Some(t) = &mut self.web.tls {
            t.cert_file = resolve(base, &t.cert_file);
            t.key_file = resolve(base, &t.key_file);
        }
        crate::workers::resolve_paths(&mut self.workers, base);
        crate::state_config::resolve_paths(self, base);
    }

    pub fn capture_path(&self, p: &Path) -> PathBuf {
        resolve(&self.data_dir(), p)
    }

    /// The streaming sources' capture blocks, with their resolved paths.
    pub fn captures(&self) -> Vec<(&SourceConfig, &sfd_ingest::capture::CaptureConfig, PathBuf)> {
        self.sources
            .iter()
            .filter(|s| s.enabled)
            .filter_map(|s| {
                s.transport
                    .capture()
                    .map(|c| (s, c, self.capture_path(&c.path)))
            })
            .collect()
    }

    fn validate_captures(&self, errs: &mut Vec<String>) {
        // Real paths (symbolic links resolved), so a link cannot redirect a capture onto the state
        // database or the audit log.
        let data = real_path(&self.data_dir());
        let mut allowed = vec![data.join("captures")];
        allowed.extend(
            self.runtime
                .capture_directories
                .iter()
                .map(|d| real_path(&resolve(&self.data_dir(), d))),
        );
        for (i, s) in self.sources.iter().enumerate() {
            let Some(c) = s.transport.capture() else {
                continue;
            };
            let at = format!("sources[{i}].capture.path");
            let lexical = self.capture_path(&c.path);
            if lexical
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
            {
                errs.push(format!("{at}: `..` is not allowed in a capture path"));
                continue;
            }
            if std::fs::symlink_metadata(&lexical).is_ok_and(|m| m.file_type().is_symlink()) {
                errs.push(format!("{at}: {} is a symbolic link", lexical.display()));
                continue;
            }
            let p = real_path(&lexical);
            if !allowed.iter().any(|d| p.starts_with(d) && p != *d) {
                errs.push(format!(
                    "{at}: {} (real path {}) is outside the data directory's captures/ \
                     directory ({}); a capture holds raw telemetry, so it is written there \
                     unless its directory is listed in runtime.capture_directories",
                    lexical.display(),
                    p.display(),
                    data.join("captures").display()
                ));
            }
        }
    }

    fn validate_source_paths(&self, errs: &mut Vec<String>) {
        let data = self.data_dir();
        let deployment = real_path(data.parent().unwrap_or(&data));
        let mut allowed = vec![deployment.clone()];
        allowed.extend(
            self.runtime
                .source_directories
                .iter()
                .map(|d| real_path(&resolve(&deployment, d))),
        );
        let secrets = self.secrets.directory.as_ref().map(|d| real_path(d));
        let state = real_path(&self.state.path);
        for (i, s) in self.sources.iter().enumerate() {
            let SourceTransport::Jsonl(c) = &s.transport else {
                continue;
            };
            let at = format!("sources[{i}].path");
            if std::fs::symlink_metadata(&c.path).is_ok_and(|m| m.file_type().is_symlink()) {
                errs.push(format!("{at}: {} is a symbolic link", c.path.display()));
                continue;
            }
            let p = real_path(&c.path);
            let in_secrets = secrets.as_ref().is_some_and(|d| p.starts_with(d));
            let is_state = p
                .to_string_lossy()
                .starts_with(state.to_string_lossy().as_ref());
            if in_secrets || is_state {
                errs.push(format!(
                    "{at}: {} is inside the secrets directory or is the state database",
                    p.display()
                ));
            } else if !allowed.iter().any(|d| p.starts_with(d)) {
                errs.push(format!(
                    "{at}: {} is outside the deployment directory ({}); list its directory in \
                     runtime.source_directories to read it",
                    p.display(),
                    deployment.display()
                ));
            }
        }
    }

    fn validate_knowledge(&self, errs: &mut Vec<String>) {
        let Some(k) = &self.knowledge else { return };
        errs.extend(k.validate());
        let data = self.data_dir();
        let deployment = real_path(data.parent().unwrap_or(&data));
        let mut allowed = vec![deployment.clone()];
        allowed.extend(
            self.runtime
                .source_directories
                .iter()
                .map(|d| real_path(&resolve(&deployment, d))),
        );
        let secrets = self.secrets.directory.as_ref().map(|d| real_path(d));
        let state = real_path(&self.state.path);
        for (i, s) in k.sources.iter().enumerate() {
            let Some(path) = &s.path else { continue };
            let at = format!("knowledge.sources[{i}].path");
            if std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) {
                errs.push(format!("{at}: {} is a symbolic link", path.display()));
                continue;
            }
            let p = real_path(path);
            if secrets.as_ref().is_some_and(|d| p.starts_with(d))
                || p.to_string_lossy()
                    .starts_with(state.to_string_lossy().as_ref())
            {
                errs.push(format!(
                    "{at}: {} is inside the secrets directory or is the state database",
                    p.display()
                ));
            } else if !allowed.iter().any(|d| p.starts_with(d)) {
                errs.push(format!(
                    "{at}: {} is outside the deployment directory ({}); list its directory in \
                     runtime.source_directories to read it",
                    p.display(),
                    deployment.display()
                ));
            }
        }
        if let Ok(policy) = self.egress_policy() {
            let guard = sfd_connectors::EgressGuard::new(
                policy,
                Arc::new(sfd_connectors::egress::SystemResolver),
            );
            for e in k.egress() {
                let url = sfd_knowledge::config::template_base(&e.url);
                if let Err(d) = guard.check(&url) {
                    errs.push(format!(
                        "knowledge.sources[{}] ({}): refused by the egress policy: {d}{EGRESS_HINT}",
                        e.source, e.what
                    ));
                }
            }
        }
    }

    pub fn tenant(&self) -> Result<TenantId, String> {
        TenantId::new(self.runtime.tenant.clone()).map_err(|e| format!("runtime.tenant: {e}"))
    }

    /// The daemon's data directory: the directory of the state database.
    pub fn data_dir(&self) -> PathBuf {
        self.state
            .path
            .parent()
            .map(Path::to_owned)
            .unwrap_or_else(|| PathBuf::from("."))
    }

    /// The managed server's settings, with defaults, if `managed: true`.
    pub fn managed_server(&self) -> Option<ManagedServerConfig> {
        self.stream
            .managed
            .then(|| self.stream.server.clone().unwrap_or_default())
    }

    /// Store directory of the managed server.
    pub fn managed_store_dir(&self) -> PathBuf {
        self.stream
            .server
            .as_ref()
            .and_then(|s| s.store_dir.clone())
            .unwrap_or_else(|| self.data_dir().join("nats"))
    }

    /// The inactive (later-phase) sections present in the file, by name.
    pub fn inactive_sections(&self) -> Vec<&'static str> {
        let present = [("response", &self.response)];
        present
            .into_iter()
            .filter(|(_, v)| v.is_some())
            .map(|(n, _)| n)
            .collect()
    }

    /// The canonical document recorded as a configuration revision.
    pub fn to_document(&self) -> Value {
        serde_json::to_value(self).expect("configuration serialises to JSON")
    }

    /// Re-reads a recorded document (the [`sfd_state::ConfigValidator`] hook).
    pub fn from_document(doc: &Value) -> Result<Self, String> {
        from_json_with_path(doc.clone())
    }

    /// The watermark configuration: pipeline default plus per-source overrides.
    pub fn watermarks(&self) -> WatermarkConfig {
        let default = self.pipeline.lateness.policy();
        let mut w = WatermarkConfig {
            default,
            per_source: BTreeMap::new(),
        };
        for s in &self.sources {
            if let (Some(o), Ok(id)) = (&s.lateness, SourceId::new(s.id.clone())) {
                let p = LatenessPolicy {
                    allowed_lateness: o
                        .allowed_lateness
                        .map_or(default.allowed_lateness, DurationSetting::get),
                    idle_timeout: o
                        .idle_timeout
                        .map_or(default.idle_timeout, IdleTimeout::get),
                };
                w = w.with_source(id, p);
            }
        }
        w
    }

    /// The pipeline configuration for `tenant` (also validated by [`Self::validate`]).
    pub fn pipeline_config(&self, tenant: TenantId) -> PipelineConfig {
        let consumer = ConsumerName::new(PIPELINE_CONSUMER).expect("valid consumer name");
        let mut pc = PipelineConfig::new(tenant, consumer);
        let e = &self.stream.events;
        pc.events_stream.limits = RetentionLimits {
            max_age: Some(e.max_age.get()),
            max_bytes: Some(e.max_bytes),
            max_messages: Some(e.max_messages),
            max_message_bytes: Some(e.max_message_bytes),
        };
        pc.events_stream.dedupe_window = e.dedupe_window.get();
        pc.dedupe_horizon = self
            .pipeline
            .dedupe_horizon
            .map_or(PipelineConfig::DEFAULT_DEDUPE_HORIZON, DurationSetting::get)
            .max(e.max_age.get());
        pc.duplicate_suppression = sfd_core::DuplicateSuppression::StreamPosition;
        pc.id_dedupe_default = None;
        pc.id_dedupe_per_source = self
            .sources
            .iter()
            .filter(|s| s.enabled)
            .filter_map(|s| {
                let h = s.id_dedupe_horizon(&self.pipeline.id_dedupe)?;
                Some((SourceId::new(s.id.clone()).ok()?, h))
            })
            .collect();
        pc.max_future_skew = self.pipeline.future_skew().get();
        pc.max_future_skew_per_source = self
            .sources
            .iter()
            .filter(|s| s.enabled && s.max_future_skew.is_some())
            .filter_map(|s| {
                Some((
                    SourceId::new(s.id.clone()).ok()?,
                    s.future_skew(&self.pipeline),
                ))
            })
            .collect();
        pc.processor_time_budget = self.pipeline.processor_time_budget.get();
        pc.batch_time_budget = self.pipeline.batch_time_budget.get();
        pc.processor_hard_ceiling = self.pipeline.processor_hard_ceiling.get();
        pc.hard_ceiling_action = match self.pipeline.hard_ceiling_action {
            HardCeilingActionSetting::Abort => sfd_core::HardCeilingAction::Abort,
            HardCeilingActionSetting::Report => sfd_core::HardCeilingAction::Report,
        };
        pc.watermarks = self.watermarks();
        pc.expected_sources = self
            .sources
            .iter()
            .filter(|s| s.expected && s.enabled && s.is_event_source())
            .filter_map(|s| SourceId::new(s.id.clone()).ok())
            .collect();
        pc.max_batch = self.pipeline.max_batch;
        pc.max_ack_pending = self.pipeline.max_batch;
        pc.ack_wait = self.pipeline.ack_wait.get();
        pc.max_deliver = self.pipeline.max_deliver;
        pc.health_check_interval = self.pipeline.health_check_interval.get();
        pc.idle_flush_step = self.pipeline.idle_flush_step.get();
        pc.shutdown_grace = self
            .runtime
            .shutdown_drain
            .get()
            .min(Duration::from_secs(5));
        pc
    }

    pub fn validate_lenient_egress(&self) -> Vec<String> {
        self.validate()
            .into_iter()
            .filter(|e| !is_blockable_egress_error(e))
            .collect()
    }

    /// Every problem with the configuration (empty when valid).
    pub fn validate(&self) -> Vec<String> {
        let mut errs = Vec::new();
        let tenant = match self.tenant() {
            Ok(t) => Some(t),
            Err(e) => {
                errs.push(e);
                None
            }
        };
        let rt = &self.runtime;
        if rt.shutdown_drain.get().is_zero() {
            errs.push("runtime.shutdown_drain must be greater than zero".into());
        }
        if rt.health_log_interval.get().is_zero() {
            errs.push("runtime.health_log_interval must be greater than zero".into());
        }
        let sv = &rt.supervisor;
        if sv.source_restart_initial.get().is_zero()
            || sv.source_restart_max < sv.source_restart_initial
        {
            errs.push(
                "runtime.supervisor: need 0 < source_restart_initial <= source_restart_max".into(),
            );
        }
        if sv.source_failing_after == 0 {
            errs.push("runtime.supervisor.source_failing_after must be at least 1".into());
        }

        if self.state.path.as_os_str().is_empty() {
            errs.push("state.path must not be empty".into());
        }

        self.validate_stream(&mut errs);
        self.validate_bounds(&mut errs);
        errs.extend(self.state.disk_space.validate());

        if let Some(t) = &tenant
            && let Err(e) = self.pipeline_config(t.clone()).validate()
        {
            errs.push(format!("pipeline / stream.events: {e}"));
        }

        if let Err(e) = self.secrets.build() {
            errs.push(format!("secrets.{}: {}", e.field, e.message));
        }
        self.validate_captures(&mut errs);
        self.validate_source_paths(&mut errs);
        self.validate_knowledge(&mut errs);
        errs.extend(self.incidents.validate());
        if self.runtime.network_mode == NetworkMode::LocalOnly {
            for (i, r) in self.egress.allow.iter().enumerate() {
                if r.class == sfd_connectors::egress::AddressClass::Public {
                    errs.push(format!(
                        "egress.allow[{i}].class: a public rule needs runtime.network_mode: \
                         external (local-only never reaches public addresses)"
                    ));
                }
            }
        }
        let guard = self.validation_guard(&mut errs);
        self.validate_sources(guard.as_ref(), &mut errs);
        self.validate_outputs(guard.as_ref(), &mut errs);
        if let Some(g) = &guard {
            self.validate_inference_egress(g, &mut errs);
            self.validate_stream_egress(g, &mut errs);
        }
        errs.extend(self.web.validate());
        if let Err(e) = crate::analysis::analysis_config(self) {
            errs.extend(e);
        }
        if let Some(id) = &self.runtime.deployment_id
            && !valid_deployment_id(id)
        {
            errs.push(format!(
                "runtime.deployment_id {id:?}: must be 1-64 chars of [A-Za-z0-9_.-]"
            ));
        }
        crate::workers::validate(self, &mut errs);
        crate::state_config::validate(self, &mut errs);
        scan_strings(&self.to_document(), "", &mut errs);
        errs
    }

    /// The egress policy: `egress.allow` under `runtime.network_mode`.
    pub fn egress_policy(&self) -> Result<sfd_connectors::EgressPolicy, String> {
        let mode = match self.runtime.network_mode {
            NetworkMode::LocalOnly => sfd_connectors::NetworkMode::LocalOnly,
            NetworkMode::External => sfd_connectors::NetworkMode::External,
        };
        sfd_connectors::EgressPolicy::from_rules(mode, &self.egress.allow)
            .map_err(|e| format!("egress: {e}"))
    }

    /// The administrator's routing policy, from `outputs`.
    pub fn routing_policy(&self) -> Result<sfd_findings::RoutingPolicy, String> {
        sfd_findings::RoutingPolicy::new(
            self.outputs
                .iter()
                .filter(|o| o.enabled)
                .map(|o| o.route.clone())
                .collect(),
        )
        .map_err(|e| format!("outputs: {e}"))
    }

    pub fn available_kinds(&self) -> BTreeSet<sfd_contracts::EventKind> {
        self.available_kinds_given(&BTreeSet::new())
    }

    /// Kinds of one source, given the kinds installed packs declare (for OTLP derived kinds).
    pub fn source_kinds_given(
        s: &SourceConfig,
        candidates: &BTreeSet<sfd_contracts::EventKind>,
    ) -> BTreeSet<sfd_contracts::EventKind> {
        let mut c = Self::minimal();
        c.sources = vec![s.clone()];
        c.available_kinds_given(candidates)
    }

    fn minimal() -> Self {
        Self::from_document(&serde_json::json!({
            "runtime": {"tenant": "x"},
            "state": {"provider": "sqlite", "path": "x"},
            "stream": {"provider": "in-process"},
        }))
        .expect("minimal document")
    }

    /// As [`Self::available_kinds`], with OTLP kind rules expanded against `candidates`.
    pub fn available_kinds_given(
        &self,
        candidates: &BTreeSet<sfd_contracts::EventKind>,
    ) -> BTreeSet<sfd_contracts::EventKind> {
        use sfd_ingest::normalise::KindMapping;
        let mut out = BTreeSet::new();
        let mut add = |k: &str| {
            if let Ok(k) = sfd_contracts::EventKind::new(k.to_owned()) {
                out.insert(k);
            }
        };
        for s in self.sources.iter().filter(|s| s.enabled) {
            for k in &s.event_kinds {
                add(k);
            }
            let mapping = match &s.transport {
                SourceTransport::Prometheus(_) => None,
                SourceTransport::Jsonl(c) => match &c.format {
                    sfd_ingest::RecordFormat::Json(m) => Some(&**m),
                    sfd_ingest::RecordFormat::OtlpJson(m) => {
                        for k in otlp_kinds(m, candidates) {
                            add(k.as_str());
                        }
                        None
                    }
                },
                SourceTransport::Http(c) => Some(&c.mapping),
                SourceTransport::Syslog(c) => Some(&c.mapping),
                SourceTransport::Otlp(c) => {
                    for k in otlp_kinds(&c.mapping, candidates) {
                        add(k.as_str());
                    }
                    None
                }
                SourceTransport::Kafka(_) | SourceTransport::Nats(_) => None,
            };
            let mut formats: Vec<&sfd_ingest::stream_input::PayloadFormat> = Vec::new();
            match &s.transport {
                SourceTransport::Kafka(c) => formats.extend(c.topics.iter().map(|t| &t.format)),
                SourceTransport::Nats(c) => {
                    for r in c.core.iter().flat_map(|x| &x.routes) {
                        formats.push(&r.format);
                    }
                    for r in c.jetstream.iter().flat_map(|x| &x.routes) {
                        formats.push(&r.format);
                    }
                }
                _ => {}
            }
            let mut mappings: Vec<&sfd_ingest::MappingConfig> = mapping.into_iter().collect();
            for f in formats {
                match f {
                    sfd_ingest::stream_input::PayloadFormat::Json(m)
                    | sfd_ingest::stream_input::PayloadFormat::Text(m) => mappings.push(m),
                    sfd_ingest::stream_input::PayloadFormat::OtlpJson(m) => {
                        for k in otlp_kinds(m, candidates) {
                            add(k.as_str());
                        }
                    }
                }
            }
            for m in mappings {
                match &m.kind {
                    KindMapping::Fixed(k) => add(k.as_str()),
                    KindMapping::Field(f) => {
                        if let Some(d) = &f.default {
                            add(d.as_str());
                        }
                    }
                }
            }
        }
        out
    }

    /// Ids of the enabled packs.
    pub fn enabled_packs(&self) -> Vec<String> {
        self.packs
            .as_ref()
            .map(|p| p.enabled.iter().map(|e| e.id.clone()).collect())
            .unwrap_or_default()
    }

    fn validation_guard(&self, errs: &mut Vec<String>) -> Option<Arc<sfd_connectors::EgressGuard>> {
        match self.egress_policy() {
            Ok(p) => Some(Arc::new(sfd_connectors::EgressGuard::new(
                p,
                Arc::new(sfd_connectors::egress::SystemResolver),
            ))),
            Err(e) => {
                errs.push(e);
                None
            }
        }
    }

    fn validate_inference_egress(
        &self,
        guard: &Arc<sfd_connectors::EgressGuard>,
        errs: &mut Vec<String>,
    ) {
        let Some(providers) = self
            .inference
            .as_ref()
            .and_then(|v| v.get("providers"))
            .and_then(Value::as_object)
        else {
            return;
        };
        for (id, p) in providers {
            if p.get("enabled").and_then(Value::as_bool) == Some(false) {
                continue;
            }
            if let Some(url) = p.get("endpoint").and_then(Value::as_str)
                && let Err(e) = guard.check(url)
            {
                errs.push(format!(
                    "inference.providers.{id}.endpoint: refused by the egress policy: {e}{EGRESS_HINT}"
                ));
            }
        }
    }

    fn validate_stream_egress(
        &self,
        guard: &Arc<sfd_connectors::EgressGuard>,
        errs: &mut Vec<String>,
    ) {
        if self.stream.provider != StreamProvider::NatsJetstream || self.stream.managed {
            return;
        }
        let Some(ep) = &self.stream.endpoint else {
            return;
        };
        let Ok((host, port)) = parse_nats_endpoint(ep) else {
            return;
        };
        let target = format!("{host}:{}", port.unwrap_or(4222));
        let t = sfd_connectors::egress::Transport::nats(ep.starts_with("tls://"));
        if let Err(e) = egress_check_host(guard, &target, &t) {
            errs.push(format!(
                "stream.endpoint: {e} (an external event-stream server must be allowlisted in \
                 egress.allow with transports: [nats]; network_mode local-only never reaches a \
                 public one)"
            ));
        }
    }

    fn validate_outputs(
        &self,
        guard: Option<&Arc<sfd_connectors::EgressGuard>>,
        errs: &mut Vec<String>,
    ) {
        let enabled: BTreeSet<String> = self.enabled_packs().into_iter().collect();
        if let Some(p) = &self.packs {
            errs.extend(p.cross_pack_problems());
            errs.extend(p.rule_limits_problems());
            let mut seen = BTreeSet::new();
            for e in &p.enabled {
                if !seen.insert(e.id.clone()) {
                    errs.push(format!("packs.enabled: pack {:?} is listed twice", e.id));
                }
                if sfd_contracts::PackId::new(e.id.clone()).is_err() {
                    errs.push(format!("packs.enabled: {:?} is not a valid pack id", e.id));
                }
            }
        }
        if let Err(e) = self.routing_policy() {
            errs.push(e);
        }
        let mut ids = BTreeSet::new();
        for (i, o) in self.outputs.iter().enumerate() {
            let at = format!("outputs[{i}] ({} {:?})", o.kind, o.id.as_str());
            if !ids.insert(o.id.as_str()) {
                errs.push(format!("{at}: duplicate output id {:?}", o.id.as_str()));
                continue;
            }
            for p in &o.route.packs {
                if !enabled.contains(p.as_str()) {
                    errs.push(format!(
                        "{at}: routes pack {:?}, which is not enabled in `packs`",
                        p.as_str()
                    ));
                }
            }
            // Credential fields take `secret://` references only; say which field, never echo the
            // value.
            let plain = plaintext_secret_fields(&o.kind, &o.definition);
            for f in &plain {
                errs.push(format!(
                    "{at}: {f} must be a secret:// reference (secret://<name>); plaintext \
                     credentials are refused"
                ));
            }
            if !plain.is_empty() {
                continue;
            }
            let Some(g) = guard else { continue };
            // Construction never resolves secrets; they are checked separately.
            let secrets = Arc::new(sfd_connectors::InMemorySecretResolver::new());
            match crate::wiring::check_output(&o.definition, g, secrets) {
                crate::wiring::OutputCheck::Ready(_) => {}
                crate::wiring::OutputCheck::EgressRefused(msg) => errs.push(format!(
                    "{at}: refused by the egress policy: {msg}{}",
                    EGRESS_HINT
                )),
                crate::wiring::OutputCheck::Invalid(msg) => errs.push(format!("{at}: {msg}")),
            }
        }
    }

    fn validate_bounds(&self, errs: &mut Vec<String>) {
        const MAX_SKEW: Duration = Duration::from_secs(7 * 86_400);
        const MAX_ID_DEDUPE: Duration = Duration::from_secs(30 * 86_400);
        let skew_ok =
            |d: Duration| d >= Duration::from_secs(1) && d <= MAX_SKEW && d.subsec_nanos() == 0;
        let p = &self.pipeline;
        if !skew_ok(p.future_skew().get()) {
            errs.push(
                "pipeline.max_future_skew must be whole seconds between 1s and 7d".to_owned(),
            );
        }
        for (name, b) in [
            ("processor_time_budget", p.processor_time_budget),
            ("batch_time_budget", p.batch_time_budget),
        ] {
            if b.get().is_some_and(|d| d.is_zero()) {
                errs.push(format!(
                    "pipeline.{name} must be greater than zero (or `none`)"
                ));
            }
        }
        let wt = &self.workers_timing;
        if let Some(pb) = p.processor_time_budget.get()
            && pb <= wt.stage_budget.get()
        {
            errs.push(format!(
                "pipeline.processor_time_budget ({}) must be above the intelligence stage's own \
                 budget (workers_timing.stage_budget, {}), so a slow out-of-process detector \
                 skips only its own batch",
                DurationSetting(pb),
                wt.stage_budget
            ));
        }
        if wt.call_ceiling.get().is_zero()
            || wt.stage_budget.get().is_zero()
            || wt.call_ceiling > wt.stage_budget
            || wt.slow_call > wt.call_ceiling
        {
            errs.push(
                "workers_timing: need 0 < slow_call <= call_ceiling <= stage_budget".to_owned(),
            );
        }
        // The worker's own timeout must fire before the stage abandons the call.
        for (i, w) in self.workers.iter().enumerate() {
            if let Err(e) = w.limits.check_call_ceiling(Some(wt.call_ceiling.get())) {
                errs.push(format!(
                    "workers[{i}] ({}).limits.call_timeout_ms: {e} (workers_timing.call_ceiling \
                     is {})",
                    w.detector_id, wt.call_ceiling
                ));
            }
        }
        if let Some(ceiling) = p.processor_hard_ceiling.get() {
            for (name, b) in [
                ("processor_time_budget", p.processor_time_budget.get()),
                ("batch_time_budget", p.batch_time_budget.get()),
            ] {
                if b.is_some_and(|b| ceiling <= b) {
                    errs.push(format!(
                        "pipeline.processor_hard_ceiling must exceed pipeline.{name}"
                    ));
                }
            }
        }
        if let (Some(pb), Some(bb)) = (p.processor_time_budget.get(), p.batch_time_budget.get())
            && bb < pb
        {
            errs.push(
                "pipeline.batch_time_budget must be at least processor_time_budget".to_owned(),
            );
        }
        for (k, v) in [("push", p.id_dedupe.push), ("pull", p.id_dedupe.pull)] {
            if v.get().is_some_and(|d| d.is_zero() || d > MAX_ID_DEDUPE) {
                errs.push(format!(
                    "pipeline.id_dedupe.{k} must be between 1s and 30d (or `none`)"
                ));
            }
        }
        if self
            .runtime
            .push_decode_budget_bytes
            .is_some_and(|b| b < 16 * 1024 * 1024)
        {
            errs.push("runtime.push_decode_budget_bytes must be at least 16 MiB".to_owned());
        }
        for (i, s) in self.sources.iter().enumerate() {
            let at = format!("sources[{i}] ({} {:?})", s.transport.type_name(), s.id);
            if let Some(d) = s.max_future_skew
                && !skew_ok(d.get())
            {
                errs.push(format!(
                    "{at}: max_future_skew must be whole seconds between 1s and 7d"
                ));
            }
            if let Some(d) = s.max_future_skew
                && d.get() > p.future_skew().get()
            {
                errs.push(format!(
                    "{at}: max_future_skew {d} is larger than pipeline.max_future_skew ({}): a \
                     source may only lower the bound; raise pipeline.max_future_skew instead; it \
                     applies to ingest, the pipeline, detection, rules, correlation, the \
                     intelligence stage and the findings engine together",
                    p.future_skew()
                ));
            }
            if let Some(d) = s.id_dedupe.and_then(|d| d.get())
                && (d.is_zero() || d > MAX_ID_DEDUPE)
            {
                errs.push(format!(
                    "{at}: id_dedupe must be between 1s and 30d (or `none`)"
                ));
            }
            let effective = s.future_skew(p).as_secs();
            let default = sfd_ingest::RecordLimits::default().max_future_skew_secs;
            if s.transport
                .record_limits()
                .iter()
                .any(|l| l.max_future_skew_secs != default && l.max_future_skew_secs != effective)
            {
                errs.push(format!(
                    "{at}: a mapping's limits.max_future_skew_secs contradicts the deployment's \
                     future-event bound ({effective}s); set it once, with `max_future_skew` on \
                     the source or `pipeline.max_future_skew`"
                ));
            }
        }
    }

    fn validate_stream(&self, errs: &mut Vec<String>) {
        let s = &self.stream;
        if let Some(r) = &s.credential_ref {
            if r.starts_with("secret://") && sfd_connectors::SecretRef::parse(r).is_err() {
                errs.push(format!(
                    "stream.credential_ref: {r} is not a valid secret reference"
                ));
            }
            if s.managed {
                errs.push(
                    "stream.credential_ref cannot be used with `managed: true`: the managed \
                     nats-server is loopback-only and uses its own generated credential"
                        .into(),
                );
            }
        }
        let creds = [
            s.credential_ref.is_some(),
            s.nkey_ref.is_some(),
            s.creds_file.is_some(),
        ]
        .into_iter()
        .filter(|x| *x)
        .count();
        if creds > 1 {
            errs.push(
                "stream: give at most one of credential_ref (token), nkey_ref and creds_file"
                    .into(),
            );
        }
        if let Some(r) = &s.nkey_ref
            && sfd_connectors::SecretRef::parse(r).is_err()
        {
            errs.push(
                "stream.nkey_ref must be a secret:// reference (an nkey seed is a credential)"
                    .into(),
            );
        }
        if s.managed && (s.nkey_ref.is_some() || s.creds_file.is_some() || s.tls.is_some()) {
            errs.push(
                "stream.nkey_ref / creds_file / tls apply to an external server; the managed \
                 nats-server is loopback-only and uses its own generated credential"
                    .into(),
            );
        }
        if let Some(t) = &s.tls
            && t.cert_file.is_some() != t.key_file.is_some()
        {
            errs.push("stream.tls: cert_file and key_file go together".into());
        }
        if s.provider == StreamProvider::NatsJetstream
            && !s.managed
            && let Some(ep) = &s.endpoint
            && let Ok((host, _)) = parse_nats_endpoint(ep)
        {
            let loopback = host == "localhost"
                || host
                    .trim_matches(|c| c == '[' || c == ']')
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback());
            if !loopback && !ep.starts_with("tls://") && s.tls.is_none() {
                errs.push(format!(
                    "stream.endpoint {ep}: an event-stream server off loopback needs TLS (use \
                     tls://, or configure stream.tls)"
                ));
            }
        }
        match s.provider {
            StreamProvider::InProcess => {
                if s.endpoint.is_some() {
                    errs.push("stream.endpoint is not used by the in-process provider".into());
                }
                if s.managed {
                    errs.push("stream.managed requires provider nats-jetstream".into());
                }
            }
            StreamProvider::NatsJetstream => match &s.endpoint {
                None => errs.push("stream.endpoint is required for provider nats-jetstream".into()),
                Some(ep) => match parse_nats_endpoint(ep) {
                    Err(e) => errs.push(format!("stream.endpoint: {e}")),
                    Ok((host, port)) => {
                        if s.managed {
                            let loopback = host == "localhost"
                                || host
                                    .trim_matches(|c| c == '[' || c == ']')
                                    .parse::<std::net::IpAddr>()
                                    .is_ok_and(|ip| ip.is_loopback());
                            if !loopback {
                                errs.push(format!(
                                    "stream.endpoint: a managed nats-server is bound to loopback \
                                     only; {ep} is not a loopback address"
                                ));
                            }
                            if port.is_none() {
                                errs.push(format!(
                                    "stream.endpoint: a managed server needs an explicit port ({ep})"
                                ));
                            }
                        }
                    }
                },
            },
        }
        if s.server.is_some() && !s.managed {
            errs.push("stream.server is only used with `managed: true`".into());
        }
        if let Some(server) = &s.server
            && server.startup_timeout.get().is_zero()
        {
            errs.push("stream.server.startup_timeout must be greater than zero".into());
        }
    }

    fn validate_sources(
        &self,
        guard: Option<&Arc<sfd_connectors::EgressGuard>>,
        errs: &mut Vec<String>,
    ) {
        let mut ids = BTreeSet::new();
        let shared = self.sources.iter().filter(|s| s.api_listener).count();
        if shared > 1 {
            errs.push(format!(
                "sources: {shared} http sources use `listen: api`; at most one can share the API \
                 listener (it serves a single POST /v1/events)"
            ));
        }
        let mut addrs: BTreeMap<SocketAddr, String> = BTreeMap::new();
        for (i, s) in self.sources.iter().enumerate() {
            let at = format!("sources[{i}] ({} {:?})", s.transport.type_name(), s.id);
            let id = match SourceId::new(s.id.clone()) {
                Ok(id) => Some(id),
                Err(e) => {
                    errs.push(format!("{at}: invalid id: {e}"));
                    None
                }
            };
            if !ids.insert(s.id.clone()) {
                errs.push(format!(
                    "{at}: duplicate source id {:?} (source ids must be unique)",
                    s.id
                ));
            }
            let checked = match (&s.transport, id) {
                (SourceTransport::Jsonl(c), Some(id)) => JsonlSource::new(id, c.clone()).map(drop),
                (SourceTransport::Jsonl(_), None) => Ok(()),
                (SourceTransport::Http(c), _) => c.validate(),
                (SourceTransport::Syslog(c), id) => {
                    let mut out = c.validate().map_err(|e| e.to_string());
                    if let (Ok(()), Some(id)) = (&out, id) {
                        let listeners =
                            c.udp
                                .map(|a| (sfd_ingest::netpolicy::SyslogTransport::Udp, a, false))
                                .into_iter()
                                .chain(c.tcp.map(|a| {
                                    (sfd_ingest::netpolicy::SyslogTransport::Tcp, a, false)
                                }))
                                .chain(c.tls.as_ref().map(|t| {
                                    (
                                        sfd_ingest::netpolicy::SyslogTransport::Tls,
                                        t.listen,
                                        t.require_client_cert,
                                    )
                                }));
                        for (transport, addr, client_cert_required) in listeners {
                            if let Err(e) = sfd_ingest::netpolicy::default_bind_rule(
                                &sfd_ingest::netpolicy::BindRequest {
                                    source_id: &id,
                                    transport,
                                    addr,
                                    client_cert_required,
                                    peer_allowlist: !c.allow_peers.is_empty(),
                                    insecure_accept_any_peer: c.insecure_accept_any_peer,
                                },
                            ) {
                                out = Err(e);
                            }
                        }
                    }
                    let exposed = c
                        .udp
                        .iter()
                        .chain(c.tcp.iter())
                        .chain(c.tls.iter().map(|t| &t.listen))
                        .any(|a| !a.ip().is_loopback());
                    if out.is_ok()
                        && c.insecure_accept_any_peer
                        && exposed
                        && !self.runtime.allow_unauthenticated_syslog
                    {
                        out = Err(
                            "insecure_accept_any_peer on a non-loopback listener accepts syslog from \
                             any sender (an injection surface): it also needs the deployment-level \
                             acknowledgement `runtime.allow_unauthenticated_syslog: true`, or use \
                             TLS client certificates or allow_peers"
                                .to_owned(),
                        );
                    }
                    out.map_err(sfd_core::source::SourceError::Config)
                }
                (SourceTransport::Kafka(c), _) => {
                    let r = c.validate();
                    if let Some(g) = guard {
                        for b in &c.bootstrap {
                            let t = sfd_connectors::egress::Transport::kafka(c.tls.is_some());
                            if let Err(e) = egress_check_host(g, b, &t) {
                                errs.push(format!("{at}: bootstrap {b}: {e}"));
                            }
                        }
                    }
                    r
                }
                (SourceTransport::Nats(c), _) => {
                    let mut r = c.validate();
                    // Never SFD's own internal streams (the event stream transport).
                    if let Some(js) = &c.jetstream
                        && js.stream.to_ascii_uppercase().starts_with("SFD_")
                    {
                        r = Err(sfd_core::source::SourceError::Config(format!(
                            "jetstream.stream {:?} is one of SFD's own internal streams (SFD_*): a \
                             NATS source reads an operator's stream, never SFD's event transport",
                            js.stream
                        )));
                    }
                    if let Some(g) = guard {
                        for u in &c.servers {
                            let tls = c.tls.is_some() || u.starts_with("tls://");
                            let t = sfd_connectors::egress::Transport::nats(tls);
                            if let Err(e) = egress_check_host(g, u, &t) {
                                errs.push(format!("{at}: server {u}: {e}"));
                            }
                        }
                    }
                    r
                }
                (SourceTransport::Otlp(c), _) => {
                    if c.grpc_listen.is_none() && c.http_listen.is_none() {
                        errs.push(format!("{at}: needs grpc_listen and/or http_listen"));
                    }
                    c.validate()
                }
                (SourceTransport::Prometheus(v), _) => {
                    if let Some(g) = guard {
                        let deps = sfd_connectors::query::QueryDeps {
                            egress: g.clone(),
                            secrets: Arc::new(sfd_connectors::InMemorySecretResolver::new()),
                            // Validation only: the provider is built and dropped, never queried.
                            clock: Arc::new(sfd_contracts::ManualClock::new(
                                chrono::DateTime::<chrono::Utc>::UNIX_EPOCH,
                            )),
                        };
                        if let Err(e) =
                            sfd_connectors::query::prometheus::PrometheusQueryProvider::from_value(
                                v.clone(),
                                deps,
                            )
                        {
                            errs.push(format!("{at}: {e}{}", egress_hint(&e.to_string())));
                        }
                    }
                    Ok(())
                }
            };
            if let Err(e) = checked {
                errs.push(format!("{at}: {e}"));
            }
            if s.api_listener && !self.web.enabled {
                errs.push(format!(
                    "{at}: `listen: api` needs the API listener: set `web.enabled: true`"
                ));
            }
            for (field, addr) in s.transport.listen_addrs() {
                if s.api_listener {
                    break;
                }
                if !addr.ip().is_loopback() && s.authentication != PushAuthentication::ServiceToken
                {
                    errs.push(format!(
                        "{at}: {field} {addr} is not a loopback address. A push source with \
                         `authentication: none` may listen on loopback only: remove \
                         `authentication: none` (the default, `service_token`, requires an \
                         ingest-scoped service token, spec 14), or listen on 127.0.0.1"
                    ));
                }
                if let Some(other) = addrs.insert(addr, at.clone()) {
                    errs.push(format!("{at}: {field} {addr} is already used by {other}"));
                }
            }
            for k in &s.event_kinds {
                if sfd_contracts::EventKind::new(k.clone()).is_err() {
                    errs.push(format!(
                        "{at}: event_kinds: {k:?} is not a valid event kind"
                    ));
                }
            }
            if let Some(l) = &s.lateness
                && l.idle_timeout == Some(IdleTimeout::After(DurationSetting::secs(0)))
            {
                errs.push(format!(
                    "{at}: lateness.idle_timeout must be greater than zero"
                ));
            }
        }
    }
}

const EGRESS_HINT: &str = ". Allowlist the destination under `egress.allow` (a public address \
                           also needs runtime.network_mode: external)";

fn egress_hint(message: &str) -> &'static str {
    if message.contains("allowlist")
        || message.contains("egress")
        || message.contains("not allowlisted")
        || message.contains("network_mode")
    {
        ". Allowlist the destination under `egress.allow` (a public address also needs \
         runtime.network_mode: external)"
    } else {
        ""
    }
}

fn valid_deployment_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

/// Parses `nats://host:port` (also `tls://`); returns host and optional port.
pub fn parse_nats_endpoint(ep: &str) -> Result<(String, Option<u16>), String> {
    let rest = ep
        .strip_prefix("nats://")
        .or_else(|| ep.strip_prefix("tls://"))
        .ok_or_else(|| format!("{ep:?} must start with nats:// or tls://"))?;
    if let Some((_, host)) = rest.rsplit_once('@') {
        // Never echo the credentials themselves.
        return Err(format!(
            "the endpoint for host {host:?} contains credentials (user:password@); credentials \
             never appear in configuration (use credential_ref: secret://...)"
        ));
    }
    let rest = rest.trim_end_matches('/');
    if rest.is_empty() || rest.contains('/') || rest.contains(',') {
        return Err(format!("{ep:?} must be a single nats://host:port URL"));
    }
    let (host, port) = match rest.rsplit_once(':') {
        Some((h, p)) if !h.ends_with(':') || h.starts_with('[') => {
            let port: u16 = p
                .parse()
                .map_err(|_| format!("{ep:?} has an invalid port {p:?}"))?;
            (h.to_owned(), Some(port))
        }
        _ => (rest.to_owned(), None),
    };
    if host.is_empty() {
        return Err(format!("{ep:?} has no host"));
    }
    Ok((host, port))
}

const CREDENTIAL_WORDS: &[&str] = &[
    "credential",
    "password",
    "passwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "private_key",
];

const NON_CREDENTIAL_KEYS: &[&str] = &["setup_token_ttl"];

fn scan_strings(v: &Value, path: &str, errs: &mut Vec<String>) {
    match v {
        Value::String(s) => {
            if s.contains("${") {
                errs.push(format!(
                    "{}: environment substitution (\"${{...}}\") is not supported; write the \
                     value literally, and use secret:// references for credentials",
                    display_path(path)
                ));
            }
        }
        Value::Array(items) => {
            for (i, item) in items.iter().enumerate() {
                scan_strings(item, &format!("{path}[{i}]"), errs);
            }
        }
        Value::Object(map) => {
            for (k, item) in map {
                let p = if path.is_empty() {
                    k.clone()
                } else {
                    format!("{path}.{k}")
                };
                let lk = k.to_ascii_lowercase();
                if let Value::String(s) = item
                    && CREDENTIAL_WORDS.iter().any(|w| lk.contains(w))
                    && !NON_CREDENTIAL_KEYS.contains(&lk.as_str())
                    && !(s.starts_with("secret://") && s.len() > "secret://".len())
                {
                    errs.push(format!(
                        "{p}: credentials must be given as a secret:// reference, never in \
                         configuration"
                    ));
                }
                scan_strings(item, &p, errs);
            }
        }
        _ => {}
    }
}

fn display_path(p: &str) -> &str {
    if p.is_empty() { "(document)" } else { p }
}

pub(crate) fn egress_check_host(
    g: &sfd_connectors::EgressGuard,
    target: &str,
    transport: &sfd_connectors::egress::Transport,
) -> Result<sfd_connectors::egress::HostDestination, String> {
    let (host, port) =
        split_host_port(target).ok_or_else(|| format!("{target:?} is not host:port"))?;
    g.check_host(&host, port, transport).map_err(|e| {
        format!(
            "refused by the egress policy: {e}{}",
            egress_hint(&e.to_string())
        )
    })
}

/// `host` and `port` of `host:port`, `[v6]:port` or a `scheme://[user@]host:port/` URL.
pub(crate) fn split_host_port(target: &str) -> Option<(String, u16)> {
    let rest = target.split_once("://").map_or(target, |(_, r)| r);
    let rest = rest.rsplit('@').next()?.trim_end_matches('/');
    let rest = rest.split('/').next()?;
    let (host, port) = rest.rsplit_once(':')?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    Some((host.to_owned(), port.parse().ok()?))
}

/// A validation error for an output or a Kafka/NATS source destination refused by egress.
pub(crate) fn is_blockable_egress_error(e: &str) -> bool {
    e.contains("refused by the egress policy")
        && (e.starts_with("outputs[")
            || e.starts_with("inference.providers.")
            || e.starts_with("knowledge.sources[")
            || (e.starts_with("sources[") && (e.contains("(kafka ") || e.contains("(nats "))))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations_round_trip() {
        for (s, ms) in [
            ("250ms", 250),
            ("30s", 30_000),
            ("5m", 300_000),
            ("7d", 604_800_000),
        ] {
            let d = DurationSetting::parse(s).unwrap();
            assert_eq!(d.get(), Duration::from_millis(ms));
            assert_eq!(d.to_string(), s);
        }
        assert_eq!(DurationSetting::parse("90s").unwrap().to_string(), "90s");
        assert_eq!(DurationSetting::parse("120s").unwrap().to_string(), "2m");
        assert!(DurationSetting::parse("10").is_err());
        assert!(DurationSetting::parse("10y").is_err());
    }

    #[test]
    fn nats_endpoints() {
        assert_eq!(
            parse_nats_endpoint("nats://127.0.0.1:4222").unwrap(),
            ("127.0.0.1".into(), Some(4222))
        );
        assert_eq!(
            parse_nats_endpoint("nats://[::1]:4222").unwrap(),
            ("[::1]".into(), Some(4222))
        );
        assert!(parse_nats_endpoint("nats://u:p@host:4222").is_err());
        assert!(parse_nats_endpoint("http://host").is_err());
    }
}

pub(crate) fn real_path(p: &Path) -> PathBuf {
    let mut existing = p.to_path_buf();
    let mut rest = Vec::new();
    loop {
        if let Ok(c) = std::fs::canonicalize(&existing) {
            let mut out = c;
            for r in rest.iter().rev() {
                out.push(r);
            }
            return out;
        }
        match (
            existing.file_name().map(|f| f.to_owned()),
            existing.parent(),
        ) {
            (Some(f), Some(parent)) => {
                rest.push(f);
                existing = parent.to_path_buf();
            }
            _ => return p.to_path_buf(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct NeededGrant {
    pub secret: String,
    pub consumer: String,
    pub destination: Option<String>,
}

fn secret_strings(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::String(s) if s.starts_with("secret://") => out.push(s.clone()),
        Value::Array(a) => a.iter().for_each(|x| secret_strings(x, out)),
        Value::Object(m) => m.values().for_each(|x| secret_strings(x, out)),
        _ => {}
    }
}

impl DaemonConfig {
    pub fn needed_grants(&self) -> Vec<NeededGrant> {
        let mut out = std::collections::BTreeSet::new();
        let mut add = |refs: Vec<String>, consumer: String, dests: Vec<Option<String>>| {
            for r in refs {
                for d in &dests {
                    out.insert(NeededGrant {
                        secret: r.clone(),
                        consumer: consumer.clone(),
                        destination: d.clone(),
                    });
                }
            }
        };
        for o in self.outputs.iter().filter(|o| o.enabled) {
            let dest = sfd_connectors::output::destination_of(&o.definition)
                .and_then(|d| crate::wiring::grant_origin(&d))
                .or_else(|| {
                    ["endpoint", "api_base"]
                        .iter()
                        .find_map(|k| o.definition.get(*k).and_then(Value::as_str))
                        .and_then(crate::wiring::grant_origin)
                });
            add(o.secret_refs(), format!("output:{}", o.id), vec![dest]);
        }
        for s in self.sources.iter().filter(|s| s.enabled) {
            let v = serde_json::to_value(s).unwrap_or(Value::Null);
            let mut refs = Vec::new();
            secret_strings(&v, &mut refs);
            if refs.is_empty() {
                continue;
            }
            let dests: Vec<Option<String>> = match &s.transport {
                SourceTransport::Kafka(k) => k
                    .bootstrap
                    .iter()
                    .map(|b| Some(format!("kafka://{b}")))
                    .collect(),
                SourceTransport::Nats(n) => n
                    .servers
                    .iter()
                    .map(|u| {
                        parse_nats_endpoint(u)
                            .ok()
                            .map(|(h, p)| format!("nats://{h}:{}", p.unwrap_or(4222)))
                    })
                    .collect(),
                SourceTransport::Prometheus(p) => vec![
                    p.get("endpoint")
                        .and_then(Value::as_str)
                        .and_then(crate::wiring::grant_origin),
                ],
                _ => vec![None],
            };
            add(refs, format!("source:{}", s.id), dests);
        }
        if let Some(p) = self
            .inference
            .as_ref()
            .and_then(|v| v.get("providers"))
            .and_then(Value::as_object)
        {
            for (id, pc) in p {
                let mut refs = Vec::new();
                secret_strings(pc, &mut refs);
                let dest = pc
                    .get("endpoint")
                    .and_then(Value::as_str)
                    .and_then(crate::wiring::grant_origin);
                add(refs, format!("inference-provider:{id}"), vec![dest]);
            }
        }
        if let Some(t) = &self.web.setup_token {
            add(vec![t.clone()], "web:setup-token".into(), vec![None]);
        }
        if let Some(ep) = &self.stream.endpoint {
            let refs: Vec<String> = [&self.stream.credential_ref, &self.stream.nkey_ref]
                .into_iter()
                .flatten()
                .cloned()
                .collect();
            if !refs.is_empty() {
                add(
                    refs,
                    "stream:events".into(),
                    vec![crate::wiring::grant_origin(ep)],
                );
            }
        }
        // The audit-chain key never leaves the process.
        add(
            crate::state_config::audit_secret_refs(self),
            "state:audit".into(),
            vec![None],
        );
        out.into_iter().collect()
    }

    pub fn missing_grants(&self) -> Vec<NeededGrant> {
        let grants = &self.secrets.grants;
        self.needed_grants()
            .into_iter()
            .filter(|n| {
                !grants.iter().any(|g| {
                    g.secret.to_string() == n.secret
                        && g.consumers.contains(&n.consumer)
                        && match &n.destination {
                            None => true,
                            Some(d) => g.destinations.iter().any(|gd| {
                                sfd_connectors::egress::normalize_origin(gd).ok().as_deref()
                                    == Some(d.as_str())
                            }),
                        }
                })
            })
            .collect()
    }
}

impl DaemonConfig {
    pub fn source_future_skew(&self) -> std::collections::BTreeMap<SourceId, chrono::Duration> {
        self.sources
            .iter()
            .filter(|s| s.enabled && s.max_future_skew.is_some())
            .filter_map(|s| {
                let d = chrono::Duration::from_std(s.future_skew(&self.pipeline)).ok()?;
                Some((SourceId::new(s.id.clone()).ok()?, d))
            })
            .collect()
    }

    pub fn detection_future_skew(&self) -> sfd_packs::FutureSkewPolicy {
        let spec = |d: DurationSetting| {
            sfd_detection::config::DurationSpec::millis(
                i64::try_from(d.get().as_millis()).unwrap_or(i64::MAX),
            )
        };
        let mut per_kind: BTreeMap<sfd_contracts::EventKind, sfd_detection::config::DurationSpec> =
            BTreeMap::new();
        for s in self.sources.iter().filter(|s| s.enabled) {
            let Some(d) = s.max_future_skew else { continue };
            for k in Self::source_kinds_given(s, &BTreeSet::new()) {
                let v = spec(d);
                per_kind
                    .entry(k)
                    .and_modify(|cur| {
                        if v.0 < cur.0 {
                            *cur = v;
                        }
                    })
                    .or_insert(v);
            }
        }
        sfd_packs::FutureSkewPolicy {
            default: self.pipeline.max_future_skew.map(spec),
            per_kind,
        }
    }
}
