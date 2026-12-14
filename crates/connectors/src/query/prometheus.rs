//! Prometheus query provider (spec 8.1 "Prometheus: metrics and historical queries", spec 16 `type:
//! prometheus, mode: federated`).

use async_trait::async_trait;
use chrono::{DateTime, TimeZone, Utc};
use http::Method;
use http::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderValue, USER_AGENT};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sfd_contracts::{CapabilityName, Classification, EntityType, SourceId};
use sfd_plugins::{QueryCapability, QueryError, QueryProvider, QueryRequest, QueryResult};
use std::collections::BTreeMap;
use std::fmt;
use std::path::PathBuf;
use std::time::Duration;
use tokio_util::sync::CancellationToken;

use super::promql::{
    ParamSpec, Template, parse_duration, render_duration, string_literal, valid_label_name,
    valid_metric_name,
};
use super::{QueryCredential, QueryDeps, endpoint_error};
use crate::config::{ConfigDuration, ConfigError};
use crate::egress::AddressClass;
use crate::endpoint::{EndpointOptions, EndpointSetupError, PinnedEndpoint};
use crate::http::printable;
use crate::limits::RateLimitConfig;
use crate::outbound::{origin_of, parse_endpoint, parse_output};

pub const KIND: &str = "prometheus";
pub const MODE_FEDERATED: &str = "federated";
pub const QUERY_RANGE_PATH: &str = "/api/v1/query_range";
pub const QUERY_PATH: &str = "/api/v1/query";
pub const BUILTIN_RANGE: &str = "metric_range";
pub const BUILTIN_LATEST: &str = "metric_latest";
/// Prometheus refuses range queries with more points per series than this.
pub const PROMETHEUS_MAX_POINTS: u32 = 11_000;
const MAX_LABELS_PER_SERIES: usize = 64;
const BUILTIN_FUNCTIONS: [&str; 6] = [
    "raw",
    "rate",
    "increase",
    "avg_over_time",
    "min_over_time",
    "max_over_time",
];
const USER_AGENT_VALUE: &str = concat!("sfd-query/", env!("CARGO_PKG_VERSION"));

fn default_mode() -> String {
    MODE_FEDERATED.to_owned()
}
fn default_scope() -> String {
    "metrics".to_owned()
}
fn default_true() -> bool {
    true
}

/// Range (`/api/v1/query_range`) or instant (`/api/v1/query`, evaluated at the range's end).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, schemars::JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum QueryKind {
    /// A time series over the requested range.
    #[default]
    Range,
    /// One value per series at the end of the requested range.
    Instant,
}

/// One administrator-declared query template.
///
/// ```yaml
/// - name: cpu_by_mode
///   description: CPU time per mode for one host, as a rate.
///   template: 'sum by (mode) (rate(node_cpu_seconds_total{instance={{host}}}[{{window}}]))'
///   params:
///     host: {type: label_value, description: the host's instance label}
///     window: {type: duration, min: 1m, max: 1h, default: 5m}
///   max_lookback: 24h
/// ```
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(
    title = "Query template",
    description = "A named PromQL query with typed {{placeholders}}. Investigations choose the template and fill the parameters; they never write PromQL."
)]
pub struct QueryTemplateConfig {
    /// Capability name offered to investigations (snake_case). metric_range and
    /// metric_latest are reserved for the built-ins.
    #[schemars(title = "Name")]
    pub name: CapabilityName,
    /// Evidence scope a pack asks for (for example metrics).
    #[serde(default = "default_scope")]
    #[schemars(title = "Scope", regex(pattern = r"^[a-z0-9_.-]{1,64}$"))]
    pub scope: String,
    /// What the query returns, in plain words; shown to the investigation model.
    #[schemars(
        title = "Description",
        length(min = 1, max = 1000),
        regex(pattern = r"\S")
    )]
    pub description: String,
    /// range: a time series over the requested range; instant: one value per series at its end.
    #[serde(default)]
    #[schemars(title = "Kind")]
    pub kind: QueryKind,
    /// PromQL with {{name}} placeholders for the declared parameters. Every parameter must
    /// be used, and label_value placeholders must directly follow = or != in a label matcher.
    #[schemars(
        title = "PromQL template",
        length(min = 1, max = 4096),
        example = &"sum by (mode) (rate(node_cpu_seconds_total{instance={{host}}}[{{window}}]))"
    )]
    pub template: String,
    /// The parameters, by placeholder name ([a-z][a-z0-9_]{0,31}; step is reserved).
    #[serde(default)]
    #[schemars(
        title = "Parameters",
        extend("propertyNames" = {"pattern": "^[a-z][a-z0-9_]{0,31}$", "not": {"const": "step"}})
    )]
    pub params: BTreeMap<String, ParamSpec>,
    /// How far back this query may look; at most the source's limit. Default: the source's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(title = "Maximum lookback")]
    pub max_lookback: Option<ConfigDuration>,
    /// Most series returned; at most the source's limit. Default: the source's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(title = "Maximum series", range(min = 1, max = 10_000))]
    pub max_series: Option<u32>,
}

fn default_max_lookback() -> ConfigDuration {
    ConfigDuration::secs(7 * 86_400)
}
fn default_max_points() -> u32 {
    500
}
fn default_max_series() -> u32 {
    50
}
fn default_max_response_bytes() -> usize {
    4 * 1024 * 1024
}
fn default_timeout() -> ConfigDuration {
    ConfigDuration::secs(15)
}
fn default_connect_timeout() -> ConfigDuration {
    ConfigDuration::secs(5)
}
fn default_max_concurrency() -> u32 {
    4
}
fn default_min_step() -> ConfigDuration {
    ConfigDuration::secs(1)
}
fn default_max_label_value_chars() -> usize {
    1024
}

/// Bounds on every query to this source (in addition to the investigation's own).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(title = "Limits")]
pub struct PrometheusLimits {
    /// How far back any query may look. 1m to 400d.
    #[serde(default = "default_max_lookback")]
    #[schemars(title = "Maximum lookback")]
    pub max_lookback: ConfigDuration,
    /// Most points per series; the step is raised to stay within it.
    #[serde(default = "default_max_points")]
    #[schemars(title = "Maximum points per series", range(min = 1, max = 11_000))]
    pub max_points_per_series: u32,
    /// Most series returned by one query.
    #[serde(default = "default_max_series")]
    #[schemars(title = "Maximum series", range(min = 1, max = 10_000))]
    pub max_series: u32,
    /// Largest response accepted, in bytes; a bigger one is refused.
    #[serde(default = "default_max_response_bytes")]
    #[schemars(title = "Maximum response size", range(min = 1024, max = 67_108_864))]
    pub max_response_bytes: usize,
    /// Deadline for one query, also sent to Prometheus. 100ms to 300s.
    #[serde(default = "default_timeout")]
    #[schemars(title = "Timeout")]
    pub timeout: ConfigDuration,
    /// Deadline for opening the connection. Positive and at most the timeout.
    #[serde(default = "default_connect_timeout")]
    #[schemars(title = "Connect timeout")]
    pub connect_timeout: ConfigDuration,
    /// Queries in flight at once.
    #[serde(default = "default_max_concurrency")]
    #[schemars(title = "Concurrent queries", range(min = 1, max = 256))]
    pub max_concurrency: u32,
    /// Query rate limit; omit or null for none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(title = "Rate limit")]
    pub rate_limit: Option<RateLimitConfig>,
    /// Longest wait for a free slot or rate token. Defaults to the timeout.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(title = "Queue timeout")]
    pub queue_timeout: Option<ConfigDuration>,
    /// Smallest step of a range query. Positive.
    #[serde(default = "default_min_step")]
    #[schemars(title = "Minimum step")]
    pub min_step: ConfigDuration,
    /// Longer label names and values in results are cut to this many characters.
    #[serde(default = "default_max_label_value_chars")]
    #[schemars(title = "Maximum label length", range(min = 16, max = 65_536))]
    pub max_label_value_chars: usize,
}

impl Default for PrometheusLimits {
    fn default() -> Self {
        Self {
            max_lookback: default_max_lookback(),
            max_points_per_series: default_max_points(),
            max_series: default_max_series(),
            max_response_bytes: default_max_response_bytes(),
            timeout: default_timeout(),
            connect_timeout: default_connect_timeout(),
            max_concurrency: default_max_concurrency(),
            rate_limit: None,
            queue_timeout: None,
            min_step: default_min_step(),
            max_label_value_chars: default_max_label_value_chars(),
        }
    }
}

/// One `sources` entry with `type: prometheus`.
///
/// ```yaml
/// - id: infra-metrics
///   type: prometheus
///   endpoint: http://prometheus.internal:9090
///   mode: federated
///   credential: {bearer: secret://prometheus-reader}     # optional
///   classification: internal
///   entity_labels: {host: instance, inference_node: node}
///   metrics: [node_load1, node_cpu_seconds_total, inference_tokens_per_second]
///   queries: [...]                                        # QueryTemplateConfig
///   limits: {max_lookback: 7d, max_points_per_series: 500, max_series: 50, timeout: 15s}
/// ```
///
/// A missing `classification` reads as `unknown`, which every policy handles as restricted.
#[derive(Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(
    title = "Prometheus source",
    description = "Bounded, read-only evidence queries against a Prometheus HTTP API, through built-in and administrator-declared capabilities only."
)]
pub struct PrometheusSourceConfig {
    #[schemars(schema_with = "crate::schema::source_id")]
    pub id: SourceId,
    #[serde(rename = "type")]
    #[schemars(schema_with = "crate::schema::type_prometheus")]
    pub kind: String,
    /// Base URL of the Prometheus HTTP API (a path prefix is kept, for example behind a
    /// proxy). No query string. The egress policy must allow it.
    #[schemars(title = "Endpoint URL", length(min = 1), example = &"http://prometheus.internal:9090")]
    pub endpoint: String,
    #[serde(default = "default_mode")]
    #[schemars(schema_with = "crate::schema::mode_federated")]
    pub mode: String,
    /// Read-only credential. Refused over plain http unless the endpoint is loopback.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(title = "Credential")]
    pub credential: Option<QueryCredential>,
    /// Path to a PEM bundle of the only CAs trusted for this endpoint, instead of the
    /// operating system's store. Only with an https endpoint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(title = "CA bundle file")]
    pub ca_file: Option<PathBuf>,
    #[serde(default)]
    #[schemars(schema_with = "crate::schema::classification")]
    pub classification: Classification,
    /// For each entity type, the label that identifies such an entity in this Prometheus
    /// (for example host: instance).
    #[serde(default)]
    #[schemars(
        title = "Entity labels",
        extend("propertyNames" = {"pattern": "^[a-z0-9_-]+(\\.[a-z0-9_-]+)*$", "maxLength": 128}),
        extend("additionalProperties" = {"type": "string", "pattern": "^[a-zA-Z_][a-zA-Z0-9_]{0,255}$"})
    )]
    pub entity_labels: BTreeMap<String, String>,
    /// Metric names the built-in queries (and metric parameters without their own list) may
    /// use. Plain names only, not PromQL keywords.
    #[serde(default)]
    #[schemars(
        title = "Allowed metrics",
        inner(regex(pattern = r"^[a-zA-Z_:][a-zA-Z0-9_:]{0,255}$"))
    )]
    pub metrics: Vec<String>,
    /// Offer metric_range and metric_latest (only when metrics and entity labels are set).
    #[serde(default = "default_true")]
    #[schemars(title = "Built-in queries")]
    pub builtins: bool,
    /// Evidence scope of the built-in queries.
    #[serde(default = "default_scope")]
    #[schemars(title = "Built-in scope", regex(pattern = r"^[a-z0-9_.-]{1,64}$"))]
    pub builtin_scope: String,
    /// Administrator-declared query templates.
    #[serde(default)]
    #[schemars(title = "Query templates")]
    pub queries: Vec<QueryTemplateConfig>,
    #[serde(default)]
    #[schemars(title = "Limits")]
    pub limits: PrometheusLimits,
}

impl fmt::Debug for PrometheusSourceConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrometheusSourceConfig")
            .field("id", &self.id)
            .field(
                "endpoint",
                &format_args!("{} (path redacted)", origin_of(&self.endpoint)),
            )
            .field("credential", &self.credential)
            .field("ca_file", &self.ca_file)
            .field("classification", &self.classification)
            .field("entity_labels", &self.entity_labels)
            .field("metrics", &self.metrics.len())
            .field("queries", &self.queries.len())
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

impl PrometheusSourceConfig {
    fn section(&self) -> String {
        format!("sources[{}]", self.id)
    }
}

#[derive(Debug, Clone)]
enum Body {
    Template(Template),
    BuiltinRange,
    BuiltinLatest,
}

#[derive(Debug, Clone)]
struct Cap {
    info: QueryCapability,
    kind: QueryKind,
    body: Body,
    max_lookback: Duration,
    max_series: u32,
}

/// The query that would run for a request, after validation and rendering.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedQuery {
    pub capability: CapabilityName,
    pub promql: String,
    pub kind: QueryKind,
    pub api_path: &'static str,
    pub step: Option<Duration>,
    pub series_limit: u32,
    pub start: DateTime<Utc>,
    pub end: DateTime<Utc>,
}

/// A result with the details the [`QueryResult`] contract has no field for.
#[derive(Debug, Clone, PartialEq)]
pub struct PrometheusQueryOutput {
    pub result: QueryResult,
    pub query: RenderedQuery,
    pub warnings: Vec<String>,
    pub infos: Vec<String>,
}

/// Static description for the dashboard and the egress audit.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct QuerySourceDescription {
    pub id: SourceId,
    pub kind: &'static str,
    pub destination: String,
    pub address_class: AddressClass,
    pub leaves_trust_boundary: bool,
    pub classification: Classification,
    pub capabilities: Vec<CapabilityName>,
}

pub struct PrometheusQueryProvider {
    config: PrometheusSourceConfig,
    endpoint: PinnedEndpoint,
    caps: Vec<Cap>,
    deps: QueryDeps,
}

impl fmt::Debug for PrometheusQueryProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrometheusQueryProvider")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

fn step_schema(max_points: u32) -> Value {
    json!({
        "type": "string",
        "pattern": "^[0-9]{1,9}(ms|s|m|h|d|w)$",
        "description": format!(
            "optional minimum resolution; raised automatically so that a series has at most {max_points} points"
        ),
    })
}

impl PrometheusQueryProvider {
    pub fn new(config: PrometheusSourceConfig, deps: QueryDeps) -> Result<Self, ConfigError> {
        let section = config.section();
        let err = |field: &str, msg: &str| ConfigError::new(&section, field, msg);
        if config.kind != KIND {
            return Err(err("type", "must be \"prometheus\" for this adapter"));
        }
        if config.mode != MODE_FEDERATED {
            return Err(err(
                "mode",
                "must be \"federated\": this adapter answers bounded evidence queries; it does not ingest",
            ));
        }
        let url = parse_endpoint(&section, "endpoint", &config.endpoint)?;
        if url.query().is_some() {
            return Err(err("endpoint", "must not contain a query string"));
        }
        if let Some(c) = &config.credential {
            c.validate().map_err(|m| err("credential", &m))?;
        }
        let l = &config.limits;
        let lerr = |field: &str, msg: &str| err(&format!("limits.{field}"), msg);
        if l.max_lookback.0 < Duration::from_secs(60)
            || l.max_lookback.0 > Duration::from_secs(400 * 86_400)
        {
            return Err(lerr("max_lookback", "must be between 1m and 400d"));
        }
        if !(1..=PROMETHEUS_MAX_POINTS).contains(&l.max_points_per_series) {
            return Err(lerr(
                "max_points_per_series",
                "must be between 1 and 11000 (Prometheus' limit)",
            ));
        }
        if !(1..=10_000).contains(&l.max_series) {
            return Err(lerr("max_series", "must be between 1 and 10000"));
        }
        if !(1024..=64 * 1024 * 1024).contains(&l.max_response_bytes) {
            return Err(lerr(
                "max_response_bytes",
                "must be between 1024 and 67108864",
            ));
        }
        if l.timeout.0 < Duration::from_millis(100) || l.timeout.0 > Duration::from_secs(300) {
            return Err(lerr("timeout", "must be between 100ms and 300s"));
        }
        if l.connect_timeout.0.is_zero() || l.connect_timeout.0 > l.timeout.0 {
            return Err(lerr(
                "connect_timeout",
                "must be positive and at most timeout",
            ));
        }
        if !(1..=256).contains(&l.max_concurrency) {
            return Err(lerr("max_concurrency", "must be between 1 and 256"));
        }
        if let Some(r) = &l.rate_limit
            && (r.per_minute == 0 || r.burst == 0)
        {
            return Err(lerr(
                "rate_limit",
                "per_minute and burst must be at least 1",
            ));
        }
        if l.min_step.0 < Duration::from_millis(1) {
            return Err(lerr("min_step", "must be positive"));
        }
        if !(16..=65_536).contains(&l.max_label_value_chars) {
            return Err(lerr(
                "max_label_value_chars",
                "must be between 16 and 65536",
            ));
        }
        if let Some(bad) = config.metrics.iter().find(|m| !valid_metric_name(m)) {
            return Err(err(
                "metrics",
                &format!(
                    "{:?} is not a plain metric name (or is a PromQL keyword)",
                    printable(bad, 64)
                ),
            ));
        }
        for (etype, label) in &config.entity_labels {
            if EntityType::new(etype.clone()).is_err() {
                return Err(err(
                    "entity_labels",
                    &format!("{:?} is not an entity type", printable(etype, 64)),
                ));
            }
            if !valid_label_name(label) {
                return Err(err(
                    &format!("entity_labels.{etype}"),
                    "must be a Prometheus label name [a-zA-Z_][a-zA-Z0-9_]*",
                ));
            }
        }
        let scope_ok = |s: &str| {
            !s.is_empty()
                && s.len() <= 64
                && s.bytes().all(|b| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'.' | b'-')
                })
        };
        if !scope_ok(&config.builtin_scope) {
            return Err(err(
                "builtin_scope",
                "must be 1-64 characters of [a-z0-9_.-]",
            ));
        }

        let source_lookback = l.max_lookback.0;
        let mut caps = Vec::new();
        if config.builtins && !config.metrics.is_empty() && !config.entity_labels.is_empty() {
            caps.extend(Self::builtins(&config));
        }
        for (i, q) in config.queries.iter().enumerate() {
            let qerr = |field: &str, msg: String| {
                ConfigError::new(&section, format!("queries[{i}].{field}"), msg)
            };
            if caps.iter().any(|c| c.info.name == q.name) {
                return Err(qerr(
                    "name",
                    format!(
                        "{} is already defined (built-in names: {BUILTIN_RANGE}, {BUILTIN_LATEST})",
                        q.name
                    ),
                ));
            }
            if !scope_ok(&q.scope) {
                return Err(qerr(
                    "scope",
                    "must be 1-64 characters of [a-z0-9_.-]".into(),
                ));
            }
            if q.description.trim().is_empty() || q.description.len() > 1000 {
                return Err(qerr("description", "must be 1-1000 characters".into()));
            }
            let template = Template::parse(&q.template, &q.params, &config.metrics)
                .map_err(|(field, msg)| qerr(&field, msg))?;
            let max_lookback = q.max_lookback.map_or(source_lookback, |d| d.0);
            if max_lookback > source_lookback || max_lookback.is_zero() {
                return Err(qerr(
                    "max_lookback",
                    "must be positive and at most limits.max_lookback".into(),
                ));
            }
            let max_series = q.max_series.unwrap_or(l.max_series);
            if max_series == 0 || max_series > l.max_series {
                return Err(qerr(
                    "max_series",
                    "must be between 1 and limits.max_series".into(),
                ));
            }
            let mut schema = template.schema();
            if q.kind == QueryKind::Range {
                schema["properties"]["step"] = step_schema(l.max_points_per_series);
            }
            caps.push(Cap {
                info: QueryCapability {
                    name: q.name.clone(),
                    scope: q.scope.clone(),
                    description: q.description.clone(),
                    params_schema: schema,
                    max_lookback_seconds: max_lookback.as_secs(),
                    max_rows: max_series,
                    classification: config.classification,
                },
                kind: q.kind,
                body: Body::Template(template),
                max_lookback,
                max_series,
            });
        }

        let options = EndpointOptions {
            timeout: l.timeout.0,
            connect_timeout: l.connect_timeout.0,
            max_concurrency: l.max_concurrency,
            rate_limit: l.rate_limit,
            queue_timeout: l.queue_timeout.map(|q| q.0),
            max_response_bytes: l.max_response_bytes,
            ca_file: config.ca_file.clone(),
            require_tls_off_loopback: false,
            pool_idle_timeout: Duration::from_secs(60),
        };
        let endpoint = PinnedEndpoint::new(url, options, &deps.egress).map_err(|e| match e {
            EndpointSetupError::Egress(d) => err("endpoint", &d.to_string()),
            EndpointSetupError::CaFileWithoutTls => {
                err("ca_file", "has no effect: endpoint is not https")
            }
            EndpointSetupError::CaFile(m) => err("ca_file", &m),
            other => err("endpoint", &other.to_string()),
        })?;
        let dest = endpoint.destination();
        if config.credential.is_some()
            && dest.scheme == crate::egress::Scheme::Http
            && dest.class != AddressClass::Loopback
        {
            return Err(err(
                "credential",
                "would be sent in clear text to a non-loopback endpoint; use https",
            ));
        }
        Ok(Self {
            config,
            endpoint,
            caps,
            deps,
        })
    }

    fn builtins(config: &PrometheusSourceConfig) -> Vec<Cap> {
        let l = &config.limits;
        let entity_types: Vec<&String> = config.entity_labels.keys().collect();
        let common = json!({
            "metric": {"type": "string", "enum": config.metrics, "description": "metric name"},
            "entity_type": {"type": "string", "enum": entity_types},
            "entity_id": {"type": "string", "minLength": 1, "maxLength": 256,
                          "description": "the entity's identifying label value"},
        });
        let mut range_props = common.clone();
        range_props["function"] =
            json!({"type": "string", "enum": BUILTIN_FUNCTIONS, "default": "raw"});
        range_props["window"] = json!({"type": "string", "pattern": "^[0-9]{1,9}(ms|s|m|h|d|w)$",
                                       "default": "5m", "description": "between 1m and 1h"});
        range_props["step"] = step_schema(l.max_points_per_series);
        let required = json!(["metric", "entity_type", "entity_id"]);
        let mk = |name: &str, kind: QueryKind, body: Body, description: String, props: Value| Cap {
            info: QueryCapability {
                name: CapabilityName::new(name).unwrap_or_else(|_| unreachable!("valid constant")),
                scope: config.builtin_scope.clone(),
                description,
                params_schema: json!({"type": "object", "additionalProperties": false,
                                      "properties": props, "required": required}),
                max_lookback_seconds: l.max_lookback.0.as_secs(),
                max_rows: l.max_series,
                classification: config.classification,
            },
            kind,
            body,
            max_lookback: l.max_lookback.0,
            max_series: l.max_series,
        };
        vec![
            mk(
                BUILTIN_RANGE,
                QueryKind::Range,
                Body::BuiltinRange,
                "Time series of one allowlisted metric for one entity over the time range: raw \
                 samples, or rate / increase / avg / min / max over a window."
                    .into(),
                range_props,
            ),
            mk(
                BUILTIN_LATEST,
                QueryKind::Instant,
                Body::BuiltinLatest,
                "The newest value of one allowlisted metric for one entity at the end of the time range."
                    .into(),
                common,
            ),
        ]
    }

    /// Deserialises a `sources` entry and builds the provider.
    pub fn from_value(value: Value, deps: QueryDeps) -> Result<Self, ConfigError> {
        let id = crate::outbound::output_id(&value);
        let config: PrometheusSourceConfig = parse_output(value).map_err(|mut e| {
            e.section = format!("sources[{id}]");
            e
        })?;
        Self::new(config, deps)
    }

    /// Queries fail with `Unavailable` (cancelled) once `token` is cancelled.
    pub fn with_cancellation(mut self, token: CancellationToken) -> Self {
        self.endpoint.set_cancellation(token);
        self
    }

    pub fn config(&self) -> &PrometheusSourceConfig {
        &self.config
    }

    pub fn describe(&self) -> QuerySourceDescription {
        let d = self.endpoint.destination();
        QuerySourceDescription {
            id: self.config.id.clone(),
            kind: KIND,
            destination: d.origin(),
            address_class: d.class,
            leaves_trust_boundary: d.leaves_trust_boundary(),
            classification: self.config.classification,
            capabilities: self.caps.iter().map(|c| c.info.name.clone()).collect(),
        }
    }

    fn secret_use(&self) -> crate::secret::SecretUse {
        crate::secret::SecretUse::new(
            "source",
            self.config.id.as_str(),
            Some(self.endpoint.destination().origin()),
        )
    }

    /// Resolves and egress-checks the destination and resolves the credential; sends nothing.
    pub async fn check_health(&self) -> Result<(), QueryError> {
        self.endpoint.check_health().await.map_err(|d| {
            if d.reason.is_retryable() {
                QueryError::Unavailable(d.to_string())
            } else {
                QueryError::Rejected(d.to_string())
            }
        })?;
        if let Some(c) = &self.config.credential {
            c.header_for(&*self.deps.secrets, &self.secret_use())
                .await?;
        }
        Ok(())
    }

    fn render_builtin(
        &self,
        body: &Body,
        params: &Value,
    ) -> Result<(String, Option<Duration>), String> {
        let empty = Map::new();
        let obj = match params {
            Value::Object(o) => o,
            Value::Null => &empty,
            _ => return Err("params must be an object".into()),
        };
        let allowed: &[&str] = match body {
            Body::BuiltinRange => &[
                "metric",
                "entity_type",
                "entity_id",
                "function",
                "window",
                "step",
            ],
            _ => &["metric", "entity_type", "entity_id"],
        };
        if let Some(k) = obj.keys().find(|k| !allowed.contains(&k.as_str())) {
            let shown: String = k
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
                .take(32)
                .collect();
            return Err(format!("unknown parameter {shown:?}"));
        }
        let get = |k: &str| obj.get(k).filter(|v| !v.is_null());
        let string = |k: &str| match get(k) {
            Some(Value::String(s)) => Ok(Some(s.as_str())),
            Some(_) => Err(format!("parameter {k} must be a string")),
            None => Ok(None),
        };
        let metric = string("metric")?.ok_or("parameter metric is required")?;
        if !self.config.metrics.iter().any(|m| m == metric) {
            return Err("parameter metric is not an allowed metric".into());
        }
        let etype = string("entity_type")?.ok_or("parameter entity_type is required")?;
        let label = self
            .config
            .entity_labels
            .get(etype)
            .ok_or("parameter entity_type is not a configured entity type")?;
        let id = string("entity_id")?.ok_or("parameter entity_id is required")?;
        if id.is_empty() || id.len() > 256 {
            return Err("parameter entity_id must be 1-256 bytes".into());
        }
        let selector = format!("{metric}{{{label}={}}}", string_literal(id));
        if !matches!(body, Body::BuiltinRange) {
            return Ok((selector, None));
        }
        let function = string("function")?.unwrap_or("raw");
        if !BUILTIN_FUNCTIONS.contains(&function) {
            return Err(format!(
                "parameter function must be one of {}",
                BUILTIN_FUNCTIONS.join(", ")
            ));
        }
        if function == "raw" {
            return Ok((selector, None));
        }
        let window = parse_duration(string("window")?.unwrap_or("5m"))
            .filter(|d| *d >= Duration::from_secs(60) && *d <= Duration::from_secs(3600))
            .ok_or("parameter window must be a duration between 1m and 1h")?;
        Ok((
            format!("{function}({selector}[{}])", render_duration(window)),
            Some(window),
        ))
    }

    pub fn render(&self, request: &QueryRequest) -> Result<RenderedQuery, QueryError> {
        let rej = |m: String| QueryError::Rejected(m);
        let cap = self
            .caps
            .iter()
            .find(|c| c.info.name == request.capability)
            .ok_or_else(|| {
                rej(format!(
                    "{} is not a capability of source {}",
                    request.capability, self.config.id
                ))
            })?;
        let (promql, longest) = match &cap.body {
            Body::Template(t) => t.render(&request.params),
            b => self.render_builtin(b, &request.params),
        }
        .map_err(rej)?;

        let now = self.deps.clock.now();
        let (start, end) = (request.time_range.start, request.time_range.end);
        if start > end {
            return Err(rej("time_range starts after it ends".into()));
        }
        if end > now + chrono::Duration::seconds(60) {
            return Err(rej("time_range ends in the future".into()));
        }
        let window = chrono::Duration::from_std(longest.unwrap_or_default())
            .map_err(|_| rej("window out of range".into()))?;
        let lookback = chrono::Duration::from_std(cap.max_lookback)
            .map_err(|_| rej("lookback out of range".into()))?;
        if start - window < now - lookback {
            return Err(rej(format!(
                "time_range (including the query's window) reaches back further than this capability's maximum lookback of {}",
                render_duration(cap.max_lookback)
            )));
        }
        if request.limit == 0 {
            return Err(rej("limit must be at least 1".into()));
        }
        let series = request.limit.min(cap.max_series);

        let l = &self.config.limits;
        let step = match cap.kind {
            QueryKind::Instant => None,
            QueryKind::Range => {
                let requested = match request.params.get("step").filter(|v| !v.is_null()) {
                    None => None,
                    Some(Value::String(s)) => Some(
                        parse_duration(s)
                            .filter(|d| *d <= cap.max_lookback)
                            .ok_or_else(|| rej("parameter step must be a duration no longer than the maximum lookback".into()))?,
                    ),
                    Some(_) => return Err(rej("parameter step must be a duration string".into())),
                };
                let range_ms = u64::try_from((end - start).num_milliseconds()).unwrap_or(0);
                let max_points = u64::from(l.max_points_per_series);
                let needed_ms = if max_points <= 1 {
                    if range_ms > 0 {
                        return Err(rej(
                            "this source returns one point per series: use an empty time range"
                                .into(),
                        ));
                    }
                    0
                } else {
                    range_ms.div_ceil(max_points - 1)
                };
                let min_ms = u64::try_from(l.min_step.0.as_millis()).unwrap_or(u64::MAX);
                let req_ms =
                    requested.map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
                Some(Duration::from_millis(min_ms.max(req_ms).max(needed_ms)))
            }
        };
        Ok(RenderedQuery {
            capability: cap.info.name.clone(),
            promql,
            kind: cap.kind,
            api_path: match cap.kind {
                QueryKind::Range => QUERY_RANGE_PATH,
                QueryKind::Instant => QUERY_PATH,
            },
            step,
            series_limit: series.saturating_add(1),
            start,
            end,
        })
    }

    fn form(&self, q: &RenderedQuery) -> String {
        let secs = |t: DateTime<Utc>| format!("{:.3}", t.timestamp_millis() as f64 / 1000.0);
        let mut f = url::form_urlencoded::Serializer::new(String::new());
        f.append_pair("query", &q.promql);
        match q.kind {
            QueryKind::Range => {
                f.append_pair("start", &secs(q.start));
                f.append_pair("end", &secs(q.end));
                f.append_pair(
                    "step",
                    &render_duration(q.step.unwrap_or(Duration::from_secs(1))),
                );
            }
            QueryKind::Instant => {
                f.append_pair("time", &secs(q.end));
            }
        }
        f.append_pair("timeout", &render_duration(self.config.limits.timeout.0));
        f.append_pair("limit", &q.series_limit.to_string());
        f.finish()
    }

    /// Runs a query and returns the result with its rendered query, warnings and infos.
    pub async fn query_detailed(
        &self,
        request: &QueryRequest,
    ) -> Result<PrometheusQueryOutput, QueryError> {
        let rendered = self.render(request)?;
        let mut headers = HeaderMap::new();
        headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/x-www-form-urlencoded"),
        );
        headers.insert(ACCEPT, HeaderValue::from_static("application/json"));
        headers.insert(USER_AGENT, HeaderValue::from_static(USER_AGENT_VALUE));
        if let Some(c) = &self.config.credential {
            // The destination must pass egress (DNS included) before the credential is read.
            self.endpoint.check_health().await.map_err(|d| {
                if d.reason.is_retryable() {
                    QueryError::Unavailable(d.to_string())
                } else {
                    QueryError::Rejected(d.to_string())
                }
            })?;
            headers.insert(
                AUTHORIZATION,
                c.header_for(&*self.deps.secrets, &self.secret_use())
                    .await?,
            );
        }
        let url = self.endpoint.url_for(rendered.api_path);
        let resp = self
            .endpoint
            .send(
                Method::POST,
                &url,
                headers,
                self.form(&rendered).into_bytes(),
                None,
            )
            .await
            .map_err(endpoint_error)?;
        tracing::debug!(
            source = %self.config.id,
            capability = %rendered.capability,
            status = resp.status.as_u16(),
            "prometheus query"
        );
        let status = resp.status.as_u16();
        if resp.over_limit {
            return Err(QueryError::Rejected(format!(
                "the response is larger than limits.max_response_bytes ({}); narrow the query or the time range",
                self.config.limits.max_response_bytes
            )));
        }
        if !resp.status.is_success() {
            return Err(status_error(status, &resp.body));
        }
        let max_points = self.config.limits.max_points_per_series as usize;
        let series_cap = rendered.series_limit.saturating_sub(1) as usize;
        let parsed = parse_success(
            &resp.body,
            series_cap,
            max_points,
            self.config.limits.max_label_value_chars,
        )?;
        let result = QueryResult {
            source_id: self.config.id.clone(),
            rows: parsed.rows,
            truncated: parsed.truncated,
            partial: parsed.partial || !parsed.warnings.is_empty(),
            data_until: parsed
                .newest_ms
                .and_then(|ms| Utc.timestamp_millis_opt(ms).single()),
            classification: self.config.classification,
            retrieved_at: self.deps.clock.now(),
            executed_query: Some(rendered.promql.clone()),
            notes: parsed.warnings.clone(),
        };
        Ok(PrometheusQueryOutput {
            result,
            query: rendered,
            warnings: parsed.warnings,
            infos: parsed.infos,
        })
    }
}

fn status_error(status: u16, body: &[u8]) -> QueryError {
    let env: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
    let etype = env
        .get("errorType")
        .and_then(Value::as_str)
        .map(|s| printable(s, 32))
        .unwrap_or_else(|| "unknown".into());
    let msg = env
        .get("error")
        .and_then(Value::as_str)
        .map(|s| printable(s, 300))
        .unwrap_or_default();
    match status {
        400 | 422 => {
            QueryError::Rejected(format!("Prometheus rejected the query ({etype}): {msg}"))
        }
        401 | 403 => QueryError::Rejected(format!(
            "Prometheus refused the request (HTTP {status}): check the source's credential"
        )),
        404 => QueryError::Rejected("Prometheus answered 404: check the source's endpoint".into()),
        300..=399 => QueryError::Rejected(format!(
            "Prometheus answered HTTP {status} (a redirect); redirects are not followed: configure the final URL"
        )),
        429 | 500..=599 => QueryError::Unavailable(format!(
            "Prometheus could not answer (HTTP {status}, {etype}){}",
            if msg.is_empty() {
                String::new()
            } else {
                format!(": {msg}")
            }
        )),
        _ => QueryError::Rejected(format!(
            "Prometheus answered HTTP {status} ({etype}): {msg}"
        )),
    }
}

struct Parsed {
    rows: Vec<Value>,
    truncated: bool,
    partial: bool,
    newest_ms: Option<i64>,
    warnings: Vec<String>,
    infos: Vec<String>,
}

fn messages(v: Option<&Value>) -> Result<Vec<String>, QueryError> {
    match v {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(a)) => Ok(a
            .iter()
            .take(20)
            .map(|w| printable(w.as_str().unwrap_or("(non-string warning)"), 300))
            .collect()),
        Some(_) => Err(QueryError::Failed("warnings/infos is not an array".into())),
    }
}

fn sample(v: &Value) -> Result<(i64, Value), QueryError> {
    let bad = || QueryError::Failed("a sample is not [<unix time>, \"<value>\"]".into());
    let pair = v.as_array().filter(|a| a.len() == 2).ok_or_else(bad)?;
    let t = pair[0].as_f64().filter(|t| t.is_finite()).ok_or_else(bad)?;
    let ms = (t * 1000.0).round();
    if !(-8.64e15..=8.64e15).contains(&ms) {
        return Err(bad());
    }
    let s = pair[1].as_str().ok_or_else(bad)?;
    let value = match s {
        "NaN" => Value::String("NaN".into()),
        "+Inf" | "Inf" => Value::String("+Inf".into()),
        "-Inf" => Value::String("-Inf".into()),
        _ => {
            let f: f64 = s.parse().map_err(|_| bad())?;
            if f.is_nan() {
                Value::String("NaN".into())
            } else if f.is_infinite() {
                Value::String(if f > 0.0 { "+Inf" } else { "-Inf" }.into())
            } else {
                serde_json::Number::from_f64(f)
                    .map(Value::Number)
                    .ok_or_else(bad)?
            }
        }
    };
    Ok((ms as i64, value))
}

fn parse_success(
    body: &[u8],
    series_cap: usize,
    max_points: usize,
    max_label_chars: usize,
) -> Result<Parsed, QueryError> {
    let env: Value = serde_json::from_slice(body)
        .map_err(|_| QueryError::Failed("the response is not valid JSON".into()))?;
    if env.get("status").and_then(Value::as_str) != Some("success") {
        return Err(QueryError::Failed(
            "the response status is not \"success\"".into(),
        ));
    }
    let warnings = messages(env.get("warnings"))?;
    let infos = messages(env.get("infos"))?;
    let data = env
        .get("data")
        .ok_or_else(|| QueryError::Failed("the response has no data".into()))?;
    let rtype = data.get("resultType").and_then(Value::as_str).unwrap_or("");
    let result = data
        .get("result")
        .ok_or_else(|| QueryError::Failed("the response has no data.result".into()))?;
    let mut out = Parsed {
        rows: Vec::new(),
        truncated: false,
        partial: false,
        newest_ms: None,
        warnings,
        infos,
    };
    let mut note = |ms: i64| {
        out.newest_ms = Some(out.newest_ms.map_or(ms, |n: i64| n.max(ms)));
    };
    let mut rows = Vec::new();
    match rtype {
        "scalar" => {
            let (ms, v) = sample(result)?;
            note(ms);
            rows.push(json!({"labels": {}, "samples": [[ms, v]]}));
        }
        "matrix" | "vector" => {
            let series = result
                .as_array()
                .ok_or_else(|| QueryError::Failed("data.result is not an array".into()))?;
            if series.len() > series_cap {
                out.truncated = true;
            }
            for s in series.iter().take(series_cap) {
                let metric = s
                    .get("metric")
                    .and_then(Value::as_object)
                    .ok_or_else(|| QueryError::Failed("a series has no metric labels".into()))?;
                let mut labels = Map::new();
                for (k, v) in metric.iter().take(MAX_LABELS_PER_SERIES) {
                    let v = v.as_str().ok_or_else(|| {
                        QueryError::Failed("a label value is not a string".into())
                    })?;
                    let (k, kcut) = cut(k, max_label_chars);
                    let (v, vcut) = cut(v, max_label_chars);
                    out.truncated |= kcut || vcut;
                    labels.insert(k, Value::String(v));
                }
                if metric.len() > MAX_LABELS_PER_SERIES {
                    out.truncated = true;
                }
                let raw: Vec<&Value> = if rtype == "matrix" {
                    match s.get("values") {
                        None => Vec::new(),
                        Some(Value::Array(a)) => a.iter().collect(),
                        Some(_) => return Err(QueryError::Failed("values is not an array".into())),
                    }
                } else {
                    s.get("value").into_iter().collect()
                };
                if raw.len() > max_points {
                    out.truncated = true;
                }
                let mut samples = Vec::with_capacity(raw.len().min(max_points));
                for v in raw.into_iter().take(max_points) {
                    let (ms, v) = sample(v)?;
                    note(ms);
                    samples.push(json!([ms, v]));
                }
                let histograms = match (s.get("histograms"), s.get("histogram")) {
                    (Some(Value::Array(a)), _) => a.len(),
                    (_, Some(_)) => 1,
                    _ => 0,
                };
                let mut row = json!({"labels": labels, "samples": samples});
                if histograms > 0 {
                    out.partial = true;
                    row["histograms_omitted"] = json!(histograms);
                }
                rows.push(row);
            }
        }
        "string" => {
            return Err(QueryError::Failed(
                "string results are not supported".into(),
            ));
        }
        _ => return Err(QueryError::Failed("unknown resultType".into())),
    }
    out.rows = rows;
    Ok(out)
}

fn cut(s: &str, max_chars: usize) -> (String, bool) {
    match s.char_indices().nth(max_chars) {
        Some((i, _)) => (s[..i].to_owned(), true),
        None => (s.to_owned(), false),
    }
}

#[async_trait]
impl QueryProvider for PrometheusQueryProvider {
    fn id(&self) -> &SourceId {
        &self.config.id
    }

    async fn capabilities(&self) -> Vec<QueryCapability> {
        self.caps.iter().map(|c| c.info.clone()).collect()
    }

    async fn query(&self, request: &QueryRequest) -> Result<QueryResult, QueryError> {
        self.query_detailed(request).await.map(|o| o.result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn samples_and_special_values() {
        assert_eq!(sample(&json!([1.5, "2"])).unwrap(), (1500, json!(2.0)));
        assert_eq!(sample(&json!([1, "NaN"])).unwrap().1, json!("NaN"));
        assert_eq!(sample(&json!([1, "+Inf"])).unwrap().1, json!("+Inf"));
        assert_eq!(sample(&json!([1, "Inf"])).unwrap().1, json!("+Inf"));
        assert_eq!(sample(&json!([1, "-Inf"])).unwrap().1, json!("-Inf"));
        assert_eq!(sample(&json!([1, "1e400"])).unwrap().1, json!("+Inf"));
        for bad in [
            json!([1, 2]),
            json!(["1", "2"]),
            json!([1]),
            json!([1, "x"]),
            json!([1e300, "1"]),
        ] {
            assert!(sample(&bad).is_err(), "{bad}");
        }
    }
}
