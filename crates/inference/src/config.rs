//! The `inference:` configuration block, and its static validation.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sfd_connectors::{ConfigDuration, ConfigError, SecretRef};
use sfd_contracts::{EffectiveClassification, PackId, ProviderId, TenantId, TrustZone};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::time::Duration;
use url::Url;

use crate::capability::Capability;
use crate::provider::ProviderKind;

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InferenceConfig {
    #[serde(default)]
    pub providers: BTreeMap<String, ProviderConfig>,
    #[serde(default)]
    pub roles: BTreeMap<String, RoleConfig>,
    #[serde(default)]
    pub policies: BTreeMap<String, PolicyConfig>,
    #[serde(default)]
    pub budgets: BudgetConfig,
    #[serde(default)]
    pub scheduling: SchedulingConfig,
    #[serde(default)]
    pub estimator: EstimatorConfig,
    #[serde(default)]
    pub health: HealthConfig,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub gate_only_roles: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub escalation: Option<Value>,
}

/// Configuration spelling of [`TrustZone`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TrustZoneConfig {
    Local,
    PrivateDatacentre,
    ExternalHosted,
}

impl From<TrustZoneConfig> for TrustZone {
    fn from(z: TrustZoneConfig) -> Self {
        match z {
            TrustZoneConfig::Local => TrustZone::Local,
            TrustZoneConfig::PrivateDatacentre => TrustZone::PrivateDatacentre,
            TrustZoneConfig::ExternalHosted => TrustZone::ExternalHosted,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProviderType {
    Superfluid,
    OpenaiCompatible,
    Anthropic,
}

impl From<ProviderType> for ProviderKind {
    fn from(t: ProviderType) -> Self {
        match t {
            ProviderType::Superfluid => ProviderKind::Superfluid,
            ProviderType::OpenaiCompatible => ProviderKind::OpenaiCompatible,
            ProviderType::Anthropic => ProviderKind::Anthropic,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderConfig {
    #[serde(rename = "type")]
    pub kind: ProviderType,
    pub endpoint: String,
    pub trust_zone: TrustZoneConfig,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_ref: Option<SecretRef>,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub pricing: BTreeMap<String, PriceConfig>,
    #[serde(default)]
    pub models: BTreeMap<String, ModelConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout: Option<ConfigDuration>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connect_timeout: Option<ConfigDuration>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_response_bytes: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_file: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_concurrency: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requests_per_second: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qos: Option<QosConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anthropic_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub discovery: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stream: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stream_idle_timeout: Option<ConfigDuration>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_stream_bytes: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_line_bytes: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_whitespace_run: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idempotency_keys: Option<bool>,
}

impl ProviderConfig {
    pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(120);
    pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
    pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
    pub const DEFAULT_ANTHROPIC_VERSION: &'static str = "2026-10-21";

    pub fn timeout(&self) -> Duration {
        self.timeout.map_or(Self::DEFAULT_TIMEOUT, |d| d.0)
    }
    pub fn connect_timeout(&self) -> Duration {
        self.connect_timeout
            .map_or(Self::DEFAULT_CONNECT_TIMEOUT, |d| d.0)
    }
    pub fn max_response_bytes(&self) -> usize {
        self.max_response_bytes
            .unwrap_or(Self::DEFAULT_MAX_RESPONSE_BYTES)
    }
    pub fn discovery(&self) -> bool {
        self.discovery
            .unwrap_or(!matches!(self.kind, ProviderType::OpenaiCompatible))
    }
    pub fn trust_zone(&self) -> TrustZone {
        self.trust_zone.into()
    }
    pub fn stream(&self) -> bool {
        self.stream
            .unwrap_or(!matches!(self.kind, ProviderType::Anthropic))
    }
    pub fn stream_idle_timeout(&self) -> Duration {
        self.stream_idle_timeout
            .map_or(Duration::from_secs(60), |d| d.0)
    }
    pub fn max_stream_bytes(&self) -> usize {
        self.max_stream_bytes.unwrap_or(32 * 1024 * 1024)
    }
    pub fn max_line_bytes(&self) -> usize {
        self.max_line_bytes.unwrap_or(1024 * 1024)
    }
    pub fn idempotency_keys(&self) -> bool {
        self.idempotency_keys.unwrap_or(true)
    }
    pub fn max_whitespace_run(&self) -> usize {
        self.max_whitespace_run.unwrap_or(256).max(16)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QosConfig {
    pub urgent: String,
    pub interactive: String,
    pub background: String,
}

impl Default for QosConfig {
    fn default() -> Self {
        Self {
            urgent: "interactive".into(),
            interactive: "agent".into(),
            background: "background".into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelConfig {
    #[serde(default)]
    pub capabilities: Vec<Capability>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_limit: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_output_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reasoning: Option<ReasoningMode>,
}

/// Whether a model may reason before answering.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ReasoningMode {
    Off,
    On,
    Auto,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PriceConfig {
    pub input_usd_per_mtok: f64,
    pub output_usd_per_mtok: f64,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteConfig {
    pub provider: String,
    pub model: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoleConfig {
    pub primary: RouteConfig,
    #[serde(default)]
    pub requires: Vec<Capability>,
    #[serde(default)]
    pub fallback: Vec<RouteConfig>,
    #[serde(default)]
    pub retries_per_route: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_output_tokens: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout: Option<ConfigDuration>,
}

/// How a part labelled `unknown` is treated (spec 6.0 and 16 `unknown_classification`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum UnknownHandling {
    TreatAsRestricted,
    /// Never sent to an external-hosted provider, whatever its ceiling.
    DenyExternal,
    /// Never sent anywhere.
    Deny,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CeilingConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local: Option<EffectiveClassification>,
    #[serde(
        default,
        rename = "private-datacentre",
        skip_serializing_if = "Option::is_none"
    )]
    pub private_datacentre: Option<EffectiveClassification>,
    #[serde(
        default,
        rename = "external-hosted",
        skip_serializing_if = "Option::is_none"
    )]
    pub external_hosted: Option<EffectiveClassification>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectionConfig {
    pub id: String,
    pub sources: Vec<String>,
    pub keep_fields: Vec<String>,
    pub result_class: EffectiveClassification,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_providers: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_external: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unknown_classification: Option<UnknownHandling>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_classification: Option<CeilingConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub projections: Option<Vec<ProjectionConfig>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tenants: Vec<TenantId>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub packs: Vec<PackId>,
}

#[derive(Debug, Clone, Copy, PartialEq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BudgetConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_request_cost_usd: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_hosted_cost_usd_per_tenant_day: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requests_per_second: Option<f64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QueueConfig {
    pub capacity: usize,
    pub max_wait: ConfigDuration,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SchedulingConfig {
    #[serde(default = "default_in_flight")]
    pub max_in_flight: usize,
    #[serde(default = "default_reserved")]
    pub reserved_urgent: usize,
    #[serde(default = "default_urgent_queue")]
    pub urgent: QueueConfig,
    #[serde(default = "default_interactive_queue")]
    pub interactive: QueueConfig,
    #[serde(default = "default_background_queue")]
    pub background: QueueConfig,
}

fn default_in_flight() -> usize {
    4
}
fn default_reserved() -> usize {
    1
}
fn default_urgent_queue() -> QueueConfig {
    QueueConfig {
        capacity: 64,
        max_wait: ConfigDuration::secs(30),
    }
}
fn default_interactive_queue() -> QueueConfig {
    QueueConfig {
        capacity: 64,
        max_wait: ConfigDuration::secs(60),
    }
}
fn default_background_queue() -> QueueConfig {
    QueueConfig {
        capacity: 256,
        max_wait: ConfigDuration::secs(600),
    }
}

impl Default for SchedulingConfig {
    fn default() -> Self {
        Self {
            max_in_flight: default_in_flight(),
            reserved_urgent: default_reserved(),
            urgent: default_urgent_queue(),
            interactive: default_interactive_queue(),
            background: default_background_queue(),
        }
    }
}

/// Prompt-token estimation without a tokenizer (see [`crate::budget::TokenEstimator`]).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EstimatorConfig {
    #[serde(default = "one")]
    pub budget_bytes_per_token: f64,
    #[serde(default = "three")]
    pub context_bytes_per_token: f64,
    #[serde(default = "eight")]
    pub per_message_tokens: u64,
    #[serde(default = "thirty_two")]
    pub fixed_tokens: u64,
}

fn one() -> f64 {
    1.0
}
fn three() -> f64 {
    3.0
}
fn eight() -> u64 {
    8
}
fn thirty_two() -> u64 {
    32
}

impl Default for EstimatorConfig {
    fn default() -> Self {
        Self {
            budget_bytes_per_token: one(),
            context_bytes_per_token: three(),
            per_message_tokens: eight(),
            fixed_tokens: thirty_two(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HealthConfig {
    #[serde(default = "three_u32")]
    pub failure_threshold: u32,
    #[serde(default = "thirty_s")]
    pub cooldown: ConfigDuration,
}

fn three_u32() -> u32 {
    3
}
fn thirty_s() -> ConfigDuration {
    ConfigDuration::secs(30)
}

impl Default for HealthConfig {
    fn default() -> Self {
        Self {
            failure_threshold: three_u32(),
            cooldown: thirty_s(),
        }
    }
}

impl InferenceConfig {
    /// Parses the `inference` section from a JSON value (as the daemon holds it).
    pub fn from_value(v: Value) -> Result<Self, ConfigError> {
        serde_path_to_error::deserialize::<_, Self>(v).map_err(|e| {
            let path = e.path().to_string();
            ConfigError::new("inference", path, e.into_inner().to_string())
        })
    }

    /// Parses the `inference` section from YAML text.
    pub fn from_yaml(text: &str) -> Result<Self, ConfigError> {
        let v: Value = yaml_serde::from_str(text)
            .map_err(|e| ConfigError::new("inference", "", e.to_string()))?;
        Self::from_value(v)
    }
}

/// A role name: `[a-z0-9_-]{1,64}`, optionally scoped to a pack as `<pack>/<role>`.
pub fn check_role_name(name: &str) -> Result<(), String> {
    let seg_ok = |s: &str| {
        !s.is_empty()
            && s.len() <= 64
            && s.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
    };
    let ok = match name.split_once('/') {
        Some((pack, role)) => seg_ok(pack) && seg_ok(role),
        None => seg_ok(name),
    };
    if ok {
        Ok(())
    } else {
        Err("a role name is [a-z0-9_-]{1,64}, optionally `<pack>/<role>`".into())
    }
}

pub fn endpoint_base(endpoint: &str) -> Result<Url, String> {
    let mut url = Url::parse(endpoint.trim()).map_err(|_| "not a valid URL".to_owned())?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err("the scheme must be http or https".into());
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err("the endpoint must not have a query or fragment".into());
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("the endpoint must not contain credentials; use credential_ref".into());
    }
    let mut path = url.path().trim_end_matches('/').to_owned();
    if let Some(stripped) = path.strip_suffix("/v1") {
        path = stripped.to_owned();
    }
    url.set_path(&path);
    Ok(url)
}

fn usd_ok(v: f64) -> bool {
    v.is_finite() && (0.0..=1_000_000.0).contains(&v)
}

impl InferenceConfig {
    pub fn role_access(&self, role: &str) -> crate::grant::RoleAccess {
        if crate::grant::is_reserved_role(role) || self.gate_only_roles.contains(role) {
            crate::grant::RoleAccess::GateOnly
        } else {
            crate::grant::RoleAccess::Open
        }
    }

    pub fn reject_reserved_roles(&self) -> Result<(), Vec<ConfigError>> {
        let errs: Vec<ConfigError> = self
            .roles
            .keys()
            .filter(|r| crate::grant::is_reserved_role(r))
            .map(|r| {
                ConfigError::new(
                    format!("inference.roles[{r}]"),
                    "",
                    format!(
                        "role names starting with {} are reserved for escalation stages",
                        crate::grant::RESERVED_ROLE_PREFIX
                    ),
                )
            })
            .collect();
        if errs.is_empty() { Ok(()) } else { Err(errs) }
    }

    pub fn validate(&self) -> Result<(), Vec<ConfigError>> {
        let mut errs = Vec::new();
        let p_section = |id: &str| format!("inference.providers[{id}]");
        for (id, p) in &self.providers {
            if ProviderId::new(id.clone()).is_err() {
                errs.push(ConfigError::new(
                    p_section(id),
                    "",
                    "a provider id is 1-64 characters of [a-z0-9_-]",
                ));
            }
            if let Err(m) = endpoint_base(&p.endpoint) {
                // TLS is enforced against the resolved address class at activation: every
                // non-loopback endpoint must use https.
                errs.push(ConfigError::new(p_section(id), "endpoint", m));
            }
            for (model, price) in &p.pricing {
                if !usd_ok(price.input_usd_per_mtok) || !usd_ok(price.output_usd_per_mtok) {
                    errs.push(ConfigError::new(
                        p_section(id),
                        format!("pricing.{model}"),
                        "prices must be finite, non-negative USD per million tokens",
                    ));
                }
            }
            if p.kind == ProviderType::Anthropic && p.stream == Some(true) {
                errs.push(ConfigError::new(
                    p_section(id),
                    "stream",
                    "streaming is not supported for anthropic providers in this build",
                ));
            }
            for (field, v) in [
                ("max_stream_bytes", p.max_stream_bytes),
                ("max_line_bytes", p.max_line_bytes),
            ] {
                if v == Some(0) {
                    errs.push(ConfigError::new(p_section(id), field, "must be positive"));
                }
            }
            if p.max_response_bytes == Some(0) {
                errs.push(ConfigError::new(
                    p_section(id),
                    "max_response_bytes",
                    "must be positive",
                ));
            }
            if p.max_concurrency == Some(0) {
                errs.push(ConfigError::new(
                    p_section(id),
                    "max_concurrency",
                    "must be positive",
                ));
            }
            if let Some(r) = p.requests_per_second
                && !(r.is_finite() && r > 0.0)
            {
                errs.push(ConfigError::new(
                    p_section(id),
                    "requests_per_second",
                    "must be a positive number",
                ));
            }
            if let Some(q) = &p.qos {
                for (field, v) in [
                    ("urgent", &q.urgent),
                    ("interactive", &q.interactive),
                    ("background", &q.background),
                ] {
                    if !QOS_CLASSES.contains(&v.as_str()) {
                        errs.push(ConfigError::new(
                            p_section(id),
                            format!("qos.{field}"),
                            format!("{v:?} is not a Superfluid QoS class ({QOS_CLASSES:?})"),
                        ));
                    }
                }
            }
            for (m, mc) in &p.models {
                if mc.capabilities.is_empty() && p.kind != ProviderType::Superfluid {
                    errs.push(ConfigError::new(
                        p_section(id),
                        format!("models.{m}.capabilities"),
                        "declare at least one capability",
                    ));
                }
            }
        }

        // A credential is bound to one destination: two providers may share a reference only when
        // they name the same endpoint origin.
        let mut bound: BTreeMap<String, (String, String)> = BTreeMap::new();
        for (id, p) in &self.providers {
            let (Some(r), Ok(url)) = (&p.credential_ref, endpoint_base(&p.endpoint)) else {
                continue;
            };
            let origin = url.origin().ascii_serialization();
            match bound.get(&r.to_string()) {
                Some((other, o)) if *o != origin => errs.push(ConfigError::new(
                    p_section(id),
                    "credential_ref",
                    format!(
                        "{r} is already bound to provider {other:?} at {o}; a credential is \
                         used with one destination only"
                    ),
                )),
                Some(_) => {}
                None => {
                    bound.insert(r.to_string(), (id.clone(), origin));
                }
            }
        }

        for r in &self.gate_only_roles {
            if !self.roles.contains_key(r) {
                errs.push(ConfigError::new(
                    "inference",
                    "gate_only_roles",
                    format!("{r:?} is not a configured role"),
                ));
            }
        }

        let cost_governed = self.budgets.max_request_cost_usd.is_some()
            || self.budgets.max_hosted_cost_usd_per_tenant_day.is_some();
        for (field, v) in [
            ("max_request_cost_usd", self.budgets.max_request_cost_usd),
            (
                "max_hosted_cost_usd_per_tenant_day",
                self.budgets.max_hosted_cost_usd_per_tenant_day,
            ),
        ] {
            if let Some(v) = v
                && !usd_ok(v)
            {
                errs.push(ConfigError::new(
                    "inference.budgets",
                    field,
                    "must be a finite, non-negative USD amount",
                ));
            }
        }

        for (role, r) in &self.roles {
            let section = format!("inference.roles[{role}]");
            if let Err(m) = check_role_name(role) {
                errs.push(ConfigError::new(section.clone(), "", m));
            }
            for c in &r.requires {
                if matches!(c, Capability::Classification | Capability::Batching) {
                    errs.push(ConfigError::new(
                        section.clone(),
                        "requires",
                        format!(
                            "capability {c} is not supported in this build (no adapter implements \
                             it); remove it from the role"
                        ),
                    ));
                }
            }
            let required: BTreeSet<Capability> = r.requires.iter().copied().collect();
            let mut seen = BTreeSet::new();
            for (i, route) in std::iter::once(&r.primary).chain(&r.fallback).enumerate() {
                let field = if i == 0 {
                    "primary".to_owned()
                } else {
                    format!("fallback[{}]", i - 1)
                };
                if !seen.insert(route.clone()) {
                    errs.push(ConfigError::new(
                        section.clone(),
                        field.clone(),
                        "route listed twice",
                    ));
                }
                let Some(p) = self.providers.get(&route.provider) else {
                    errs.push(ConfigError::new(
                        section.clone(),
                        field.clone(),
                        format!("unknown provider {:?}", route.provider),
                    ));
                    continue;
                };
                if route.model.trim().is_empty() || route.model.len() > 256 {
                    errs.push(ConfigError::new(
                        section.clone(),
                        field.clone(),
                        "model id must be 1-256 characters",
                    ));
                }
                let declared = p.models.get(&route.model);
                match (p.kind, declared) {
                    (ProviderType::OpenaiCompatible | ProviderType::Anthropic, None) => {
                        errs.push(ConfigError::new(
                            section.clone(),
                            field.clone(),
                            format!(
                                "model {:?} is not declared under providers.{}.models; \
                                 {} providers do not report capabilities, so they must be declared",
                                route.model,
                                route.provider,
                                ProviderKind::from(p.kind).as_str()
                            ),
                        ));
                    }
                    (_, Some(mc)) => {
                        let have: BTreeSet<Capability> = mc.capabilities.iter().copied().collect();
                        let missing: Vec<_> = required.difference(&have).collect();
                        let discovered_only =
                            p.kind == ProviderType::Superfluid && mc.capabilities.is_empty();
                        if !missing.is_empty() && !discovered_only {
                            errs.push(ConfigError::new(
                                section.clone(),
                                field.clone(),
                                format!(
                                    "{}/{} lacks required capabilities {:?}",
                                    route.provider, route.model, missing
                                ),
                            ));
                        }
                        if let (Some(limit), Some(ctx)) = (r.max_output_tokens, mc.context_limit)
                            && u64::from(limit) >= ctx
                        {
                            errs.push(ConfigError::new(
                                section.clone(),
                                "max_output_tokens",
                                format!(
                                    "{limit} output tokens do not fit {}/{}'s {ctx}-token context",
                                    route.provider, route.model
                                ),
                            ));
                        }
                    }
                    (ProviderType::Superfluid, None) => {}
                }
                if cost_governed
                    && p.trust_zone == TrustZoneConfig::ExternalHosted
                    && !p.pricing.contains_key(&route.model)
                {
                    errs.push(ConfigError::new(
                        section.clone(),
                        field.clone(),
                        format!(
                            "hosted model {}/{} has no price entry; a hosted model without a \
                             price is ineligible for any route governed by a cost budget",
                            route.provider, route.model
                        ),
                    ));
                }
            }
        }

        for (pid, pol) in &self.policies {
            let section = format!("inference.policies[{pid}]");
            if let Some(list) = &pol.allowed_providers {
                for p in list {
                    if !self.providers.contains_key(p) {
                        errs.push(ConfigError::new(
                            section.clone(),
                            "allowed_providers",
                            format!("unknown provider {p:?}"),
                        ));
                    }
                }
            }
            for (i, pr) in pol.projections.iter().flatten().enumerate() {
                if pr.keep_fields.is_empty() || pr.sources.is_empty() || pr.id.is_empty() {
                    errs.push(ConfigError::new(
                        section.clone(),
                        format!("projections[{i}]"),
                        "a projection needs an id, sources and keep_fields",
                    ));
                }
                for s in &pr.sources {
                    if !SOURCE_KINDS.contains(&s.as_str()) {
                        errs.push(ConfigError::new(
                            section.clone(),
                            format!("projections[{i}].sources"),
                            format!("{s:?} is not a part source kind ({SOURCE_KINDS:?})"),
                        ));
                    }
                }
            }
        }

        let s = &self.scheduling;
        if s.max_in_flight == 0 {
            errs.push(ConfigError::new(
                "inference.scheduling",
                "max_in_flight",
                "must be positive",
            ));
        } else if s.reserved_urgent >= s.max_in_flight {
            errs.push(ConfigError::new(
                "inference.scheduling",
                "reserved_urgent",
                "must leave at least one slot for non-urgent work",
            ));
        }
        for (q, c) in [
            ("urgent", s.urgent),
            ("interactive", s.interactive),
            ("background", s.background),
        ] {
            if c.capacity == 0 {
                errs.push(ConfigError::new(
                    "inference.scheduling",
                    format!("{q}.capacity"),
                    "must be positive",
                ));
            }
        }
        let e = &self.estimator;
        if !(e.budget_bytes_per_token.is_finite() && e.budget_bytes_per_token >= 1.0)
            || !(e.context_bytes_per_token.is_finite() && e.context_bytes_per_token >= 1.0)
        {
            errs.push(ConfigError::new(
                "inference.estimator",
                "",
                "bytes per token must be at least 1.0",
            ));
        }
        if let Some(r) = self.budgets.requests_per_second
            && !(r.is_finite() && r > 0.0)
        {
            errs.push(ConfigError::new(
                "inference.budgets",
                "requests_per_second",
                "must be a positive number",
            ));
        }
        if errs.is_empty() { Ok(()) } else { Err(errs) }
    }
}

/// Superfluid QoS class names (`docs/features/scheduling.md`).
pub const QOS_CLASSES: &[&str] = &["interactive", "completion", "agent", "background"];

/// Part source kinds a projection may name.
pub const SOURCE_KINDS: &[&str] = &[
    "evidence",
    "entity_state",
    "detector_signal",
    "static_prompt",
    "tool_result",
    "model_output",
];
