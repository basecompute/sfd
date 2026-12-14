use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{Map, Value};
use sfd_findings::SinkRoute;

use crate::config::DurationSetting;

/// Output types this build can run (`sfd_connectors::output::SUPPORTED_TYPES`).
pub const SUPPORTED_OUTPUT_TYPES: &[&str] = sfd_connectors::output::SUPPORTED_TYPES;

const ROUTE_ONLY_KEYS: &[&str] = &[
    "packs",
    "types",
    "events",
    "deliver_preliminary",
    "deliver_likely_benign",
];

fn with_path<T: serde::de::DeserializeOwned>(v: Value) -> Result<T, String> {
    serde_path_to_error::deserialize::<_, T>(v).map_err(|e| {
        let path = e.path().to_string();
        crate::config::join_error_path(&path, e.into_inner().to_string())
    })
}

#[derive(Debug, Clone, PartialEq)]
pub struct OutputConfig {
    pub id: sfd_contracts::SinkId,
    pub kind: String,
    pub definition: Value,
    pub route: SinkRoute,
    pub enabled: bool,
}

impl OutputConfig {
    /// Every `secret://` reference in the definition.
    pub fn secret_refs(&self) -> Vec<String> {
        fn walk(v: &Value, out: &mut Vec<String>) {
            match v {
                Value::String(s) if s.starts_with("secret://") => out.push(s.clone()),
                Value::Array(a) => a.iter().for_each(|x| walk(x, out)),
                Value::Object(m) => m.values().for_each(|x| walk(x, out)),
                _ => {}
            }
        }
        let mut out = Vec::new();
        walk(&self.definition, &mut out);
        out
    }
}

impl<'de> Deserialize<'de> for OutputConfig {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let map = Map::<String, Value>::deserialize(d)?;
        let id = match map.get("id") {
            Some(Value::String(s)) => s.clone(),
            Some(other) => {
                return Err(D::Error::custom(format!(
                    "output id must be a string, found {other}"
                )));
            }
            None => return Err(D::Error::custom("output is missing `id`")),
        };
        let ctx = |m: String| D::Error::custom(format!("output {id:?}: {m}"));
        let sink_id = sfd_contracts::SinkId::new(id.clone()).map_err(|e| ctx(e.to_string()))?;
        let kind = match map.get("type") {
            Some(Value::String(t)) if SUPPORTED_OUTPUT_TYPES.contains(&t.as_str()) => t.clone(),
            Some(Value::String(t)) => {
                return Err(ctx(format!(
                    "output type {t:?} is not supported in this build (supported: {})",
                    SUPPORTED_OUTPUT_TYPES.join(", ")
                )));
            }
            Some(other) => return Err(ctx(format!("`type` must be a string, found {other}"))),
            None => {
                return Err(ctx(format!(
                    "missing `type` (one of {})",
                    SUPPORTED_OUTPUT_TYPES.join(", ")
                )));
            }
        };
        let mut definition = map;
        let enabled = match definition.remove("enabled") {
            None => true,
            Some(Value::Bool(b)) => b,
            Some(other) => {
                return Err(ctx(format!(
                    "`enabled` must be true or false, found {other}"
                )));
            }
        };
        let mut route = Map::new();
        route.insert("sink".into(), Value::String(id.clone()));
        if let Some(v) = definition.get("min_severity") {
            route.insert("min_severity".into(), v.clone());
        }
        for k in ROUTE_ONLY_KEYS {
            if let Some(v) = definition.remove(*k) {
                route.insert((*k).into(), v);
            }
        }
        let route: SinkRoute = with_path(Value::Object(route)).map_err(ctx)?;
        Ok(OutputConfig {
            id: sink_id,
            kind,
            definition: Value::Object(definition),
            route,
            enabled,
        })
    }
}

impl Serialize for OutputConfig {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::Error as _;
        let mut map = match &self.definition {
            Value::Object(m) => m.clone(),
            _ => return Err(S::Error::custom("output definition must be a map")),
        };
        let route = match serde_json::to_value(&self.route).map_err(S::Error::custom)? {
            Value::Object(m) => m,
            _ => return Err(S::Error::custom("route must serialise to a map")),
        };
        for (k, v) in route {
            if k == "sink" {
                continue;
            }
            map.insert(k, v);
        }
        if !self.enabled {
            map.insert("enabled".into(), Value::Bool(false));
        }
        Value::Object(map).serialize(s)
    }
}

/// One enabled pack.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackEntry {
    pub id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PacksConfig {
    pub directory: PathBuf,
    pub enabled: Vec<PackEntry>,
    pub recommended_routes: RecommendedRoutes,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub cross_pack_reads: BTreeMap<String, Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule_limits: Option<sfd_rules::Limits>,
}

impl PacksConfig {
    pub fn effective_rule_limits(&self) -> sfd_rules::Limits {
        self.rule_limits.clone().unwrap_or_default()
    }

    /// `rule_limits` above the rules crate's hard ceilings.
    pub fn rule_limits_problems(&self) -> Vec<String> {
        match self.rule_limits.as_ref().map(sfd_rules::Limits::validate) {
            Some(Err(e)) => vec![format!("packs.rule_limits: {e}")],
            _ => Vec::new(),
        }
    }

    pub fn cross_pack_grants(&self) -> sfd_packs::CrossPackGrants {
        sfd_packs::CrossPackGrants {
            reads: self
                .cross_pack_reads
                .iter()
                .filter_map(|(p, sigs)| {
                    Some((
                        sfd_contracts::PackId::new(p.clone()).ok()?,
                        sigs.iter()
                            .filter_map(|s| sfd_contracts::SignalType::new(s.clone()).ok())
                            .collect(),
                    ))
                })
                .collect(),
        }
    }

    /// Invalid pack ids or signal types in `cross_pack_reads`.
    pub fn cross_pack_problems(&self) -> Vec<String> {
        let mut out = Vec::new();
        for (p, sigs) in &self.cross_pack_reads {
            if sfd_contracts::PackId::new(p.clone()).is_err() {
                out.push(format!(
                    "packs.cross_pack_reads: {p:?} is not a valid pack id"
                ));
            }
            for sig in sigs {
                if sfd_contracts::SignalType::new(sig.clone()).is_err() {
                    out.push(format!(
                        "packs.cross_pack_reads.{p}: {sig:?} is not a valid signal type"
                    ));
                }
            }
        }
        out
    }
}

/// What pack route recommendations may do (spec 9.5: packs recommend, the administrator decides).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecommendedRoutes {
    #[serde(default)]
    pub mode: RecommendedRoutesMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sinks: Option<Vec<String>>,
    #[serde(default = "default_floor")]
    pub min_severity_floor: sfd_contracts::Severity,
}

fn default_floor() -> sfd_contracts::Severity {
    sfd_contracts::Severity::Info
}

impl Default for RecommendedRoutes {
    fn default() -> Self {
        Self {
            mode: RecommendedRoutesMode::Ignore,
            sinks: None,
            min_severity_floor: default_floor(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecommendedRoutesMode {
    #[default]
    Ignore,
    Allow,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PacksMap {
    #[serde(default = "default_packs_dir")]
    directory: PathBuf,
    #[serde(default)]
    enabled: Vec<PackEntry>,
    #[serde(default)]
    recommended_routes: RecommendedRoutes,
    #[serde(default)]
    cross_pack_reads: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    rule_limits: Option<sfd_rules::Limits>,
}

pub fn default_packs_dir() -> PathBuf {
    PathBuf::from("packs")
}

impl<'de> Deserialize<'de> for PacksConfig {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        match Value::deserialize(d)? {
            v @ Value::Array(_) => Ok(PacksConfig {
                directory: default_packs_dir(),
                enabled: with_path(v).map_err(D::Error::custom)?,
                recommended_routes: RecommendedRoutes::default(),
                cross_pack_reads: BTreeMap::new(),
                rule_limits: None,
            }),
            v @ Value::Object(_) => {
                let m: PacksMap = with_path(v).map_err(D::Error::custom)?;
                Ok(PacksConfig {
                    directory: m.directory,
                    enabled: m.enabled,
                    recommended_routes: m.recommended_routes,
                    cross_pack_reads: m.cross_pack_reads,
                    rule_limits: m.rule_limits,
                })
            }
            other => Err(D::Error::custom(format!(
                "expected a list of `{{id: <pack>}}` or a map {{directory, enabled}}, found {other}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct EgressConfig {
    pub allow: Vec<sfd_connectors::egress::EgressRule>,
}

pub type SecretsConfig = sfd_connectors::secret::SecretStoreConfig;

/// The `delivery` section: delivery worker tuning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DeliveryConfig {
    pub call_timeout: DurationSetting,
    pub base_backoff: DurationSetting,
    pub max_backoff: DurationSetting,
    pub max_attempts: u32,
    pub breaker_failures: u32,
    pub breaker_cooldown: DurationSetting,
    pub max_in_flight_per_sink: u32,
    pub idle_poll: DurationSetting,
}

impl Default for DeliveryConfig {
    fn default() -> Self {
        Self {
            call_timeout: DurationSetting::secs(30),
            base_backoff: DurationSetting::secs(5),
            max_backoff: DurationSetting::secs(15 * 60),
            max_attempts: 10,
            breaker_failures: 5,
            breaker_cooldown: DurationSetting::secs(60),
            max_in_flight_per_sink: 4,
            idle_poll: DurationSetting::secs(1),
        }
    }
}

/// The `web` section: the API and dashboard listener.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct WebConfig {
    pub enabled: bool,
    pub listen: std::net::SocketAddr,
    pub authentication: WebAuthentication,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls: Option<WebTls>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub setup_token: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub allowed_hosts: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub setup_token_ttl: Option<crate::config::DurationSetting>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token_default_lifetime: Option<crate::config::DurationSetting>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token_max_lifetime: Option<crate::config::DurationSetting>,
    pub session: WebSession,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub password: Option<WebPassword>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub trusted_proxies: Vec<std::net::IpAddr>,
    #[serde(skip_serializing_if = "WebTail::is_default")]
    pub tail: WebTail,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub approval_role: Option<sfd_state::Role>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub links: Vec<sfd_api::control::ExternalLink>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct WebTail {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role: Option<sfd_state::Role>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_events_per_second: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_bytes_per_second: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_attribute_bytes: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_backfill: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_per_identity: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_total: Option<usize>,
}

impl WebTail {
    fn is_default(&self) -> bool {
        *self == Self::default()
    }

    /// Applies the configured keys to the API's tail configuration.
    pub fn apply(&self, t: &mut sfd_api::TailConfig) {
        if let Some(r) = self.role {
            t.role = r;
        }
        if let Some(v) = self.max_events_per_second {
            t.max_events_per_second = v;
        }
        if let Some(v) = self.max_bytes_per_second {
            t.max_bytes_per_second = v;
        }
        if let Some(v) = self.max_attribute_bytes {
            t.max_attribute_bytes = v;
        }
        if let Some(v) = self.max_backfill {
            t.max_backfill = v;
        }
        if let Some(v) = self.max_per_identity {
            t.max_per_identity = v;
        }
        if let Some(v) = self.max_total {
            t.max_total = v;
        }
    }
}

impl Default for WebConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            listen: std::net::SocketAddr::from(([127, 0, 0, 1], 8081)),
            authentication: WebAuthentication::Required,
            tls: None,
            setup_token: None,
            allowed_hosts: Vec::new(),
            setup_token_ttl: None,
            token_default_lifetime: None,
            token_max_lifetime: None,
            session: WebSession::default(),
            password: None,
            trusted_proxies: Vec::new(),
            tail: WebTail::default(),
            approval_role: None,
            links: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebAuthentication {
    #[default]
    Required,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebTls {
    pub cert_file: PathBuf,
    pub key_file: PathBuf,
    #[serde(default = "default_tls_reload")]
    pub reload_interval: DurationSetting,
}

fn default_tls_reload() -> DurationSetting {
    DurationSetting::secs(60)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct WebSession {
    pub absolute: DurationSetting,
    pub idle: DurationSetting,
}

impl Default for WebSession {
    fn default() -> Self {
        Self {
            absolute: DurationSetting::secs(12 * 3600),
            idle: DurationSetting::secs(30 * 60),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebPassword {
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

impl WebConfig {
    /// Every problem with the section (empty when valid).
    pub fn validate(&self) -> Vec<String> {
        let link_errors: Vec<String> = self
            .links
            .iter()
            .enumerate()
            .filter_map(|(i, l)| {
                sfd_api::links::validate(l)
                    .err()
                    .map(|e| format!("web.links[{i}] ({:?}): {e}", l.label))
            })
            .collect();
        let mut errs = link_errors;
        if !self.enabled {
            return errs;
        }
        if !self.listen.ip().is_loopback() && self.tls.is_none() {
            errs.push(format!(
                "web.listen {} is not a loopback address: serving the API beyond loopback \
                 requires TLS. Add `web.tls: {{cert_file: ..., key_file: ...}}`, or \
                 listen on 127.0.0.1",
                self.listen
            ));
        }
        if let Some(t) = &self.setup_token
            && !(t.starts_with("secret://") && sfd_connectors::SecretRef::parse(t).is_ok())
        {
            errs.push(
                "web.setup_token must be a secret:// reference (never the token itself)".into(),
            );
        }
        let (abs, idle) = (self.session.absolute.get(), self.session.idle.get());
        let (min, day) = (
            std::time::Duration::from_secs(60),
            std::time::Duration::from_secs(86_400),
        );
        if idle < min || idle > day {
            errs.push("web.session.idle must be between 1m and 24h".into());
        }
        if abs < std::time::Duration::from_secs(300) || abs > 30 * day {
            errs.push("web.session.absolute must be between 5m and 30d".into());
        }
        if idle > abs {
            errs.push("web.session.idle must not exceed web.session.absolute".into());
        }
        if let Some(p) = &self.password
            && let Err(e) = sfd_api::PasswordParams::new(p.memory_kib, p.iterations, p.parallelism)
        {
            errs.push(format!("web.password: {e}"));
        }
        if let Some(t) = &self.tls
            && t.reload_interval.get().is_zero()
        {
            errs.push("web.tls.reload_interval must be greater than zero".into());
        }
        errs
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LiveViewConfig {
    pub enabled: bool,
    pub ring_per_source: usize,
    pub ring_total: usize,
    pub max_rate_per_subscriber: u32,
    pub max_content_classification: sfd_contracts::EffectiveClassification,
}

impl Default for LiveViewConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            ring_per_source: 50,
            ring_total: 500,
            max_rate_per_subscriber: 200,
            max_content_classification: sfd_contracts::EffectiveClassification::Confidential,
        }
    }
}

impl LiveViewConfig {
    /// The tap configuration, excluding `excluded` sources.
    pub fn tap_config(
        &self,
        excluded: impl IntoIterator<Item = String>,
    ) -> sfd_core::tap::TapConfig {
        sfd_core::tap::TapConfig {
            enabled: self.enabled,
            ring_per_source: self.ring_per_source,
            ring_total: self.ring_total,
            max_rate_per_subscriber: self.max_rate_per_subscriber.max(1),
            max_content_classification: self.max_content_classification,
            excluded_sources: excluded
                .into_iter()
                .filter_map(|s| sfd_contracts::SourceId::new(s).ok())
                .collect(),
            ..sfd_core::tap::TapConfig::default()
        }
    }
}

/// `incidents`: the deterministic linker that groups related open findings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct IncidentsConfig {
    pub enabled: bool,
    pub window: sfd_connectors::ConfigDuration,
    pub max_members: u32,
}

impl Default for IncidentsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            window: sfd_connectors::ConfigDuration::secs(sfd_state::DEFAULT_INCIDENT_WINDOW_SECS),
            max_members: sfd_state::DEFAULT_MAX_INCIDENT_MEMBERS,
        }
    }
}

impl IncidentsConfig {
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }

    pub fn validate(&self) -> Vec<String> {
        let mut errs = Vec::new();
        let secs = self.window.0.as_secs();
        if !(60..=sfd_state::MAX_INCIDENT_WINDOW_SECS).contains(&secs) {
            errs.push("incidents.window: must be within 1m..30d".to_owned());
        }
        if !(2..=sfd_state::MAX_INCIDENT_MEMBERS).contains(&self.max_members) {
            errs.push("incidents.max_members: must be within 2..256".to_owned());
        }
        errs
    }

    pub fn settings(&self) -> sfd_state::IncidentSettings {
        sfd_state::IncidentSettings {
            enabled: self.enabled,
            window_seconds: self.window.0.as_secs(),
            max_members: self.max_members,
        }
    }
}

/// Stores the linker's settings where the finding write path reads them.
pub async fn apply_incident_settings(
    store: &sfd_state::Store,
    tenant: &sfd_contracts::TenantId,
    c: &IncidentsConfig,
) -> Result<(), sfd_state::StateError> {
    let want = c.settings();
    {
        let mut conn = store.read().await?;
        if sfd_state::Incidents::settings(&mut conn, tenant).await? == want {
            return Ok(());
        }
    }
    let mut tx = store.begin_write_as("incidents.settings").await?;
    sfd_state::Incidents::configure(&mut tx, tenant, want).await?;
    tx.commit().await
}
