//! Detector registry: build a detector from a type name and a JSON config, and describe the
//! available types (with JSON Schemas of their configs, for the dashboard's monitor editor).

use std::collections::BTreeMap;

use serde::de::DeserializeOwned;
use sfd_contracts::DetectorId;
use sfd_plugins::Detector;

use crate::config::{ConfigError, from_json};
use crate::detectors::{
    BaselineDeviationConfig, ChangePointConfig, FanOutConfig, NoveltyConfig, PeriodicityConfig,
    RateConfig, StabilityConfig, ThresholdConfig, baseline_deviation, change_point, fan_out,
    novelty, periodicity, rate, stability, threshold,
};

type BuildFn = fn(DetectorId, &serde_json::Value) -> Result<Box<dyn Detector>, ConfigError>;
type NormalizeFn = fn(&serde_json::Value) -> Result<serde_json::Value, ConfigError>;

/// A config resolved against its detector type (for the dashboard and the monitor compiler).
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct ResolvedConfig {
    pub detector_type: String,
    pub implementation_version: String,
    pub config_hash: String,
    pub version: String,
    pub config: Option<serde_json::Value>,
}

/// A registered detector type.
#[derive(Clone)]
pub struct DetectorType {
    pub name: &'static str,
    pub version: &'static str,
    pub description: &'static str,
    pub condition: bool,
    pub schema: fn() -> serde_json::Value,
    pub build: BuildFn,
}

/// What [`Registry::types`] lists.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct DetectorTypeInfo {
    pub name: &'static str,
    pub version: &'static str,
    pub implementation_version: &'static str,
    pub description: &'static str,
    pub condition: bool,
    pub config_schema: serde_json::Value,
}

/// Detector types by name.
#[derive(Clone, Default)]
pub struct Registry {
    types: BTreeMap<&'static str, DetectorType>,
    normalizers: BTreeMap<&'static str, NormalizeFn>,
}

fn normalize_with<T>(
    v: &serde_json::Value,
    f: fn(&T) -> Result<T, ConfigError>,
) -> Result<serde_json::Value, ConfigError>
where
    T: DeserializeOwned + serde::Serialize,
{
    let cfg: T = from_json(v)?;
    serde_json::to_value(f(&cfg)?).map_err(|e| ConfigError::new(".", e.to_string()))
}

fn schema_of<T: schemars::JsonSchema>() -> serde_json::Value {
    schemars::schema_for!(T).to_value()
}

fn build_with<T, D, F>(
    id: DetectorId,
    v: &serde_json::Value,
    f: F,
) -> Result<Box<dyn Detector>, ConfigError>
where
    T: DeserializeOwned,
    D: Detector,
    F: FnOnce(&T, DetectorId) -> Result<D, ConfigError>,
{
    let cfg: T = from_json(v)?;
    Ok(Box::new(f(&cfg, id)?))
}

impl Registry {
    pub fn empty() -> Self {
        Self::default()
    }

    /// All built-in detector types.
    pub fn builtin() -> Self {
        let mut r = Self::empty();
        r.register(DetectorType {
            name: baseline_deviation::TYPE_NAME,
            version: baseline_deviation::VERSION,
            description: "A window aggregate deviates from the key's own (optionally seasonal) baseline by a robust z-score and/or relative change, sustained for a configured time.",
            condition: false,
            schema: schema_of::<BaselineDeviationConfig>,
            build: |id, v| build_with(id, v, BaselineDeviationConfig::build),
        });
        r.register(DetectorType {
            name: threshold::TYPE_NAME,
            version: threshold::VERSION,
            description: "A window aggregate is above and/or below a static bound, sustained for a configured time.",
            condition: false,
            schema: schema_of::<ThresholdConfig>,
            build: |id, v| build_with(id, v, ThresholdConfig::build),
        });
        r.register(DetectorType {
            name: rate::TYPE_NAME,
            version: rate::VERSION,
            description: "Events (or distinct values) per window per key exceed a static ceiling or a multiple of the key's baseline rate.",
            condition: false,
            schema: schema_of::<RateConfig>,
            build: |id, v| build_with(id, v, RateConfig::build),
        });
        r.register(DetectorType {
            name: change_point::TYPE_NAME,
            version: change_point::VERSION,
            description: "A sustained level shift in a key's series (two-sided CUSUM), distinct from a single-window spike.",
            condition: false,
            schema: schema_of::<ChangePointConfig>,
            build: |id, v| build_with(id, v, ChangePointConfig::build),
        });
        r.register(DetectorType {
            name: stability::TYPE_NAME,
            version: stability::VERSION,
            description: "Condition: a signal stayed within a relative tolerance of its baseline or previous window (holds / violated / unknown per window).",
            condition: true,
            schema: schema_of::<StabilityConfig>,
            build: |id, v| build_with(id, v, StabilityConfig::build),
        });
        r.register(DetectorType {
            name: novelty::TYPE_NAME,
            version: novelty::VERSION,
            description: "The first time a value is seen for a key (new destination for a host, new device for an account), after a learning period.",
            condition: false,
            schema: schema_of::<NoveltyConfig>,
            build: |id, v| build_with(id, v, NoveltyConfig::build),
        });
        r.register(DetectorType {
            name: periodicity::TYPE_NAME,
            version: periodicity::VERSION,
            description: "Regular recurring events between a pair of entities (beaconing): low variation of inter-arrival times, tolerant of jitter and missed beats.",
            condition: false,
            schema: schema_of::<PeriodicityConfig>,
            build: |id, v| build_with(id, v, PeriodicityConfig::build),
        });
        r.register(DetectorType {
            name: fan_out::TYPE_NAME,
            version: fan_out::VERSION,
            description: "One key spreads over many distinct values (a scan), many field values on few values (a port scan), many events on few values (a flood), or keeps hitting one value window after window; one observation per episode, bounded state whatever the key touches.",
            condition: false,
            schema: schema_of::<FanOutConfig>,
            build: |id, v| build_with(id, v, FanOutConfig::build),
        });
        let normalizers: [(&'static str, NormalizeFn); 8] = [
            (baseline_deviation::TYPE_NAME, |v| {
                normalize_with(v, BaselineDeviationConfig::normalized)
            }),
            (threshold::TYPE_NAME, |v| {
                normalize_with(v, ThresholdConfig::normalized)
            }),
            (rate::TYPE_NAME, |v| {
                normalize_with(v, RateConfig::normalized)
            }),
            (change_point::TYPE_NAME, |v| {
                normalize_with(v, ChangePointConfig::normalized)
            }),
            (stability::TYPE_NAME, |v| {
                normalize_with(v, StabilityConfig::normalized)
            }),
            (novelty::TYPE_NAME, |v| {
                normalize_with(v, NoveltyConfig::normalized)
            }),
            (periodicity::TYPE_NAME, |v| {
                normalize_with(v, PeriodicityConfig::normalized)
            }),
            (fan_out::TYPE_NAME, |v| {
                normalize_with(v, FanOutConfig::normalized)
            }),
        ];
        r.normalizers.extend(normalizers);
        r
    }

    pub fn resolve(
        &self,
        type_name: &str,
        config: &serde_json::Value,
    ) -> Result<ResolvedConfig, ConfigError> {
        let t = self.lookup(type_name)?;
        let (version, normalized) = match self.normalizers.get(type_name) {
            Some(n) => {
                (t.build)(DetectorId::new("resolve").expect("valid id"), config)?;
                let normalized = n(config)?;
                (
                    crate::version::versioned(t.version, &normalized),
                    Some(normalized),
                )
            }
            None => {
                let d = (t.build)(DetectorId::new("resolve").expect("valid id"), config)?;
                (d.descriptor().version.clone(), None)
            }
        };
        let (implementation, hash) = crate::version::split_version(&version);
        Ok(ResolvedConfig {
            detector_type: type_name.to_string(),
            implementation_version: implementation.to_string(),
            config_hash: hash.unwrap_or_default().to_string(),
            config: normalized,
            version,
        })
    }

    /// [`Self::resolve`] for a monitor-style object with an inline `detector` field.
    pub fn resolve_inline(
        &self,
        config: &serde_json::Value,
    ) -> Result<ResolvedConfig, ConfigError> {
        let (name, rest) = split_inline(config)?;
        self.resolve(&name, &rest)
    }

    fn lookup(&self, type_name: &str) -> Result<&DetectorType, ConfigError> {
        self.types.get(type_name).ok_or_else(|| {
            ConfigError::new(
                "detector",
                format!(
                    "unknown detector type {type_name:?}; available: {}",
                    self.types.keys().copied().collect::<Vec<_>>().join(", ")
                ),
            )
        })
    }

    /// Adds or replaces a type.
    pub fn register(&mut self, t: DetectorType) {
        self.types.insert(t.name, t);
    }

    pub fn get(&self, name: &str) -> Option<&DetectorType> {
        self.types.get(name)
    }

    /// Builds a detector of type `type_name` with `config`.
    pub fn create(
        &self,
        type_name: &str,
        id: DetectorId,
        config: &serde_json::Value,
    ) -> Result<Box<dyn Detector>, ConfigError> {
        (self.lookup(type_name)?.build)(id, config)
    }

    pub fn create_inline(
        &self,
        id: DetectorId,
        config: &serde_json::Value,
    ) -> Result<Box<dyn Detector>, ConfigError> {
        let (name, rest) = split_inline(config)?;
        self.create(&name, id, &rest)
    }

    /// Available types in name order, with their config schemas.
    pub fn types(&self) -> Vec<DetectorTypeInfo> {
        self.types
            .values()
            .map(|t| DetectorTypeInfo {
                name: t.name,
                version: t.version,
                implementation_version: t.version,
                description: t.description,
                condition: t.condition,
                config_schema: (t.schema)(),
            })
            .collect()
    }
}

fn split_inline(config: &serde_json::Value) -> Result<(String, serde_json::Value), ConfigError> {
    let mut obj = config
        .as_object()
        .cloned()
        .ok_or_else(|| ConfigError::new(".", "expected an object"))?;
    let name = match obj.remove("detector") {
        Some(serde_json::Value::String(s)) => s,
        Some(_) => return Err(ConfigError::new("detector", "expected a string")),
        None => return Err(ConfigError::new("detector", "missing field `detector`")),
    };
    Ok((name, serde_json::Value::Object(obj)))
}
