//! Construction by type name and JSON configuration, for the pack loader.

use serde::Deserialize;
use serde_json::Value as Json;
use sfd_contracts::DetectorId;
use sfd_plugins::Detector;

use crate::detector::{DEFAULT_STATE_RETENTION, RuleDetector};
use crate::error::LoadError;
use crate::field::parse_duration;
use crate::limits::Limits;
use crate::rule::{RuleDef, RuleOrigin, RuleSet};
use crate::sigma::{self, SigmaMapping};

/// The type name under which [`RuleDetector`] is registered.
pub const CEL_RULES_TYPE: &str = "cel-rules";

/// Type names this crate can construct.
pub const DETECTOR_TYPES: &[&str] = &[CEL_RULES_TYPE];

/// A detector factory: JSON configuration in, detector out.
pub type DetectorFactory = fn(&Json) -> Result<Box<dyn Detector>, RegistryError>;

#[derive(Debug, thiserror::Error)]
pub enum RegistryError {
    #[error("unknown detector type `{0}`")]
    UnknownType(String),
    #[error("invalid configuration: {0}")]
    Config(String),
    #[error("rule errors: {0}")]
    Rules(#[from] LoadError),
    #[error("{rejected} sigma rule(s) rejected and `require_all` is set: {details}")]
    SigmaRejected { rejected: usize, details: String },
}

/// The configuration of a `cel-rules` detector.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleDetectorConfig {
    pub id: String,
    #[serde(default = "default_version")]
    pub version: String,
    #[serde(default)]
    pub rules: Vec<Json>,
    #[serde(default)]
    pub sigma: Option<SigmaConfig>,
    #[serde(default)]
    pub limits: Limits,
    #[serde(default)]
    pub state_retention: Option<String>,
    #[serde(default)]
    pub max_future_skew: Option<String>,
    #[serde(default)]
    pub deployment_limits: Option<Limits>,
}

fn default_version() -> String {
    "1".into()
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SigmaConfig {
    pub rules: Vec<String>,
    pub mapping: SigmaMapping,
    #[serde(default)]
    pub require_all: bool,
}

/// The factory for a type name.
pub fn factory(type_name: &str) -> Option<DetectorFactory> {
    match type_name {
        CEL_RULES_TYPE => Some(|cfg| Ok(Box::new(build_rule_detector(cfg)?))),
        _ => None,
    }
}

/// Builds a detector of `type_name` from its JSON configuration.
pub fn create_detector(type_name: &str, config: &Json) -> Result<Box<dyn Detector>, RegistryError> {
    let f = factory(type_name).ok_or_else(|| RegistryError::UnknownType(type_name.to_owned()))?;
    f(config)
}

pub fn build_rule_detector(config: &Json) -> Result<RuleDetector, RegistryError> {
    let cfg: RuleDetectorConfig =
        serde_json::from_value(config.clone()).map_err(|e| RegistryError::Config(e.to_string()))?;
    let id = DetectorId::new(cfg.id.as_str()).map_err(|e| RegistryError::Config(e.to_string()))?;
    let retention = match &cfg.state_retention {
        None => DEFAULT_STATE_RETENTION,
        Some(s) => {
            parse_duration(s).map_err(|e| RegistryError::Config(format!("state_retention: {e}")))?
        }
    };
    cfg.limits.validate().map_err(RegistryError::Config)?;
    let limits = match &cfg.deployment_limits {
        Some(ceiling) => {
            ceiling
                .validate()
                .map_err(|e| RegistryError::Config(format!("deployment_limits: {e}")))?;
            cfg.limits.clamp_to(ceiling)
        }
        None => cfg.limits.clone(),
    };
    let future_skew = match &cfg.max_future_skew {
        None => crate::detector::DEFAULT_MAX_FUTURE_SKEW,
        Some(s) => {
            parse_duration(s).map_err(|e| RegistryError::Config(format!("max_future_skew: {e}")))?
        }
    };

    let mut defs: Vec<(RuleDef, RuleOrigin)> = Vec::new();
    let mut errors = Vec::new();
    for (i, v) in cfg.rules.into_iter().enumerate() {
        let rid = v.get("id").and_then(Json::as_str).map(str::to_owned);
        match serde_json::from_value::<RuleDef>(v) {
            Ok(d) => defs.push((d, RuleOrigin::Native)),
            Err(e) => errors.push(crate::error::RuleError::rule(
                i,
                rid.as_deref(),
                crate::error::Location::Rule,
                e.to_string(),
            )),
        }
    }
    if !errors.is_empty() {
        return Err(LoadError { errors }.into());
    }

    let mut report = None;
    if let Some(sc) = &cfg.sigma {
        let (accepted, rep) =
            sigma::translate(&sc.rules, &sc.mapping, &limits).map_err(RegistryError::Config)?;
        for r in &rep.rejected {
            tracing::warn!(
                index = r.index,
                sigma_id = r.sigma_id.as_deref().unwrap_or(""),
                title = r.title.as_deref().unwrap_or(""),
                reasons = %r.reasons.iter().map(ToString::to_string).collect::<Vec<_>>().join("; "),
                "sigma rule rejected"
            );
        }
        if sc.require_all && !rep.rejected.is_empty() {
            let details = rep
                .rejected
                .iter()
                .map(|r| {
                    format!(
                        "#{} {}: {}",
                        r.index,
                        r.sigma_id.as_deref().unwrap_or("?"),
                        r.reasons
                            .iter()
                            .map(ToString::to_string)
                            .collect::<Vec<_>>()
                            .join(", ")
                    )
                })
                .collect::<Vec<_>>()
                .join("; ");
            return Err(RegistryError::SigmaRejected {
                rejected: rep.rejected.len(),
                details,
            });
        }
        defs.extend(accepted);
        report = Some(rep);
    }

    let set = RuleSet::compile_with_origin(defs, limits)?;
    let det = RuleDetector::new(id, &cfg.version, set, retention)
        .and_then(|d| d.with_max_future_skew(future_skew))
        .map_err(RegistryError::Config)?;
    Ok(match report {
        Some(r) => det.with_sigma_report(r),
        None => det,
    })
}
