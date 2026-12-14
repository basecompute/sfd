//! Construction of correlators from a type name and JSON configuration (what a pack manifest or
//! `correlations/*.yaml` entry names), so the pack loader needs no per-type code.

use std::collections::BTreeMap;

use sfd_plugins::Correlator;

use crate::definition::CorrelationDefinition;
use crate::engine::DeclarativeCorrelator;
use crate::error::CorrelationError;

/// Builds a correlator from its JSON configuration and the deployment's options.
pub type CorrelatorFactory =
    fn(&serde_json::Value, &BuildOptions) -> Result<Box<dyn Correlator>, CorrelationError>;

/// Deployment settings that are not part of a pack's definition.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BuildOptions {
    pub max_future_skew: Option<chrono::Duration>,
}

/// Type name of the built-in declarative correlator; its config is a [`CorrelationDefinition`].
pub const DECLARATIVE: &str = "declarative";

/// Type name -> factory.
#[derive(Debug, Clone)]
pub struct CorrelatorRegistry {
    factories: BTreeMap<String, CorrelatorFactory>,
}

impl Default for CorrelatorRegistry {
    fn default() -> Self {
        Self::with_builtins()
    }
}

fn declarative(
    config: &serde_json::Value,
    options: &BuildOptions,
) -> Result<Box<dyn Correlator>, CorrelationError> {
    let def = CorrelationDefinition::from_json_value(config)?;
    let mut c = DeclarativeCorrelator::from_definition(def)?;
    if let Some(skew) = options.max_future_skew {
        c = c.with_max_future_skew(skew);
    }
    Ok(Box::new(c))
}

impl CorrelatorRegistry {
    /// An empty registry.
    pub fn empty() -> Self {
        Self {
            factories: BTreeMap::new(),
        }
    }

    /// A registry with the built-in types (`declarative`).
    pub fn with_builtins() -> Self {
        let mut r = Self::empty();
        r.factories.insert(DECLARATIVE.to_string(), declarative);
        r
    }

    pub fn register(
        &mut self,
        type_name: &str,
        factory: CorrelatorFactory,
    ) -> Result<(), CorrelationError> {
        if self.factories.contains_key(type_name) {
            return Err(CorrelationError::DuplicateType(type_name.to_string()));
        }
        self.factories.insert(type_name.to_string(), factory);
        Ok(())
    }

    /// Builds with default [`BuildOptions`].
    pub fn build(
        &self,
        type_name: &str,
        config: &serde_json::Value,
    ) -> Result<Box<dyn Correlator>, CorrelationError> {
        self.build_with(type_name, config, &BuildOptions::default())
    }

    pub fn build_with(
        &self,
        type_name: &str,
        config: &serde_json::Value,
        options: &BuildOptions,
    ) -> Result<Box<dyn Correlator>, CorrelationError> {
        let f = self
            .factories
            .get(type_name)
            .ok_or_else(|| CorrelationError::UnknownType(type_name.to_string()))?;
        f(config, options)
    }

    pub fn types(&self) -> impl Iterator<Item = &str> {
        self.factories.keys().map(String::as_str)
    }
}

/// Shorthand for `CorrelatorRegistry::with_builtins().build(type_name, config)`.
pub fn build_correlator(
    type_name: &str,
    config: &serde_json::Value,
) -> Result<Box<dyn Correlator>, CorrelationError> {
    CorrelatorRegistry::with_builtins().build(type_name, config)
}

/// Shorthand for `CorrelatorRegistry::with_builtins().build_with(type_name, config, options)`.
pub fn build_correlator_with(
    type_name: &str,
    config: &serde_json::Value,
    options: &BuildOptions,
) -> Result<Box<dyn Correlator>, CorrelationError> {
    CorrelatorRegistry::with_builtins().build_with(type_name, config, options)
}
