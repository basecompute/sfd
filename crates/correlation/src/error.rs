//! Errors of this crate.

use sfd_plugins::PluginError;

/// A correlation definition, registry or graph problem.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CorrelationError {
    #[error("cannot parse correlation definition: {0}")]
    Parse(String),
    #[error("invalid correlation definition `{definition}` at `{field}`: {reason}")]
    Invalid {
        definition: String,
        field: String,
        reason: String,
    },
    #[error("unknown correlator type `{0}`")]
    UnknownType(String),
    #[error("correlator type `{0}` is already registered")]
    DuplicateType(String),
    #[error("duplicate correlator id `{0}` in correlator graph")]
    DuplicateId(String),
    #[error("correlator graph has a cycle: {}", cycle.join(" -> "))]
    Cycle { cycle: Vec<String> },
}

impl CorrelationError {
    pub(crate) fn invalid(
        definition: &str,
        field: impl Into<String>,
        reason: impl Into<String>,
    ) -> Self {
        Self::Invalid {
            definition: definition.to_string(),
            field: field.into(),
            reason: reason.into(),
        }
    }
}

pub(crate) fn state_err(context: &str, e: impl std::fmt::Display) -> PluginError {
    PluginError::State(format!("{context}: {e}"))
}
