//! Error types shared by every contract.

use crate::conventions::SchemaVersion;

/// A string failed the validation rule of an identifier or vocabulary type.
#[derive(Debug, Clone, thiserror::Error, PartialEq, Eq)]
#[error("invalid {kind} {value:?}: {reason}")]
pub struct InvalidId {
    pub kind: &'static str,
    pub value: String,
    pub reason: &'static str,
}

impl InvalidId {
    pub(crate) fn new(kind: &'static str, value: impl Into<String>, reason: &'static str) -> Self {
        Self {
            kind,
            value: value.into(),
            reason,
        }
    }
}

/// A requested lifecycle change is not allowed by the state machine.
#[derive(Debug, Clone, thiserror::Error, PartialEq, Eq)]
#[error("{machine}: transition {from} -> {to} is not allowed")]
pub struct TransitionError {
    pub machine: &'static str,
    pub from: &'static str,
    pub to: &'static str,
}

/// Any violation of a contract invariant.
#[derive(Debug, Clone, thiserror::Error, PartialEq)]
pub enum ContractError {
    #[error(transparent)]
    InvalidId(#[from] InvalidId),

    #[error(transparent)]
    Transition(#[from] TransitionError),

    #[error("unsupported schema version {found}: this build reads major version {supported_major}")]
    UnsupportedSchemaVersion {
        found: SchemaVersion,
        supported_major: u16,
    },

    #[error("invalid {field}: {reason}")]
    Invalid { field: &'static str, reason: String },
}

impl ContractError {
    pub(crate) fn invalid(field: &'static str, reason: impl Into<String>) -> Self {
        Self::Invalid {
            field,
            reason: reason.into(),
        }
    }
}

/// Model output that is not a usable decision.
#[derive(Debug, thiserror::Error)]
pub enum ModelOutputError {
    #[error("model output did not match the schema: {0}")]
    Schema(#[from] serde_json::Error),

    #[error("model output violated a contract rule: {0}")]
    Contract(#[from] ContractError),
}
