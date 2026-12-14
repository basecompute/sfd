use sfd_contracts::{ContractError, InvalidId, TransitionError};
use sfd_plugins::PluginError;
use sfd_state::StateError;

/// Errors of the finding engine and its writers.
#[derive(Debug, thiserror::Error)]
pub enum FindingsError {
    #[error("state: {0}")]
    State(#[from] StateError),
    #[error("contract: {0}")]
    Contract(#[from] ContractError),
    #[error("id: {0}")]
    InvalidId(#[from] InvalidId),
    #[error("{0}")]
    Invalid(String),
}

impl From<FindingsError> for PluginError {
    fn from(e: FindingsError) -> Self {
        match e {
            FindingsError::State(s) => PluginError::State(s.to_string()),
            other => PluginError::Failed(other.to_string()),
        }
    }
}

/// Errors of the operator lifecycle operations ([`crate::FindingOps`]).
#[derive(Debug, thiserror::Error)]
pub enum LifecycleError {
    #[error("finding {0} not found")]
    NotFound(String),
    #[error("finding {finding_id} is at revision {actual}, not {expected}")]
    RevisionConflict {
        finding_id: String,
        expected: u32,
        actual: u32,
    },
    #[error(transparent)]
    Transition(#[from] TransitionError),
    #[error("{0}")]
    Invalid(String),
    #[error("{0}")]
    Conflict(String),
    #[error(transparent)]
    Internal(#[from] FindingsError),
}

impl From<StateError> for LifecycleError {
    fn from(e: StateError) -> Self {
        match e {
            StateError::FindingRevisionConflict {
                finding_id,
                expected,
                actual,
            } => LifecycleError::RevisionConflict {
                finding_id,
                expected,
                actual: actual.unwrap_or(0),
            },
            other => LifecycleError::Internal(FindingsError::State(other)),
        }
    }
}

impl From<ContractError> for LifecycleError {
    fn from(e: ContractError) -> Self {
        match e {
            ContractError::Transition(t) => LifecycleError::Transition(t),
            other => LifecycleError::Internal(FindingsError::Contract(other)),
        }
    }
}
