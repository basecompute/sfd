use sfd_contracts::{ContractError, InvalidId};
use sfd_state::StateError;

#[derive(Debug, thiserror::Error)]
pub enum InvestigationError {
    #[error("state: {0}")]
    State(#[from] StateError),
    #[error("contract: {0}")]
    Contract(#[from] ContractError),
    #[error("invalid id: {0}")]
    InvalidId(#[from] InvalidId),
    #[error("stored record is corrupt: {0}")]
    Corrupt(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("lease lost on {0}")]
    LeaseLost(String),
    #[error("conflict: {0}")]
    Conflict(String),
    #[error("invalid request: {0}")]
    Invalid(String),
    #[error("forbidden: {0}")]
    Forbidden(String),
    #[error("findings: {0}")]
    Findings(String),
    /// Test-only fault injection: the worker "crashed" at a named point.
    #[error("injected crash at {0}")]
    InjectedCrash(String),
    #[error("shutting down")]
    Shutdown,
}

pub type Result<T, E = InvestigationError> = std::result::Result<T, E>;

impl From<sfd_findings::LifecycleError> for InvestigationError {
    fn from(e: sfd_findings::LifecycleError) -> Self {
        Self::Findings(e.to_string())
    }
}

impl From<sfd_findings::FindingsError> for InvestigationError {
    fn from(e: sfd_findings::FindingsError) -> Self {
        Self::Findings(e.to_string())
    }
}
