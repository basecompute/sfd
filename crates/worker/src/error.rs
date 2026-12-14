//! Errors of the worker supervisor and adapter.

use serde::Serialize;
use sfd_plugins::PluginError;

/// Why a worker call (or start) failed, for the stage's breaker and the daemon's health.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureCause {
    Timeout,
    Crashed,
    Protocol,
    Refused,
    Unavailable,
    Limits,
    State,
    Config,
}

impl FailureCause {
    pub const ALL: [FailureCause; 8] = [
        FailureCause::Timeout,
        FailureCause::Crashed,
        FailureCause::Protocol,
        FailureCause::Refused,
        FailureCause::Unavailable,
        FailureCause::Limits,
        FailureCause::State,
        FailureCause::Config,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            FailureCause::Timeout => "timeout",
            FailureCause::Crashed => "crashed",
            FailureCause::Protocol => "protocol",
            FailureCause::Refused => "refused",
            FailureCause::Unavailable => "unavailable",
            FailureCause::Limits => "limits",
            FailureCause::State => "state",
            FailureCause::Config => "config",
        }
    }

    pub fn of(e: &PluginError) -> Option<FailureCause> {
        let text = match e {
            PluginError::State(m) | PluginError::InvalidOutput(m) | PluginError::Failed(m) => m,
        };
        let rest = text.strip_prefix("worker ")?;
        let (word, _) = rest.split_once(": ")?;
        FailureCause::ALL.into_iter().find(|c| c.as_str() == word)
    }
}

impl std::fmt::Display for FailureCause {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A worker failure.
#[derive(Debug, thiserror::Error)]
pub enum WorkerError {
    #[error("worker configuration: {0}")]
    Config(String),
    #[error("could not start the worker: {0}")]
    Spawn(String),
    #[error("worker handshake failed: {0}")]
    Handshake(String),
    #[error(
        "worker protocol version mismatch: the host speaks sfd.worker.v{host_major} \
         ({host_major}.{host_minor}), the worker speaks {worker_major}.{worker_minor}; \
         rebuild the worker with an SDK for protocol {host_major}.x"
    )]
    ProtocolMismatch {
        host_major: u32,
        host_minor: u32,
        worker_major: u32,
        worker_minor: u32,
    },
    #[error("worker unavailable: {0}")]
    Unavailable(String),
    #[error("worker call exceeded its deadline of {0} ms; the worker was killed and will restart")]
    Timeout(u64),
    #[error("the host's deadline for this call had already passed")]
    DeadlinePassed,
    #[error("worker RPC failed: {0}")]
    Rpc(String),
    #[error("worker died during the call: {0}")]
    Crashed(String),
    /// The worker's response violates the contract (untrusted output).
    #[error("invalid worker response: {0}")]
    InvalidResponse(String),
    #[error("request over limits: {0}")]
    RequestTooLarge(String),
    #[error("state: {0}")]
    State(String),
}

impl WorkerError {
    pub fn cause(&self) -> FailureCause {
        match self {
            WorkerError::Config(_) => FailureCause::Config,
            WorkerError::Spawn(_) | WorkerError::Unavailable(_) => FailureCause::Unavailable,
            WorkerError::Handshake(_) | WorkerError::ProtocolMismatch { .. } => {
                FailureCause::Refused
            }
            WorkerError::Timeout(_) | WorkerError::DeadlinePassed => FailureCause::Timeout,
            WorkerError::Rpc(_) => FailureCause::Refused,
            WorkerError::Crashed(_) => FailureCause::Crashed,
            WorkerError::InvalidResponse(_) => FailureCause::Protocol,
            WorkerError::RequestTooLarge(_) => FailureCause::Limits,
            WorkerError::State(_) => FailureCause::State,
        }
    }

    pub fn into_plugin_error(self) -> PluginError {
        let message = format!("worker {}: {self}", self.cause());
        match self {
            WorkerError::InvalidResponse(_) => PluginError::InvalidOutput(message),
            WorkerError::State(_) => PluginError::State(message),
            _ => PluginError::Failed(message),
        }
    }
}

impl From<WorkerError> for PluginError {
    fn from(e: WorkerError) -> Self {
        e.into_plugin_error()
    }
}
