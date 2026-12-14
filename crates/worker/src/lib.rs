//! Out-of-process detector workers.

pub mod config;
pub mod convert;
pub mod detector;
pub mod error;
pub mod output;
pub(crate) mod procs;
pub mod proto;
pub mod supervisor;

pub use config::{
    DEFAULT_CALL_TIMEOUT_MS, MAX_CALL_TIMEOUT_MS, MIN_CALL_TIMEOUT_MS, OutputPolicy,
    ResourceLimits, RestartPolicy, WorkerConfig, WorkerLimits,
};
pub use convert::WorkerDescriptor;
pub use detector::{WorkerDetector, with_call_deadline};
pub use error::{FailureCause, WorkerError};
pub use supervisor::{WorkerHealth, WorkerStatus, WorkerSupervisor};

/// Environment variable carrying the socket path the worker must listen on.
pub const ENV_SOCKET: &str = "SFD_WORKER_SOCKET";
/// Environment variable carrying the host's protocol version (`major.minor`).
pub const ENV_PROTOCOL: &str = "SFD_WORKER_PROTOCOL";

pub(crate) fn supervisor_stats(sup: &WorkerSupervisor, f: impl FnOnce(&mut supervisor::Stats)) {
    let mut s = sup.shared.stats.lock().unwrap_or_else(|p| p.into_inner());
    f(&mut s);
}
