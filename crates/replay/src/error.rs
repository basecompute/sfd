//! Replay errors.

use std::path::{Path, PathBuf};

use sfd_core::PipelineError;
use sfd_core::source::SinkError;
use sfd_state::StateError;

#[derive(Debug, thiserror::Error)]
pub enum ReplayError {
    #[error("manifest invalid: {0}")]
    Manifest(String),
    #[error("{path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error(
        "{path}: content changed since it was pinned (sha256 {actual}, manifest says {expected})"
    )]
    FixtureChanged {
        path: PathBuf,
        expected: String,
        actual: String,
    },
    #[error("processors do not match the manifest: {0}")]
    ProcessorMismatch(String),
    #[error("sandbox: {0}")]
    Sandbox(String),
    #[error("pipeline: {0}")]
    Pipeline(#[from] PipelineError),
    #[error("state store: {0}")]
    State(#[from] StateError),
    #[error("event sink: {0}")]
    Sink(#[from] SinkError),
    #[error("replay stalled: {0}")]
    Stalled(String),
    #[error("building sandbox components: {0}")]
    Build(String),
    #[error("worker {0}: {1}")]
    Worker(String, String),
}

impl ReplayError {
    pub(crate) fn io(path: &Path, source: std::io::Error) -> Self {
        Self::Io {
            path: path.to_path_buf(),
            source,
        }
    }
}
