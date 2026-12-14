//! `sfd`: the single deployable Superfluid Defence process.

pub mod abort_guard;
pub mod admin;
pub mod analysis;
pub mod analysis_plane;
pub mod api;
pub mod cli;
pub mod config;
pub mod control;
pub mod daemon;
pub mod demo;
pub mod disk;
pub(crate) mod file_only;
pub mod fsperm;
pub mod health;
pub mod knowledge;
pub mod logwriter;
pub mod maintenance;
pub mod nats;
pub mod ops;
pub mod packs;
pub mod reconcile;
pub mod replay_cmd;
pub mod runtime;
pub mod schema;
pub mod sections;
pub mod state_admin;
pub mod state_care;
pub mod state_config;
pub mod synthetic;
pub mod tap;
pub mod widening;
pub mod wiring;
pub mod workers;

pub use config::{ConfigError, DaemonConfig, LoadedConfig, load};
pub use daemon::{
    Daemon, DaemonError, DaemonOptions, ShutdownReport, record_config, run, validate_document,
};
pub use health::{
    CompanionHealth, HealthSnapshot, HealthState, OverallStatus, PipelineCounters, PipelineHealth,
    SourceHealth, StreamHealth, TaskState,
};
