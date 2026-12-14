//! sfd-knowledge: knowledge sources for investigations.

pub mod config;
pub mod parse;
pub mod service;

pub use config::{KnowledgeConfig, Mode, SourceConfig, SourceEgress, SourceKind};
pub use service::{
    KnowledgeDeps, KnowledgeError, KnowledgeProblem, KnowledgeService, LoadReport, LookupContext,
    LookupStatus, RunbookMatch, SourceResult, SourceStatus,
};
