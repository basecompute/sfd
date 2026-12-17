//! sfd-investigation: the investigation orchestrator and the adaptive model escalation cascade
//!.

pub mod config;
pub mod disposition;
pub mod engine;
pub mod error;
pub mod facts;
pub mod gate;
pub mod investigator;
pub mod knowledge;
pub mod model;
pub mod ops;
pub mod packet;
pub mod planner;
pub mod query;
pub mod store;
pub mod swarm;
pub mod untrusted;
pub mod validate;
pub mod worker;

pub use config::{EscalationConfig, InvestigationsConfig};
pub use engine::{Deps, Orchestrator, RuntimeConfig};
pub use error::{InvestigationError, Result};
pub use investigator::{InvestigatorDefinition, Investigators, PackGrant};
