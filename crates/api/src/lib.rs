//! sfd-api: the authenticated management and findings API of Superfluid Defence,
//! its live stream, local authentication, the OpenAPI document and the embedded dashboard.

pub mod access;
pub mod analysis;
pub mod audit;
pub mod auth;
pub mod clearance;
pub mod control;
pub mod dto;
pub mod dto_analysis;
pub mod dto_knowledge;
pub mod egress;
pub mod error;
#[cfg(feature = "ui-test-fixtures")]
pub mod fixtures;
pub mod handlers;
pub mod limits;
pub mod links;
pub mod metrics;
pub mod middleware;
pub mod openapi;
pub mod permissions;
pub mod redact;
pub mod routes;
pub mod routes_analysis;
pub mod schema;
pub mod schema_analysis;
pub mod server;
pub mod sse;
pub mod state;
pub mod tail;
pub mod testing;
mod testing_analysis;
pub mod testing_tail;
pub mod web;
pub mod widening;
pub mod write;

pub use auth::ingest::ServiceTokenAuthorizer;
pub use auth::password::PasswordParams;
pub use auth::secrets::SetupToken;
pub use control::{ControlError, ControlPlane};
pub use limits::{MonotonicClock, Rate, RateLimitConfig};
pub use server::{ApiServer, ServerOptions, TlsReloader};
pub use state::{
    ApiConfig, ClearanceConfig, LockoutConfig, ServerConfigError, SessionConfig, StreamConfig,
    TailConfig, TlsConfig,
};
pub use web::AssetSource;
