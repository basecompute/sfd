//! Server configuration and shared state.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use sfd_contracts::{Classification, TenantId};
use sfd_state::Store;

use crate::auth::password::{PasswordHasher, PasswordParams};
use crate::auth::secrets::SetupToken;
use crate::control::ControlPlane;
use crate::limits::{MonotonicClock, RateLimitConfig, RateLimiters, SystemMonotonic};
use crate::web::AssetSource;

/// TLS certificate and key files (PEM).
#[derive(Debug, Clone)]
pub struct TlsConfig {
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
    pub reload_interval: Option<Duration>,
}

impl TlsConfig {
    pub fn new(cert_path: impl Into<PathBuf>, key_path: impl Into<PathBuf>) -> Self {
        Self {
            cert_path: cert_path.into(),
            key_path: key_path.into(),
            reload_interval: Some(Duration::from_secs(60)),
        }
    }
}

/// Session lifetimes.
#[derive(Debug, Clone, Copy)]
pub struct SessionConfig {
    pub absolute: chrono::Duration,
    pub idle: chrono::Duration,
    pub touch_interval: chrono::Duration,
}

impl Default for SessionConfig {
    fn default() -> Self {
        Self {
            absolute: chrono::Duration::hours(12),
            idle: chrono::Duration::minutes(30),
            touch_interval: chrono::Duration::seconds(60),
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct LockoutConfig {
    pub max_failures: u32,
    pub base_lock: chrono::Duration,
    pub max_lock: chrono::Duration,
}

impl Default for LockoutConfig {
    fn default() -> Self {
        Self {
            max_failures: 5,
            base_lock: chrono::Duration::minutes(1),
            max_lock: chrono::Duration::hours(1),
        }
    }
}

/// Highest evidence classification each kind of caller may see in excerpts.
#[derive(Debug, Clone, Copy)]
pub struct ClearanceConfig {
    pub viewer: Classification,
    pub operator: Classification,
    pub administrator: Classification,
    pub read_token: Classification,
    pub operate_token: Classification,
    pub admin_token: Classification,
}

impl Default for ClearanceConfig {
    fn default() -> Self {
        Self {
            viewer: Classification::Internal,
            operator: Classification::Confidential,
            administrator: Classification::Restricted,
            read_token: Classification::Internal,
            operate_token: Classification::Confidential,
            admin_token: Classification::Restricted,
        }
    }
}

/// Live stream limits.
#[derive(Debug, Clone, Copy)]
pub struct StreamConfig {
    pub heartbeat: Duration,
    pub poll_interval: Duration,
    pub client_buffer: usize,
    pub max_per_identity: usize,
    pub max_total: usize,
    pub slow_client_timeout: Duration,
}

impl Default for StreamConfig {
    fn default() -> Self {
        Self {
            heartbeat: Duration::from_secs(15),
            poll_interval: Duration::from_millis(500),
            client_buffer: 256,
            max_per_identity: 4,
            max_total: 256,
            slow_client_timeout: Duration::from_secs(10),
        }
    }
}

/// Everything [`crate::ApiServer`] needs from configuration (the daemon's `web:` block).
#[derive(Debug, Clone)]
pub struct ApiConfig {
    pub tenant: TenantId,
    pub listen: SocketAddr,
    pub tls: Option<TlsConfig>,
    pub setup_token: Option<SetupToken>,
    pub setup_token_ttl: Duration,
    pub token_default_lifetime: chrono::Duration,
    pub token_max_lifetime: chrono::Duration,
    pub allowed_hosts: Vec<String>,
    pub session: SessionConfig,
    pub password: PasswordParams,
    pub lockout: LockoutConfig,
    pub rate_limits: RateLimitConfig,
    pub clearance: ClearanceConfig,
    pub stream: StreamConfig,
    pub request_timeout: Duration,
    pub control_timeout: Duration,
    pub server_version: String,
    pub trusted_proxies: Vec<std::net::IpAddr>,
    pub approval_role: sfd_state::Role,
    pub tail: TailConfig,
}

/// Limits of the live event tail (`GET /v1/events/tail`).
#[derive(Debug, Clone, Copy)]
pub struct TailConfig {
    pub role: sfd_state::Role,
    pub max_events_per_second: u32,
    pub max_bytes_per_second: u32,
    pub max_attribute_bytes: u32,
    pub max_backfill: u32,
    pub batch_interval: Duration,
    pub status_interval: Duration,
    pub max_per_identity: usize,
    pub max_total: usize,
    pub client_buffer: usize,
}

impl Default for TailConfig {
    fn default() -> Self {
        Self {
            role: sfd_state::Role::Operator,
            max_events_per_second: 20,
            max_bytes_per_second: 64 * 1024,
            max_attribute_bytes: 2048,
            max_backfill: 50,
            batch_interval: Duration::from_millis(250),
            status_interval: Duration::from_secs(1),
            max_per_identity: 2,
            max_total: 16,
            client_buffer: 16,
        }
    }
}

impl ApiConfig {
    /// Defaults: loopback `127.0.0.1:8081`, no TLS.
    pub fn new(tenant: TenantId) -> Self {
        Self {
            tenant,
            listen: SocketAddr::from(([127, 0, 0, 1], 8081)),
            tls: None,
            setup_token: None,
            setup_token_ttl: Duration::from_secs(24 * 3600),
            token_default_lifetime: chrono::Duration::days(90),
            token_max_lifetime: chrono::Duration::days(731),
            allowed_hosts: Vec::new(),
            session: SessionConfig::default(),
            password: PasswordParams::default(),
            lockout: LockoutConfig::default(),
            rate_limits: RateLimitConfig::default(),
            clearance: ClearanceConfig::default(),
            stream: StreamConfig::default(),
            request_timeout: Duration::from_secs(30),
            control_timeout: Duration::from_secs(30),
            server_version: env!("CARGO_PKG_VERSION").to_owned(),
            trusted_proxies: Vec::new(),
            approval_role: sfd_state::Role::Administrator,
            tail: TailConfig::default(),
        }
    }

    pub fn is_loopback(&self) -> bool {
        self.listen.ip().is_loopback()
    }

    pub fn secure_cookies(&self) -> bool {
        self.tls.is_some()
    }
}

/// Errors constructing the server.
#[derive(Debug, thiserror::Error)]
pub enum ServerConfigError {
    #[error(
        "refusing to serve the API on non-loopback address {0} without TLS: \
         configure web.tls or listen on 127.0.0.1"
    )]
    NonLoopbackWithoutTls(SocketAddr),
    #[error("TLS configuration: {0}")]
    Tls(String),
    #[error("{0}")]
    Invalid(String),
}

/// Shared state behind [`AppState`] (crate-internal fields).
pub struct Inner {
    pub(crate) config: ApiConfig,
    pub(crate) store: Store,
    pub(crate) control: Arc<dyn ControlPlane>,
    pub(crate) hasher: PasswordHasher,
    pub(crate) limiters: RateLimiters,
    pub(crate) hub: crate::sse::FeedHub,
    pub(crate) streams: crate::sse::StreamRegistry,
    pub(crate) denials: crate::audit::DenialAuditor,
    pub(crate) idempotency: crate::write::InFlight,
    pub(crate) faults: Arc<crate::write::Faults>,
    pub(crate) assets: AssetSource,
    pub(crate) ingest: Mutex<Option<Router>>,
    pub(crate) tails: crate::tail::TailRegistry,
    pub(crate) tail_audit: crate::tail::TailAuditor,
    pub(crate) analysis: std::sync::RwLock<Option<Arc<dyn crate::analysis::AnalysisPlane>>>,
    pub(crate) metrics: crate::metrics::ApiMetrics,
    pub(crate) setup_token: Mutex<Option<SetupToken>>,
    /// Key of sealed pagination cursors (generated at start; cursors do not survive a restart).
    pub(crate) cursor_key: std::sync::Arc<ring::aead::LessSafeKey>,
    pub(crate) setup_token_expires: chrono::DateTime<chrono::Utc>,
    pub(crate) openapi: String,
    pub(crate) shutdown: tokio_util::sync::CancellationToken,
}

/// Shared state of the API.
#[derive(Clone)]
pub struct AppState(pub(crate) Arc<Inner>);

impl std::ops::Deref for AppState {
    type Target = Inner;
    fn deref(&self) -> &Inner {
        &self.0
    }
}

impl AppState {
    pub(crate) fn new(
        config: ApiConfig,
        store: Store,
        control: Arc<dyn ControlPlane>,
        assets: AssetSource,
        monotonic: Option<Arc<dyn MonotonicClock>>,
    ) -> Self {
        let monotonic: Arc<dyn MonotonicClock> =
            monotonic.unwrap_or_else(|| Arc::new(SystemMonotonic::new()));
        let hasher = PasswordHasher::new(config.password);
        let limiters = RateLimiters::new(config.rate_limits.clone(), monotonic.clone());
        let hub = crate::sse::FeedHub::new(store.clone(), config.tenant.clone());
        let streams = crate::sse::StreamRegistry::new(config.stream);
        let denials = crate::audit::DenialAuditor::new(monotonic.clone());
        let setup_token = config.setup_token.clone();
        let setup_token_expires = store.clock().now()
            + chrono::Duration::from_std(config.setup_token_ttl)
                .unwrap_or_else(|_| chrono::Duration::hours(24));
        Self(Arc::new(Inner {
            config,
            store,
            control,
            hasher,
            limiters,
            hub,
            streams,
            denials,
            idempotency: crate::write::InFlight::default(),
            faults: Arc::new(crate::write::Faults::default()),
            assets,
            ingest: Mutex::new(None),
            tails: Default::default(),
            tail_audit: Default::default(),
            analysis: std::sync::RwLock::new(None),
            metrics: crate::metrics::ApiMetrics::default(),
            setup_token: Mutex::new(setup_token),
            cursor_key: crate::handlers::new_cursor_key(),
            setup_token_expires,
            openapi: crate::openapi::document_json(),
            shutdown: tokio_util::sync::CancellationToken::new(),
        }))
    }

    /// The intelligence plane, when the runtime has one.
    pub fn analysis(&self) -> Option<Arc<dyn crate::analysis::AnalysisPlane>> {
        self.analysis.read().expect("analysis").clone()
    }

    pub fn tenant(&self) -> &TenantId {
        &self.config.tenant
    }

    pub fn now(&self) -> chrono::DateTime<chrono::Utc> {
        self.store.clock().now()
    }
}
