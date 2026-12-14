//! Hosting the API and dashboard: one listener for both, built from the `web`
//! section, with the daemon's [`crate::control::Control`] as its control plane.

use std::net::SocketAddr;
use std::sync::{Arc, RwLock};

use axum::Router;
use axum::body::Body;
use axum::extract::State;
use axum::http::{Request, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use sfd_api::{ApiConfig, ApiServer, PasswordParams, SessionConfig, SetupToken, TlsConfig};
use sfd_connectors::{SecretRef, SecretResolver};
use sfd_contracts::TenantId;
use sfd_state::{Store, Users};
use tower::ServiceExt;

use crate::config::DaemonConfig;
use crate::daemon::DaemonError;

/// The current `POST /v1/events` router of the API listener, swapped by each runtime.
#[derive(Clone, Default)]
pub struct IngestSlot(Arc<RwLock<Option<Router>>>);

impl IngestSlot {
    pub fn set(&self, router: Option<Router>) {
        *self.0.write().unwrap_or_else(|e| e.into_inner()) = router;
    }

    fn get(&self) -> Option<Router> {
        self.0.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// The router mounted on the API with `ApiServer::with_ingest`.
    pub fn router(&self) -> Router {
        Router::new()
            .route("/v1/events", post(forward))
            .with_state(self.clone())
    }
}

async fn forward(State(slot): State<IngestSlot>, req: Request<Body>) -> Response {
    match slot.get() {
        Some(r) => match r.oneshot(req).await {
            Ok(resp) => resp,
            Err(never) => match never {},
        },
        None => (
            StatusCode::SERVICE_UNAVAILABLE,
            axum::Json(serde_json::json!({
                "error": "no source is configured on the API listener (an http source with `listen: api`)"
            })),
        )
            .into_response(),
    }
}

static TLS_RELOADER: std::sync::Mutex<Option<sfd_api::server::TlsReloader>> =
    std::sync::Mutex::new(None);

/// Re-reads the API's TLS certificate and key now (SIGHUP).
pub fn request_tls_reload() {
    let r = TLS_RELOADER
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    match r {
        Some(r) => match r.reload() {
            Ok(()) => tracing::info!("SIGHUP: TLS certificate reloaded"),
            Err(e) => {
                tracing::error!(error = %e, "SIGHUP: TLS reload failed; keeping the previous certificate")
            }
        },
        None => tracing::info!("SIGHUP: no TLS listener to reload"),
    }
}

/// A bound, not yet serving API.
pub(crate) struct BoundApi {
    pub server: ApiServer,
    pub listener: tokio::net::TcpListener,
    pub addr: SocketAddr,
    pub setup_token: Option<String>,
}

/// Where the first-run setup token is written (mode 0600) while setup is open.
pub fn setup_token_path(config: &DaemonConfig) -> std::path::PathBuf {
    config.data_dir().join("setup-token")
}

/// Builds the API server for `config.web` and binds its listener.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn bind(
    config: &DaemonConfig,
    tenant: &TenantId,
    store: &Store,
    secrets: &dyn SecretResolver,
    control: Arc<dyn sfd_api::ControlPlane>,
    ingest: &IngestSlot,
    demo: bool,
    analysis: Arc<dyn sfd_api::analysis::AnalysisPlane>,
) -> Result<BoundApi, DaemonError> {
    let web = &config.web;
    let listener = tokio::net::TcpListener::bind(web.listen)
        .await
        .map_err(|e| DaemonError::Api(format!("cannot listen on {}: {e}", web.listen)))?;
    let addr = listener
        .local_addr()
        .map_err(|e| DaemonError::Api(e.to_string()))?;
    let mut api = ApiConfig::new(tenant.clone());
    api.listen = addr;
    api.tls = web.tls.as_ref().map(|t| {
        let mut c = TlsConfig::new(&t.cert_file, &t.key_file);
        c.reload_interval = Some(t.reload_interval.get());
        c
    });
    api.session = SessionConfig {
        absolute: chrono::Duration::from_std(web.session.absolute.get())
            .unwrap_or(chrono::Duration::hours(12)),
        idle: chrono::Duration::from_std(web.session.idle.get())
            .unwrap_or(chrono::Duration::minutes(30)),
        ..SessionConfig::default()
    };
    if let Some(p) = &web.password {
        api.password = PasswordParams::new(p.memory_kib, p.iterations, p.parallelism)
            .map_err(DaemonError::Config)?;
    }
    api.trusted_proxies = web.trusted_proxies.clone();
    api.allowed_hosts = web.allowed_hosts.clone();
    if let Some(d) = web.setup_token_ttl {
        api.setup_token_ttl = d.get();
    }
    let chrono_of = |d: crate::config::DurationSetting| {
        chrono::Duration::from_std(d.get()).unwrap_or(chrono::Duration::days(90))
    };
    if let Some(d) = web.token_default_lifetime {
        api.token_default_lifetime = chrono_of(d);
    }
    if let Some(d) = web.token_max_lifetime {
        api.token_max_lifetime = chrono_of(d);
    }
    web.tail.apply(&mut api.tail);
    if let Some(r) = web.approval_role {
        api.approval_role = r;
    }
    if demo {
        api.server_version = format!("{} (demo)", api.server_version);
    }
    let has_users = {
        let mut conn = store
            .read()
            .await
            .map_err(|e| DaemonError::State(e.to_string()))?;
        Users::has_users(&mut conn, tenant)
            .await
            .map_err(|e| DaemonError::State(e.to_string()))?
    };
    api.setup_token = match &web.setup_token {
        Some(r) => {
            let r = SecretRef::parse(r)
                .map_err(|e| DaemonError::Config(format!("web.setup_token: {e}")))?;
            let v = secrets
                .resolve_for(
                    &r,
                    &sfd_connectors::secret::SecretUse::new("web", "setup-token", None),
                )
                .await
                .map_err(|e| DaemonError::Config(format!("web.setup_token: {e}")))?;
            let text = String::from_utf8(v.expose().to_vec())
                .map_err(|_| DaemonError::Config("web.setup_token: not UTF-8".into()))?;
            Some(SetupToken::from_configured(text).map_err(DaemonError::Config)?)
        }
        // No user yet: a one-time token is required for setup on EVERY listener, loopback included
        // (a local user or a DNS-rebinding page must not be able to claim the first administrator).
        None if !has_users => {
            let t = SetupToken::generate();
            let path = setup_token_path(config);
            let scheme = if web.tls.is_some() { "https" } else { "http" };
            match crate::fsperm::write_private(&path, t.reveal().as_bytes()) {
                Ok(()) => {
                    eprintln!(
                        "\n=== first-run setup ===\nNo user exists yet. Complete setup at \
                         {scheme}://{addr}/ with the one-time setup token in {} (readable only \
                         by this user): print it with `sfd users setup-token --config <this \
                         configuration>` or `cat {}`. Or create the first administrator with \
                         `sfd users create-admin`.\n",
                        path.display(),
                        path.display()
                    );
                    tracing::warn!(file = %path.display(),
                        "first-run setup: no user exists yet; the one-time setup token is in the setup-token file (`sfd users setup-token`)");
                }
                Err(e) => {
                    // Never fall back to printing the token: setup through the CLI still works.
                    eprintln!(
                        "\n=== first-run setup ===\nNo user exists yet, and the setup token \
                         file {} cannot be written ({e}): web setup is not possible. Create \
                         the first administrator with `sfd users create-admin`.\n",
                        path.display()
                    );
                    tracing::warn!(path = %path.display(), error = %e,
                        "cannot write the setup token file; create the first administrator with `sfd users create-admin`");
                }
            }
            Some(t)
        }
        None => {
            let _ = std::fs::remove_file(setup_token_path(config));
            None
        }
    };
    let setup_token = api.setup_token.as_ref().map(|t| t.reveal().to_owned());
    let server = ApiServer::new(api, store.clone(), control)
        .map_err(|e| DaemonError::Api(e.to_string()))?
        .with_ingest(ingest.router())
        .with_analysis(analysis);
    *TLS_RELOADER.lock().unwrap_or_else(|e| e.into_inner()) = server.tls_reloader();
    tracing::info!(%addr, assets = server.assets_description(), tls = web.tls.is_some(),
        "API and dashboard listener ready");
    Ok(BoundApi {
        server,
        listener,
        addr,
        setup_token,
    })
}
