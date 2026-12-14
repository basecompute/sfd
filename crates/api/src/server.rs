//! The server: router assembly from the route table, listeners and TLS.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime};

use axum::Router;
use axum::body::Body;
use axum::extract::DefaultBodyLimit;
use axum::extract::connect_info::Connected;
use axum::http::{Response, StatusCode};
use axum::middleware::from_fn_with_state;
use axum::routing::post_service;
use axum::serve::{IncomingStream, Listener};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, mpsc};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;
use tokio_util::sync::CancellationToken;
use tower_http::catch_panic::CatchPanicLayer;
use tower_http::compression::CompressionLayer;

use crate::auth::ingest::ServiceTokenAuthorizer;
use crate::control::ControlPlane;
use crate::limits::MonotonicClock;
use crate::middleware::{RouteMeta, authorize, finish, gate};
use crate::routes::{RouteKind, route_table};
use crate::state::{ApiConfig, AppState, ServerConfigError, TlsConfig};
use crate::web::AssetSource;
use crate::write::BodyLimit;

/// The client address of a connection (plain or TLS).
#[derive(Debug, Clone, Copy)]
pub struct ClientAddr(pub SocketAddr);

impl Connected<IncomingStream<'_, TcpListener>> for ClientAddr {
    fn connect_info(stream: IncomingStream<'_, TcpListener>) -> Self {
        ClientAddr(*stream.remote_addr())
    }
}

impl Connected<IncomingStream<'_, TlsListener>> for ClientAddr {
    fn connect_info(stream: IncomingStream<'_, TlsListener>) -> Self {
        ClientAddr(*stream.remote_addr())
    }
}

/// Options for [`ApiServer::with_options`].
#[derive(Clone, Default)]
pub struct ServerOptions {
    pub assets: Option<AssetSource>,
    pub monotonic: Option<Arc<dyn MonotonicClock>>,
}

pub struct ApiServer {
    state: AppState,
    tls: Option<Arc<TlsState>>,
}

struct TlsState {
    config: TlsConfig,
    current: RwLock<Arc<rustls::ServerConfig>>,
    stamp: RwLock<Option<(SystemTime, SystemTime)>>,
}

fn load_tls(cfg: &TlsConfig) -> Result<Arc<rustls::ServerConfig>, ServerConfigError> {
    use rustls_pki_types::pem::PemObject;
    use rustls_pki_types::{CertificateDer, PrivateKeyDer};
    let err =
        |what: &str, e: &dyn std::fmt::Display| ServerConfigError::Tls(format!("{what}: {e}"));
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(&cfg.cert_path)
        .map_err(|e| err("reading certificate", &e))?
        .collect::<Result<_, _>>()
        .map_err(|e| err("parsing certificate", &e))?;
    if certs.is_empty() {
        return Err(ServerConfigError::Tls(
            "no certificate in the certificate file".into(),
        ));
    }
    let key = PrivateKeyDer::from_pem_file(&cfg.key_path).map_err(|e| err("reading key", &e))?;
    // ring, as crates/connectors uses (see its tls.rs): async-nats pins the workspace's rustls
    // provider feature to ring before rustls 0.24, so aws-lc-rs cannot be added alongside.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| err("protocol versions", &e))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| err("certificate and key", &e))?;
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

fn file_stamp(cfg: &TlsConfig) -> Option<(SystemTime, SystemTime)> {
    let m = |p: &std::path::Path| std::fs::metadata(p).and_then(|m| m.modified()).ok();
    Some((m(&cfg.cert_path)?, m(&cfg.key_path)?))
}

impl ApiServer {
    /// Builds the server with embedded assets and real-time rate limiting.
    pub fn new(
        config: ApiConfig,
        store: sfd_state::Store,
        control: Arc<dyn ControlPlane>,
    ) -> Result<Self, ServerConfigError> {
        Self::with_options(config, store, control, ServerOptions::default())
    }

    pub fn with_options(
        config: ApiConfig,
        store: sfd_state::Store,
        control: Arc<dyn ControlPlane>,
        options: ServerOptions,
    ) -> Result<Self, ServerConfigError> {
        if !config.is_loopback() && config.tls.is_none() {
            return Err(ServerConfigError::NonLoopbackWithoutTls(config.listen));
        }
        let tls = match &config.tls {
            Some(t) => Some(Arc::new(TlsState {
                current: RwLock::new(load_tls(t)?),
                stamp: RwLock::new(file_stamp(t)),
                config: t.clone(),
            })),
            None => None,
        };
        let assets = options.assets.unwrap_or(AssetSource::Embedded);
        tracing::info!(target: "sfd_api", assets = assets.describe(), "dashboard assets");
        if !config.is_loopback() && config.setup_token.is_none() {
            tracing::warn!(target: "sfd_api", "non-loopback listener without a setup token: first-run setup is refused until one is configured");
        }
        let state = AppState::new(config, store, control, assets, options.monotonic);
        Ok(Self { state, tls })
    }

    pub fn with_ingest(self, router: Router) -> Self {
        *self.state.ingest.lock().expect("ingest") = Some(router);
        self
    }

    /// Attaches the intelligence plane (investigations, escalations, inference).
    pub fn with_analysis(self, plane: Arc<dyn crate::analysis::AnalysisPlane>) -> Self {
        *self.state.analysis.write().expect("analysis") = Some(plane);
        self
    }

    /// The authorizer for push ingestion: service tokens with the `ingest` scope.
    pub fn ingest_authorizer(&self) -> ServiceTokenAuthorizer {
        ServiceTokenAuthorizer::new(self.state.store.clone(), self.state.config.tenant.clone())
    }

    /// Which static assets are served (for the startup log).
    pub fn assets_description(&self) -> &'static str {
        self.state.assets.describe()
    }

    /// The shared state (for tests and embedding).
    pub fn state(&self) -> &AppState {
        &self.state
    }

    /// The complete router.
    pub fn router(&self) -> Router {
        build_router(&self.state)
    }

    /// Re-reads the TLS certificate and key.
    pub fn reload_tls(&self) -> Result<(), ServerConfigError> {
        match self.tls_reloader() {
            Some(r) => r.reload(),
            None => Ok(()),
        }
    }

    pub fn tls_reloader(&self) -> Option<TlsReloader> {
        self.tls.clone().map(TlsReloader)
    }

    /// Test hook: fault points between the steps of a write (see [`crate::write`]).
    #[doc(hidden)]
    pub fn faults(&self) -> Arc<crate::write::Faults> {
        self.state.faults.clone()
    }

    /// Serves until `shutdown` is cancelled.
    pub async fn serve(
        self,
        listener: TcpListener,
        shutdown: CancellationToken,
    ) -> std::io::Result<()> {
        let local = listener.local_addr()?;
        if !local.ip().is_loopback() && self.tls.is_none() {
            return Err(std::io::Error::other(
                ServerConfigError::NonLoopbackWithoutTls(local).to_string(),
            ));
        }
        let app = build_router(&self.state);
        let state_shutdown = self.state.shutdown.clone();
        let stop = shutdown.clone();
        tokio::spawn(async move {
            stop.cancelled().await;
            state_shutdown.cancel();
        });
        self.spawn_housekeeping(shutdown.clone());
        let make = app.into_make_service_with_connect_info::<ClientAddr>();
        match &self.tls {
            None => {
                tracing::info!(target: "sfd_api", %local, "API listening (plain HTTP, loopback)");
                axum::serve(listener, make)
                    .with_graceful_shutdown(shutdown.cancelled_owned())
                    .await
            }
            Some(t) => {
                tracing::info!(target: "sfd_api", %local, "API listening (TLS)");
                if let Some(every) = t.config.reload_interval {
                    let t = t.clone();
                    let stop = shutdown.clone();
                    tokio::spawn(async move {
                        loop {
                            tokio::select! {
                                _ = stop.cancelled() => break,
                                _ = tokio::time::sleep(every) => {}
                            }
                            let now = file_stamp(&t.config);
                            if now.is_some() && now != *t.stamp.read().expect("tls") {
                                match load_tls(&t.config) {
                                    Ok(c) => {
                                        *t.current.write().expect("tls") = c;
                                        *t.stamp.write().expect("tls") = now;
                                        tracing::info!(target: "sfd_api", "TLS certificate reloaded (files changed)");
                                    }
                                    Err(e) => {
                                        tracing::warn!(target: "sfd_api", error = %e, "TLS reload failed; keeping the previous certificate")
                                    }
                                }
                            }
                        }
                    });
                }
                let tls = TlsListener::spawn(listener, t.clone(), shutdown.clone());
                axum::serve(tls, make)
                    .with_graceful_shutdown(shutdown.cancelled_owned())
                    .await
            }
        }
    }

    fn spawn_housekeeping(&self, shutdown: CancellationToken) {
        let state = self.state.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown.cancelled() => break,
                    _ = tokio::time::sleep(Duration::from_secs(3600)) => {}
                }
                if let Err(e) = crate::write::prune(&state).await {
                    tracing::warn!(target: "sfd_api", error = %e, "idempotency prune failed");
                }
            }
        });
    }
}

/// Reloads the TLS certificate of a running server.
#[derive(Clone)]
pub struct TlsReloader(Arc<TlsState>);

impl TlsReloader {
    /// Re-reads the certificate and key files.
    pub fn reload(&self) -> Result<(), ServerConfigError> {
        let fresh = load_tls(&self.0.config)?;
        *self.0.current.write().expect("tls") = fresh;
        *self.0.stamp.write().expect("tls") = file_stamp(&self.0.config);
        tracing::info!(target: "sfd_api", "TLS certificate reloaded");
        Ok(())
    }
}

/// Accepts TCP connections and completes TLS handshakes off the accept path.
pub struct TlsListener {
    rx: mpsc::Receiver<(TlsStream<TcpStream>, SocketAddr)>,
    local: SocketAddr,
}

impl TlsListener {
    fn spawn(listener: TcpListener, tls: Arc<TlsState>, shutdown: CancellationToken) -> Self {
        let local = listener
            .local_addr()
            .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 0)));
        let (tx, rx) = mpsc::channel(64);
        let permits = Arc::new(Semaphore::new(256));
        tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    _ = shutdown.cancelled() => break,
                    a = listener.accept() => a,
                };
                let (tcp, peer) = match accepted {
                    Ok(a) => a,
                    Err(e) => {
                        tracing::debug!(target: "sfd_api", error = %e, "accept failed");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                };
                let Ok(permit) = permits.clone().try_acquire_owned() else {
                    continue;
                };
                let acceptor = TlsAcceptor::from(tls.current.read().expect("tls").clone());
                let tx = tx.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    if let Ok(Ok(stream)) =
                        tokio::time::timeout(Duration::from_secs(10), acceptor.accept(tcp)).await
                    {
                        let _ = tx.send((stream, peer)).await;
                    }
                });
            }
        });
        Self { rx, local }
    }
}

impl Listener for TlsListener {
    type Io = TlsStream<TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        match self.rx.recv().await {
            Some(c) => c,
            None => std::future::pending().await,
        }
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        Ok(self.local)
    }
}

fn panic_response(_: Box<dyn std::any::Any + Send + 'static>) -> Response<Body> {
    let mut r = Response::new(Body::empty());
    *r.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
    r
}

/// Assembles the router from the route table.
pub(crate) fn build_router(state: &AppState) -> Router {
    let mut api: Router<AppState> = Router::new();
    let ingest = state.ingest.lock().expect("ingest").clone();
    for mut route in route_table() {
        let meta = RouteMeta {
            access: route.access,
            operation_id: route.operation_id,
            path: route.path,
            kind: route.kind,
            idempotency: route.idempotency,
            tag: route.tag,
        };
        let mut handler = route.handler.take().expect("handler");
        if route.kind == RouteKind::Ingest
            && let Some(r) = &ingest
        {
            handler = post_service(r.clone());
        }
        let handler = handler
            .layer::<_, Infallible>(from_fn_with_state(
                (state.clone(), meta),
                crate::write::pipeline,
            ))
            .layer::<_, Infallible>(from_fn_with_state(
                (state.clone(), meta),
                crate::clearance::gate_response,
            ))
            .layer::<_, Infallible>(from_fn_with_state((state.clone(), meta), authorize))
            .layer::<_, Infallible>(axum::Extension(BodyLimit(route.body_limit)))
            .layer::<_, Infallible>(DefaultBodyLimit::max(route.body_limit));
        api = api.route(route.path, handler);
    }
    let fallback = tower::ServiceBuilder::new()
        .layer(CompressionLayer::new())
        .service(axum::handler::HandlerWithoutStateExt::into_service({
            let state = state.clone();
            move |req: axum::extract::Request| {
                let state = state.clone();
                async move { crate::web::fallback(axum::extract::State(state), req).await }
            }
        }));
    api.fallback_service(fallback)
        .layer(from_fn_with_state(state.clone(), gate))
        .layer(CatchPanicLayer::custom(panic_response))
        .layer(from_fn_with_state(state.clone(), finish))
        .with_state(state.clone())
}
