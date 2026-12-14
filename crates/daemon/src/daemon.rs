//! The daemon host: startup, the supervisor loop (shutdown, fatal errors, live reconfiguration) and
//! ordered shutdown.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use sfd_contracts::canonical::canonical_json;
use sfd_contracts::{SharedClock, TenantId};
use sfd_core::{PipelineMetrics, StreamEventSink};
use sfd_ingest::SharedAuthorizer;
use sfd_state::{
    ConfigRevisions, ConfigRollback, Durability, NewConfigRevision, StateError, Store,
    StoreOptions, ValidationErrors,
};
use sfd_stream::{EventStream, InProcessStream, JetStreamConfig, JetStreamStream};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::config::{
    DaemonConfig, DurabilitySetting, LoadedConfig, StreamProvider, SupervisorConfig,
};
use crate::control::{Command, Control};
use crate::health::{HealthSnapshot, HealthState, OverallStatus, TaskState};
use crate::nats::{ManagedNats, RunningNats};
use crate::runtime::{BuildContext, Host, Plan, Runtime, backoff};
use crate::wiring;
use sfd_connectors::{SecretRef, SecretResolver};

/// Why the daemon could not start, or stopped with an error.
#[derive(Debug, thiserror::Error)]
pub enum DaemonError {
    #[error("configuration: {0}")]
    Config(String),
    #[error(
        "another sfd daemon is already using the data directory {0} (lock file sfd.lock is held)"
    )]
    AlreadyRunning(std::path::PathBuf),
    #[error("data directory {path}: {message}")]
    DataDir {
        path: std::path::PathBuf,
        message: String,
    },
    #[error("state store: {0}")]
    State(String),
    #[error("configuration revision rejected: {0}")]
    ConfigRejected(String),
    #[error("managed nats-server: {0}")]
    ManagedNats(String),
    #[error("event stream: {0}")]
    Stream(String),
    #[error("outputs: {0}")]
    Outputs(String),
    #[error("packs: {0}")]
    Packs(String),
    #[error("source {id}: {message}")]
    Source { id: String, message: String },
    #[error("pipeline: {0}")]
    Pipeline(String),
    #[error("API: {0}")]
    Api(String),
    #[error("stopped after a fatal error: {0}")]
    Fatal(String),
}

/// Inputs that are not configuration.
#[derive(Clone)]
pub struct DaemonOptions {
    pub clock: SharedClock,
    /// Use this stream instead of the configured provider (tests and embedding).
    pub stream_override: Option<Arc<dyn EventStream>>,
    pub demo: bool,
    pub provider_overrides: Vec<(String, Arc<dyn sfd_inference::InferenceProvider>)>,
    pub egress_resolver: Option<Arc<dyn sfd_connectors::egress::DnsResolver>>,
    pub store_handle: Option<Arc<std::sync::OnceLock<Store>>>,
    pub demo_note: Option<String>,
    /// Free-space probe of the data directory's volume instead of `statvfs` (tests only).
    pub free_space_probe: Option<crate::disk::FreeSpaceProbe>,
}

impl DaemonOptions {
    pub fn new(clock: SharedClock) -> Self {
        Self {
            clock,
            stream_override: None,
            demo: false,
            provider_overrides: Vec::new(),
            egress_resolver: None,
            store_handle: None,
            demo_note: None,
            free_space_probe: None,
        }
    }
}

/// What a stop looked like.
#[derive(Debug, Clone, PartialEq)]
pub struct ShutdownReport {
    pub clean: bool,
    pub aborted_sources: Vec<String>,
    pub pipeline_aborted: bool,
    pub undrained_events: Option<u64>,
    pub elapsed: Duration,
    pub health: HealthSnapshot,
}

/// A running daemon.
pub struct Daemon {
    shutdown: CancellationToken,
    health: HealthState,
    config_revision: u64,
    control: Arc<Control>,
    api_addr: Option<SocketAddr>,
    setup_token: Option<String>,
    tls: Option<sfd_api::server::TlsReloader>,
    supervisor: JoinHandle<Result<ShutdownReport, DaemonError>>,
}

impl std::fmt::Debug for Daemon {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Daemon")
            .field("config_revision", &self.config_revision)
            .field("api_addr", &self.api_addr)
            .finish_non_exhaustive()
    }
}

/// Starts the daemon and runs it until `shutdown` is cancelled or a fatal error occurs.
pub async fn run(
    loaded: &LoadedConfig,
    options: DaemonOptions,
    shutdown: CancellationToken,
) -> Result<ShutdownReport, DaemonError> {
    let daemon = Daemon::start_with_token(loaded, options, shutdown).await?;
    daemon.wait().await
}

struct Chosen {
    config: DaemonConfig,
    file_authoritative: bool,
    stored_revision: Option<u64>,
    file_differs: Option<String>,
}

async fn choose_config(
    store: &Store,
    tenant: &TenantId,
    loaded: &LoadedConfig,
) -> Result<Chosen, DaemonError> {
    let current = {
        let mut conn = store
            .read()
            .await
            .map_err(|e| DaemonError::State(e.to_string()))?;
        ConfigRevisions::current(&mut conn, tenant)
            .await
            .map_err(|e| DaemonError::State(format!("reading the current configuration: {e}")))?
    };
    let Some(cur) = current else {
        return Ok(Chosen {
            config: loaded.config.clone(),
            file_authoritative: true,
            stored_revision: None,
            file_differs: None,
        });
    };
    if cur.summary.author.starts_with("file:") {
        return Ok(Chosen {
            config: loaded.config.clone(),
            file_authoritative: true,
            stored_revision: None,
            file_differs: None,
        });
    }
    let rev = cur.summary.revision;
    let mut config = DaemonConfig::from_document(&cur.document).map_err(|e| {
        DaemonError::Config(format!(
            "the active configuration revision {rev} cannot be read ({e}); adopt the file with \
             `sfd config adopt-file`"
        ))
    })?;
    config.state.path = loaded.config.state.path.clone();
    let errors = config.validate_lenient_egress();
    if !errors.is_empty() {
        return Err(DaemonError::Config(format!(
            "the active configuration revision {rev} is not valid in this build: {}; adopt the \
             file with `sfd config adopt-file`",
            errors.join("; ")
        )));
    }
    let mut file_differs = None;
    if canonical_json(&cur.document) != canonical_json(&loaded.config.to_document()) {
        file_differs = Some(format!(
            "configuration file differs from active revision {rev} (committed by {}); the \
             active revision runs. `sfd config adopt-file` makes the file current, `sfd config \
             export` shows the active configuration",
            cur.summary.author
        ));
        tracing::warn!(
            file = %loaded.path.display(),
            active_revision = rev,
            committed_by = %cur.summary.author,
            "configuration file differs from active revision {rev} (committed by {}); running \
             the active revision. Run `sfd config adopt-file --config {}` to make the file \
             current, or `sfd config export --config {}` to see the active configuration",
            cur.summary.author,
            loaded.path.display(),
            loaded.path.display()
        );
    }
    Ok(Chosen {
        config,
        file_authoritative: false,
        stored_revision: Some(rev),
        file_differs,
    })
}

pub async fn effective_config(
    loaded: &LoadedConfig,
    clock: SharedClock,
) -> Result<(DaemonConfig, String), String> {
    let file = format!("the configuration file {}", loaded.path.display());
    if !loaded.config.state.path.is_file() {
        return Ok((
            loaded.config.clone(),
            format!("{file} (no state database yet)"),
        ));
    }
    let tenant = loaded.config.tenant().map_err(|e| e.to_string())?;
    let store = Store::open(&loaded.config.state.path, clock)
        .await
        .map_err(|e| format!("cannot open {}: {e}", loaded.config.state.path.display()))?;
    let chosen = choose_config(&store, &tenant, loaded).await;
    let rev = {
        let r = async {
            let mut c = store.read().await.ok()?;
            ConfigRevisions::current(&mut c, &tenant)
                .await
                .ok()
                .flatten()
        }
        .await;
        r.map(|r| r.summary.revision)
    };
    store.close().await;
    let chosen = chosen.map_err(|e| e.to_string())?;
    let which = match (
        chosen.file_authoritative,
        chosen.stored_revision,
        chosen.file_differs,
    ) {
        (false, Some(r), Some(d)) => format!("active revision {r} ({d})"),
        (false, Some(r), None) => format!("active revision {r} (same as {file})"),
        _ => match rev {
            Some(r) => format!("{file} (authoritative; active revision {r})"),
            None => format!("{file} (no revision committed yet)"),
        },
    };
    Ok((chosen.config, which))
}

impl Daemon {
    /// Starts every component and returns once they are running.
    pub async fn start(loaded: &LoadedConfig, options: DaemonOptions) -> Result<Self, DaemonError> {
        Self::start_with_token(loaded, options, CancellationToken::new()).await
    }

    /// As [`Self::start`], stopping when `shutdown` is cancelled.
    pub async fn start_with_token(
        loaded: &LoadedConfig,
        options: DaemonOptions,
        shutdown: CancellationToken,
    ) -> Result<Self, DaemonError> {
        let errors = loaded.config.validate();
        if !errors.is_empty() {
            return Err(DaemonError::Config(errors.join("; ")));
        }
        let tenant = loaded.config.tenant().map_err(DaemonError::Config)?;
        let clock = options.clock.clone();
        if options.demo && !loaded.config.web.listen.ip().is_loopback() {
            return Err(DaemonError::Config(
                "demo mode listens on loopback only".into(),
            ));
        }

        let data_dir = loaded.config.data_dir();
        crate::fsperm::restrict_umask();
        let repairs = crate::fsperm::prepare_data_dir(
            &data_dir,
            loaded.config.state.allow_insecure_data_directory,
        )
        .map_err(|message| DaemonError::DataDir {
            path: data_dir.clone(),
            message,
        })?;
        if repairs != crate::fsperm::Repairs::default() {
            tracing::warn!(files = repairs.files, directories = repairs.directories,
                data_dir = %data_dir.display(),
                "restricted group/world-accessible files under the data directory to 0600/0700");
        }
        let lock = acquire_lock(&data_dir)?;
        // Free space under the data directory (`state.disk_space`): refuse to start below the
        // critical floor rather than fail later on every write.
        let disk = crate::disk::DiskCheck {
            path: data_dir.clone(),
            config: loaded.config.state.disk_space,
            probe: options
                .free_space_probe
                .clone()
                .unwrap_or_else(crate::disk::system_probe),
        };
        crate::disk::startup_check(&disk).map_err(|message| DaemonError::DataDir {
            path: data_dir.clone(),
            message,
        })?;
        if options.demo {
            tracing::warn!(
                "=== DEMO DAEMON: seeded demo data, loopback only, not a real deployment ==="
            );
        }
        tracing::info!(
            tenant = %tenant,
            config = %loaded.path.display(),
            data_dir = %data_dir.display(),
            "starting sfd daemon"
        );

        let state = &loaded.config.state;
        let care_options = crate::state_care::store_options(&loaded.config)
            .await
            .map_err(DaemonError::Config)?;
        let store = Store::open_with(
            &state.path,
            clock.clone(),
            StoreOptions {
                durability: match state.durability {
                    DurabilitySetting::Full => Durability::Full,
                    DurabilitySetting::Normal => Durability::Normal,
                },
                full_fsync: state.full_fsync,
                telemetry: state.maintenance.telemetry_options(),
                ..care_options
            },
        )
        .await
        .map_err(|e| DaemonError::State(format!("{}: {e}", state.path.display())))?;
        if let Some(h) = &options.store_handle {
            let _ = h.set(store.clone());
        }
        let maintenance: crate::maintenance::SharedMaintenance = Arc::default();
        crate::maintenance::integrity_at_start(&store, &state.maintenance, &maintenance).await;

        match Self::start_inner(
            loaded,
            options,
            shutdown,
            tenant,
            store.clone(),
            lock,
            maintenance,
        )
        .await
        {
            Ok(d) => Ok(d),
            Err(e) => {
                store.close().await;
                Err(e)
            }
        }
    }

    async fn start_inner(
        loaded: &LoadedConfig,
        options: DaemonOptions,
        shutdown: CancellationToken,
        tenant: TenantId,
        store: Store,
        lock: std::fs::File,
        maintenance: crate::maintenance::SharedMaintenance,
    ) -> Result<Self, DaemonError> {
        let clock = options.clock.clone();
        let chosen = choose_config(&store, &tenant, loaded).await?;
        let config = chosen.config;
        let care_plan = crate::state_care::start(&store, &loaded.config, &config, &maintenance)
            .await
            .map_err(DaemonError::Config)?;
        if let Some(b) = config.runtime.push_decode_budget_bytes
            && !sfd_ingest::push_server::set_global_decode_budget(b)
        {
            tracing::warn!(
                bytes = b,
                "runtime.push_decode_budget_bytes not applied: the budget was already fixed in \
                 this process (it takes effect at restart)"
            );
        }
        let inactive = config.inactive_sections();
        if !inactive.is_empty() {
            tracing::warn!(
                sections = %inactive.join(", "),
                "configured but not active in this build: {}",
                inactive.join(", ")
            );
        }
        let deployment_id = wiring::deployment_id(&store, &tenant, &config)
            .await
            .map_err(|e| DaemonError::State(format!("deployment id: {e}")))?;
        let reconcile_counters = Arc::new(crate::reconcile::ReconcileCounters::default());

        let revision = if chosen.file_authoritative {
            record_config(&store, &tenant, loaded).await?
        } else {
            let r = chosen.stored_revision.unwrap_or(0);
            tracing::info!(
                config_revision = r,
                "running the active configuration revision {r}"
            );
            r
        };

        audit_startup_widening(&store, &tenant, revision).await;

        let analysis = Arc::new(crate::analysis::AnalysisHost::new(
            options.provider_overrides.clone(),
            options.egress_resolver.clone(),
        ));
        let worker_registry = Arc::new(crate::workers::WorkerRegistry::default());
        let mut plan = Plan::build(
            &BuildContext {
                store: &store,
                tenant: &tenant,
                clock: &clock,
                deployment_id: &deployment_id,
                reconcile_counters: &reconcile_counters,
                analysis: &analysis,
                revision,
                file_secrets: &loaded.config.secrets,
                file_only: &crate::file_only::FileOnly::from_file(&loaded.config),
                workers: &worker_registry,
            },
            config.clone(),
        )
        .await?;

        let metrics = Arc::new(PipelineMetrics::new());
        let in_process = options.stream_override.is_none()
            && config.stream.provider == StreamProvider::InProcess;
        let managed = options.stream_override.is_none() && config.stream.managed;
        let health = HealthState::new(
            tenant.to_string(),
            clock.clone(),
            metrics.clone(),
            if options.stream_override.is_some() {
                "override".to_owned()
            } else {
                config.stream.provider.to_string()
            },
            config.stream.endpoint.clone(),
            managed,
        );
        health.set_demo(options.demo);
        health.set_disk(crate::disk::DiskCheck {
            path: loaded.config.data_dir(),
            config: loaded.config.state.disk_space,
            probe: options
                .free_space_probe
                .clone()
                .unwrap_or_else(crate::disk::system_probe),
        });
        health.set_demo_note(options.demo_note.clone());
        let abort_guard = crate::abort_guard::AbortGuard::start(
            loaded.config.data_dir(),
            metrics.clone(),
            clock.clone(),
        );
        health.set_abort_guard(abort_guard.clone());
        health.set_maintenance(
            store.clone(),
            maintenance.clone(),
            loaded.config.state.maintenance.clone(),
        );
        health.set_notice(chosen.file_differs.clone());
        health.set_reconcile_counters(reconcile_counters.clone());
        health.with(|i| i.config_revision = Some(revision));
        let fatal = CancellationToken::new();
        let mut nats_task: Option<(CancellationToken, JoinHandle<()>)> = None;
        let stream: Arc<dyn EventStream> = if let Some(s) = options.stream_override.clone() {
            s
        } else {
            match config.stream.provider {
                StreamProvider::InProcess => {
                    tracing::warn!(
                        "stream provider in-process: events are held in memory only; anything \
                         not processed when the daemon stops is lost. For development and tests \
                         only"
                    );
                    Arc::new(InProcessStream::new(clock.clone()))
                }
                StreamProvider::NatsJetstream => {
                    let mut managed_client: Option<crate::nats::ManagedClient> = None;
                    let url = if managed {
                        let mgr = ManagedNats::prepare(&config, tenant.as_str())
                            .map_err(DaemonError::ManagedNats)?;
                        let running = mgr.start().await.map_err(DaemonError::ManagedNats)?;
                        tracing::info!(url = %mgr.url, pid = ?running.pid,
                            store_dir = %mgr.store_dir.display(), "managed nats-server ready");
                        health.with(|i| {
                            if let Some(c) = &mut i.companion {
                                c.pid = running.pid;
                                c.task.state = TaskState::Running;
                            }
                        });
                        let url = mgr.url.clone();
                        managed_client = Some(mgr.client());
                        let stop = CancellationToken::new();
                        let task = tokio::spawn(supervise_nats(
                            mgr,
                            running,
                            health.clone(),
                            config.runtime.supervisor.clone(),
                            stop.clone(),
                            fatal.clone(),
                        ));
                        nats_task = Some((stop, task));
                        url
                    } else {
                        config.stream.endpoint.clone().unwrap_or_default()
                    };
                    match connect_jetstream(
                        &url,
                        &config,
                        &*plan.secrets,
                        managed_client,
                        options.egress_resolver.clone(),
                    )
                    .await
                    {
                        Ok((js, client)) => {
                            health.set_client(client);
                            Arc::new(js)
                        }
                        Err(e) => {
                            stop_nats(nats_task).await;
                            return Err(e);
                        }
                    }
                }
            }
        };
        let pipeline_config = config.pipeline_config(tenant.clone());
        let sink = match StreamEventSink::new(
            tenant.clone(),
            stream.clone(),
            store.clone(),
            Some(&pipeline_config.events_stream),
            metrics.clone(),
        )
        .await
        {
            Ok(s) => Arc::new(s),
            Err(e) => {
                stop_nats(nats_task).await;
                let e = e.to_string();
                return Err(DaemonError::Stream(
                    if crate::disk::is_stream_out_of_storage(&e) {
                        format!(
                            "the event stream refuses writes for lack of storage (store.disk_space: \
                         free space on the event stream's volume, or raise its limits): {e}"
                        )
                    } else {
                        format!("cannot set up the events stream: {e}")
                    },
                ));
            }
        };
        let token_authorizer: SharedAuthorizer = Arc::new(sfd_api::ServiceTokenAuthorizer::new(
            store.clone(),
            tenant.clone(),
        ));
        let host = Arc::new(Host {
            file_secrets: loaded.config.secrets.clone(),
            file_only: crate::file_only::FileOnly::from_file(&loaded.config),
            tenant: tenant.clone(),
            clock: clock.clone(),
            store: store.clone(),
            stream,
            sink: sink.clone(),
            metrics,
            health: health.clone(),
            fatal: fatal.clone(),
            in_process,
            deployment_id: deployment_id.clone(),
            ingest_slot: crate::api::IngestSlot::default(),
            token_authorizer: token_authorizer.clone(),
            source_metrics: std::sync::Mutex::new(Default::default()),
            reconcile_counters,
            tap: {
                let slot = crate::tap::TapSlot::default();
                slot.set(Some(sfd_core::tap::EventTap::new(
                    config.live_view.tap_config(
                        config
                            .sources
                            .iter()
                            .filter(|s| !s.live_view)
                            .map(|s| s.id.clone()),
                    ),
                )));
                slot
            },
            analysis,
            workers: worker_registry,
            abort_guard,
        });

        if let Err(e) = plan.bind_sources(&host).await {
            stop_nats(nats_task).await;
            return Err(e);
        }
        let secrets = plan.secrets.clone();
        let runtime = plan.start(host.clone(), revision).await;
        tracing::info!(deployment_id = %deployment_id,
            detectors = runtime.info.stage.detector_ids().len(),
            correlators = runtime.info.stage.correlator_order().len(),
            sinks = runtime.info.sinks.len(),
            "intelligence and delivery ready");

        let (commands_tx, commands_rx) = mpsc::channel(4);
        let control = Arc::new(Control::new(
            store.clone(),
            tenant.clone(),
            clock.clone(),
            health.clone(),
            deployment_id.clone(),
            config.clone(),
            loaded
                .path
                .parent()
                .map(|p| p.to_owned())
                .unwrap_or_default(),
            runtime.info.clone(),
            commands_tx,
            options.demo,
            host.sink.clone(),
            host.tap.clone(),
        ));
        if let Some(r) = &options.egress_resolver {
            control.set_egress_resolver(r.clone());
        }

        let mut api_task = None;
        let mut api_addr = None;
        let mut setup_token = None;
        let mut tls = None;
        if config.web.enabled {
            let bound = match crate::api::bind(
                &config,
                &tenant,
                &store,
                &*secrets,
                control.clone(),
                &host.ingest_slot,
                options.demo,
                control.clone(),
            )
            .await
            {
                Ok(b) => b,
                Err(e) => {
                    let _ = runtime.stop(Duration::from_secs(5), true).await;
                    stop_nats(nats_task).await;
                    return Err(e);
                }
            };
            api_addr = Some(bound.addr);
            setup_token = bound.setup_token.clone();
            tls = bound.server.tls_reloader();
            let stop = CancellationToken::new();
            let s = stop.clone();
            let task = tokio::spawn(async move {
                if let Err(e) = bound.server.serve(bound.listener, s).await {
                    tracing::error!(error = %e, "API server stopped with an error");
                }
            });
            api_task = Some((stop, task));
        }

        health.with(|i| i.status = OverallStatus::Healthy);
        tracing::info!(config_revision = revision, api = ?api_addr, "sfd daemon running");
        let reporter_stop = CancellationToken::new();
        health.refresh().await;
        let reporter = tokio::spawn(health_reporter(
            health.clone(),
            config.runtime.health_log_interval.get(),
            reporter_stop.clone(),
        ));
        let broadcast = health_broadcaster(
            health.clone(),
            control.health_sender(),
            options.demo,
            reporter_stop.clone(),
        );
        let sweep = control.clone().synthetic_sweep_loop(reporter_stop.clone());
        let maint = crate::maintenance::run(
            store.clone(),
            loaded.config.state.maintenance.clone(),
            maintenance.clone(),
            reporter_stop.clone(),
        );
        let care = crate::state_care::run(
            store.clone(),
            care_plan,
            maintenance.clone(),
            reporter_stop.clone(),
        );
        let loops = vec![
            tokio::spawn(broadcast),
            tokio::spawn(sweep),
            tokio::spawn(maint),
            tokio::spawn(care),
        ];
        let broadcaster = tokio::spawn(async move {
            for l in loops {
                let _ = l.await;
            }
        });

        let supervisor = tokio::spawn(supervise(Supervision {
            host,
            control: control.clone(),
            shutdown: shutdown.clone(),
            runtime: Some(runtime),
            commands: commands_rx,
            reporter_stop,
            reporter,
            broadcaster,
            api_task,
            nats_task,
            lock,
        }));
        Ok(Daemon {
            shutdown,
            health,
            config_revision: revision,
            control,
            api_addr,
            setup_token,
            tls,
            supervisor,
        })
    }

    /// The configuration revision in effect at start.
    pub fn config_revision(&self) -> u64 {
        self.config_revision
    }

    pub fn health(&self) -> HealthSnapshot {
        self.health.snapshot()
    }

    /// A handle that keeps reporting health while the daemon runs.
    pub fn health_state(&self) -> HealthState {
        self.health.clone()
    }

    /// The control plane (what the API serves), for embedding and tests.
    pub fn control(&self) -> Arc<dyn sfd_api::ControlPlane> {
        self.control.clone()
    }

    /// The API listener's address, when `web.enabled`.
    pub fn api_addr(&self) -> Option<SocketAddr> {
        self.api_addr
    }

    pub fn setup_token(&self) -> Option<&str> {
        self.setup_token.as_deref()
    }

    /// Re-reads the API's TLS certificate and key (what SIGHUP does).
    pub fn reload_tls(&self) -> Result<bool, String> {
        match &self.tls {
            Some(r) => r.reload().map(|()| true).map_err(|e| e.to_string()),
            None => Ok(false),
        }
    }

    /// The token that stops the daemon.
    pub fn shutdown_token(&self) -> CancellationToken {
        self.shutdown.clone()
    }

    /// Waits until the daemon has stopped (after a shutdown request or a fatal error).
    pub async fn wait(self) -> Result<ShutdownReport, DaemonError> {
        match self.supervisor.await {
            Ok(r) => r,
            Err(e) => Err(DaemonError::Fatal(format!(
                "supervisor {}",
                crate::runtime::panic_message(e)
            ))),
        }
    }

    /// Requests a graceful shutdown and waits for it.
    pub async fn stop(self) -> Result<ShutdownReport, DaemonError> {
        self.shutdown.cancel();
        self.wait().await
    }
}

async fn stop_nats(nats_task: Option<(CancellationToken, JoinHandle<()>)>) {
    if let Some((stop, task)) = nats_task {
        stop.cancel();
        let _ = task.await;
    }
}

async fn build_start(
    host: &Arc<Host>,
    config: DaemonConfig,
    revision: u64,
) -> Result<Runtime, DaemonError> {
    let mut plan = Plan::build(
        &BuildContext {
            store: &host.store,
            tenant: &host.tenant,
            clock: &host.clock,
            deployment_id: &host.deployment_id,
            reconcile_counters: &host.reconcile_counters,
            analysis: &host.analysis,
            revision,
            file_secrets: &host.file_secrets,
            file_only: &host.file_only,
            workers: &host.workers,
        },
        config,
    )
    .await?;
    plan.bind_sources(host).await?;
    Ok(plan.start(host.clone(), revision).await)
}

async fn health_broadcaster(
    health: HealthState,
    tx: tokio::sync::broadcast::Sender<sfd_api::control::HealthChange>,
    demo: bool,
    stop: CancellationToken,
) {
    let mut last: Option<(
        sfd_api::control::OverallStatus,
        Vec<String>,
        std::collections::BTreeMap<String, sfd_api::control::ComponentState>,
    )> = None;
    loop {
        tokio::select! {
            _ = stop.cancelled() => return,
            _ = tokio::time::sleep(Duration::from_secs(1)) => {}
        }
        let snap = health.snapshot();
        let report = crate::control::health_report(&snap, demo);
        let sig = crate::control::health_signature(&report);
        if last.as_ref() != Some(&sig) {
            let changed = match &last {
                None => sig.2.keys().cloned().collect(),
                Some(prev) => sig
                    .2
                    .iter()
                    .filter(|(k, v)| prev.2.get(*k) != Some(v))
                    .map(|(k, _)| k.clone())
                    .chain(prev.2.keys().filter(|k| !sig.2.contains_key(*k)).cloned())
                    .collect(),
            };
            let _ = tx.send(sfd_api::control::HealthChange {
                at: snap.taken_at,
                status: report.status,
                problems: report.problems.clone(),
                problem_details: report.problem_details.clone(),
                changed_components: changed,
            });
            last = Some(sig);
        }
    }
}

struct Supervision {
    host: Arc<Host>,
    control: Arc<Control>,
    shutdown: CancellationToken,
    runtime: Option<Runtime>,
    commands: mpsc::Receiver<Command>,
    reporter_stop: CancellationToken,
    reporter: JoinHandle<()>,
    broadcaster: JoinHandle<()>,
    api_task: Option<(CancellationToken, JoinHandle<()>)>,
    nats_task: Option<(CancellationToken, JoinHandle<()>)>,
    lock: std::fs::File,
}

async fn commit_activation_rollback(
    store: &Store,
    tenant: &TenantId,
    failed: u64,
    previous: u64,
    reason: &str,
) -> Result<u64, String> {
    let mut tx = store
        .begin_write_as("daemon.config")
        .await
        .map_err(|e| e.to_string())?;
    let r = ConfigRevisions::rollback(
        &mut tx,
        tenant,
        ConfigRollback {
            base_revision: failed,
            target_revision: previous,
            author: "system:activation-rollback".into(),
            comment: format!(
                "revision {failed} could not be activated: {}",
                reason.chars().take(400).collect::<String>()
            ),
        },
        &validate_document,
    )
    .await
    .map_err(|e| e.to_string())?;
    tx.commit().await.map_err(|e| e.to_string())?;
    Ok(r.summary.revision)
}

async fn supervise(s: Supervision) -> Result<ShutdownReport, DaemonError> {
    let Supervision {
        host,
        control,
        shutdown,
        mut runtime,
        mut commands,
        reporter_stop,
        reporter,
        broadcaster,
        api_task,
        nats_task,
        lock,
    } = s;
    loop {
        tokio::select! {
            biased;
            _ = shutdown.cancelled() => {
                tracing::info!("shutdown requested");
                break;
            }
            _ = host.fatal.cancelled() => break,
            Some(cmd) = commands.recv() => {
                let Command::Reconfigure { config, revision, reply } = cmd;
                let Some(old) = runtime.take() else {
                    let _ = reply.send(Err("no runtime is running".into()));
                    continue;
                };
                let old_info = old.info.clone();
                tracing::info!(from = old_info.revision, to = revision, "reconfiguring: stopping the runtime");
                let drain = old_info.config.runtime.shutdown_drain.get();
                if old_info.config.egress != config.egress
                    || old_info.config.runtime.network_mode != config.runtime.network_mode
                {
                    tracing::info!("egress policy changed: cancelling in-flight deliveries");
                    old.cancel_sinks();
                    match host
                        .analysis
                        .apply_egress_now(&config, revision, &host.tenant, &host.store, &host.clock)
                        .await
                    {
                        Ok(w) if !w.is_empty() => {
                            tracing::warn!(warnings = ?w, "inference under the new egress policy")
                        }
                        Ok(_) => {}
                        Err(e) => tracing::warn!(error = %e, "inference: egress change not applied early"),
                    }
                }
                let stopped = old.stop(drain, false).await;
                if !stopped.aborted_sources.is_empty() || stopped.pipeline_aborted {
                    tracing::warn!(?stopped, "reconfiguration aborted tasks at the drain deadline (their work is redelivered)");
                }
                match build_start(&host, config, revision).await {
                    Ok(rt) => {
                        tracing::info!(revision, "reconfigured: configuration revision {revision} is live");
                        control.set_active(rt.info.clone());
                        runtime = Some(rt);
                        let _ = reply.send(Ok(()));
                    }
                    Err(e) => {
                        let msg = e.to_string();
                        tracing::error!(revision, error = %msg, "activation failed; restoring the previous configuration");
                        let rb = commit_activation_rollback(&host.store, &host.tenant, revision, old_info.revision, &msg).await;
                        let rb_rev = match &rb {
                            Ok(r) => *r,
                            Err(e) => {
                                tracing::error!(error = %e, "committing the activation rollback failed");
                                old_info.revision
                            }
                        };
                        match build_start(&host, old_info.config.clone(), rb_rev).await {
                            Ok(rt) => {
                                control.set_active(rt.info.clone());
                                runtime = Some(rt);
                                let _ = reply.send(Err(format!(
                                    "revision {revision} was committed but could not be activated ({msg}); \
                                     the previous configuration (revision {}) was restored as revision {rb_rev} \
                                     and is running",
                                    old_info.revision
                                )));
                            }
                            Err(e2) => {
                                let m = format!("activation of revision {revision} failed ({msg}) and restoring the previous configuration failed too ({e2})");
                                let _ = reply.send(Err(m.clone()));
                                host.fail(m);
                                break;
                            }
                        }
                    }
                }
            }
        }
    }
    commands.close();
    let started = Instant::now();
    host.health.with(|i| i.status = OverallStatus::ShuttingDown);
    let mut aborted_sources = Vec::new();
    let mut pipeline_aborted = false;
    let mut delivery_aborted = false;
    let mut undrained_events = None;
    if let Some(rt) = runtime {
        let in_process = rt.rt_in_process();
        let drain = rt.info.config.runtime.shutdown_drain.get();
        tracing::info!(drain_ms = drain.as_millis() as u64, "stopping the runtime");
        let out = rt.stop(drain, true).await;
        aborted_sources = out.aborted_sources;
        pipeline_aborted = out.pipeline_aborted;
        delivery_aborted = out.delivery_aborted;
        if in_process {
            let address = sfd_core::codec::events_address(&host.tenant);
            let n = host
                .stream
                .stream_stats(&address)
                .await
                .map(|s| s.messages)
                .unwrap_or(0);
            if n > 0 {
                tracing::error!(
                    lost = n,
                    "{n} accepted event(s) were not processed before shutdown and are lost \
                     (in-process stream)"
                );
            }
            undrained_events = Some(n);
        }
    }
    crate::workers::shutdown_within(&host.workers, Instant::now() + Duration::from_secs(5)).await;
    reporter_stop.cancel();
    let _ = reporter.await;
    let _ = broadcaster.await;
    host.health.refresh().await;
    if let Some((stop, task)) = api_task {
        stop.cancel();
        if tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .is_err()
        {
            tracing::warn!("API server did not stop within 5 s");
        }
    }
    if let Some(client) = host.health.take_client() {
        let _ = tokio::time::timeout(Duration::from_secs(2), client.drain()).await;
    }
    stop_nats(nats_task).await;
    let fatal = host.health.with(|i| {
        i.status = if i.fatal.is_some() {
            OverallStatus::Failed
        } else {
            OverallStatus::Stopped
        };
        i.fatal.clone()
    });
    let health = host.health.snapshot();
    health.log();
    host.store.close().await;
    drop(lock);
    let elapsed = started.elapsed();
    let clean = aborted_sources.is_empty() && !pipeline_aborted && !delivery_aborted;
    tracing::info!(
        elapsed_ms = elapsed.as_millis() as u64,
        clean,
        "sfd daemon stopped"
    );
    if let Some(f) = fatal {
        return Err(DaemonError::Fatal(f));
    }
    Ok(ShutdownReport {
        clean,
        aborted_sources,
        pipeline_aborted,
        undrained_events,
        elapsed,
        health,
    })
}

fn acquire_lock(data_dir: &std::path::Path) -> Result<std::fs::File, DaemonError> {
    let path = data_dir.join("sfd.lock");
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&path)
        .map_err(|e| DaemonError::DataDir {
            path: path.clone(),
            message: e.to_string(),
        })?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(std::fs::TryLockError::WouldBlock) => {
            Err(DaemonError::AlreadyRunning(data_dir.to_owned()))
        }
        Err(std::fs::TryLockError::Error(e)) => Err(DaemonError::DataDir {
            path,
            message: format!("cannot lock: {e}"),
        }),
    }
}

pub fn validate_document(
    _tenant: &TenantId,
    doc: &serde_json::Value,
) -> Result<(), ValidationErrors> {
    let config = DaemonConfig::from_document(doc).map_err(ValidationErrors::single)?;
    let errors = config.validate_lenient_egress();
    if errors.is_empty() {
        Ok(())
    } else {
        Err(ValidationErrors(errors))
    }
}

/// Commits the configuration as a new revision unless it equals the current one.
pub async fn record_config(
    store: &Store,
    tenant: &TenantId,
    loaded: &LoadedConfig,
) -> Result<u64, DaemonError> {
    let doc = loaded.config.to_document();
    let current = {
        let mut conn = store
            .read()
            .await
            .map_err(|e| DaemonError::State(e.to_string()))?;
        ConfigRevisions::current(&mut conn, tenant)
            .await
            .map_err(|e| DaemonError::State(format!("reading the current configuration: {e}")))?
    };
    if let Some(cur) = &current
        && canonical_json(&cur.document) == canonical_json(&doc)
    {
        tracing::info!(
            config_revision = cur.summary.revision,
            content_hash = %cur.summary.content_hash,
            "configuration unchanged; active revision {}",
            cur.summary.revision
        );
        return Ok(cur.summary.revision);
    }
    let change = NewConfigRevision {
        base_revision: current.as_ref().map(|c| c.summary.revision),
        document: doc,
        author: loaded.author(),
        comment: "loaded at daemon start".to_owned(),
    };
    let validator = validate_document;
    let rev = store
        .commit_config(tenant, change, &validator)
        .await
        .map_err(|e| match e {
            StateError::InvalidConfig(v) => DaemonError::ConfigRejected(v.to_string()),
            other => DaemonError::State(format!("committing the configuration: {other}")),
        })?;
    tracing::info!(
        config_revision = rev.summary.revision,
        based_on = ?rev.summary.based_on,
        content_hash = %rev.summary.content_hash,
        author = %rev.summary.author,
        "configuration committed; active revision {}",
        rev.summary.revision
    );
    Ok(rev.summary.revision)
}

async fn connect_jetstream(
    url: &str,
    config: &DaemonConfig,
    secrets: &dyn SecretResolver,
    managed: Option<crate::nats::ManagedClient>,
    resolver: Option<Arc<dyn sfd_connectors::egress::DnsResolver>>,
) -> Result<(JetStreamStream, async_nats::Client), DaemonError> {
    let deadline = Instant::now() + config.stream.connect_timeout.get();
    let mut last_error;
    loop {
        let (dial, server_name) = if managed.is_some() {
            (url.to_owned(), None)
        } else {
            match approve_stream_endpoint(url, config, resolver.clone()).await {
                Ok(d) => d,
                Err((e, false)) => return Err(DaemonError::Stream(e)),
                Err((e, true)) => {
                    last_error = e;
                    if Instant::now() >= deadline {
                        return Err(DaemonError::Stream(last_error));
                    }
                    tokio::time::sleep(Duration::from_millis(500)).await;
                    continue;
                }
            }
        };
        let settings =
            stream_settings(config, secrets, url, dial, server_name, managed.clone()).await?;
        let options = match settings.connect_options().await {
            Ok(o) => o,
            Err(e) => return Err(DaemonError::Stream(format!("event stream: {e}"))),
        };
        let addrs = settings
            .server_addrs()
            .map_err(|e| DaemonError::Stream(format!("event stream: {e}")))?;
        let options = options.event_callback(|event| async move {
            match event {
                async_nats::Event::Connected => tracing::info!("event stream connected"),
                async_nats::Event::Disconnected => {
                    tracing::warn!("event stream disconnected; reconnecting")
                }
                other => tracing::debug!(event = %other, "event stream client event"),
            }
        });
        match options.connect(addrs).await {
            Ok(client) => {
                let js = async_nats::jetstream::new(client.clone());
                match tokio::time::timeout(Duration::from_secs(5), js.query_account()).await {
                    Ok(Ok(_)) => {
                        tracing::info!(url, "connected to NATS JetStream");
                        let stream = JetStreamStream::new(
                            client.clone(),
                            JetStreamConfig {
                                request_timeout: config.stream.request_timeout.get(),
                                ..JetStreamConfig::default()
                            },
                        );
                        return Ok((stream, client));
                    }
                    Ok(Err(e)) => {
                        last_error = format!(
                            "connected to {url}, but JetStream is not available there ({e}); \
                             start nats-server with -js"
                        );
                    }
                    Err(_) => last_error = format!("JetStream at {url} did not answer"),
                }
            }
            Err(e) => last_error = format!("cannot connect to {url}: {e}"),
        }
        if Instant::now() >= deadline {
            return Err(DaemonError::Stream(format!(
                "{last_error} (gave up after {})",
                config.stream.connect_timeout
            )));
        }
        tracing::warn!(error = %last_error, "event stream not reachable yet; retrying");
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

async fn stream_settings(
    config: &DaemonConfig,
    secrets: &dyn SecretResolver,
    url: &str,
    dial: String,
    server_name: Option<String>,
    managed: Option<crate::nats::ManagedClient>,
) -> Result<sfd_stream::ConnectionSettings, DaemonError> {
    use sfd_stream::{ConnectionSettings, Credentials, TlsSettings};
    let mut settings = ConnectionSettings::new([dial]);
    settings.name = Some("sfd-daemon".into());
    settings.connection_timeout = Duration::from_secs(2);
    let resolve = |r: &str| {
        let r = r.to_owned();
        async move {
            let reference = SecretRef::parse(&r)
                .map_err(|e| DaemonError::Config(format!("stream credential: {e}")))?;
            let use_ = sfd_connectors::secret::SecretUse::new(
                "stream",
                "events",
                crate::wiring::grant_origin(url),
            );
            let value = secrets
                .resolve_for(&reference, &use_)
                .await
                .map_err(|e| DaemonError::Stream(format!("stream credential: {e}")))?;
            String::from_utf8(value.expose().to_vec())
                .map(|v| v.trim().to_owned())
                .map_err(|_| DaemonError::Stream(format!("stream credential {r} is not UTF-8")))
        }
    };
    let s = &config.stream;
    if let Some(m) = managed {
        let mut managed = m.settings(url);
        managed.servers = settings.servers;
        managed.connection_timeout = settings.connection_timeout;
        return Ok(managed);
    }
    settings.credentials = if let Some(r) = &s.credential_ref {
        Some(Credentials::Token(resolve(r).await?))
    } else if let Some(r) = &s.nkey_ref {
        Some(Credentials::NKeySeed(resolve(r).await?))
    } else {
        s.creds_file.clone().map(Credentials::File)
    };
    if s.tls.is_some() || server_name.is_some() {
        let t = s.tls.clone().unwrap_or_default();
        settings.tls = Some(TlsSettings {
            root_certificates: t.ca_files.clone(),
            client_certificate: t.cert_file.clone().zip(t.key_file.clone()),
            server_name: t.server_name.clone().or(server_name),
            handshake_first: t.handshake_first,
        });
    }
    Ok(settings)
}

async fn supervise_nats(
    mgr: ManagedNats,
    mut running: RunningNats,
    health: HealthState,
    sv: SupervisorConfig,
    stop: CancellationToken,
    fatal: CancellationToken,
) {
    let set = |f: &dyn Fn(&mut crate::health::CompanionSlot)| {
        health.with(|i| {
            if let Some(c) = &mut i.companion {
                f(c);
            }
        })
    };
    loop {
        let exit = tokio::select! {
            _ = stop.cancelled() => {
                let how = running.stop(Duration::from_secs(5)).await;
                tracing::info!(exit = %how, "managed nats-server stopped");
                set(&|c| {
                    c.task.state = TaskState::Stopped;
                    c.last_exit = Some(how.clone());
                    c.pid = None;
                });
                return;
            }
            s = running.wait() => s,
        };
        tracing::error!(exit = %exit, log = %mgr.log_file.display(), "managed nats-server exited unexpectedly; restarting");
        set(&|c| {
            c.last_exit = Some(exit.clone());
            c.pid = None;
        });
        let mut attempt: u32 = 0;
        loop {
            attempt += 1;
            set(&|c| {
                c.task.restarts += 1;
                c.task.consecutive_failures = attempt;
            });
            if attempt > sv.companion_max_restarts {
                set(&|c| c.task.state = TaskState::Failed);
                let msg = format!(
                    "managed nats-server could not be restarted after {} attempts",
                    sv.companion_max_restarts
                );
                tracing::error!("{msg}");
                health.with(|i| {
                    if i.fatal.is_none() {
                        i.fatal = Some(msg);
                    }
                });
                fatal.cancel();
                return;
            }
            let delay = backoff(Duration::from_millis(200), Duration::from_secs(10), attempt);
            set(&|c| {
                c.task.state = TaskState::Restarting {
                    retry_in_ms: delay.as_millis() as u64,
                }
            });
            tokio::select! {
                _ = stop.cancelled() => {
                    set(&|c| c.task.state = TaskState::Stopped);
                    return;
                }
                _ = tokio::time::sleep(delay) => {}
            }
            match mgr.start().await {
                Ok(r) => {
                    tracing::info!(pid = ?r.pid, "managed nats-server restarted");
                    let pid = r.pid;
                    set(&|c| {
                        c.task.state = TaskState::Running;
                        c.task.consecutive_failures = 0;
                        c.pid = pid;
                    });
                    running = r;
                    break;
                }
                Err(e) => {
                    tracing::error!(error = %e, attempt, "managed nats-server restart failed");
                    set(&|c| c.task.last_error = Some(e.clone()));
                }
            }
        }
    }
}

const HEALTH_REFRESH: Duration = Duration::from_secs(2);

async fn health_reporter(health: HealthState, every: Duration, stop: CancellationToken) {
    let mut log_tick = tokio::time::interval_at(Instant::now() + every, every);
    log_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let refresh_every = every.min(HEALTH_REFRESH);
    let mut refresh_tick = tokio::time::interval_at(Instant::now() + refresh_every, refresh_every);
    refresh_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = stop.cancelled() => return,
            _ = refresh_tick.tick() => health.refresh().await,
            _ = log_tick.tick() => health.snapshot().log(),
        }
    }
}

async fn approve_stream_endpoint(
    url: &str,
    config: &DaemonConfig,
    resolver: Option<Arc<dyn sfd_connectors::egress::DnsResolver>>,
) -> Result<(String, Option<String>), (String, bool)> {
    let tls = url.starts_with("tls://") || config.stream.tls.is_some();
    let (host, port) = crate::config::parse_nats_endpoint(url).map_err(|e| (e, false))?;
    let port = port.unwrap_or(4222);
    let guard = crate::wiring::egress_guard_with(config, resolver).map_err(|e| (e, false))?;
    let approved = guard
        .authorize_host(&host, port, &sfd_connectors::egress::Transport::nats(tls))
        .await
        .map_err(|e| {
            (
                format!(
                    "stream.endpoint {host}:{port} refused by the egress policy: {e} (allowlist it \
                     in egress.allow with transports: [nats])"
                ),
                e.reason.is_retryable(),
            )
        })?;
    let addr = approved.addrs.first().ok_or_else(|| {
        (
            format!("stream.endpoint {host}:{port}: no approved address"),
            true,
        )
    })?;
    if tls {
        let name = host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_owned();
        return Ok((format!("tls://{addr}"), Some(name)));
    }
    Ok((format!("nats://{addr}"), None))
}

const LAST_RUN_NAMESPACE: &str = "sfd.daemon/v1";
const LAST_RUN_KEY: &str = "last_run_revision";

async fn audit_startup_widening(store: &Store, tenant: &TenantId, revision: u64) {
    let r: Result<(), StateError> = async {
        let mut tx = store.begin_write_as("daemon.startup").await?;
        let last = sfd_state::KvState::get(&mut tx, tenant, LAST_RUN_NAMESPACE, LAST_RUN_KEY)
            .await?
            .and_then(|e| String::from_utf8(e.value).ok())
            .and_then(|v| v.parse::<u64>().ok());
        if let Some(last) = last.filter(|l| *l != revision) {
            let old = ConfigRevisions::get(&mut tx, tenant, last).await?;
            let new = ConfigRevisions::get(&mut tx, tenant, revision).await?;
            if let (Some(old), Some(new)) = (old, new) {
                let widened = crate::widening::widening(&old.document, &new.document);
                if !widened.is_empty() {
                    tracing::warn!(from = last, to = revision, widening = ?widened,
                        "THIS START WIDENS EGRESS OR INFERENCE compared with the last run");
                    sfd_state::AuditLog::append(
                        &mut tx,
                        tenant,
                        sfd_state::NewAuditRecord::new(
                            "system:startup",
                            "config.egress_widened",
                            format!("config/revision/{revision}"),
                            serde_json::json!({"from_revision": last, "widening": widened}),
                        ),
                    )
                    .await?;
                }
            }
        }
        sfd_state::KvState::put(
            &mut tx,
            tenant,
            LAST_RUN_NAMESPACE,
            LAST_RUN_KEY,
            revision.to_string().as_bytes(),
            sfd_state::KvExpect::Any,
        )
        .await?;
        tx.commit().await
    }
    .await;
    if let Err(e) = r {
        tracing::warn!(error = %e, "cannot check this start's configuration for widening");
    }
}
