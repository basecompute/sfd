//! The `sfd` command line.

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use clap::{Parser, Subcommand, ValueEnum};
use sfd_contracts::{SharedClock, SystemClock};
use sfd_state::{AuditLog, ChainStatus, ConfigRevisions, Store};
use tokio_util::sync::CancellationToken;

use crate::config::{self, ConfigError, LoadedConfig, SourceTransport, StreamProvider};
use crate::daemon::{self, DaemonError, DaemonOptions};
use crate::ops;

pub const EXIT_OK: u8 = 0;
pub const EXIT_FAILURE: u8 = 1;
pub const EXIT_USAGE: u8 = 2;
pub const EXIT_CONFIG: u8 = 3;
pub const EXIT_AUDIT_BROKEN: u8 = 4;
pub const EXIT_WARNINGS: u8 = 6;
pub const EXIT_NOT_AUTHENTICATED: u8 = 7;

#[derive(Debug, Parser)]
#[command(
    name = "sfd",
    version,
    about = "Superfluid Defence daemon",
    after_help = "Exit codes: 0 ok, 1 runtime/startup failure, 2 usage error, 3 invalid \
                  configuration, 4 audit chain broken, 5 not found, 6 replay completed with \
                  warnings.\nLog level: SFD_LOG or RUST_LOG \
                  (default info)."
)]
pub struct Cli {
    /// Log output format (logs go to stderr).
    #[arg(long, value_enum, default_value_t = LogFormat::Text, global = true)]
    pub log_format: LogFormat,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum LogFormat {
    Text,
    Json,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Run the daemon until SIGINT or SIGTERM.
    Run {
        #[arg(long, short)]
        config: PathBuf,
        /// Shut down when the parent process exits (supervised or wrapper use).
        #[arg(long)]
        exit_with_parent: bool,
    },
    /// Configuration commands.
    Config {
        #[command(subcommand)]
        command: ConfigCommand,
    },
    /// Audit log commands.
    Audit {
        #[command(subcommand)]
        command: AuditCommand,
    },
    /// Intelligence packs.
    Packs {
        #[command(subcommand)]
        command: PacksCommand,
    },
    /// Findings in the state store (read-only; safe while the daemon runs).
    Findings {
        #[command(subcommand)]
        command: FindingsCommand,
    },
    /// Operational context: stored change records (read-only; safe while the daemon runs).
    Changes {
        #[command(subcommand)]
        command: ChangesCommand,
    },
    /// Knowledge sources: datasets, lookups, environment facts.
    Knowledge {
        #[command(subcommand)]
        command: crate::knowledge::KnowledgeCommand,
    },
    /// Case memory (read-only; safe while the daemon runs).
    Cases {
        #[command(subcommand)]
        command: crate::knowledge::CasesCommand,
    },
    /// Incidents: related open findings (read-only; safe while the daemon runs).
    Incidents {
        #[command(subcommand)]
        command: crate::knowledge::IncidentsCommand,
    },
    /// The delivery outbox.
    Deliveries {
        #[command(subcommand)]
        command: DeliveriesCommand,
    },
    /// Configured outputs (sinks).
    Outputs {
        #[command(subcommand)]
        command: OutputsCommand,
    },
    /// The state database (integrity, audit chains, anchors, storage).
    Db {
        #[command(subcommand)]
        command: DbCommand,
    },
    /// State backups: create (online), verify, restore (daemon stopped).
    Backup {
        #[command(subcommand)]
        command: crate::state_admin::BackupCommand,
    },
    /// Retention: what the configured policies would delete (dry run).
    Retention {
        #[command(subcommand)]
        command: crate::state_admin::RetentionCommand,
    },
    /// Delete a tenant's or an entity's data (typed confirmation).
    Purge {
        #[command(subcommand)]
        command: crate::state_admin::PurgeCommand,
    },
    /// Users (offline first-run setup).
    Users {
        #[command(subcommand)]
        command: UsersCommand,
    },
    /// Service tokens (machine clients: ingestion, automation).
    Tokens {
        #[command(subcommand)]
        command: TokensCommand,
    },
    /// Replay recorded input through the configured pipeline in an isolated sandbox, and
    /// compare replay reports.
    Replay {
        #[command(subcommand)]
        command: crate::replay_cmd::ReplayCommand,
    },
    /// Run a loopback-only daemon with seeded demo data (dashboard end-to-end tests).
    Demo {
        #[arg(long, default_value_t = 8081)]
        port: u16,
        #[arg(long)]
        data_dir: PathBuf,
        #[arg(long, default_value = "admin")]
        admin_user: String,
        /// Where the packs are installed (default ./packs).
        #[arg(long, default_value = "packs")]
        packs_dir: PathBuf,
        /// Use the local Superfluid server at 127.0.0.1:8453 for inference when it answers
        /// (never started or stopped by the demo); default: a scripted model server.
        #[arg(long)]
        superfluid: bool,
        /// Shut down when the parent process exits (a test harness or wrapper script).
        #[arg(long)]
        exit_with_parent: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum DbCommand {
    /// Runs SQLite's integrity check on the state database (read-only; safe while the
    /// daemon runs). Exit 1 when it finds a problem.
    Check {
        #[arg(long, short)]
        config: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
pub enum UsersCommand {
    /// Create the first administrator (only while no user exists). The password is read from
    /// a no-echo prompt, or one line of stdin when it is not a terminal; never from arguments.
    CreateAdmin {
        #[arg(long, short)]
        config: PathBuf,
        #[arg(long)]
        username: String,
    },
    /// Print the first-run setup token, from `<data>/setup-token` (written 0600 by a daemon
    /// started while no user exists). The daemon never logs the token itself.
    SetupToken {
        #[arg(long, short)]
        config: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
pub enum TokensCommand {
    /// Issue a service token; the secret is printed once.
    Create {
        #[arg(long, short)]
        config: PathBuf,
        #[arg(long)]
        name: String,
        /// ingest, read_findings, read_all, operate, admin, metrics (repeatable).
        #[arg(long = "scope")]
        scopes: Vec<String>,
        /// Source ids an ingest token may push to (repeatable; required with `--scope
        /// ingest`, refused otherwise).
        #[arg(long = "source")]
        sources: Vec<String>,
        /// Lifetime in days (default 90, at most 730).
        #[arg(long)]
        expires_days: Option<u32>,
        /// A token that never expires (audited as `token.created_without_expiry`).
        #[arg(long)]
        never_expires: bool,
    },
    List {
        #[arg(long, short)]
        config: PathBuf,
    },
    Revoke {
        id: String,
        #[arg(long, short)]
        config: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
pub enum PacksCommand {
    /// Installed packs: enabled, version, content hash, install-time coverage.
    List {
        #[arg(long, short)]
        config: PathBuf,
    },
    /// Loads every installed pack with all its files (fixtures and evaluations, which `sfd
    /// run` does not read) and compiles the enabled ones; exit 3 on any failure.
    Check {
        #[arg(long, short)]
        config: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
pub enum FindingsCommand {
    /// Findings, most recently updated first.
    List {
        #[arg(long, short)]
        config: PathBuf,
        /// Only these statuses (open, acknowledged, investigating, resolved, suppressed,
        /// false_positive); repeatable.
        #[arg(long)]
        status: Vec<String>,
        #[arg(long, default_value_t = 50)]
        limit: u32,
    },
    /// One finding: the current document, its revision history and its deliveries.
    Show {
        /// Finding id (`fnd_...`).
        id: String,
        #[arg(long, short)]
        config: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
pub enum ChangesCommand {
    /// Change records (deployments, maintenance windows, scheduled jobs) stored from
    /// `ops.change` events of sources trusted for context, latest window end first.
    List {
        #[arg(long, short)]
        config: PathBuf,
        #[arg(long, default_value_t = 50)]
        limit: u32,
    },
}

#[derive(Debug, Subcommand)]
pub enum DeliveriesCommand {
    /// Outbox deliveries, newest first.
    List {
        #[arg(long, short)]
        config: PathBuf,
        /// pending, leased, delivered or dead.
        #[arg(long)]
        state: Option<String>,
        #[arg(long)]
        sink: Option<String>,
        #[arg(long, default_value_t = 50)]
        limit: u32,
    },
    /// Re-queue a dead-lettered delivery (audited). Safe while the daemon runs.
    Retry {
        event_id: String,
        #[arg(long, short)]
        config: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
pub enum OutputsCommand {
    /// Send a clearly marked synthetic test delivery through the real sink (audited; never
    /// stored as a finding or put in the outbox).
    Test {
        sink_id: String,
        #[arg(long, short)]
        config: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
pub enum ConfigCommand {
    /// Validate the active configuration (the stored revision when it is authoritative, as
    /// the daemon would run it) and print what is active and what is not. `--file` checks the
    /// file itself instead, e.g. before `config adopt-file`.
    Check {
        #[arg(long, short)]
        config: PathBuf,
        /// Check the configuration file, not the active revision.
        #[arg(long)]
        file: bool,
        /// Do not contact configured model servers (offline check).
        #[arg(long)]
        offline: bool,
    },
    /// Commit the configuration file as the active revision (after changes made through the
    /// API made the stored revision authoritative).
    AdoptFile {
        #[arg(long, short)]
        config: PathBuf,
        /// Required when adopting the file widens egress or inference (listed otherwise).
        #[arg(long)]
        confirm_egress_widening: bool,
    },
    /// Write the active configuration revision as YAML (stdout, or --output).
    Export {
        #[arg(long, short)]
        config: PathBuf,
        #[arg(long)]
        output: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
pub enum AuditCommand {
    /// Verify the tenant's hash-chained audit log in the configured state store.
    Verify {
        #[arg(long, short)]
        config: PathBuf,
    },
}

/// Initialises `tracing` once (later calls are ignored).
pub fn init_logging(format: LogFormat) {
    use tracing_subscriber::EnvFilter;
    let filter = EnvFilter::try_from_env("SFD_LOG")
        .or_else(|_| EnvFilter::try_from_default_env())
        .unwrap_or_else(|_| EnvFilter::new("info,async_nats=warn"));
    let builder = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stderr()))
        // Never blocks the daemon, even when nobody reads stderr (see `logwriter`).
        .with_writer(crate::logwriter::NonBlockingStderr);
    let _ = match format {
        LogFormat::Text => builder.try_init(),
        LogFormat::Json => builder.json().flatten_event(true).try_init(),
    };
}

/// The process entry point: parses arguments, builds the one runtime, runs the command.
pub fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(c) => c,
        Err(e) => {
            let _ = e.print();
            return ExitCode::from(if e.use_stderr() { EXIT_USAGE } else { EXIT_OK });
        }
    };
    init_logging(cli.log_format);
    crate::fsperm::restrict_umask();
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_name("sfd")
        .build()
    {
        Ok(r) => r,
        Err(e) => {
            eprintln!("error: cannot start the async runtime: {e}");
            return ExitCode::from(EXIT_FAILURE);
        }
    };
    let clock: SharedClock = Arc::new(SystemClock);
    let code = runtime.block_on(execute(cli.command, clock));
    // Do not wait for stray blocking tasks (e.g. a stdin read) at exit.
    runtime.shutdown_timeout(std::time::Duration::from_secs(1));
    crate::logwriter::flush(std::time::Duration::from_secs(1));
    ExitCode::from(code)
}

/// Runs one command; returns the exit code.
pub async fn execute(command: Command, clock: SharedClock) -> u8 {
    match command {
        Command::Run {
            config,
            exit_with_parent,
        } => cmd_run(&config, clock, exit_with_parent).await,
        Command::Config {
            command:
                ConfigCommand::Check {
                    config,
                    file,
                    offline,
                },
        } => cmd_config_check(&config, clock, file, offline).await,
        Command::Audit {
            command: AuditCommand::Verify { config },
        } => cmd_audit_verify(&config, clock).await,
        Command::Packs {
            command: PacksCommand::List { config },
        } => ops::packs_list(&config, clock).await,
        Command::Packs {
            command: PacksCommand::Check { config },
        } => ops::packs_check(&config, clock).await,
        Command::Findings {
            command:
                FindingsCommand::List {
                    config,
                    status,
                    limit,
                },
        } => ops::findings_list(&config, clock, &status, limit).await,
        Command::Findings {
            command: FindingsCommand::Show { id, config },
        } => ops::findings_show(&config, clock, &id).await,
        Command::Changes {
            command: ChangesCommand::List { config, limit },
        } => ops::changes_list(&config, clock, limit).await,
        Command::Knowledge { command } => crate::knowledge::knowledge(command, clock).await,
        Command::Cases { command } => crate::knowledge::cases(command, clock).await,
        Command::Incidents { command } => crate::knowledge::incidents(command, clock).await,
        Command::Deliveries {
            command:
                DeliveriesCommand::List {
                    config,
                    state,
                    sink,
                    limit,
                },
        } => ops::deliveries_list(&config, clock, state.as_deref(), sink.as_deref(), limit).await,
        Command::Deliveries {
            command: DeliveriesCommand::Retry { event_id, config },
        } => ops::deliveries_retry(&config, clock, &event_id).await,
        Command::Outputs {
            command: OutputsCommand::Test { sink_id, config },
        } => ops::outputs_test(&config, clock, &sink_id).await,
        Command::Config {
            command:
                ConfigCommand::AdoptFile {
                    config,
                    confirm_egress_widening,
                },
        } => crate::admin::config_adopt_file(&config, clock, confirm_egress_widening).await,
        Command::Config {
            command: ConfigCommand::Export { config, output },
        } => crate::admin::config_export(&config, clock, output.as_ref()).await,
        Command::Db {
            command: DbCommand::Check { config },
        } => cmd_db_check(&config, clock).await,
        Command::Backup { command } => crate::state_admin::backup(command, clock).await,
        Command::Retention { command } => crate::state_admin::retention(command, clock).await,
        Command::Purge { command } => crate::state_admin::purge(command, clock).await,
        Command::Users {
            command: UsersCommand::CreateAdmin { config, username },
        } => crate::admin::users_create_admin(&config, clock, &username).await,
        Command::Users {
            command: UsersCommand::SetupToken { config },
        } => crate::admin::users_setup_token(&config),
        Command::Tokens {
            command:
                TokensCommand::Create {
                    config,
                    name,
                    scopes,
                    sources,
                    expires_days,
                    never_expires,
                },
        } => {
            crate::admin::tokens_create(
                &config,
                clock,
                &name,
                &scopes,
                expires_days,
                &sources,
                never_expires,
            )
            .await
        }
        Command::Tokens {
            command: TokensCommand::List { config },
        } => crate::admin::tokens_list(&config, clock).await,
        Command::Tokens {
            command: TokensCommand::Revoke { id, config },
        } => crate::admin::tokens_revoke(&config, clock, &id).await,
        Command::Replay { command } => crate::replay_cmd::execute(command).await,
        Command::Demo {
            port,
            data_dir,
            admin_user,
            packs_dir,
            superfluid,
            exit_with_parent,
        } => {
            crate::demo::run(
                clock,
                port,
                &data_dir,
                &admin_user,
                &packs_dir,
                superfluid,
                exit_with_parent,
            )
            .await
        }
    }
}

pub(crate) async fn load_effective(
    path: &Path,
    clock: SharedClock,
) -> Result<(LoadedConfig, String), u8> {
    let loaded = load_or_report(path)?;
    let which = match crate::daemon::effective_config(&loaded, clock).await {
        Ok((config, which)) => {
            let l = LoadedConfig {
                path: loaded.path.clone(),
                config,
            };
            eprintln!("using {which}");
            return Ok((l, which));
        }
        Err(e) => e,
    };
    eprintln!("error: {which}");
    Err(EXIT_CONFIG)
}

pub(crate) fn load_or_report(path: &Path) -> Result<LoadedConfig, u8> {
    config::load(path).map_err(|e| {
        eprintln!("error: {e}");
        match e {
            ConfigError::Io { .. } => EXIT_FAILURE,
            _ => EXIT_CONFIG,
        }
    })
}

async fn cmd_run(path: &Path, clock: SharedClock, exit_with_parent: bool) -> u8 {
    let loaded = match load_or_report(path) {
        Ok(l) => l,
        Err(code) => return code,
    };
    let shutdown = CancellationToken::new();
    tokio::spawn(signal_listener(shutdown.clone()));
    shutdown_watchdog(
        shutdown.clone(),
        loaded.config.runtime.shutdown_drain.get() + std::time::Duration::from_secs(5),
    );
    if exit_with_parent {
        exit_with_parent_watch(shutdown.clone());
    }
    match daemon::run(&loaded, DaemonOptions::new(clock), shutdown).await {
        Ok(report) => {
            if !report.clean {
                tracing::warn!(aborted_sources = ?report.aborted_sources,
                    pipeline_aborted = report.pipeline_aborted,
                    "shutdown was not clean: some tasks were aborted at the drain deadline");
            }
            EXIT_OK
        }
        Err(e) => {
            tracing::error!(error = %e, "sfd daemon failed");
            eprintln!("error: {e}");
            match e {
                DaemonError::Config(_)
                | DaemonError::ConfigRejected(_)
                | DaemonError::Outputs(_)
                | DaemonError::Packs(_) => EXIT_CONFIG,
                _ => EXIT_FAILURE,
            }
        }
    }
}

pub(crate) fn shutdown_watchdog(shutdown: CancellationToken, bound: std::time::Duration) {
    tokio::spawn(async move {
        shutdown.cancelled().await;
        std::thread::spawn(move || {
            std::thread::sleep(bound);
            // Never blocks on stderr: exits whatever the log queue does.
            crate::logwriter::console(&format!(
                "sfd: shutdown did not finish within {bound:?}; exiting (uncommitted work is \
                 redelivered, leases expire)"
            ));
            crate::logwriter::flush(std::time::Duration::from_millis(200));
            std::process::exit(1);
        });
    });
}

pub(crate) fn exit_with_parent_watch(shutdown: CancellationToken) {
    #[cfg(unix)]
    {
        let parent = std::os::unix::process::parent_id();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown.cancelled() => return,
                    _ = tokio::time::sleep(std::time::Duration::from_millis(500)) => {}
                }
                if std::os::unix::process::parent_id() != parent {
                    tracing::warn!(
                        parent,
                        "the parent process exited; shutting down (--exit-with-parent)"
                    );
                    shutdown.cancel();
                    return;
                }
            }
        });
    }
}

/// SIGINT/SIGTERM: graceful shutdown (a second one exits at once).
pub(crate) async fn signal_listener(shutdown: CancellationToken) {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let (Ok(mut term), Ok(mut int), Ok(mut hup)) = (
            signal(SignalKind::terminate()),
            signal(SignalKind::interrupt()),
            signal(SignalKind::hangup()),
        ) else {
            tracing::error!("cannot install signal handlers");
            return;
        };
        let mut seen = 0;
        loop {
            let name = tokio::select! {
                _ = term.recv() => "SIGTERM",
                _ = int.recv() => "SIGINT",
                _ = hup.recv() => {
                    crate::api::request_tls_reload();
                    continue;
                }
            };
            seen += 1;
            if seen == 1 {
                // Cancel first: logging can never hold the shutdown back.
                shutdown.cancel();
                tracing::info!(
                    signal = name,
                    "signal received; shutting down gracefully (send again to exit at once)"
                );
            } else {
                tracing::warn!(signal = name, "second signal; exiting immediately");
                crate::logwriter::flush(std::time::Duration::from_millis(100));
                std::process::exit(130);
            }
        }
    }
    #[cfg(not(unix))]
    {
        if tokio::signal::ctrl_c().await.is_ok() {
            shutdown.cancel();
        }
    }
}

async fn cmd_config_check(path: &Path, clock: SharedClock, file: bool, offline: bool) -> u8 {
    let (loaded, which) = if file {
        match load_or_report(path) {
            Ok(l) => {
                let w = format!("the configuration file {} (--file)", l.path.display());
                (l, w)
            }
            Err(code) => return code,
        }
    } else {
        match load_effective(path, clock).await {
            Ok(x) => x,
            Err(code) => return code,
        }
    };
    let (text, problems) = ops::check_report_with(&loaded, offline).await;
    println!("checking {which}");
    print!("{}{text}", describe(&loaded));
    if problems.is_empty() {
        EXIT_OK
    } else {
        for p in &problems {
            eprintln!("error: {p}");
        }
        EXIT_CONFIG
    }
}

/// The `config check` report: what would be active, and what is configured but inactive.
pub fn describe(loaded: &LoadedConfig) -> String {
    use std::fmt::Write;
    let c = &loaded.config;
    let mut o = String::new();
    let _ = writeln!(o, "configuration OK: {}", loaded.path.display());
    let _ = writeln!(o, "active in this build:");
    let _ = writeln!(
        o,
        "  runtime: tenant {}, deployment single-node, network mode {}, shutdown drain {}",
        c.runtime.tenant,
        config::setting_name(&c.runtime.network_mode),
        c.runtime.shutdown_drain
    );
    let _ = writeln!(
        o,
        "  state: sqlite {} (durability {}, full_fsync {}); data directory {}",
        c.state.path.display(),
        config::setting_name(&c.state.durability),
        c.state.full_fsync,
        c.data_dir().display()
    );
    match c.stream.provider {
        StreamProvider::InProcess => {
            let _ = writeln!(
                o,
                "  stream: in-process (development only: unprocessed events are lost on stop)"
            );
        }
        StreamProvider::NatsJetstream => {
            let ep = c.stream.endpoint.as_deref().unwrap_or("");
            if let Some(server) = c.managed_server() {
                let found = crate::nats::find_binary(&server.binary);
                let _ = writeln!(
                    o,
                    "  stream: nats-jetstream {ep}, managed nats-server ({}), store {}, sync {}",
                    match &found {
                        Some(p) => format!("binary {}", p.display()),
                        None => format!(
                            "WARNING: binary {} not found; `sfd run` will fail",
                            server.binary.display()
                        ),
                    },
                    c.managed_store_dir().display(),
                    config::setting_name(&server.sync)
                );
            } else {
                let _ = writeln!(o, "  stream: nats-jetstream {ep} (external server)");
            }
        }
    }
    let e = &c.stream.events;
    let _ = writeln!(
        o,
        "  events stream: work queue, max_age {}, max_messages {}, max_bytes {}, \
         max_message_bytes {}, dedupe_window {}",
        e.max_age, e.max_messages, e.max_bytes, e.max_message_bytes, e.dedupe_window
    );
    let l = &c.pipeline.lateness;
    let _ = writeln!(
        o,
        "  pipeline: consumer {}, processors [entity_activity], allowed lateness {}, idle \
         timeout {}",
        config::PIPELINE_CONSUMER,
        l.allowed_lateness,
        match l.idle_timeout {
            config::IdleTimeout::Disabled => "none".to_owned(),
            config::IdleTimeout::After(d) => d.to_string(),
        }
    );
    {
        let p = &c.pipeline;
        let d = |x: config::DurationOrNone| match x.get() {
            None => "none".to_owned(),
            Some(v) => config::DurationSetting(v).to_string(),
        };
        let _ = writeln!(
            o,
            "  processing bounds: processor_time_budget {}, batch_time_budget {}, \
             processor_hard_ceiling {} then {} ({}); out-of-process detectors: call ceiling \
             {}, slow call {} x{} trips the breaker, busy {} per minute trips the breaker, stage \
             budget {} (an expiry skips that detector's batch and records a coverage gap)",
            d(p.processor_time_budget),
            d(p.batch_time_budget),
            d(p.processor_hard_ceiling),
            config::setting_name(&p.hard_ceiling_action),
            match p.hard_ceiling_action {
                config::HardCeilingActionSetting::Abort => {
                    "the process aborts so the state writer is released: run sfd under a \
                     supervisor that restarts it (systemd Restart=on-failure); under a plain \
                     shell the daemon simply exits"
                }
                config::HardCeilingActionSetting::Report => {
                    "only reported (pipeline.processor_stuck); the stuck call keeps the writer"
                }
            },
            c.workers_timing.call_ceiling,
            c.workers_timing.slow_call,
            c.workers_timing.slow_calls_to_trip,
            c.workers_timing.busy_per_minute,
            c.workers_timing.stage_budget,
        );
    }
    if c.sources.is_empty() {
        let _ = writeln!(o, "  sources: none");
    } else {
        let _ = writeln!(o, "  sources:");
        for s in &c.sources {
            let extra = match (&s.transport, s.authentication) {
                (SourceTransport::Http(_) | SourceTransport::Otlp(_), _) if s.api_listener => {
                    " [on the API listener: ingest-scoped service token required]"
                }
                (
                    SourceTransport::Http(_) | SourceTransport::Otlp(_),
                    config::PushAuthentication::ServiceToken,
                ) => " [ingest-scoped service token required]",
                (
                    SourceTransport::Http(_) | SourceTransport::Otlp(_),
                    config::PushAuthentication::None,
                ) => " [UNAUTHENTICATED: authentication: none, loopback only]",
                _ => "",
            };
            let _ = writeln!(
                o,
                "    - {}: {}, default classification {}{}{extra}",
                s.id,
                s.transport.describe(),
                config::setting_name(&s.default_classification),
                if s.lateness.is_some() {
                    ", lateness override"
                } else {
                    ""
                }
            );
            for line in preset_lines(c, s) {
                let _ = writeln!(o, "      {line}");
            }
        }
    }
    for s in c.sources.iter().filter(|s| s.enabled) {
        if matches!(
            s.transport,
            config::SourceTransport::Http(_) | config::SourceTransport::Otlp(_)
        ) && !s.api_listener
            && s.authentication == config::PushAuthentication::None
        {
            let _ = writeln!(
                o,
                "  WARNING: source {:?} accepts pushes WITHOUT authentication (`authentication: \
                 none`): any process or user on this host that can connect to its loopback port \
                 can inject events, which can trigger or mask findings and move watermarks. \
                 Remove the line (the default is `service_token`) and give senders an \
                 ingest-scoped service token bound to this source (`sfd tokens create --scope \
                 ingest --source {}`)",
                s.id, s.id
            );
        }
        match &s.transport {
            config::SourceTransport::Syslog(sc) => {
                if sc.udp.is_some() {
                    let _ = writeln!(
                        o,
                        "  note: source {:?} listens on UDP, which is lossy: datagrams dropped \
                         by the network or under load are lost (counted where visible)",
                        s.id
                    );
                }
                if sc.insecure_accept_any_peer {
                    let _ = writeln!(
                        o,
                        "  warning: source {:?} accepts syslog from any peer \
                         (insecure_accept_any_peer{})",
                        s.id,
                        if c.runtime.allow_unauthenticated_syslog {
                            ", acknowledged by runtime.allow_unauthenticated_syslog"
                        } else {
                            ""
                        }
                    );
                }
            }
            config::SourceTransport::Kafka(_) => {
                let _ = writeln!(
                    o,
                    "  note: source {:?} (kafka) is experimental: not verified against a real \
                     broker in this build (only the client library's fake broker)",
                    s.id
                );
            }
            _ => {}
        }
    }
    if let Some(p) = &c.packs
        && !p.cross_pack_reads.is_empty()
    {
        let _ = writeln!(
            o,
            "  cross-pack read grants (packs.cross_pack_reads; a correlator of the reader pack \
             consumes these signals of other packs):"
        );
        for (reader, sigs) in &p.cross_pack_reads {
            let _ = writeln!(o, "    - {reader}: {}", sigs.join(", "));
        }
    }
    let missing = c.missing_grants();
    if !missing.is_empty() {
        let _ = writeln!(
            o,
            "  SECRET GRANTS MISSING: these uses are refused until the configuration FILE grants \
             them (secrets are served only to granted consumers and destinations). Add under \
             `secrets:`:\n    grants:"
        );
        let mut by_secret: std::collections::BTreeMap<(String, String), Vec<String>> =
            Default::default();
        for m in &missing {
            by_secret
                .entry((m.secret.clone(), m.consumer.clone()))
                .or_default()
                .extend(m.destination.clone());
        }
        for ((secret, consumer), dests) in by_secret {
            let _ = writeln!(
                o,
                "      - {{secret: {secret}, consumers: [{consumer}]{}}}",
                if dests.is_empty() {
                    String::new()
                } else {
                    format!(", destinations: [{}]", dests.join(", "))
                }
            );
        }
    }
    if c.secrets.env_prefix.is_some() && c.secrets.env_allow.is_empty() {
        let _ = writeln!(
            o,
            "  note: secrets.env_prefix is set but secrets.env_allow is empty: no secret is read \
             from the environment (list each one: env_allow: [secret://name, ...])"
        );
    }
    for s in c
        .sources
        .iter()
        .filter(|s| s.enabled && s.accept_external_status)
    {
        let _ = writeln!(
            o,
            "  WARNING: source {:?} accepts external status: an echo of a delivered finding \
             arriving through it may acknowledge or resolve that finding (except that \
             `resolved` for a high/critical or mandatory finding only records an assertion for \
             an operator), but only when the echo carries a status signature made with the \
             delivering output's own signing secret (sfdstatussig/sfdstatusnonce/sfdstatustime); \
             unsigned statuses from this source are refused",
            s.id
        );
    }
    for s in c
        .sources
        .iter()
        .filter(|s| s.enabled && s.trusted_for_context)
    {
        let _ = writeln!(
            o,
            "  WARNING: source {:?} is trusted for operational context: its `ops.change` events \
             create change records (deployments, maintenance windows, scheduled jobs) that \
             investigations are shown and that can mark a finding likely benign, which lowers its \
             priority (outputs still receive it until an operator confirms); anyone who can write to this source can make \
             activity look planned (records are bounded: they name their entities, last at \
             most 7 days, and never apply to mandatory, critical or signature findings)",
            s.id
        );
    }
    for (s, cap, path) in c.captures() {
        let source_class: sfd_contracts::Classification = s.default_classification.into();
        let class = cap
            .classification
            .map(|k| source_class.join(k))
            .unwrap_or(source_class);
        let _ = writeln!(
            o,
            "  CAPTURE ENABLED: source {:?} writes its raw telemetry (every accepted message as \
             received, before mapping or redaction: credentials or personal data in it \
             included) to disk at {} (rotated at {} bytes, {} older file(s) kept), \
             classification {}; store it encrypted, restrict access to readers of the \
             source's raw data, delete it after use",
            s.id,
            path.display(),
            cap.max_file_bytes,
            cap.keep_files,
            config::setting_name(&class),
        );
    }
    let lv = &c.live_view;
    if lv.enabled {
        let excluded: Vec<&str> = c
            .sources
            .iter()
            .filter(|s| !s.live_view)
            .map(|s| s.id.as_str())
            .collect();
        let _ = writeln!(
            o,
            "  live event view: on (recent {} per source, {} in total; content shown up to {}, \
             metadata only above; excluded sources: {}); settings apply at restart",
            lv.ring_per_source,
            lv.ring_total,
            config::setting_name(&lv.max_content_classification),
            if excluded.is_empty() {
                "none".to_owned()
            } else {
                excluded.join(", ")
            }
        );
    } else {
        let _ = writeln!(o, "  live event view: off");
    }
    o.push_str(&crate::workers::describe(c));
    match crate::analysis::analysis_config(c) {
        Ok(None) => {
            let _ = writeln!(
                o,
                "  inference: not configured (no model calls; findings stay `not_requested`)"
            );
        }
        Ok(Some(a)) => {
            let _ = writeln!(
                o,
                "  inference: {} providers, {} roles; escalation {}; investigations {}",
                a.inference.providers.len(),
                a.inference.roles.len(),
                if a.escalation.enabled {
                    "on"
                } else {
                    "off (triage only)"
                },
                if a.investigations.enabled {
                    "on"
                } else {
                    "off"
                },
            );
            let pl = &a.investigations.priority_lowering;
            if a.investigations.enabled && pl.enabled {
                let _ = writeln!(
                    o,
                    "  priority lowering: on (a triage stage may recommend low priority for a \
                     finding it recognises as {}; severity at most {}; the finding stays open \
                     at its severity and is still delivered; an operator can clear it)",
                    pl.classes
                        .iter()
                        .map(|c| c.as_str())
                        .collect::<Vec<_>>()
                        .join(", "),
                    pl.max_severity.as_str()
                );
            }
            let b = &a.investigations.benign_disposition;
            if a.investigations.enabled && b.enabled {
                let trusted: Vec<String> =
                    b.context_sources.iter().map(|s| s.to_string()).collect();
                let _ = writeln!(
                    o,
                    "  likely-benign disposition: on (a model stage may recommend it; the host \
                     honours it only for eligible findings, which stay open at their severity \
                     at low priority; outputs still receive them until an operator confirms, \
                     and after that only if an output sets deliver_likely_benign). Recurrence: at least {} earlier observations on \
                     at least {} distinct days within {}, time of day within {}, magnitude \
                     within a factor of {}. Change records: {}",
                    b.min_occurrences,
                    b.min_distinct_days,
                    b.lookback,
                    b.time_of_day_tolerance,
                    b.magnitude_factor,
                    if !b.change_records {
                        "not accepted as a basis".to_owned()
                    } else if trusted.is_empty() {
                        "no source is trusted for context (sources[].trusted_for_context)"
                            .to_owned()
                    } else {
                        format!(
                            "accepted from {} (window at most {})",
                            trusted.join(", "),
                            b.max_change_window
                        )
                    }
                );
            } else {
                let _ = writeln!(o, "  likely-benign disposition: off");
            }
            let sw = &a.investigations.swarm;
            if !(a.investigations.enabled && a.escalation.enabled && sw.enabled) {
                let _ = writeln!(o, "  swarm investigations: off");
            } else {
                let _ = writeln!(
                    o,
                    "  swarm investigations: on for escalated stages (the host picks up to {} \
                     specialists from {} by the finding's shape, at most {} calls at once; a \
                     lead decides from at least {} valid reports; fewer than {} roles: one \
                     investigator as before). Shares the investigation's budgets: {}% set \
                     aside for the lead, {} specialist round(s), at most {} specialist calls{}",
                    sw.max_specialists,
                    sw.roles.join(", "),
                    sw.max_parallel,
                    sw.quorum,
                    sw.min_specialists,
                    sw.lead_reserve_percent,
                    sw.specialist_rounds,
                    sw.max_model_calls,
                    if sw.eligible.finding_types.is_empty() && sw.eligible.min_severity.is_none() {
                        String::new()
                    } else {
                        format!(
                            ". Sent to the escalation gate whatever triage decides: types [{}]{}",
                            sw.eligible.finding_types.join(", "),
                            sw.eligible.min_severity.map_or(String::new(), |s| format!(
                                ", severity {} and above",
                                s.as_str()
                            ))
                        )
                    }
                );
            }
        }
        Err(_) => {}
    }
    let inc = &c.incidents;
    let _ = if inc.enabled {
        writeln!(
            o,
            "  incidents: open findings that share an entity or an indicator within {} are \
             linked (at most {} per incident); a new finding on the same entity clears a \
             likely-benign mark",
            inc.window, inc.max_members
        )
    } else {
        writeln!(o, "  incidents: linking off")
    };
    o.push_str(&crate::state_config::describe(c));
    let inactive = c.inactive_sections();
    if inactive.is_empty() {
        let _ = writeln!(o, "configured but not active in this build: none");
    } else {
        let _ = writeln!(
            o,
            "configured but not active in this build: {}",
            inactive.join(", ")
        );
    }
    o
}

async fn cmd_audit_verify(path: &Path, clock: SharedClock) -> u8 {
    let loaded = match load_effective(path, clock.clone()).await {
        Ok((l, _)) => l,
        Err(code) => return code,
    };
    let c = &loaded.config;
    let tenant = match c.tenant() {
        Ok(t) => t,
        Err(e) => {
            eprintln!("error: {e}");
            return EXIT_CONFIG;
        }
    };
    if !c.state.path.is_file() {
        eprintln!(
            "error: no state database at {} (has the daemon run with this configuration?)",
            c.state.path.display()
        );
        return EXIT_FAILURE;
    }
    let store = match Store::open(&c.state.path, clock).await {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: cannot open {}: {e}", c.state.path.display());
            return EXIT_FAILURE;
        }
    };
    let result = async {
        let mut conn = store.read().await?;
        let status = AuditLog::verify_chain(&mut conn, &tenant).await?;
        let current = ConfigRevisions::current(&mut conn, &tenant).await?;
        Ok::<_, sfd_state::StateError>((status, current))
    }
    .await;
    store.close().await;
    match result {
        Err(e) => {
            eprintln!("error: audit verification could not run: {e}");
            EXIT_FAILURE
        }
        Ok((ChainStatus::Intact { records, head }, current)) => {
            match head {
                Some(h) => println!(
                    "audit chain intact: tenant {tenant}, {records} records, head seq {} hash {}",
                    h.seq, h.hash
                ),
                None => println!("audit chain intact: tenant {tenant}, no records yet"),
            }
            if let Some(cur) = current {
                println!(
                    "current configuration revision: {} (content hash {})",
                    cur.summary.revision, cur.summary.content_hash
                );
            }
            EXIT_OK
        }
        Ok((ChainStatus::Broken { seq, reason }, _)) => {
            println!("audit chain BROKEN: tenant {tenant}, first failure at seq {seq}: {reason:?}");
            EXIT_AUDIT_BROKEN
        }
    }
}

async fn cmd_db_check(path: &Path, clock: SharedClock) -> u8 {
    crate::state_admin::db_check(path, clock).await
}

fn preset_lines(c: &config::DaemonConfig, s: &config::SourceConfig) -> Vec<String> {
    let doc = c.to_document();
    let Some(entry) = doc["sources"]
        .as_array()
        .and_then(|a| a.iter().find(|e| e["id"] == s.id.as_str()))
    else {
        return Vec::new();
    };
    let mut found = std::collections::BTreeMap::new();
    crate::widening::mapping_defaults(entry, "", &mut found);
    found
        .into_iter()
        .filter_map(|(ptr, (preset, default))| {
            let preset = preset?;
            let from_preset = || {
                sfd_ingest::presets::json(&preset)
                    .and_then(|j| serde_json::from_str::<serde_json::Value>(j).ok())
                    .and_then(|v| v["classification"]["default"].as_str().map(str::to_owned))
            };
            let (label, whence) = match (default, from_preset()) {
                (Some(d), _) => (d, "mapping override"),
                (None, Some(d)) => (d, "preset default"),
                (None, None) => (
                    config::setting_name(&s.default_classification).to_string(),
                    "source default",
                ),
            };
            Some(format!(
                "input preset {preset} (at {}): records labelled {label} by default ({whence}; \
                 a record label can only raise it)",
                if ptr.is_empty() { "/" } else { &ptr }
            ))
        })
        .collect()
}
