//! The worker process supervisor.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicI32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hyper_util::rt::TokioIo;
use nix::sys::signal::{Signal, killpg};
use nix::unistd::Pid;
use serde::Serialize;
use sfd_contracts::canonical::canonical_json;
use tokio::net::UnixStream;
use tokio::process::{Child, ChildStdin, Command};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tonic::transport::{Channel, Endpoint, Uri};

use crate::config::WorkerConfig;
use crate::convert::{WorkerDescriptor, descriptor_from_proto};
use crate::error::{FailureCause, WorkerError};
use crate::output::{OutputTail, Stream, drain};
use crate::procs::Proc;
use crate::proto::{self, detector_worker_client::DetectorWorkerClient};

pub(crate) type Client = DetectorWorkerClient<Channel>;

/// A running, handshaken worker process.
#[derive(Clone)]
pub(crate) struct Live {
    pub client: Client,
    pub data: Client,
    pub generation: u64,
    pub pid: u32,
}

#[derive(Clone)]
enum Status {
    Ready(Box<Live>),
    Down {
        reason: String,
        retry_at: Option<Instant>,
    },
    Stopped,
}

/// Public summary of the worker's state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum WorkerStatus {
    Ready { pid: u32, generation: u64 },
    Down { reason: String },
    Stopped,
}

/// Health snapshot (for the daemon's health endpoint and `Detector::diagnostics`).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct WorkerHealth {
    pub detector_id: String,
    pub plugin_id: String,
    pub plugin_version: String,
    pub sdk: String,
    pub status: WorkerStatus,
    pub restarts: u64,
    pub last_exit: Option<String>,
    pub last_error: Option<String>,
    pub inherited_fds: Vec<i32>,
    pub calls: u64,
    pub failed_calls: u64,
    pub output_lines: u64,
    pub output_lines_not_logged: u64,
    pub output_tail: Vec<String>,
    pub worker_diagnostics: Option<serde_json::Value>,
    pub last_failure_cause: Option<FailureCause>,
    pub failures_by_cause: BTreeMap<FailureCause, u64>,
}

#[derive(Debug, Default)]
pub(crate) struct Stats {
    pub restarts: u64,
    pub last_exit: Option<String>,
    pub last_error: Option<String>,
    pub inherited_fds: Vec<i32>,
    pub calls: u64,
    pub failed_calls: u64,
    pub worker_diagnostics: Option<serde_json::Value>,
    pub last_failure_cause: Option<FailureCause>,
    pub failures_by_cause: BTreeMap<FailureCause, u64>,
}

/// What the first handshake established; later generations must match it.
struct Identity {
    descriptor: WorkerDescriptor,
    raw: proto::DetectorDescriptor,
    plugin_id: String,
    plugin_version: String,
    sdk: String,
}

struct Launcher {
    cfg: WorkerConfig,
    dir: tempfile::TempDir,
    dir_uid: u32,
    output: Arc<OutputTail>,
    live_pgid: Arc<AtomicI32>,
    tracked: Arc<Mutex<Vec<Proc>>>,
}

pub(crate) struct Shared {
    launcher: Launcher,
    identity: Identity,
    status: watch::Sender<Status>,
    kill_tx: mpsc::UnboundedSender<u64>,
    shutdown: watch::Sender<bool>,
    monitor: Mutex<Option<JoinHandle<()>>>,
    pub(crate) stats: Mutex<Stats>,
    pub(crate) request_ids: AtomicU64,
}

struct DropGuard {
    live_pgid: Arc<AtomicI32>,
    tracked: Arc<Mutex<Vec<Proc>>>,
    shutdown: watch::Sender<bool>,
}

impl Drop for DropGuard {
    fn drop(&mut self) {
        let _ = self.shutdown.send(true);
        let pgid = self.live_pgid.swap(0, Ordering::SeqCst);
        kill_all(pgid, &self.tracked);
    }
}

/// Handle to a supervised worker.
#[derive(Clone)]
pub struct WorkerSupervisor {
    pub(crate) shared: Arc<Shared>,
    _guard: Arc<DropGuard>,
}

impl std::fmt::Debug for WorkerSupervisor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WorkerSupervisor")
            .field("detector", &self.shared.launcher.cfg.detector_id)
            .field("status", &self.status())
            .finish_non_exhaustive()
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

fn kill_all(pgid: i32, tracked: &Mutex<Vec<Proc>>) {
    let remembered = std::mem::take(&mut *lock(tracked));
    let outside = crate::procs::kill_tree(pgid, &remembered);
    if outside > 0 {
        tracing::warn!(
            pgid,
            outside,
            "killed worker descendants outside its process group"
        );
    }
}

fn track_descendants(pid: i32, tracked: &Mutex<Vec<Proc>>) {
    let Some(table) = crate::procs::snapshot() else {
        return;
    };
    let mut now = crate::procs::descendants(&table, pid);
    let mut t = lock(tracked);
    for old in t.iter() {
        if !now.iter().any(|p| p.pid == old.pid)
            && table
                .iter()
                .any(|p| p.pid == old.pid && p.start == old.start)
        {
            now.push(old.clone());
        }
    }
    now.truncate(4096);
    *t = now;
}

fn kill_group(pgid: i32, signal: Signal) {
    if pgid > 0 {
        let _ = killpg(Pid::from_raw(pgid), signal);
    }
}

impl Launcher {
    fn socket(&self, generation: u64) -> PathBuf {
        self.dir.path().join(format!("w{generation}.sock"))
    }

    fn command(&self, socket: &Path) -> Command {
        let cfg = &self.cfg;
        let limits = cfg.rlimits.ulimit_args();
        let mut cmd = if limits.is_empty() {
            let mut c = Command::new(&cfg.command);
            c.args(&cfg.args);
            c
        } else {
            // Without -H/-S, POSIX `ulimit` sets both the soft and the hard limit, so the worker
            // cannot raise them again.
            let mut script = String::new();
            for (flag, value) in &limits {
                script.push_str(&format!("ulimit -{flag} {value} || exit 126; "));
            }
            script.push_str("exec \"$0\" \"$@\"");
            let mut c = Command::new("/bin/sh");
            c.arg("-c").arg(script).arg(&cfg.command).args(&cfg.args);
            c
        };
        cmd.env_clear();
        for (k, v) in [
            ("PATH", "/usr/bin:/bin"),
            ("PYTHONUTF8", "1"),
            ("PYTHONDONTWRITEBYTECODE", "1"),
            ("PYTHONUNBUFFERED", "1"),
        ] {
            cmd.env(k, v);
        }
        for name in &cfg.inherit_env {
            if let Some(v) = std::env::var_os(name) {
                cmd.env(name, v);
            }
        }
        cmd.envs(&cfg.env);
        cmd.env(crate::ENV_SOCKET, socket);
        cmd.env(
            crate::ENV_PROTOCOL,
            format!("{}.{}", proto::PROTOCOL_MAJOR, proto::PROTOCOL_MINOR),
        );
        cmd.env("PYTHONHASHSEED", "0");
        cmd.current_dir(cfg.working_dir.as_deref().unwrap_or(self.dir.path()));
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .process_group(0)
            .kill_on_drop(true);
        cmd
    }

    async fn start(
        &self,
        generation: u64,
    ) -> Result<(Child, ChildStdin, Live, proto::HandshakeResponse), WorkerError> {
        let socket = self.socket(generation);
        let _ = std::fs::remove_file(&socket);
        let mut child = self
            .command(&socket)
            .spawn()
            .map_err(|e| WorkerError::Spawn(format!("{}: {e}", self.cfg.command.display())))?;
        let pid = child.id().unwrap_or(0);
        self.live_pgid.store(pid as i32, Ordering::SeqCst);
        let stdin = child.stdin.take();
        for (stream, reader) in [
            (
                Stream::Stdout,
                child.stdout.take().map(|r| Box::new(r) as Box<_>),
            ),
            (
                Stream::Stderr,
                child.stderr.take().map(|r| Box::new(r) as Box<_>),
            ),
        ] {
            let reader: Option<Box<dyn tokio::io::AsyncRead + Send + Unpin>> = reader;
            if let Some(r) = reader {
                tokio::spawn(drain(
                    r,
                    stream,
                    self.cfg.detector_id.to_string(),
                    pid,
                    self.cfg.output.clone(),
                    Arc::clone(&self.output),
                ));
            }
        }
        let deadline = Instant::now() + self.cfg.limits.start_timeout();
        match self
            .handshake(&mut child, &socket, generation, pid, deadline)
            .await
        {
            Ok((live, resp)) => {
                let stdin = stdin.ok_or_else(|| WorkerError::Spawn("no stdin pipe".into()))?;
                Ok((child, stdin, live, resp))
            }
            Err(e) => {
                kill_all(pid as i32, &self.tracked);
                let _ = child.kill().await;
                self.live_pgid.store(0, Ordering::SeqCst);
                let _ = std::fs::remove_file(&socket);
                Err(e)
            }
        }
    }

    fn output_hint(&self) -> String {
        let tail = self.output.tail(8);
        if tail.is_empty() {
            "no output".into()
        } else {
            format!("last output: {}", tail.join(" | "))
        }
    }

    async fn handshake(
        &self,
        child: &mut Child,
        socket: &Path,
        generation: u64,
        pid: u32,
        deadline: Instant,
    ) -> Result<(Live, proto::HandshakeResponse), WorkerError> {
        loop {
            if let Some(st) = child
                .try_wait()
                .map_err(|e| WorkerError::Spawn(format!("waiting for the worker: {e}")))?
            {
                tokio::time::sleep(Duration::from_millis(50)).await;
                return Err(WorkerError::Spawn(format!(
                    "the worker exited during start-up ({st}); {}",
                    self.output_hint()
                )));
            }
            if let Ok(s) = UnixStream::connect(socket).await {
                check_peer(&s, self.dir_uid)?;
                break;
            }
            if Instant::now() >= deadline {
                return Err(WorkerError::Spawn(format!(
                    "the worker did not listen on {} within {} ms; {}",
                    socket.display(),
                    self.cfg.limits.start_timeout_ms,
                    self.output_hint()
                )));
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let path = socket.to_path_buf();
        let uid = self.dir_uid;
        let connector = tower::service_fn(move |_: Uri| {
            let path = path.clone();
            async move {
                let s = UnixStream::connect(&path).await?;
                check_peer(&s, uid).map_err(std::io::Error::other)?;
                Ok::<_, std::io::Error>(TokioIo::new(s))
            }
        });
        // The URI is never resolved: the connector dials the socket.
        let channel = Endpoint::from_static("http://sfd-worker.invalid")
            .connect_with_connector(connector)
            .await
            .map_err(|e| WorkerError::Spawn(format!("connecting to the worker: {e}")))?;
        let limits = &self.cfg.limits;
        let data = DetectorWorkerClient::new(channel.clone())
            .max_decoding_message_size(limits.max_response_bytes)
            .max_encoding_message_size(limits.max_request_bytes.saturating_add(4096));
        let mut client = DetectorWorkerClient::new(channel)
            .max_decoding_message_size(crate::convert::MAX_CONTROL_MESSAGE_BYTES)
            .max_encoding_message_size(crate::convert::MAX_CONTROL_MESSAGE_BYTES);
        let req = proto::HandshakeRequest {
            protocol_major: proto::PROTOCOL_MAJOR,
            protocol_minor: proto::PROTOCOL_MINOR,
            host_version: format!("sfd/{}", env!("CARGO_PKG_VERSION")),
            expected_detector_id: self.cfg.detector_id.to_string(),
            config_json: match &self.cfg.config {
                serde_json::Value::Null => String::new(),
                c => canonical_json(c),
            },
        };
        let mut request = tonic::Request::new(req);
        request.set_timeout(deadline.saturating_duration_since(Instant::now()));
        let resp = match tokio::time::timeout_at(deadline, client.handshake(request)).await {
            Err(_) => {
                return Err(WorkerError::Handshake(format!(
                    "no handshake reply within {} ms",
                    limits.start_timeout_ms
                )));
            }
            Ok(Err(status)) => {
                return Err(WorkerError::Handshake(format!(
                    "{:?}: {}",
                    status.code(),
                    crate::convert::sanitize(status.message(), crate::convert::MAX_REFUSAL_CHARS)
                )));
            }
            Ok(Ok(r)) => r.into_inner(),
        };
        let mut resp = resp;
        if resp.protocol_major != proto::PROTOCOL_MAJOR {
            return Err(WorkerError::ProtocolMismatch {
                host_major: proto::PROTOCOL_MAJOR,
                host_minor: proto::PROTOCOL_MINOR,
                worker_major: resp.protocol_major,
                worker_minor: resp.protocol_minor,
            });
        }
        crate::convert::check_handshake(&mut resp)?;
        if !resp.refusal.is_empty() {
            return Err(WorkerError::Handshake(format!(
                "the worker refused: {}",
                resp.refusal
            )));
        }
        Ok((
            Live {
                client,
                data,
                generation,
                pid,
            },
            resp,
        ))
    }
}

/// The peer must run as the owner of the private socket directory (normally the daemon's own user).
fn check_peer(s: &UnixStream, uid: u32) -> Result<(), WorkerError> {
    let cred = s
        .peer_cred()
        .map_err(|e| WorkerError::Spawn(format!("reading the worker's credentials: {e}")))?;
    if cred.uid() != uid {
        return Err(WorkerError::Spawn(format!(
            "the socket peer runs as uid {}, expected {uid}",
            cred.uid()
        )));
    }
    Ok(())
}

fn identity_of(
    resp: &proto::HandshakeResponse,
    cfg: &WorkerConfig,
) -> Result<Identity, WorkerError> {
    let raw = resp
        .descriptor
        .clone()
        .ok_or_else(|| WorkerError::Handshake("the handshake carries no descriptor".into()))?;
    let descriptor = descriptor_from_proto(&raw, &cfg.detector_id, &cfg.config, &cfg.limits)?;
    Ok(Identity {
        descriptor,
        raw,
        plugin_id: resp.plugin_id.clone(),
        plugin_version: resp.plugin_version.clone(),
        sdk: resp.sdk.clone(),
    })
}

fn create_private_dir(parent: Option<&Path>) -> Result<(tempfile::TempDir, u32), WorkerError> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let parent = parent.map_or_else(std::env::temp_dir, Path::to_path_buf);
    let dir = tempfile::Builder::new()
        .prefix("sfd-worker-")
        .tempdir_in(&parent)
        .map_err(|e| {
            WorkerError::Spawn(format!(
                "creating the socket directory in {}: {e}",
                parent.display()
            ))
        })?;
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
        .map_err(|e| WorkerError::Spawn(format!("setting socket directory mode: {e}")))?;
    let meta = std::fs::symlink_metadata(dir.path())
        .map_err(|e| WorkerError::Spawn(format!("checking the socket directory: {e}")))?;
    if !meta.is_dir() || meta.mode() & 0o777 != 0o700 {
        return Err(WorkerError::Spawn(format!(
            "socket directory {} is not a private (0700) directory",
            dir.path().display()
        )));
    }
    let longest = dir.path().join(format!("w{}.sock", u64::MAX));
    if longest.as_os_str().len() >= 104 {
        return Err(WorkerError::Config(format!(
            "socket path {} is too long for a Unix socket; set socket_parent to a shorter \
             directory",
            longest.display()
        )));
    }
    Ok((dir, meta.uid()))
}

impl WorkerSupervisor {
    /// Starts the worker and completes the first handshake.
    pub async fn start(cfg: WorkerConfig) -> Result<Self, WorkerError> {
        cfg.validate()?;
        let (dir, dir_uid) = create_private_dir(cfg.socket_parent.as_deref())?;
        let live_pgid = Arc::new(AtomicI32::new(0));
        let tracked = Arc::new(Mutex::new(Vec::new()));
        let launcher = Launcher {
            cfg,
            dir,
            dir_uid,
            output: Arc::new(OutputTail::default()),
            live_pgid: Arc::clone(&live_pgid),
            tracked: Arc::clone(&tracked),
        };
        let (child, stdin, live, resp) = launcher.start(1).await?;
        let identity = match identity_of(&resp, &launcher.cfg) {
            Ok(i) => i,
            Err(e) => {
                kill_all(live.pid as i32, &launcher.tracked);
                return Err(e);
            }
        };
        if !resp.inherited_fds.is_empty() {
            tracing::warn!(
                detector = %launcher.cfg.detector_id,
                fds = ?resp.inherited_fds,
                "the worker reports inherited file descriptors (it closed them before loading \
                 detector code)"
            );
        }
        let (status, _) = watch::channel(Status::Ready(Box::new(live.clone())));
        let (kill_tx, kill_rx) = mpsc::unbounded_channel();
        let (shutdown, shutdown_rx) = watch::channel(false);
        let stats = Stats {
            inherited_fds: resp.inherited_fds.clone(),
            ..Stats::default()
        };
        let shared = Arc::new(Shared {
            launcher,
            identity,
            status,
            kill_tx,
            shutdown: shutdown.clone(),
            monitor: Mutex::new(None),
            stats: Mutex::new(stats),
            request_ids: AtomicU64::new(1),
        });
        let handle = tokio::spawn(monitor(
            Arc::clone(&shared),
            child,
            stdin,
            live,
            kill_rx,
            shutdown_rx,
        ));
        *lock(&shared.monitor) = Some(handle);
        tracing::info!(
            detector = %shared.launcher.cfg.detector_id,
            version = %shared.identity.descriptor.detector.version,
            plugin = %shared.identity.plugin_id,
            sdk = %shared.identity.sdk,
            "worker detector started"
        );
        Ok(Self {
            shared,
            _guard: Arc::new(DropGuard {
                live_pgid,
                tracked,
                shutdown,
            }),
        })
    }

    /// The validated descriptor from the first handshake.
    pub fn descriptor(&self) -> &WorkerDescriptor {
        &self.shared.identity.descriptor
    }

    pub fn config(&self) -> &WorkerConfig {
        &self.shared.launcher.cfg
    }

    pub fn status(&self) -> WorkerStatus {
        match &*self.shared.status.borrow() {
            Status::Ready(l) => WorkerStatus::Ready {
                pid: l.pid,
                generation: l.generation,
            },
            Status::Down { reason, .. } => WorkerStatus::Down {
                reason: reason.clone(),
            },
            Status::Stopped => WorkerStatus::Stopped,
        }
    }

    /// Pid (and process group id) of the running worker.
    pub fn pid(&self) -> Option<u32> {
        match &*self.shared.status.borrow() {
            Status::Ready(l) => Some(l.pid),
            _ => None,
        }
    }

    pub fn health(&self) -> WorkerHealth {
        let s = lock(&self.shared.stats);
        let id = &self.shared.identity;
        let out = &self.shared.launcher.output;
        WorkerHealth {
            detector_id: self.shared.launcher.cfg.detector_id.to_string(),
            plugin_id: id.plugin_id.clone(),
            plugin_version: id.plugin_version.clone(),
            sdk: id.sdk.clone(),
            status: self.status(),
            restarts: s.restarts,
            last_exit: s.last_exit.clone(),
            last_error: s.last_error.clone(),
            inherited_fds: s.inherited_fds.clone(),
            calls: s.calls,
            failed_calls: s.failed_calls,
            output_lines: out.lines_read.load(Ordering::Relaxed),
            output_lines_not_logged: out.lines_not_logged.load(Ordering::Relaxed),
            output_tail: out.tail(10),
            worker_diagnostics: s.worker_diagnostics.clone(),
            last_failure_cause: s.last_failure_cause,
            failures_by_cause: s.failures_by_cause.clone(),
        }
    }

    /// The retained output lines, oldest first.
    pub fn output_tail(&self, max: usize) -> Vec<String> {
        self.shared.launcher.output.tail(max)
    }

    /// Calls the worker's `Health` RPC.
    pub async fn check_health(&self) -> Result<proto::HealthResponse, WorkerError> {
        let live = self
            .wait_ready(Instant::now() + self.shared.launcher.cfg.limits.call_timeout())
            .await?;
        health_rpc(&live, &self.shared.launcher.cfg).await
    }

    /// Kills the current worker process group; the monitor restarts it with backoff.
    pub fn kill(&self) {
        let generation = match &*self.shared.status.borrow() {
            Status::Ready(l) => l.generation,
            _ => return,
        };
        self.condemn(generation, "killed on request");
    }

    pub(crate) fn condemn(&self, generation: u64, reason: &str) {
        self.shared.status.send_if_modified(|s| match s {
            Status::Ready(l) if l.generation == generation => {
                *s = Status::Down {
                    reason: reason.to_owned(),
                    retry_at: None,
                };
                true
            }
            _ => false,
        });
        let _ = self.shared.kill_tx.send(generation);
    }

    pub(crate) async fn wait_ready(&self, deadline: Instant) -> Result<Live, WorkerError> {
        let mut rx = self.shared.status.subscribe();
        loop {
            let reason = match &*rx.borrow_and_update() {
                Status::Ready(l) => return Ok(Live::clone(l)),
                Status::Stopped => return Err(WorkerError::Unavailable("stopped".into())),
                Status::Down { reason, retry_at } => {
                    if retry_at.is_some_and(|r| r > deadline) {
                        return Err(WorkerError::Unavailable(format!(
                            "{reason}; next restart after this call's deadline"
                        )));
                    }
                    reason.clone()
                }
            };
            match tokio::time::timeout_at(deadline, rx.changed()).await {
                Ok(Ok(())) => {}
                Ok(Err(_)) => return Err(WorkerError::Unavailable("supervisor gone".into())),
                Err(_) => {
                    return Err(WorkerError::Unavailable(format!(
                        "not ready within the call deadline ({reason})"
                    )));
                }
            }
        }
    }

    /// Whether generation `generation` is the running, ready one.
    pub(crate) fn is_ready_generation(&self, generation: u64) -> bool {
        matches!(&*self.shared.status.borrow(), Status::Ready(l) if l.generation == generation)
    }

    pub(crate) async fn settle(&self, generation: u64, max: Duration) {
        let mut rx = self.shared.status.subscribe();
        let _ = tokio::time::timeout(
            max,
            rx.wait_for(|s| !matches!(s, Status::Ready(l) if l.generation == generation)),
        )
        .await;
    }

    /// Waits until a worker is ready (for example after a restart).
    pub async fn ready(&self, timeout: Duration) -> Result<WorkerStatus, WorkerError> {
        self.wait_ready(Instant::now() + timeout).await?;
        Ok(self.status())
    }

    pub async fn shutdown(&self) {
        let _ = self.shared.shutdown.send(true);
        let handle = lock(&self.shared.monitor).take();
        if let Some(h) = handle {
            let _ = h.await;
        }
    }
}

async fn health_rpc(live: &Live, cfg: &WorkerConfig) -> Result<proto::HealthResponse, WorkerError> {
    let timeout = Duration::from_millis(cfg.limits.health_timeout_ms);
    let mut client = live.client.clone();
    let mut req = tonic::Request::new(proto::HealthRequest {});
    req.set_timeout(timeout);
    match tokio::time::timeout(timeout, client.health(req)).await {
        Err(_) => Err(WorkerError::Timeout(cfg.limits.health_timeout_ms)),
        Ok(Err(s)) => Err(WorkerError::Rpc(format!(
            "{:?}: {}",
            s.code(),
            crate::convert::sanitize(s.message(), crate::convert::MAX_REFUSAL_CHARS)
        ))),
        Ok(Ok(r)) => {
            let mut r = r.into_inner();
            r.detail = crate::convert::sanitize(&r.detail, 256);
            Ok(r)
        }
    }
}

async fn stop_child(shared: &Shared, child: &mut Child, stdin: Option<ChildStdin>, pid: u32) {
    track_descendants(pid as i32, &shared.launcher.tracked);
    drop(stdin);
    kill_group(pid as i32, Signal::SIGTERM);
    let grace = Duration::from_millis(shared.launcher.cfg.limits.shutdown_grace_ms);
    if tokio::time::timeout(grace, child.wait()).await.is_err() {
        kill_all(pid as i32, &shared.launcher.tracked);
        let _ = child.kill().await;
    }
    kill_all(pid as i32, &shared.launcher.tracked);
    shared.launcher.live_pgid.store(0, Ordering::SeqCst);
}

async fn shutdown_signal(rx: &mut watch::Receiver<bool>) {
    let _ = rx.wait_for(|s| *s).await.map(|_| ());
}

async fn monitor(
    shared: Arc<Shared>,
    mut child: Child,
    stdin: ChildStdin,
    mut live: Live,
    mut kill_rx: mpsc::UnboundedReceiver<u64>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let cfg = &shared.launcher.cfg;
    let policy = cfg.restart.clone();
    let mut stdin = Some(stdin);
    let mut attempt: u32 = 0;
    let mut generation = live.generation;
    let health_every = Duration::from_millis(cfg.limits.health_interval_ms);
    loop {
        let started = Instant::now();
        let mut health_failures = 0u32;
        let mut tick = tokio::time::interval_at(
            Instant::now() + health_every.max(Duration::from_millis(1)),
            health_every.max(Duration::from_millis(1)),
        );
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let exit = loop {
            tokio::select! {
                biased;
                _ = shutdown_signal(&mut shutdown_rx) => {
                    stop_child(&shared, &mut child, stdin.take(), live.pid).await;
                    let _ = std::fs::remove_file(shared.launcher.socket(live.generation));
                    shared.status.send_replace(Status::Stopped);
                    return;
                }
                Some(g) = kill_rx.recv() => {
                    if g == live.generation {
                        tracing::warn!(detector = %cfg.detector_id, pid = live.pid,
                            "killing the worker process group");
                        kill_all(live.pid as i32, &shared.launcher.tracked);
                    }
                }
                st = child.wait() => {
                    break match st {
                        Ok(s) => format!("exited ({s})"),
                        Err(e) => format!("wait failed: {e}"),
                    };
                }
                _ = tick.tick(), if !health_every.is_zero() => {
                    let (pid, tracked) = (live.pid as i32, Arc::clone(&shared.launcher.tracked));
                    let _ = tokio::task::spawn_blocking(move || track_descendants(pid, &tracked)).await;
                    match health_rpc(&live, cfg).await {
                        Ok(r) if r.serving => health_failures = 0,
                        Ok(_) | Err(_) => {
                            health_failures += 1;
                            if health_failures >= 2 {
                                tracing::warn!(detector = %cfg.detector_id, pid = live.pid,
                                    "worker failed two liveness checks; killing it");
                                kill_all(live.pid as i32, &shared.launcher.tracked);
                            }
                        }
                    }
                }
            }
        };
        kill_all(live.pid as i32, &shared.launcher.tracked);
        shared.launcher.live_pgid.store(0, Ordering::SeqCst);
        drop(stdin.take());
        let _ = std::fs::remove_file(shared.launcher.socket(live.generation));
        tracing::warn!(detector = %cfg.detector_id, pid = live.pid, "worker {exit}");
        lock(&shared.stats).last_exit = Some(format!("pid {}: {exit}", live.pid));
        if started.elapsed() >= Duration::from_millis(policy.reset_after_ms) {
            attempt = 0;
        }
        let mut reason = format!("worker {exit}");

        loop {
            let backoff = policy.backoff(attempt);
            attempt = attempt.saturating_add(1);
            shared.status.send_replace(Status::Down {
                reason: reason.clone(),
                retry_at: Some(Instant::now() + backoff),
            });
            tokio::select! {
                biased;
                _ = shutdown_signal(&mut shutdown_rx) => {
                    shared.status.send_replace(Status::Stopped);
                    return;
                }
                _ = tokio::time::sleep(backoff) => {}
            }
            generation += 1;
            let started = tokio::select! {
                biased;
                _ = shutdown_signal(&mut shutdown_rx) => {
                    kill_all(
                        shared.launcher.live_pgid.swap(0, Ordering::SeqCst),
                        &shared.launcher.tracked,
                    );
                    shared.status.send_replace(Status::Stopped);
                    return;
                }
                r = shared.launcher.start(generation) => r,
            };
            let result = started.and_then(|(c, s, l, resp)| {
                if resp.descriptor.as_ref() != Some(&shared.identity.raw)
                    || resp.plugin_id != shared.identity.plugin_id
                {
                    kill_all(l.pid as i32, &shared.launcher.tracked);
                    shared.launcher.live_pgid.store(0, Ordering::SeqCst);
                    return Err(WorkerError::Handshake(
                        "the restarted worker reports a different descriptor or plugin than \
                         at start-up; restart the daemon to load a new detector version"
                            .into(),
                    ));
                }
                lock(&shared.stats).inherited_fds = resp.inherited_fds.clone();
                Ok((c, s, l))
            });
            match result {
                Ok((c, s, l)) => {
                    child = c;
                    stdin = Some(s);
                    live = l;
                    lock(&shared.stats).restarts += 1;
                    tracing::info!(detector = %cfg.detector_id, pid = live.pid,
                        generation = live.generation, "worker restarted");
                    shared
                        .status
                        .send_replace(Status::Ready(Box::new(live.clone())));
                    break;
                }
                Err(e) => {
                    tracing::warn!(detector = %cfg.detector_id, error = %e, "worker restart failed");
                    lock(&shared.stats).last_error = Some(e.to_string());
                    reason = e.to_string();
                }
            }
        }
    }
}
