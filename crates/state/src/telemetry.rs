//! Operational telemetry for the single writer (and the read pool): who holds the writer, for how
//! long, how long others wait, and how transactions end.

use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

/// A monotonic time source: elapsed time since an arbitrary fixed origin.
pub trait MonotonicClock: Send + Sync + std::fmt::Debug + 'static {
    fn elapsed(&self) -> Duration;
}

pub type SharedMonotonic = Arc<dyn MonotonicClock>;

/// [`std::time::Instant`]-based monotonic clock (the default).
#[derive(Debug, Clone, Copy)]
pub struct SystemMonotonic {
    origin: Instant,
}

impl Default for SystemMonotonic {
    fn default() -> Self {
        Self {
            origin: Instant::now(),
        }
    }
}

impl MonotonicClock for SystemMonotonic {
    fn elapsed(&self) -> Duration {
        self.origin.elapsed()
    }
}

/// A monotonic clock that moves only when told to (tests).
#[derive(Debug, Clone, Default)]
pub struct ManualMonotonic(Arc<AtomicU64>);

impl ManualMonotonic {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn advance(&self, by: Duration) {
        self.0.fetch_add(
            u64::try_from(by.as_micros()).unwrap_or(u64::MAX),
            Ordering::SeqCst,
        );
    }
}

impl MonotonicClock for ManualMonotonic {
    fn elapsed(&self) -> Duration {
        Duration::from_micros(self.0.load(Ordering::SeqCst))
    }
}

/// Slow-transaction logging and the time source.
#[derive(Debug, Clone)]
pub struct TelemetryOptions {
    pub slow_hold: Duration,
    pub slow_wait: Duration,
    pub log_interval: Duration,
    pub monotonic: Option<SharedMonotonic>,
}

impl Default for TelemetryOptions {
    fn default() -> Self {
        Self {
            slow_hold: Duration::from_secs(1),
            slow_wait: Duration::from_secs(1),
            log_interval: Duration::from_secs(30),
            monotonic: None,
        }
    }
}

pub const HISTOGRAM_BOUNDS_US: [u64; 16] = [
    100, 500, 1_000, 2_000, 5_000, 10_000, 25_000, 50_000, 100_000, 250_000, 500_000, 1_000_000,
    2_500_000, 5_000_000, 10_000_000, 30_000_000,
];

const BINS: usize = HISTOGRAM_BOUNDS_US.len() + 1;
const NONE: usize = usize::MAX;

#[derive(Debug, Default)]
struct Hist {
    bins: [AtomicU64; BINS],
    total_us: AtomicU64,
    max_us: AtomicU64,
}

impl Hist {
    fn record(&self, d: Duration) {
        let us = u64::try_from(d.as_micros()).unwrap_or(u64::MAX);
        let bin = HISTOGRAM_BOUNDS_US
            .iter()
            .position(|b| us < *b)
            .unwrap_or(BINS - 1);
        self.bins[bin].fetch_add(1, Ordering::Relaxed);
        self.total_us.fetch_add(us, Ordering::Relaxed);
        self.max_us.fetch_max(us, Ordering::Relaxed);
    }

    fn summary(&self) -> DurationSummary {
        DurationSummary {
            total_us: self.total_us.load(Ordering::Relaxed),
            max_us: self.max_us.load(Ordering::Relaxed),
            histogram: self
                .bins
                .iter()
                .map(|b| b.load(Ordering::Relaxed))
                .collect(),
        }
    }
}

#[derive(Debug)]
pub(crate) struct OwnerStats {
    name: &'static str,
    committed: AtomicU64,
    rolled_back: AtomicU64,
    dropped: AtomicU64,
    completed: AtomicU64,
    wait: Hist,
    hold: Hist,
}

impl OwnerStats {
    fn new(name: &'static str) -> Self {
        Self {
            name,
            committed: AtomicU64::new(0),
            rolled_back: AtomicU64::new(0),
            dropped: AtomicU64::new(0),
            completed: AtomicU64::new(0),
            wait: Hist::default(),
            hold: Hist::default(),
        }
    }

    fn snapshot(&self) -> OwnerSnapshot {
        let committed = self.committed.load(Ordering::Relaxed);
        let rolled_back = self.rolled_back.load(Ordering::Relaxed);
        let dropped = self.dropped.load(Ordering::Relaxed);
        let completed = self.completed.load(Ordering::Relaxed);
        OwnerSnapshot {
            owner: self.name.to_owned(),
            count: committed + rolled_back + dropped + completed,
            committed,
            rolled_back,
            dropped,
            completed,
            wait: self.wait.summary(),
            hold: self.hold.summary(),
        }
    }
}

/// How a held connection was given back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Outcome {
    Committed,
    RolledBack,
    Dropped,
    Completed,
}

/// Shared telemetry state of one store.
#[derive(Debug)]
pub(crate) struct Telemetry {
    opts: TelemetryOptions,
    mono: SharedMonotonic,
    owners: RwLock<Vec<Arc<OwnerStats>>>,
    current_owner: AtomicUsize,
    current_since_us: AtomicU64,
    write_waiters: AtomicU64,
    reads: OwnerStats,
    read_waiters: AtomicU64,
    readers_in_use: AtomicU64,
    slow_logged: AtomicU64,
    slow_suppressed: AtomicU64,
    suppressed_since_log: AtomicU64,
    /// Microseconds + 1 of the last slow log line (0: never).
    last_log_us: AtomicU64,
    last_checkpoint: Mutex<Option<CheckpointReport>>,
    maintenance: Mutex<MaintenanceSnapshot>,
}

/// Storage, retention and backup state kept for the snapshot.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaintenanceSnapshot {
    pub storage: Option<crate::storage::StorageStatus>,
    pub retention: std::collections::BTreeMap<String, RetentionRunSummary>,
    pub last_backup: Option<BackupSummary>,
    #[serde(default)]
    pub audit: std::collections::BTreeMap<String, crate::audit_integrity::AuditVerifySummary>,
}

/// Summary of one tenant's last retention run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetentionRunSummary {
    pub finished_at: chrono::DateTime<chrono::Utc>,
    pub deleted: u64,
    pub complete: bool,
    pub incomplete_classes: Vec<crate::storage::DataClass>,
    pub duration_us: u64,
}

/// Summary of the last backup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupSummary {
    pub path: std::path::PathBuf,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub database_bytes: u64,
    pub snapshot_us: u64,
    pub total_us: u64,
}

impl Telemetry {
    pub(crate) fn new(opts: TelemetryOptions) -> Self {
        let mono = opts
            .monotonic
            .clone()
            .unwrap_or_else(|| Arc::new(SystemMonotonic::default()));
        Self {
            opts,
            mono,
            owners: RwLock::new(Vec::new()),
            current_owner: AtomicUsize::new(NONE),
            current_since_us: AtomicU64::new(0),
            write_waiters: AtomicU64::new(0),
            reads: OwnerStats::new("read"),
            read_waiters: AtomicU64::new(0),
            readers_in_use: AtomicU64::new(0),
            slow_logged: AtomicU64::new(0),
            slow_suppressed: AtomicU64::new(0),
            suppressed_since_log: AtomicU64::new(0),
            last_log_us: AtomicU64::new(0),
            last_checkpoint: Mutex::new(None),
            maintenance: Mutex::new(MaintenanceSnapshot::default()),
        }
    }

    fn maintenance(&self) -> std::sync::MutexGuard<'_, MaintenanceSnapshot> {
        self.maintenance.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub(crate) fn set_storage(&self, status: crate::storage::StorageStatus) {
        self.maintenance().storage = Some(status);
    }

    pub(crate) fn set_retention(&self, r: &crate::retention::RetentionReport) {
        let summary = RetentionRunSummary {
            finished_at: r.finished_at,
            deleted: r.deleted(),
            complete: r.complete,
            incomplete_classes: r
                .classes
                .iter()
                .filter(|c| !c.complete)
                .map(|c| c.class)
                .collect(),
            duration_us: r.duration_us,
        };
        self.maintenance()
            .retention
            .insert(r.tenant.clone(), summary);
    }

    pub(crate) fn set_audit(&self, r: &crate::audit_integrity::AuditVerifyReport) {
        let mut m = self.maintenance();
        m.audit.insert(
            r.tenant.clone(),
            crate::audit_integrity::AuditVerifySummary {
                verified_at: r.verified_at,
                through_seq: r.through_seq,
                complete: r.complete,
                keyed: r.keyed,
                problem: r.problem.clone(),
            },
        );
    }

    pub(crate) fn set_last_backup(&self, b: &crate::backup::BackupReport) {
        self.maintenance().last_backup = Some(BackupSummary {
            path: b.path.clone(),
            created_at: b.manifest.created_at,
            database_bytes: b.manifest.database_bytes,
            snapshot_us: b.snapshot_us,
            total_us: b.total_us,
        });
    }

    pub(crate) fn now(&self) -> Duration {
        self.mono.elapsed()
    }

    fn owner(&self, name: &'static str) -> (usize, Arc<OwnerStats>) {
        {
            let owners = self.owners.read().unwrap_or_else(|p| p.into_inner());
            if let Some((i, s)) = owners.iter().enumerate().find(|(_, s)| s.name == name) {
                return (i, s.clone());
            }
        }
        let mut owners = self.owners.write().unwrap_or_else(|p| p.into_inner());
        if let Some((i, s)) = owners.iter().enumerate().find(|(_, s)| s.name == name) {
            return (i, s.clone());
        }
        let s = Arc::new(OwnerStats::new(name));
        owners.push(s.clone());
        (owners.len() - 1, s)
    }

    /// Called before waiting for the writer; returns the start time.
    pub(crate) fn writer_wait_start(&self) -> Duration {
        self.write_waiters.fetch_add(1, Ordering::Relaxed);
        self.now()
    }

    /// Called once the writer was acquired (or acquiring failed).
    pub(crate) fn writer_acquired(
        self: &Arc<Self>,
        owner: &'static str,
        started: Duration,
        ok: bool,
    ) -> Option<HoldGuard> {
        self.write_waiters.fetch_sub(1, Ordering::Relaxed);
        let (idx, stats) = self.owner(owner);
        let acquired = self.now();
        let wait = acquired.saturating_sub(started);
        stats.wait.record(wait);
        if wait >= self.opts.slow_wait {
            self.slow("waited for the writer", owner, wait);
        }
        if !ok {
            return None;
        }
        self.current_since_us.store(
            u64::try_from(acquired.as_micros()).unwrap_or(u64::MAX),
            Ordering::Relaxed,
        );
        self.current_owner.store(idx, Ordering::Release);
        Some(HoldGuard {
            telemetry: self.clone(),
            stats,
            acquired,
            writer: true,
            done: false,
        })
    }

    /// Records a maintenance operation that did not hold the writer (e.g. a read-only check).
    pub(crate) fn record_unheld(&self, owner: &'static str, duration: Duration) {
        let (_, stats) = self.owner(owner);
        stats.wait.record(Duration::ZERO);
        stats.hold.record(duration);
        stats.completed.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn reader_wait_start(&self) -> Duration {
        self.read_waiters.fetch_add(1, Ordering::Relaxed);
        self.now()
    }

    pub(crate) fn reader_acquired(
        self: &Arc<Self>,
        started: Duration,
        ok: bool,
    ) -> Option<ReadGuard> {
        self.read_waiters.fetch_sub(1, Ordering::Relaxed);
        let acquired = self.now();
        let wait = acquired.saturating_sub(started);
        self.reads.wait.record(wait);
        if wait >= self.opts.slow_wait {
            self.slow("waited for a read connection", "read", wait);
        }
        if !ok {
            return None;
        }
        self.readers_in_use.fetch_add(1, Ordering::Relaxed);
        Some(ReadGuard {
            telemetry: self.clone(),
            acquired,
        })
    }

    pub(crate) fn set_last_checkpoint(&self, report: CheckpointReport) {
        *self
            .last_checkpoint
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = Some(report);
    }

    fn slow(&self, what: &str, owner: &str, d: Duration) {
        let now = u64::try_from(self.now().as_micros())
            .unwrap_or(u64::MAX)
            .saturating_add(1);
        let interval = u64::try_from(self.opts.log_interval.as_micros()).unwrap_or(u64::MAX);
        let last = self.last_log_us.load(Ordering::Relaxed);
        let due = last == 0 || now.saturating_sub(last) >= interval;
        if due
            && self
                .last_log_us
                .compare_exchange(last, now, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
        {
            let suppressed = self.suppressed_since_log.swap(0, Ordering::Relaxed);
            self.slow_logged.fetch_add(1, Ordering::Relaxed);
            tracing::warn!(
                owner,
                duration_ms = d.as_millis() as u64,
                suppressed_since_last = suppressed,
                "slow state store operation: {owner} {what} for {} ms",
                d.as_millis()
            );
        } else {
            self.slow_suppressed.fetch_add(1, Ordering::Relaxed);
            self.suppressed_since_log.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub(crate) fn snapshot(&self, wal_bytes: Option<u64>) -> TelemetrySnapshot {
        let owners = self.owners.read().unwrap_or_else(|p| p.into_inner());
        let idx = self.current_owner.load(Ordering::Acquire);
        let current_writer = owners.get(idx).map(|s| {
            let since = self.current_since_us.load(Ordering::Relaxed);
            let now = u64::try_from(self.now().as_micros()).unwrap_or(u64::MAX);
            CurrentWriter {
                owner: s.name.to_owned(),
                held_for_us: now.saturating_sub(since),
            }
        });
        TelemetrySnapshot {
            histogram_bounds_us: HISTOGRAM_BOUNDS_US.to_vec(),
            writers: owners.iter().map(|s| s.snapshot()).collect(),
            reads: self.reads.snapshot(),
            current_writer,
            write_waiters: self.write_waiters.load(Ordering::Relaxed),
            read_waiters: self.read_waiters.load(Ordering::Relaxed),
            readers_in_use: self.readers_in_use.load(Ordering::Relaxed),
            slow_logged: self.slow_logged.load(Ordering::Relaxed),
            slow_suppressed: self.slow_suppressed.load(Ordering::Relaxed),
            wal_bytes,
            last_checkpoint: self
                .last_checkpoint
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .clone(),
            maintenance: self.maintenance().clone(),
        }
    }
}

/// Tracks one hold of the writer; records it when finished or dropped.
#[derive(Debug)]
pub(crate) struct HoldGuard {
    telemetry: Arc<Telemetry>,
    stats: Arc<OwnerStats>,
    acquired: Duration,
    writer: bool,
    done: bool,
}

impl HoldGuard {
    pub(crate) fn finish(&mut self, outcome: Outcome) {
        if self.done {
            return;
        }
        self.done = true;
        let held = self.telemetry.now().saturating_sub(self.acquired);
        self.stats.hold.record(held);
        match outcome {
            Outcome::Committed => &self.stats.committed,
            Outcome::RolledBack => &self.stats.rolled_back,
            Outcome::Dropped => &self.stats.dropped,
            Outcome::Completed => &self.stats.completed,
        }
        .fetch_add(1, Ordering::Relaxed);
        if self.writer {
            self.telemetry.current_owner.store(NONE, Ordering::Release);
        }
        if held >= self.telemetry.opts.slow_hold {
            self.telemetry
                .slow("held the writer", self.stats.name, held);
        }
    }
}

impl Drop for HoldGuard {
    fn drop(&mut self) {
        self.finish(Outcome::Dropped);
    }
}

/// Tracks one use of a read connection.
#[derive(Debug)]
pub(crate) struct ReadGuard {
    telemetry: Arc<Telemetry>,
    acquired: Duration,
}

impl Drop for ReadGuard {
    fn drop(&mut self) {
        let t = &self.telemetry;
        t.readers_in_use.fetch_sub(1, Ordering::Relaxed);
        t.reads.hold.record(t.now().saturating_sub(self.acquired));
        t.reads.completed.fetch_add(1, Ordering::Relaxed);
    }
}

/// Totals, maximum and histogram (bins per [`HISTOGRAM_BOUNDS_US`]) of one duration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DurationSummary {
    pub total_us: u64,
    pub max_us: u64,
    pub histogram: Vec<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnerSnapshot {
    pub owner: String,
    pub count: u64,
    pub committed: u64,
    pub rolled_back: u64,
    pub dropped: u64,
    pub completed: u64,
    pub wait: DurationSummary,
    pub hold: DurationSummary,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CurrentWriter {
    pub owner: String,
    pub held_for_us: u64,
}

/// Result of [`crate::Store::checkpoint`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckpointReport {
    pub mode: CheckpointMode,
    pub busy: bool,
    pub wal_frames: i64,
    pub checkpointed_frames: i64,
    pub duration_us: u64,
    pub wal_bytes_after: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckpointMode {
    Passive,
    Full,
    Restart,
    Truncate,
}

impl CheckpointMode {
    pub(crate) fn sql(self) -> &'static str {
        match self {
            Self::Passive => "PRAGMA wal_checkpoint(PASSIVE)",
            Self::Full => "PRAGMA wal_checkpoint(FULL)",
            Self::Restart => "PRAGMA wal_checkpoint(RESTART)",
            Self::Truncate => "PRAGMA wal_checkpoint(TRUNCATE)",
        }
    }
}

/// Everything [`crate::Store::telemetry`] reports.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelemetrySnapshot {
    pub histogram_bounds_us: Vec<u64>,
    pub writers: Vec<OwnerSnapshot>,
    pub reads: OwnerSnapshot,
    pub current_writer: Option<CurrentWriter>,
    pub write_waiters: u64,
    pub read_waiters: u64,
    pub readers_in_use: u64,
    pub slow_logged: u64,
    pub slow_suppressed: u64,
    pub wal_bytes: Option<u64>,
    pub last_checkpoint: Option<CheckpointReport>,
    #[serde(default)]
    pub maintenance: MaintenanceSnapshot,
}

/// Result of [`crate::Store::optimize`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaintenanceReport {
    pub completed: bool,
    pub duration_us: u64,
}

/// Result of [`crate::Store::integrity_check`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntegrityReport {
    pub ok: bool,
    pub completed: bool,
    pub messages: Vec<String>,
    pub duration_us: u64,
}
