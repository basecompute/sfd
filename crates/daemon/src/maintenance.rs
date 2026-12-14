//! State store maintenance and writer telemetry (operational, on real time).

use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sfd_state::{CheckpointMode, Store, TelemetrySnapshot};
use tokio_util::sync::CancellationToken;

use crate::config::DurationSetting;
use crate::health::{HealthProblem, ProblemSeverity as S, prob};

/// `state.maintenance`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct MaintenanceConfig {
    pub checkpoint_interval: DurationSetting,
    pub checkpoint_wal_bytes: u64,
    pub checkpoint_max_wait: DurationSetting,
    pub stuck_checkpoints: u32,
    pub optimize_interval: DurationSetting,
    pub optimize_max: DurationSetting,
    pub integrity_on_start: bool,
    pub integrity_max: DurationSetting,
    pub slow_hold: DurationSetting,
    pub slow_wait: DurationSetting,
    pub writer_held_threshold: DurationSetting,
    pub hold_p99_threshold: DurationSetting,
    pub wal_bytes_threshold: u64,
}

impl Default for MaintenanceConfig {
    fn default() -> Self {
        let d = |s| DurationSetting(Duration::from_secs(s));
        Self {
            checkpoint_interval: d(60),
            checkpoint_wal_bytes: 64 << 20,
            checkpoint_max_wait: DurationSetting(Duration::from_millis(50)),
            stuck_checkpoints: 3,
            optimize_interval: d(3600),
            optimize_max: d(1),
            integrity_on_start: true,
            integrity_max: d(30),
            slow_hold: d(1),
            slow_wait: d(1),
            writer_held_threshold: d(5),
            hold_p99_threshold: d(1),
            wal_bytes_threshold: 256 << 20,
        }
    }
}

impl MaintenanceConfig {
    pub fn telemetry_options(&self) -> sfd_state::TelemetryOptions {
        sfd_state::TelemetryOptions {
            slow_hold: self.slow_hold.get(),
            slow_wait: self.slow_wait.get(),
            ..Default::default()
        }
    }
}

/// What maintenance found (health reads it).
#[derive(Debug, Default, Clone)]
pub struct MaintenanceState {
    pub integrity: Option<sfd_state::IntegrityReport>,
    pub busy_checkpoints: u32,
    pub last_optimize: Option<sfd_state::MaintenanceReport>,
    pub read_waiters_before: u64,
    pub care: crate::state_care::CareStatus,
}

pub type SharedMaintenance = Arc<Mutex<MaintenanceState>>;

/// p99 of a histogram, as the upper bound of the bin holding it (µs).
pub fn p99_us(bounds: &[u64], histogram: &[u64]) -> u64 {
    let total: u64 = histogram.iter().sum();
    if total == 0 {
        return 0;
    }
    let target = (total * 99).div_ceil(100);
    let mut acc = 0;
    for (i, n) in histogram.iter().enumerate() {
        acc += n;
        if acc >= target {
            return bounds.get(i).copied().unwrap_or(u64::MAX);
        }
    }
    u64::MAX
}

/// Health problems from the store's telemetry and maintenance.
pub fn problems(
    t: &TelemetrySnapshot,
    m: &MaintenanceState,
    c: &MaintenanceConfig,
) -> Vec<HealthProblem> {
    let mut out = Vec::new();
    if let Some(i) = &m.integrity
        && !i.ok
    {
        out.push(prob(
            "store.integrity",
            S::Critical,
            None,
            format!(
                "CRITICAL: the state database failed its integrity check: {}",
                i.messages.join("; ")
            ),
        ));
    }
    if let Some(w) = &t.current_writer
        && Duration::from_micros(w.held_for_us) > c.writer_held_threshold.get()
    {
        out.push(prob(
            "store.writer_held",
            S::Warning,
            None,
            format!(
                "the state database writer has been held by {} for {:.1} s (other writers wait)",
                w.owner,
                w.held_for_us as f64 / 1e6
            ),
        ));
    }
    for o in &t.writers {
        let p99 = p99_us(&t.histogram_bounds_us, &o.hold.histogram);
        if Duration::from_micros(p99) > c.hold_p99_threshold.get() {
            out.push(prob(
                "store.writer_held",
                S::Warning,
                None,
                format!(
                    "state writer owner {} holds the writer up to {:.1} s at p99 (threshold {:?})",
                    o.owner,
                    p99 as f64 / 1e6,
                    c.hold_p99_threshold.get()
                ),
            ));
        }
    }
    if t.read_waiters > 0 && m.read_waiters_before > 0 {
        out.push(prob(
            "store.read_waiters",
            S::Warning,
            None,
            format!(
                "{} readers are waiting for the state database's read pool ({} in use)",
                t.read_waiters, t.readers_in_use
            ),
        ));
    }
    if let Some(w) = t.wal_bytes
        && w > c.wal_bytes_threshold
    {
        out.push(prob(
            "store.wal_size",
            S::Warning,
            None,
            format!(
                "the state database's write-ahead log is {} MiB (threshold {} MiB)",
                w >> 20,
                c.wal_bytes_threshold >> 20
            ),
        ));
    }
    if m.busy_checkpoints >= c.stuck_checkpoints {
        out.push(prob(
            "store.stuck_reader",
            S::Warning,
            None,
            format!(
                "{} WAL checkpoints in a row could not complete (a reader keeps the log busy)",
                m.busy_checkpoints
            ),
        ));
    }
    out.extend(crate::state_care::problems(t, &m.care));
    out
}

/// The startup integrity check.
pub async fn integrity_at_start(store: &Store, c: &MaintenanceConfig, state: &SharedMaintenance) {
    if !c.integrity_on_start {
        return;
    }
    match store.integrity_check(20, c.integrity_max.get()).await {
        Ok(r) => {
            if !r.ok {
                tracing::error!(messages = ?r.messages, "state database integrity check FAILED");
            } else {
                tracing::info!(
                    completed = r.completed,
                    "state database integrity check passed"
                );
            }
            state.lock().unwrap_or_else(|e| e.into_inner()).integrity = Some(r);
        }
        Err(e) => tracing::warn!(error = %e, "state database integrity check could not run"),
    }
}

/// The maintenance loop (until `stop`).
pub async fn run(
    store: Store,
    c: MaintenanceConfig,
    state: SharedMaintenance,
    stop: CancellationToken,
) {
    let started = tokio::time::Instant::now();
    let mut last_checkpoint = started;
    let mut last_optimize: Option<tokio::time::Instant> = None;
    loop {
        tokio::select! {
            _ = stop.cancelled() => return,
            _ = tokio::time::sleep(Duration::from_secs(5)) => {}
        }
        let t = store.telemetry();
        let wal_big = t.wal_bytes.is_some_and(|w| w > c.checkpoint_wal_bytes);
        if wal_big || last_checkpoint.elapsed() >= c.checkpoint_interval.get() {
            last_checkpoint = tokio::time::Instant::now();
            match store
                .checkpoint(CheckpointMode::Truncate, c.checkpoint_max_wait.get())
                .await
            {
                Ok(r) => {
                    let mut s = state.lock().unwrap_or_else(|e| e.into_inner());
                    s.busy_checkpoints = if r.busy { s.busy_checkpoints + 1 } else { 0 };
                }
                Err(e) => tracing::debug!(error = %e, "WAL checkpoint"),
            }
        }
        if last_optimize.is_none_or(|l| l.elapsed() >= c.optimize_interval.get()) {
            last_optimize = Some(tokio::time::Instant::now());
            if let Ok(r) = store.optimize(c.optimize_max.get()).await {
                state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .last_optimize = Some(r);
            }
        }
        state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .read_waiters_before = store.telemetry().read_waiters;
    }
}
