//! The hard-ceiling abort, made visible across restarts.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sfd_core::PipelineMetrics;

/// File name of the marker in the data directory.
pub const MARKER: &str = "hard-ceiling-aborts.json";
/// Consecutive aborts from which `pipeline.aborted` is critical (an abort loop).
pub const ABORT_LOOP_AFTER: u32 = 3;
/// Running this long without an abort resets the count.
pub const CLEAN_RUN: Duration = Duration::from_secs(15 * 60);
const POLL: Duration = Duration::from_millis(200);

/// What the marker records.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AbortHistory {
    pub consecutive: u32,
    pub first_at: DateTime<Utc>,
    pub last_at: DateTime<Utc>,
    pub processor: String,
    pub running_for_ms: u64,
    pub ceiling_ms: u64,
}

impl AbortHistory {
    /// The health problem for this history.
    pub fn problem(&self) -> crate::health::HealthProblem {
        use crate::health::ProblemSeverity;
        let severity = if self.consecutive >= ABORT_LOOP_AFTER {
            ProblemSeverity::Critical
        } else {
            ProblemSeverity::Warning
        };
        crate::health::prob(
            "pipeline.aborted",
            severity,
            Some(self.processor.clone()),
            format!(
                "{}the daemon aborted {} time(s) in a row because processor {} ran past the \
                 hard ceiling ({} ms; last at {}, first at {}): its uncommitted message is \
                 redelivered after each restart, one message per transaction, and \
                 dead-lettered after max_deliver deliveries. Find the processor's cause (a pack's \
                 rules, a plugin); this clears after {} min without another abort",
                if self.consecutive >= ABORT_LOOP_AFTER {
                    "ABORT LOOP: "
                } else {
                    ""
                },
                self.consecutive,
                self.processor,
                self.ceiling_ms,
                self.last_at.to_rfc3339(),
                self.first_at.to_rfc3339(),
                CLEAN_RUN.as_secs() / 60
            ),
        )
    }
}

/// Reads the marker in `data_dir` (`None`: no recorded abort, or unreadable).
pub fn read(data_dir: &Path) -> Option<AbortHistory> {
    let text = std::fs::read_to_string(data_dir.join(MARKER)).ok()?;
    serde_json::from_str(&text).ok()
}

fn write(data_dir: &Path, h: &AbortHistory) -> std::io::Result<()> {
    use std::io::Write;
    let tmp = data_dir.join(format!("{MARKER}.tmp"));
    let mut f = std::fs::File::create(&tmp)?;
    f.write_all(serde_json::to_string(h).unwrap_or_default().as_bytes())?;
    f.sync_all()?;
    std::fs::rename(&tmp, data_dir.join(MARKER))?;
    if let Ok(d) = std::fs::File::open(data_dir) {
        let _ = d.sync_all();
    }
    Ok(())
}

/// What was stuck (core's `StuckProcessor`).
#[derive(Debug, Clone)]
pub struct Stuck {
    pub processor: String,
    pub running_for_ms: u64,
    pub ceiling_ms: u64,
}

impl From<&sfd_core::StuckProcessor> for Stuck {
    fn from(s: &sfd_core::StuckProcessor) -> Self {
        Self {
            processor: s.processor.clone(),
            running_for_ms: s.running_for_ms,
            ceiling_ms: s.ceiling_ms,
        }
    }
}

/// The next history after an abort now.
pub fn next(previous: Option<&AbortHistory>, s: &Stuck, now: DateTime<Utc>) -> AbortHistory {
    AbortHistory {
        consecutive: previous.map_or(0, |p| p.consecutive).saturating_add(1),
        first_at: previous.map_or(now, |p| p.first_at),
        last_at: now,
        processor: s.processor.clone(),
        running_for_ms: s.running_for_ms,
        ceiling_ms: s.ceiling_ms,
    }
}

/// The guard: one per process.
pub struct AbortGuard {
    data_dir: PathBuf,
    abort: AtomicBool,
    history: Mutex<Option<AbortHistory>>,
}

impl AbortGuard {
    /// Reads the marker and starts the watching thread (it ends when the guard is dropped).
    pub fn start(
        data_dir: PathBuf,
        metrics: Arc<PipelineMetrics>,
        clock: sfd_contracts::SharedClock,
    ) -> Arc<Self> {
        let history = read(&data_dir);
        if let Some(h) = &history {
            tracing::error!(
                consecutive = h.consecutive,
                processor = %h.processor,
                last_at = %h.last_at,
                "the previous run(s) aborted at the processor hard ceiling"
            );
        }
        let guard = Arc::new(Self {
            data_dir,
            abort: AtomicBool::new(false),
            history: Mutex::new(history),
        });
        let weak = Arc::downgrade(&guard);
        let started = Instant::now();
        let spawned = std::thread::Builder::new()
            .name("sfd-hard-ceiling".into())
            .spawn(move || {
                let mut cleared = false;
                loop {
                    std::thread::sleep(POLL);
                    let Some(g) = weak.upgrade() else { return };
                    if let Some(s) = metrics.coverage_health().stuck
                        && g.abort.load(Ordering::SeqCst)
                    {
                        g.abort_now(&Stuck::from(&s), clock.now());
                    }
                    if !cleared && started.elapsed() >= CLEAN_RUN {
                        cleared = true;
                        g.clear();
                    }
                }
            });
        if let Err(e) = spawned {
            tracing::error!(error = %e, "could not start the hard-ceiling guard thread");
        }
        guard
    }

    pub fn set_abort(&self, abort: bool) {
        self.abort.store(abort, Ordering::SeqCst);
    }

    /// The recorded consecutive aborts, until a clean run.
    pub fn history(&self) -> Option<AbortHistory> {
        self.history
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn clear(&self) {
        let had = self
            .history
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if had.is_some() {
            let _ = std::fs::remove_file(self.data_dir.join(MARKER));
            tracing::info!("ran without a hard-ceiling abort: the abort count is reset");
        }
    }

    fn abort_now(&self, s: &Stuck, now: DateTime<Utc>) -> ! {
        let h = next(self.history().as_ref(), s, now);
        if let Err(e) = write(&self.data_dir, &h) {
            tracing::error!(error = %e, "could not record the hard-ceiling abort");
        }
        tracing::error!(
            processor = %s.processor,
            running_for_ms = s.running_for_ms,
            consecutive = h.consecutive,
            "aborting the process to release the writer; the uncommitted message will be \
             redelivered after restart"
        );
        std::process::abort();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stuck() -> Stuck {
        Stuck {
            processor: "intel".into(),
            running_for_ms: 121_000,
            ceiling_ms: 120_000,
        }
    }

    #[test]
    fn consecutive_aborts_count_up_and_turn_critical() {
        let dir = tempfile::tempdir().unwrap();
        let t0 = DateTime::parse_from_rfc3339("2026-12-01T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        assert_eq!(read(dir.path()), None);
        let mut prev = None;
        for n in 1..=ABORT_LOOP_AFTER {
            let h = next(
                prev.as_ref(),
                &stuck(),
                t0 + chrono::Duration::minutes(n.into()),
            );
            write(dir.path(), &h).unwrap();
            let back = read(dir.path()).unwrap();
            assert_eq!(back, h);
            assert_eq!(back.consecutive, n);
            assert_eq!(back.first_at, t0 + chrono::Duration::minutes(1));
            let p = back.problem();
            assert_eq!(p.kind, "pipeline.aborted");
            assert_eq!(p.subject.as_deref(), Some("intel"));
            let critical = p.severity == crate::health::ProblemSeverity::Critical;
            assert_eq!(critical, n >= ABORT_LOOP_AFTER, "{p:?}");
            prev = Some(back);
        }
        assert!(prev.unwrap().problem().message.starts_with("ABORT LOOP"));
    }

    #[test]
    fn a_guard_reports_the_recorded_history_and_never_aborts_in_report_mode() {
        let dir = tempfile::tempdir().unwrap();
        let t0 = Utc::now();
        write(dir.path(), &next(None, &stuck(), t0)).unwrap();
        let metrics = Arc::new(PipelineMetrics::new());
        let clock: sfd_contracts::SharedClock = Arc::new(sfd_contracts::SystemClock);
        let g = AbortGuard::start(dir.path().to_path_buf(), metrics, clock);
        assert_eq!(g.history().map(|h| h.consecutive), Some(1));
        g.set_abort(false);
        std::thread::sleep(POLL * 2);
        assert!(dir.path().join(MARKER).exists());
    }
}
