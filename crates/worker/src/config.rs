//! Deployment configuration of one worker detector.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sfd_contracts::DetectorId;

use crate::error::WorkerError;

/// Environment variables the host always sets and a configuration cannot override.
pub const RESERVED_ENV: &[&str] = &[crate::ENV_SOCKET, crate::ENV_PROTOCOL, "PYTHONHASHSEED"];

/// One worker detector: what to run and how to bound it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerConfig {
    /// The detector id this worker must serve.
    pub detector_id: DetectorId,
    pub command: PathBuf,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub working_dir: Option<PathBuf>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub inherit_env: Vec<String>,
    #[serde(default)]
    pub socket_parent: Option<PathBuf>,
    #[serde(default)]
    pub config: serde_json::Value,
    #[serde(default)]
    pub limits: WorkerLimits,
    #[serde(default)]
    pub rlimits: ResourceLimits,
    #[serde(default)]
    pub restart: RestartPolicy,
    #[serde(default)]
    pub output: OutputPolicy,
}

impl WorkerConfig {
    /// A configuration with every default.
    pub fn new(detector_id: DetectorId, command: impl Into<PathBuf>) -> Self {
        Self {
            detector_id,
            command: command.into(),
            args: Vec::new(),
            working_dir: None,
            env: BTreeMap::new(),
            inherit_env: Vec::new(),
            socket_parent: None,
            config: serde_json::Value::Null,
            limits: WorkerLimits::default(),
            rlimits: ResourceLimits::default(),
            restart: RestartPolicy::default(),
            output: OutputPolicy::default(),
        }
    }

    pub fn args<I, S>(mut self, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.args = args.into_iter().map(Into::into).collect();
        self
    }

    /// Checks everything that can be checked without starting the worker.
    pub fn validate(&self) -> Result<(), WorkerError> {
        let bad = |m: String| Err(WorkerError::Config(m));
        if self.command.as_os_str().is_empty() {
            return bad("command must not be empty".into());
        }
        for k in self.env.keys() {
            if RESERVED_ENV.contains(&k.as_str()) {
                return bad(format!(
                    "env: {k} is set by the host and cannot be configured"
                ));
            }
            if k.is_empty() || k.contains('=') || k.contains('\0') {
                return bad(format!("env: invalid variable name {k:?}"));
            }
        }
        for (k, v) in &self.env {
            if v.contains('\0') {
                return bad(format!("env: value of {k} contains NUL"));
            }
        }
        if self.args.iter().any(|a| a.contains('\0')) {
            return bad("args must not contain NUL".into());
        }
        match &self.config {
            serde_json::Value::Null | serde_json::Value::Object(_) => {}
            _ => return bad("config must be an object or null".into()),
        }
        self.limits.validate()?;
        self.rlimits.validate()?;
        self.restart.validate()?;
        self.output.validate()?;
        Ok(())
    }
}

/// Default `limits.call_timeout_ms`: below the intel stage's default per-call ceiling (2 s).
pub const DEFAULT_CALL_TIMEOUT_MS: u64 = 1_500;
/// Smallest accepted `limits.call_timeout_ms`.
pub const MIN_CALL_TIMEOUT_MS: u64 = 50;
/// Largest accepted `limits.call_timeout_ms`.
pub const MAX_CALL_TIMEOUT_MS: u64 = 60_000;

/// Per-call budgets and output bounds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct WorkerLimits {
    pub call_timeout_ms: u64,
    pub start_timeout_ms: u64,
    pub max_request_bytes: usize,
    pub max_response_bytes: usize,
    pub max_events_per_request: usize,
    pub max_drafts_per_batch: usize,
    pub max_writes_per_batch: usize,
    pub max_state_keys: usize,
    pub max_state_bytes: usize,
    pub max_value_bytes: usize,
    pub max_entities_per_draft: usize,
    pub max_evidence_per_draft: usize,
    pub max_json_bytes: usize,
    pub max_diagnostics_bytes: usize,
    pub health_interval_ms: u64,
    pub health_timeout_ms: u64,
    pub shutdown_grace_ms: u64,
    pub allow_mandatory: bool,
}

impl Default for WorkerLimits {
    fn default() -> Self {
        Self {
            call_timeout_ms: DEFAULT_CALL_TIMEOUT_MS,
            start_timeout_ms: 15_000,
            max_request_bytes: 8 * 1024 * 1024,
            max_response_bytes: 8 * 1024 * 1024,
            max_events_per_request: 2_000,
            max_drafts_per_batch: 1_000,
            max_writes_per_batch: 10_000,
            max_state_keys: 10_000,
            max_state_bytes: 2 * 1024 * 1024,
            max_value_bytes: 64 * 1024,
            max_entities_per_draft: 64,
            max_evidence_per_draft: 64,
            max_json_bytes: 64 * 1024,
            max_diagnostics_bytes: 16 * 1024,
            health_interval_ms: 30_000,
            health_timeout_ms: 3_000,
            shutdown_grace_ms: 2_000,
            allow_mandatory: false,
        }
    }
}

impl WorkerLimits {
    pub fn call_timeout(&self) -> Duration {
        Duration::from_millis(self.call_timeout_ms)
    }

    pub fn start_timeout(&self) -> Duration {
        Duration::from_millis(self.start_timeout_ms)
    }

    pub fn check_call_ceiling(&self, ceiling: Option<Duration>) -> Result<(), WorkerError> {
        match ceiling {
            Some(c) if self.call_timeout() >= c => Err(WorkerError::Config(format!(
                "limits.call_timeout_ms ({}) must be below the intel stage's per-call ceiling \
                 ({} ms), so that the worker's own timeout fires first",
                self.call_timeout_ms,
                c.as_millis()
            ))),
            _ => Ok(()),
        }
    }

    pub fn validate(&self) -> Result<(), WorkerError> {
        if !(MIN_CALL_TIMEOUT_MS..=MAX_CALL_TIMEOUT_MS).contains(&self.call_timeout_ms) {
            return Err(WorkerError::Config(format!(
                "limits.call_timeout_ms must be in {MIN_CALL_TIMEOUT_MS}..={MAX_CALL_TIMEOUT_MS} \
                 (got {}); keep it below the intel stage's per-call ceiling (default 2000)",
                self.call_timeout_ms
            )));
        }
        let positive = [
            ("call_timeout_ms", self.call_timeout_ms as usize),
            ("start_timeout_ms", self.start_timeout_ms as usize),
            ("max_request_bytes", self.max_request_bytes),
            ("max_response_bytes", self.max_response_bytes),
            ("max_events_per_request", self.max_events_per_request),
            ("max_drafts_per_batch", self.max_drafts_per_batch),
            ("max_writes_per_batch", self.max_writes_per_batch),
            ("max_state_keys", self.max_state_keys),
            ("max_state_bytes", self.max_state_bytes),
            ("max_value_bytes", self.max_value_bytes),
            ("max_entities_per_draft", self.max_entities_per_draft),
            ("max_evidence_per_draft", self.max_evidence_per_draft),
            ("max_json_bytes", self.max_json_bytes),
            ("health_timeout_ms", self.health_timeout_ms as usize),
        ];
        for (name, v) in positive {
            if v == 0 {
                return Err(WorkerError::Config(format!(
                    "limits.{name} must be positive"
                )));
            }
        }
        if self.max_request_bytes < 64 * 1024 {
            return Err(WorkerError::Config(
                "limits.max_request_bytes must be at least 64 KiB".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ResourceLimits {
    pub memory_bytes: Option<u64>,
    pub cpu_seconds: Option<u64>,
    pub open_files: Option<u64>,
    pub disable_core_dumps: bool,
}

impl Default for ResourceLimits {
    fn default() -> Self {
        Self {
            memory_bytes: None,
            cpu_seconds: None,
            open_files: None,
            disable_core_dumps: true,
        }
    }
}

impl ResourceLimits {
    pub fn is_empty(&self) -> bool {
        self.memory_bytes.is_none()
            && self.cpu_seconds.is_none()
            && self.open_files.is_none()
            && !self.disable_core_dumps
    }

    pub fn validate(&self) -> Result<(), WorkerError> {
        if cfg!(not(target_os = "linux")) && self.memory_bytes.is_some() {
            return Err(WorkerError::Config(
                "rlimits.memory_bytes is only enforceable on Linux (RLIMIT_AS); remove it on \
                 this platform"
                    .into(),
            ));
        }
        if self.open_files == Some(0) || self.memory_bytes == Some(0) {
            return Err(WorkerError::Config(
                "rlimits.open_files and rlimits.memory_bytes must be positive".into(),
            ));
        }
        if let Some(n) = self.open_files
            && n < 16
        {
            return Err(WorkerError::Config(
                "rlimits.open_files below 16 cannot run a gRPC server".into(),
            ));
        }
        Ok(())
    }

    /// `ulimit` arguments (`-H -S` sets both limits) for the shell wrapper, in a fixed order.
    pub(crate) fn ulimit_args(&self) -> Vec<(char, u64)> {
        let mut out = Vec::new();
        if let Some(b) = self.memory_bytes {
            out.push(('v', b.div_ceil(1024)));
        }
        if let Some(s) = self.cpu_seconds {
            out.push(('t', s));
        }
        if let Some(n) = self.open_files {
            out.push(('n', n));
        }
        if self.disable_core_dumps {
            out.push(('c', 0));
        }
        out
    }
}

/// Restart with exponential backoff after the worker exits or is killed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct RestartPolicy {
    pub initial_backoff_ms: u64,
    pub max_backoff_ms: u64,
    pub reset_after_ms: u64,
}

impl Default for RestartPolicy {
    fn default() -> Self {
        Self {
            initial_backoff_ms: 200,
            max_backoff_ms: 30_000,
            reset_after_ms: 60_000,
        }
    }
}

impl RestartPolicy {
    pub fn validate(&self) -> Result<(), WorkerError> {
        if self.initial_backoff_ms == 0 || self.max_backoff_ms < self.initial_backoff_ms {
            return Err(WorkerError::Config(
                "restart: need 0 < initial_backoff_ms <= max_backoff_ms".into(),
            ));
        }
        Ok(())
    }

    /// Backoff before restart number `attempt` (0-based).
    pub fn backoff(&self, attempt: u32) -> Duration {
        let factor = 1u64.checked_shl(attempt.min(32)).unwrap_or(u64::MAX);
        Duration::from_millis(
            self.initial_backoff_ms
                .saturating_mul(factor)
                .min(self.max_backoff_ms),
        )
    }
}

/// How the worker's stdout and stderr are drained.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct OutputPolicy {
    pub max_line_bytes: usize,
    pub tail_lines: usize,
    pub log_lines_per_second: u32,
}

impl Default for OutputPolicy {
    fn default() -> Self {
        Self {
            max_line_bytes: 2_048,
            tail_lines: 50,
            log_lines_per_second: 20,
        }
    }
}

impl OutputPolicy {
    pub fn validate(&self) -> Result<(), WorkerError> {
        if self.max_line_bytes < 16 {
            return Err(WorkerError::Config(
                "output.max_line_bytes must be >= 16".into(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn call_timeout_is_bounded_and_below_the_ceiling() {
        let mut l = WorkerLimits::default();
        assert_eq!(l.call_timeout_ms, 1_500);
        l.validate().unwrap();
        l.check_call_ceiling(Some(Duration::from_secs(2))).unwrap();
        l.check_call_ceiling(None).unwrap();
        let e = l
            .check_call_ceiling(Some(Duration::from_millis(1_500)))
            .unwrap_err();
        assert!(e.to_string().contains("below the intel stage"), "{e}");
        for bad in [0, 49, 60_001] {
            l.call_timeout_ms = bad;
            assert!(l.validate().is_err(), "{bad}");
        }
        l.call_timeout_ms = 60_000;
        l.validate().unwrap();
    }
}
