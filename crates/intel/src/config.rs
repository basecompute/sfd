//! Configuration of the intelligence stage: plugin resource budgets, the evidence snapshot policy
//!, the circuit breaker and coverage staleness.

use chrono::Duration;
use sfd_contracts::EffectiveClassification;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginLimits {
    pub max_value_bytes: usize,
    pub max_writes_per_batch: usize,
    pub max_drafts_per_batch: usize,
    pub max_scan_results: usize,
    pub max_entities_per_observation: usize,
    pub max_evidence_per_observation: usize,
    pub max_observation_bytes: usize,
    pub max_lookup_rows: usize,
    pub max_lookup_calls_per_batch: usize,
    pub max_observation_refs: usize,
    pub max_state_bytes_per_batch: usize,
    pub max_output_bytes_per_batch: usize,
}

impl Default for PluginLimits {
    fn default() -> Self {
        Self {
            max_value_bytes: 64 * 1024,
            max_writes_per_batch: 10_000,
            max_drafts_per_batch: 10_000,
            max_scan_results: 1_000,
            max_entities_per_observation: 64,
            max_evidence_per_observation: 64,
            max_observation_bytes: 48 * 1024,
            max_lookup_rows: 1_000,
            max_lookup_calls_per_batch: 10_000,
            max_observation_refs: 256,
            max_state_bytes_per_batch: 16 * 1024 * 1024,
            max_output_bytes_per_batch: 32 * 1024 * 1024,
        }
    }
}

/// Evidence snapshot policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidencePolicy {
    pub snapshot_ceiling: EffectiveClassification,
    pub max_excerpt_bytes: usize,
    pub source_retention: Duration,
}

impl Default for EvidencePolicy {
    fn default() -> Self {
        Self {
            snapshot_ceiling: EffectiveClassification::Confidential,
            max_excerpt_bytes: 16 * 1024,
            source_retention: Duration::days(7),
        }
    }
}

/// Circuit breaker for repeatedly failing plugins, per (tenant, plugin).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BreakerConfig {
    pub failure_threshold: u32,
    pub cooldown: Duration,
    pub max_cooldown: Duration,
}

impl Default for BreakerConfig {
    fn default() -> Self {
        Self {
            failure_threshold: 3,
            cooldown: Duration::seconds(30),
            max_cooldown: Duration::minutes(5),
        }
    }
}

/// Real-time bounds on one plugin's calls.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PluginTiming {
    pub call_ceiling: Option<std::time::Duration>,
    /// A call slower than this, even if it succeeds, is a *slow call*.
    pub slow_call: Option<std::time::Duration>,
    pub slow_calls_to_trip: u32,
    pub busy_per_minute: Option<std::time::Duration>,
}

impl Default for PluginTiming {
    fn default() -> Self {
        Self {
            call_ceiling: Some(std::time::Duration::from_secs(2)),
            slow_call: Some(std::time::Duration::from_millis(500)),
            slow_calls_to_trip: 3,
            busy_per_minute: Some(std::time::Duration::from_secs(10)),
        }
    }
}

impl PluginTiming {
    pub const NONE: PluginTiming = PluginTiming {
        call_ceiling: None,
        slow_call: None,
        slow_calls_to_trip: 0,
        busy_per_minute: None,
    };

    pub fn is_none(&self) -> bool {
        *self == Self::NONE
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimedStageBudget(pub Option<std::time::Duration>);

impl Default for TimedStageBudget {
    fn default() -> Self {
        Self(Some(std::time::Duration::from_secs(5)))
    }
}

/// Newtype so `IntelConfig` can derive `Default` with a one-second reserve.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeadlineReserve(pub std::time::Duration);

impl Default for DeadlineReserve {
    fn default() -> Self {
        Self(std::time::Duration::from_secs(1))
    }
}

/// Newtype so `IntelConfig` can derive `Default` with a five-minute skew.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MaxFutureSkew(pub Duration);

impl Default for MaxFutureSkew {
    fn default() -> Self {
        Self(Duration::minutes(5))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PluginExecution {
    #[default]
    BlockInPlace,
    Inline,
}

/// Configuration of an [`crate::IntelStage`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct IntelConfig {
    pub limits: PluginLimits,
    pub evidence: EvidencePolicy,
    pub breaker: BreakerConfig,
    pub execution: PluginExecution,
    pub out_of_process_timing: PluginTiming,
    pub timed_stage_budget: TimedStageBudget,
    pub source_future_skew: std::collections::BTreeMap<sfd_contracts::SourceId, Duration>,
    pub deadline_reserve: DeadlineReserve,
    pub max_future_skew: MaxFutureSkew,
    pub coverage_stale_after: CoverageStaleAfter,
}

/// Newtype so `IntelConfig` can derive `Default` with a non-zero staleness.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CoverageStaleAfter(pub Duration);

impl Default for CoverageStaleAfter {
    fn default() -> Self {
        Self(Duration::hours(1))
    }
}
