//! Per-(tenant, plugin) circuit breaker.

use std::collections::BTreeMap;
use std::sync::Mutex;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sfd_contracts::TenantId;

use crate::config::BreakerConfig;

/// Breaker position as reported in health.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BreakerState {
    Closed,
    Open,
    HalfOpen,
}

/// One tenant's breaker for one plugin, as reported in health.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BreakerStatus {
    pub tenant: TenantId,
    pub state: BreakerState,
    pub consecutive_failures: u32,
    pub open_until: Option<DateTime<Utc>>,
    pub trips: u64,
    pub last_error: Option<String>,
}

#[derive(Debug, Default, Clone)]
struct Entry {
    failure_score: f64,
    slow_score: f64,
    busy_level: f64,
    busy_at: Option<std::time::Instant>,
    open_until: Option<DateTime<Utc>>,
    trips: u64,
    consecutive_trips: u32,
    last_error: Option<String>,
}

impl Entry {
    fn open(&mut self, now: DateTime<Utc>, config: &BreakerConfig) {
        self.consecutive_trips = self.consecutive_trips.saturating_add(1);
        let factor = 1i32
            .checked_shl(self.consecutive_trips.saturating_sub(1).min(30))
            .unwrap_or(i32::MAX);
        let cooldown = config
            .cooldown
            .checked_mul(factor)
            .unwrap_or(config.max_cooldown)
            .min(config.max_cooldown);
        self.open_until = Some(now.checked_add_signed(cooldown).unwrap_or(now));
        self.trips += 1;
        self.failure_score = 0.0;
        self.slow_score = 0.0;
        self.busy_level = 0.0;
    }

    fn decay(score: &mut f64) {
        *score *= 0.5;
        if *score < 0.01 {
            *score = 0.0;
        }
    }
}

/// What to do with a plugin for this batch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Admission {
    Run,
    Trial,
    Skip,
}

#[derive(Debug, Default)]
pub(crate) struct Breaker {
    tenants: Mutex<BTreeMap<TenantId, Entry>>,
}

impl Breaker {
    fn with<R>(&self, f: impl FnOnce(&mut BTreeMap<TenantId, Entry>) -> R) -> R {
        let mut guard = self.tenants.lock().unwrap_or_else(|p| p.into_inner());
        f(&mut guard)
    }

    pub(crate) fn admit(&self, tenant: &TenantId, now: DateTime<Utc>) -> Admission {
        self.with(|m| match m.get(tenant).and_then(|e| e.open_until) {
            None => Admission::Run,
            Some(until) if now >= until => Admission::Trial,
            Some(_) => Admission::Skip,
        })
    }

    pub(crate) fn success(&self, tenant: &TenantId) {
        self.with(|m| {
            if let Some(e) = m.get_mut(tenant) {
                Entry::decay(&mut e.failure_score);
                Entry::decay(&mut e.slow_score);
                e.consecutive_trips = 0;
                e.open_until = None;
            }
        });
    }

    /// Records a call that succeeded but was slow; returns true if the breaker opened.
    pub(crate) fn slow(
        &self,
        tenant: &TenantId,
        now: DateTime<Utc>,
        config: &BreakerConfig,
        slow_to_trip: u32,
        trial: bool,
        message: String,
    ) -> bool {
        self.with(|m| {
            let e = m.entry(tenant.clone()).or_default();
            Entry::decay(&mut e.failure_score);
            e.slow_score += 1.0;
            e.last_error = Some(message);
            let open = slow_to_trip > 0 && (trial || e.slow_score >= f64::from(slow_to_trip));
            if open {
                e.open(now, config);
            } else if !trial {
                e.open_until = None;
            }
            open
        })
    }

    /// Records a failed batch; returns true if the breaker opened (or reopened).
    pub(crate) fn failure(
        &self,
        tenant: &TenantId,
        now: DateTime<Utc>,
        config: &BreakerConfig,
        trial: bool,
        error: String,
    ) -> bool {
        self.with(|m| {
            let e = m.entry(tenant.clone()).or_default();
            e.failure_score += 1.0;
            e.last_error = Some(error);
            let open = config.failure_threshold > 0
                && (trial || e.failure_score >= f64::from(config.failure_threshold));
            if open {
                e.open(now, config);
            }
            open
        })
    }

    pub(crate) fn busy(
        &self,
        tenant: &TenantId,
        now: DateTime<Utc>,
        config: &BreakerConfig,
        per_minute: std::time::Duration,
        elapsed: std::time::Duration,
    ) -> bool {
        let at = std::time::Instant::now();
        self.with(|m| {
            let e = m.entry(tenant.clone()).or_default();
            let capacity = per_minute.as_secs_f64();
            if let Some(prev) = e.busy_at {
                let drained = at.saturating_duration_since(prev).as_secs_f64() * capacity / 60.0;
                e.busy_level = (e.busy_level - drained).max(0.0);
            }
            e.busy_at = Some(at);
            e.busy_level += elapsed.as_secs_f64();
            if capacity > 0.0 && e.busy_level > capacity {
                e.last_error = Some(format!(
                    "busy: its calls held the writer for more than {} ms per minute",
                    per_minute.as_millis()
                ));
                e.open(now, config);
                true
            } else {
                false
            }
        })
    }

    pub(crate) fn status(&self, now: DateTime<Utc>) -> Vec<BreakerStatus> {
        self.with(|m| {
            m.iter()
                .map(|(tenant, e)| BreakerStatus {
                    tenant: tenant.clone(),
                    state: match e.open_until {
                        None => BreakerState::Closed,
                        Some(until) if now >= until => BreakerState::HalfOpen,
                        Some(_) => BreakerState::Open,
                    },
                    consecutive_failures: e.failure_score.round() as u32,
                    open_until: e.open_until,
                    trips: e.trips,
                    last_error: e.last_error.clone(),
                })
                .collect()
        })
    }

    pub(crate) fn state_for(&self, tenant: &TenantId, now: DateTime<Utc>) -> BreakerState {
        self.with(|m| match m.get(tenant).and_then(|e| e.open_until) {
            None => BreakerState::Closed,
            Some(until) if now >= until => BreakerState::HalfOpen,
            Some(_) => BreakerState::Open,
        })
    }
}
