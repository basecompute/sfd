//! Retry backoff and the per-sink circuit breaker.

use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Exponential backoff with a cap, deterministic jitter and `Retry-After` support.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BackoffPolicy {
    pub base: Duration,
    pub max_delay: Duration,
    pub jitter: f64,
    pub max_retry_after: Duration,
    pub max_attempts: u32,
}

impl Default for BackoffPolicy {
    fn default() -> Self {
        Self {
            base: Duration::from_secs(5),
            max_delay: Duration::from_secs(15 * 60),
            jitter: 0.2,
            max_retry_after: Duration::from_secs(60 * 60),
            max_attempts: 10,
        }
    }
}

impl BackoffPolicy {
    /// Delay before the attempt after `attempt` (1-based) of `event_id`.
    pub fn delay(&self, event_id: &str, attempt: u32, retry_after: Option<Duration>) -> Duration {
        let shift = attempt.saturating_sub(1).min(32);
        let exp = self
            .base
            .checked_mul(1u32 << shift.min(31))
            .unwrap_or(self.max_delay)
            .min(self.max_delay);
        let u = jitter_unit(event_id, attempt);
        let jitter = self.jitter.clamp(0.0, 1.0);
        let jittered = exp.mul_f64(1.0 - jitter * u);
        match retry_after {
            Some(ra) => jittered.max(ra.min(self.max_retry_after)),
            None => jittered,
        }
    }
}

/// A deterministic number in `[0, 1)` from (event id, attempt).
pub fn jitter_unit(event_id: &str, attempt: u32) -> f64 {
    let mut h = Sha256::new();
    h.update(b"sfd.backoff.v1");
    h.update(event_id.as_bytes());
    h.update(attempt.to_be_bytes());
    let d = h.finalize();
    let mut b = [0u8; 8];
    b.copy_from_slice(&d[..8]);
    (u64::from_be_bytes(b) >> 11) as f64 / (1u64 << 53) as f64
}

/// Circuit breaker settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BreakerConfig {
    pub failure_threshold: u32,
    pub cooldown: chrono::Duration,
    pub max_cooldown: chrono::Duration,
}

impl Default for BreakerConfig {
    fn default() -> Self {
        Self {
            failure_threshold: 5,
            cooldown: chrono::Duration::seconds(60),
            max_cooldown: chrono::Duration::minutes(15),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum BreakerState {
    Closed,
    Open { until: DateTime<Utc> },
    HalfOpen,
}

/// What the breaker allows now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admission {
    Normal,
    Probe,
    Blocked,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Breaker {
    pub state: BreakerState,
    pub consecutive_failures: u32,
    pub current_cooldown: chrono::Duration,
    pub opened: u64,
}

impl Breaker {
    pub fn new(cfg: &BreakerConfig) -> Self {
        Self {
            state: BreakerState::Closed,
            consecutive_failures: 0,
            current_cooldown: cfg.cooldown,
            opened: 0,
        }
    }

    pub fn admit(&mut self, now: DateTime<Utc>) -> Admission {
        match self.state {
            BreakerState::Closed => Admission::Normal,
            BreakerState::HalfOpen => Admission::Probe,
            BreakerState::Open { until } if now >= until => {
                self.state = BreakerState::HalfOpen;
                Admission::Probe
            }
            BreakerState::Open { .. } => Admission::Blocked,
        }
    }

    /// The destination answered (success, or a permanent rejection of one request).
    pub fn on_response(&mut self, cfg: &BreakerConfig) {
        self.consecutive_failures = 0;
        self.current_cooldown = cfg.cooldown;
        self.state = BreakerState::Closed;
    }

    /// The destination failed (retryable error or timeout).
    pub fn on_failure(&mut self, cfg: &BreakerConfig, now: DateTime<Utc>) {
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        match self.state {
            BreakerState::HalfOpen => {
                self.current_cooldown = (self.current_cooldown * 2).min(cfg.max_cooldown);
                self.open(now);
            }
            BreakerState::Closed if self.consecutive_failures >= cfg.failure_threshold => {
                self.open(now);
            }
            _ => {}
        }
    }

    fn open(&mut self, now: DateTime<Utc>) {
        self.state = BreakerState::Open {
            until: now + self.current_cooldown,
        };
        self.opened += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_is_deterministic_capped_and_honours_retry_after() {
        let p = BackoffPolicy {
            jitter: 0.0,
            ..BackoffPolicy::default()
        };
        assert_eq!(p.delay("e", 1, None), Duration::from_secs(5));
        assert_eq!(p.delay("e", 2, None), Duration::from_secs(10));
        assert_eq!(p.delay("e", 30, None), Duration::from_secs(900));
        assert_eq!(p.delay("e", u32::MAX, None), Duration::from_secs(900));
        assert_eq!(
            p.delay("e", 1, Some(Duration::from_secs(120))),
            Duration::from_secs(120)
        );
        assert_eq!(
            p.delay("e", 1, Some(Duration::from_secs(86_400))),
            Duration::from_secs(3600)
        );
        let j = BackoffPolicy::default();
        assert_eq!(j.delay("a", 3, None), j.delay("a", 3, None));
        let d = j.delay("a", 3, None);
        assert!(d <= Duration::from_secs(20) && d >= Duration::from_secs(16));
        assert!((0.0..1.0).contains(&jitter_unit("x", 1)));
    }
}
