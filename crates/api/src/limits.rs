//! Token-bucket rate limiting per client IP, per identity and per username, with an injectable
//! monotonic clock (real time in production, manual in tests).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Monotonic time for rate limiting and slow-client detection.
pub trait MonotonicClock: Send + Sync + 'static {
    /// Time since an arbitrary fixed origin.
    fn now(&self) -> Duration;
}

/// Real monotonic time.
#[derive(Debug)]
pub struct SystemMonotonic(Instant);

impl SystemMonotonic {
    pub fn new() -> Self {
        Self(Instant::now())
    }
}

impl Default for SystemMonotonic {
    fn default() -> Self {
        Self::new()
    }
}

impl MonotonicClock for SystemMonotonic {
    fn now(&self) -> Duration {
        self.0.elapsed()
    }
}

/// Monotonic time that moves only when told (tests).
#[derive(Debug, Default)]
pub struct ManualMonotonic(Mutex<Duration>);

impl ManualMonotonic {
    pub fn advance(&self, by: Duration) {
        *self.0.lock().expect("clock") += by;
    }
}

impl MonotonicClock for ManualMonotonic {
    fn now(&self) -> Duration {
        *self.0.lock().expect("clock")
    }
}

/// A sustained rate with a burst.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rate {
    pub burst: u32,
    pub per_minute: u32,
}

impl Rate {
    pub const fn new(burst: u32, per_minute: u32) -> Self {
        Self { burst, per_minute }
    }
}

#[derive(Debug, Clone)]
pub struct RateLimitConfig {
    pub per_ip: Rate,
    pub per_identity: Rate,
    pub auth_per_ip: Rate,
    pub auth_per_username: Rate,
    pub expensive_per_identity: Rate,
    pub max_keys: usize,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            per_ip: Rate::new(300, 600),
            per_identity: Rate::new(300, 1200),
            auth_per_ip: Rate::new(10, 20),
            auth_per_username: Rate::new(5, 10),
            expensive_per_identity: Rate::new(3, 6),
            max_keys: 50_000,
        }
    }
}

/// Outcome of one bucket check.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Decision {
    pub allowed: bool,
    pub limit: u32,
    pub remaining: u32,
    pub reset_secs: u64,
    pub retry_after_secs: u64,
}

#[derive(Debug, Clone, Copy)]
struct Bucket {
    tokens: f64,
    last: Duration,
}

/// One keyed token-bucket limiter.
#[derive(Debug)]
pub struct Limiter {
    rate: Rate,
    max_keys: usize,
    buckets: Mutex<HashMap<String, Bucket>>,
}

impl Limiter {
    pub fn new(rate: Rate, max_keys: usize) -> Self {
        Self {
            rate,
            max_keys: max_keys.max(16),
            buckets: Mutex::new(HashMap::new()),
        }
    }

    fn per_sec(&self) -> f64 {
        f64::from(self.rate.per_minute.max(1)) / 60.0
    }

    /// Takes one token for `key` at `now`.
    pub fn check(&self, key: &str, now: Duration) -> Decision {
        let burst = f64::from(self.rate.burst.max(1));
        let per_sec = self.per_sec();
        let mut map = self.buckets.lock().expect("limiter");
        if map.len() >= self.max_keys && !map.contains_key(key) {
            map.retain(|_, b| b.tokens + (now - b.last.min(now)).as_secs_f64() * per_sec < burst);
            if map.len() >= self.max_keys {
                map.clear();
            }
        }
        let b = map.entry(key.to_owned()).or_insert(Bucket {
            tokens: burst,
            last: now,
        });
        let elapsed = now.saturating_sub(b.last).as_secs_f64();
        b.tokens = (b.tokens + elapsed * per_sec).min(burst);
        b.last = now;
        let allowed = b.tokens >= 1.0;
        if allowed {
            b.tokens -= 1.0;
        }
        let reset = ((burst - b.tokens) / per_sec).ceil() as u64;
        let retry = if allowed {
            0
        } else {
            ((1.0 - b.tokens) / per_sec).ceil().max(1.0) as u64
        };
        Decision {
            allowed,
            limit: self.rate.burst,
            remaining: b.tokens.floor().max(0.0) as u32,
            reset_secs: reset,
            retry_after_secs: retry,
        }
    }
}

/// All limiters of a server.
pub struct RateLimiters {
    pub per_ip: Limiter,
    pub per_identity: Limiter,
    pub auth_per_ip: Limiter,
    pub auth_per_username: Limiter,
    pub expensive: Limiter,
    clock: Arc<dyn MonotonicClock>,
}

impl RateLimiters {
    pub fn new(config: RateLimitConfig, clock: Arc<dyn MonotonicClock>) -> Self {
        let m = config.max_keys;
        Self {
            per_ip: Limiter::new(config.per_ip, m),
            per_identity: Limiter::new(config.per_identity, m),
            auth_per_ip: Limiter::new(config.auth_per_ip, m),
            auth_per_username: Limiter::new(config.auth_per_username, m),
            expensive: Limiter::new(config.expensive_per_identity, m),
            clock,
        }
    }

    pub fn now(&self) -> Duration {
        self.clock.now()
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct RateHeaders(pub Decision);

impl RateHeaders {
    pub fn tighter(a: Option<Decision>, b: Decision) -> Decision {
        match a {
            Some(a) if !a.allowed || a.remaining < b.remaining => a,
            _ => b,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bucket_refills() {
        let l = Limiter::new(Rate::new(2, 60), 100);
        let t0 = Duration::ZERO;
        assert!(l.check("a", t0).allowed);
        assert!(l.check("a", t0).allowed);
        let d = l.check("a", t0);
        assert!(!d.allowed);
        assert_eq!(d.retry_after_secs, 1);
        assert!(l.check("b", t0).allowed);
        assert!(l.check("a", Duration::from_secs(1)).allowed);
    }

    #[test]
    fn bounded_keys() {
        let l = Limiter::new(Rate::new(1, 60), 16);
        for i in 0..1000 {
            l.check(&format!("k{i}"), Duration::ZERO);
        }
        assert!(l.buckets.lock().unwrap().len() <= 16);
    }
}
