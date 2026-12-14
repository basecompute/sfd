//! Per-sink concurrency and rate limits (spec 7: "timeouts, cancellation, health checks, rate
//! limits").

use serde::{Deserialize, Serialize};
use std::sync::Mutex;
use std::time::Duration;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;

/// Requests allowed per minute, with a burst allowance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(title = "Rate limit")]
pub struct RateLimitConfig {
    /// Sustained requests per minute.
    #[schemars(title = "Requests per minute", range(min = 1))]
    pub per_minute: u32,
    /// Requests that may be sent back-to-back after an idle period.
    #[schemars(title = "Burst", range(min = 1))]
    pub burst: u32,
}

#[derive(Debug)]
struct Gcra {
    interval: Duration,
    tolerance: Duration,
    tat: Option<Instant>,
}

/// Concurrency semaphore plus optional rate limit.
#[derive(Debug)]
pub struct DeliveryLimiter {
    semaphore: std::sync::Arc<Semaphore>,
    rate: Option<Mutex<Gcra>>,
}

/// Held for the duration of one request.
#[derive(Debug)]
pub struct DeliveryPermit {
    _permit: OwnedSemaphorePermit,
}

impl DeliveryLimiter {
    pub fn new(max_concurrency: u32, rate: Option<RateLimitConfig>) -> Self {
        let rate = rate.map(|r| {
            let per_minute = r.per_minute.max(1);
            let interval = Duration::from_secs(60) / per_minute;
            Mutex::new(Gcra {
                interval,
                tolerance: interval * r.burst.max(1).saturating_sub(1),
                tat: None,
            })
        });
        Self {
            semaphore: std::sync::Arc::new(Semaphore::new(max_concurrency.max(1) as usize)),
            rate,
        }
    }

    /// Waits for a concurrency slot and a rate token, at most `max_wait` in total.
    pub async fn acquire(&self, max_wait: Duration) -> Result<DeliveryPermit, Duration> {
        let start = Instant::now();
        let permit = tokio::time::timeout(max_wait, self.semaphore.clone().acquire_owned())
            .await
            .map_err(|_| Duration::from_secs(1))?
            .map_err(|_| Duration::from_secs(1))?;
        if let Some(rate) = &self.rate {
            let wait = {
                let mut g = rate.lock().unwrap_or_else(|p| p.into_inner());
                let now = Instant::now();
                let tat = g.tat.unwrap_or(now).max(now);
                let earliest = tat.checked_sub(g.tolerance).unwrap_or(now);
                let wait = earliest.saturating_duration_since(now);
                let remaining = max_wait.saturating_sub(start.elapsed());
                if wait > remaining {
                    return Err(wait);
                }
                g.tat = Some(tat + g.interval);
                wait
            };
            if !wait.is_zero() {
                tokio::time::sleep(wait).await;
            }
        }
        Ok(DeliveryPermit { _permit: permit })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn burst_then_paced_then_refused() {
        let l = DeliveryLimiter::new(
            10,
            Some(RateLimitConfig {
                per_minute: 60,
                burst: 2,
            }),
        );
        let t0 = Instant::now();
        let _a = l.acquire(Duration::from_secs(5)).await.unwrap();
        let _b = l.acquire(Duration::from_secs(5)).await.unwrap();
        assert!(t0.elapsed() < Duration::from_millis(10));
        let _c = l.acquire(Duration::from_secs(5)).await.unwrap();
        assert!(t0.elapsed() >= Duration::from_millis(990));
        let wait = l.acquire(Duration::from_millis(10)).await.unwrap_err();
        assert!(wait > Duration::from_millis(500), "{wait:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn concurrency_bound() {
        let l = DeliveryLimiter::new(1, None);
        let held = l.acquire(Duration::from_secs(1)).await.unwrap();
        assert!(l.acquire(Duration::from_millis(50)).await.is_err());
        drop(held);
        assert!(l.acquire(Duration::from_millis(50)).await.is_ok());
    }
}
