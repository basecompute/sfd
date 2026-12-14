//! Keyed, windowed counters (spec 9.5: "escalation rate", "cooldowns and incident grouping to
//! resist alert storms or adversarial cost amplification").

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use sfd_contracts::TenantId;

use crate::auth::check_text;
use crate::error::{Result, StateError, to_u64};
use crate::records::ts;
use crate::store::sealed::Sealed;
use crate::store::{Db, WriteTx};

/// Result of [`RateCounters::try_increment`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RateOutcome {
    Counted {
        count: u64,
        window_start: DateTime<Utc>,
        window_end: DateTime<Utc>,
    },
    LimitReached {
        count: u64,
        window_start: DateTime<Utc>,
        window_end: DateTime<Utc>,
    },
}

impl RateOutcome {
    pub fn is_counted(&self) -> bool {
        matches!(self, Self::Counted { .. })
    }
}

/// Windowed counter repository.
#[derive(Debug, Clone, Copy)]
pub struct RateCounters;

fn window_of(now: DateTime<Utc>, window: Duration) -> Result<(DateTime<Utc>, DateTime<Utc>)> {
    let w = window.num_milliseconds();
    if w < 1000 {
        return Err(StateError::InvalidRecord(
            "rate window must be at least one second".into(),
        ));
    }
    let t = now.timestamp_millis();
    let start_ms = t.div_euclid(w) * w;
    let start =
        DateTime::<Utc>::from_timestamp_millis(start_ms).ok_or(StateError::OutOfRange("window"))?;
    Ok((start, start + Duration::milliseconds(w)))
}

impl RateCounters {
    /// Increments `key`'s count in the current window inside `tx` if it is below `limit`.
    pub async fn try_increment(
        tx: &mut WriteTx,
        tenant: &TenantId,
        key: &str,
        window: Duration,
        limit: u64,
    ) -> Result<RateOutcome> {
        check_text("counter key", key, 256)?;
        let now = tx.now();
        let (start, end) = window_of(now, window)?;
        let limit_i = i64::try_from(limit).map_err(|_| StateError::OutOfRange("limit"))?;
        let counted: Option<i64> = if limit == 0 {
            None
        } else {
            sqlx::query_scalar(
                "INSERT INTO rate_counters (tenant_id, counter_key, window_start, window_end, count, updated_at) \
                 VALUES (?1, ?2, ?3, ?4, 1, ?5) \
                 ON CONFLICT (tenant_id, counter_key, window_start) \
                 DO UPDATE SET count = count + 1, updated_at = excluded.updated_at WHERE count < ?6 \
                 RETURNING count",
            )
            .bind(tenant.as_str())
            .bind(key)
            .bind(ts(start))
            .bind(ts(end))
            .bind(ts(now))
            .bind(limit_i)
            .fetch_optional(tx.conn())
            .await?
        };
        match counted {
            Some(c) => Ok(RateOutcome::Counted {
                count: to_u64(c, "count")?,
                window_start: start,
                window_end: end,
            }),
            None => Ok(RateOutcome::LimitReached {
                count: current(tx.conn(), tenant, key, start).await?,
                window_start: start,
                window_end: end,
            }),
        }
    }

    /// The current window's count for `key` (0 if none), at the store clock's "now".
    pub async fn peek<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        key: &str,
        window: Duration,
    ) -> Result<u64> {
        let (start, _) = window_of(db.now(), window)?;
        current(db.conn(), tenant, key, start).await
    }

    /// Retention: deletes up to `limit` windows that ended at or before `cutoff`.
    pub async fn prune(
        tx: &mut WriteTx,
        tenant: &TenantId,
        cutoff: DateTime<Utc>,
        limit: u32,
    ) -> Result<u64> {
        let done = sqlx::query(
            "DELETE FROM rate_counters WHERE tenant_id = ?1 AND (counter_key, window_start) IN ( \
               SELECT counter_key, window_start FROM rate_counters WHERE tenant_id = ?1 AND window_end <= ?2 LIMIT ?3)",
        )
        .bind(tenant.as_str())
        .bind(ts(cutoff))
        .bind(i64::from(limit))
        .execute(tx.conn())
        .await?;
        Ok(done.rows_affected())
    }
}

async fn current(
    conn: &mut sqlx::SqliteConnection,
    tenant: &TenantId,
    key: &str,
    start: DateTime<Utc>,
) -> Result<u64> {
    let c: Option<i64> = sqlx::query_scalar(
        "SELECT count FROM rate_counters WHERE tenant_id = ? AND counter_key = ? AND window_start = ?",
    )
    .bind(tenant.as_str())
    .bind(key)
    .bind(ts(start))
    .fetch_optional(conn)
    .await?;
    to_u64(c.unwrap_or(0), "count")
}
