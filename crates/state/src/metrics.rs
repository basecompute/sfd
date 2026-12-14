//! Durable metric counters: monotonic totals for dashboards (triage decisions by kind, escalation
//! outcomes by reason, completions by terminal state).

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use sfd_contracts::TenantId;
use sfd_contracts::common::TimeRange;
use sqlx::Row;

use crate::auth::check_text;
use crate::error::{Result, StateError, to_i64, to_u64};
use crate::overview::MAX_OVERVIEW_BUCKETS;
use crate::records::{prefix_successor, ts};
use crate::store::sealed::Sealed;
use crate::store::{Db, WriteTx};
use crate::time;

pub const MAX_METRIC_POINTS: usize = 5000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetricPoint {
    pub key: String,
    pub bucket_start: DateTime<Utc>,
    pub bucket_end: DateTime<Utc>,
    pub value: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetricSeries {
    pub points: Vec<MetricPoint>,
    pub truncated: bool,
}

/// Metric counter repository.
#[derive(Debug, Clone, Copy)]
pub struct MetricCounters;

fn whole_seconds(d: Duration) -> Result<i64> {
    let s = d.num_seconds();
    if s < 1 || d != Duration::seconds(s) {
        return Err(StateError::InvalidRecord(
            "bucket must be a whole number of seconds, at least 1".into(),
        ));
    }
    Ok(s)
}

impl MetricCounters {
    pub async fn add(
        tx: &mut WriteTx,
        tenant: &TenantId,
        key: &str,
        bucket: Duration,
        n: u64,
    ) -> Result<u64> {
        check_text("counter key", key, 256)?;
        let b = whole_seconds(bucket)?;
        let now = tx.now().timestamp();
        let start = DateTime::<Utc>::from_timestamp(now.div_euclid(b) * b, 0)
            .ok_or(StateError::OutOfRange("bucket"))?;
        let v: i64 = sqlx::query_scalar(
            "INSERT INTO metric_counters (tenant_id, counter_key, bucket_start, value) VALUES (?1, ?2, ?3, ?4) \
             ON CONFLICT (tenant_id, counter_key, bucket_start) DO UPDATE SET value = value + ?4 \
             RETURNING value",
        )
        .bind(tenant.as_str())
        .bind(key)
        .bind(ts(start))
        .bind(to_i64(n, "metric increment")?)
        .fetch_one(tx.conn())
        .await?;
        to_u64(v, "metric value")
    }

    pub async fn series<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        key_prefix: &str,
        range: TimeRange,
        bucket: Duration,
    ) -> Result<MetricSeries> {
        let b = whole_seconds(bucket)?;
        let n = (((range.end - range.start).num_seconds() + b - 1) / b).max(1);
        if n > MAX_OVERVIEW_BUCKETS {
            return Err(StateError::InvalidRecord(format!(
                "{n} buckets requested; at most {MAX_OVERVIEW_BUCKETS}"
            )));
        }
        let rows = sqlx::query(
            "SELECT counter_key, (unixepoch(bucket_start) - ?5) / ?6 AS b, SUM(value) AS v FROM metric_counters \
             WHERE tenant_id = ?1 AND counter_key >= ?2 AND (?3 IS NULL OR counter_key < ?3) \
               AND bucket_start >= ?4 AND bucket_start < ?7 \
             GROUP BY counter_key, b ORDER BY counter_key, b LIMIT ?8",
        )
        .bind(tenant.as_str())
        .bind(key_prefix)
        .bind(prefix_successor(key_prefix))
        .bind(ts(range.start))
        .bind(range.start.timestamp())
        .bind(b)
        .bind(ts(range.end))
        .bind(MAX_METRIC_POINTS as i64 + 1)
        .fetch_all(db.conn())
        .await?;
        let truncated = rows.len() > MAX_METRIC_POINTS;
        let mut points = Vec::with_capacity(rows.len().min(MAX_METRIC_POINTS));
        for r in rows.iter().take(MAX_METRIC_POINTS) {
            let start = range.start + Duration::seconds(r.try_get::<i64, _>("b")? * b);
            points.push(MetricPoint {
                key: r.try_get("counter_key")?,
                bucket_start: start,
                bucket_end: (start + bucket).min(range.end),
                value: to_u64(r.try_get("v")?, "metric value")?,
            });
        }
        Ok(MetricSeries { points, truncated })
    }

    pub async fn totals<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        key_prefix: &str,
        range: TimeRange,
    ) -> Result<Vec<(String, u64)>> {
        let rows = sqlx::query(
            "SELECT counter_key, SUM(value) AS v FROM metric_counters \
             WHERE tenant_id = ?1 AND counter_key >= ?2 AND (?3 IS NULL OR counter_key < ?3) \
               AND bucket_start >= ?4 AND bucket_start < ?5 \
             GROUP BY counter_key ORDER BY counter_key LIMIT ?6",
        )
        .bind(tenant.as_str())
        .bind(key_prefix)
        .bind(prefix_successor(key_prefix))
        .bind(ts(range.start))
        .bind(ts(range.end))
        .bind(MAX_METRIC_POINTS as i64)
        .fetch_all(db.conn())
        .await?;
        rows.iter()
            .map(|r| {
                Ok((
                    r.try_get("counter_key")?,
                    to_u64(r.try_get("v")?, "metric value")?,
                ))
            })
            .collect()
    }

    /// Retention: deletes up to `limit` buckets that started before `cutoff`.
    pub async fn prune(
        tx: &mut WriteTx,
        tenant: &TenantId,
        cutoff: DateTime<Utc>,
        limit: u32,
    ) -> Result<u64> {
        let done = sqlx::query(
            "DELETE FROM metric_counters WHERE tenant_id = ?1 AND (counter_key, bucket_start) IN ( \
               SELECT counter_key, bucket_start FROM metric_counters WHERE tenant_id = ?1 AND bucket_start < ?2 LIMIT ?3)",
        )
        .bind(tenant.as_str())
        .bind(time::encode(cutoff))
        .bind(i64::from(limit))
        .execute(tx.conn())
        .await?;
        Ok(done.rows_affected())
    }
}
