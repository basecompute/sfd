//! Server-side aggregates for the dashboard overview (spec 15 `GET /v1/overview`, 15.1 "aggregate
//! charts server-side, bound query ranges").

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use sfd_contracts::common::TimeRange;
use sfd_contracts::{Finding, InvestigationStatus, PackId, Severity, TenantId};
use sqlx::Row;

use crate::error::{Result, StateError, to_u64};
use crate::findings::{FindingCount, FindingFilter, FindingQueryExtras, FindingSort, Findings};
use crate::investigations::Investigations;
use crate::outbox::{Outbox, SinkOutboxStats};
use crate::records::ts;
use crate::store::Db;

/// Most buckets [`Overview::findings_opened`] returns.
pub const MAX_OVERVIEW_BUCKETS: i64 = 500;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeverityCounts {
    pub info: u64,
    pub low: u64,
    pub medium: u64,
    pub high: u64,
    pub critical: u64,
}

impl SeverityCounts {
    pub fn total(&self) -> u64 {
        self.info + self.low + self.medium + self.high + self.critical
    }

    fn add(&mut self, severity: Severity, n: u64) {
        match severity {
            Severity::Info => self.info += n,
            Severity::Low => self.low += n,
            Severity::Medium => self.medium += n,
            Severity::High => self.high += n,
            Severity::Critical => self.critical += n,
        }
    }
}

/// One bucket `[start, end)` of a time series.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimeBucket {
    pub start: DateTime<Utc>,
    pub end: DateTime<Utc>,
    pub counts: SeverityCounts,
}

/// Delivery health for the overview's "failed deliveries" panel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliveryFailures {
    pub dead_total: u64,
    pub pending_total: u64,
    pub oldest_pending_age: Option<Duration>,
    pub sinks: Vec<SinkOutboxStats>,
}

/// Overview queries.
#[derive(Debug, Clone, Copy)]
pub struct Overview;

impl Overview {
    pub async fn findings_opened<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        range: TimeRange,
        bucket: Duration,
        pack: Option<&PackId>,
    ) -> Result<Vec<TimeBucket>> {
        Self::findings_opened_excluding(db, tenant, range, bucket, pack, &[]).await
    }

    pub async fn findings_opened_excluding<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        range: TimeRange,
        bucket: Duration,
        pack: Option<&PackId>,
        exclude_pack_ids: &[PackId],
    ) -> Result<Vec<TimeBucket>> {
        Self::opened(db, tenant, range, bucket, pack, exclude_pack_ids, None).await
    }

    pub async fn findings_opened_cleared<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        range: TimeRange,
        bucket: Duration,
        pack: Option<&PackId>,
        exclude_pack_ids: &[PackId],
        max: sfd_contracts::EffectiveClassification,
    ) -> Result<Vec<TimeBucket>> {
        let rank = crate::records::clearance_rank(max);
        Self::opened(
            db,
            tenant,
            range,
            bucket,
            pack,
            exclude_pack_ids,
            Some(rank),
        )
        .await
    }

    async fn opened<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        range: TimeRange,
        bucket: Duration,
        pack: Option<&PackId>,
        exclude_pack_ids: &[PackId],
        max_rank: Option<i64>,
    ) -> Result<Vec<TimeBucket>> {
        let bucket_secs = bucket.num_seconds();
        if bucket_secs < 1 || bucket != Duration::seconds(bucket_secs) {
            return Err(StateError::InvalidRecord(
                "bucket must be a whole number of seconds, at least 1".into(),
            ));
        }
        let span = (range.end - range.start).num_seconds();
        let n = if range.is_instant() {
            1
        } else {
            (span + bucket_secs - 1) / bucket_secs
        };
        let n = n.max(1);
        if n > MAX_OVERVIEW_BUCKETS {
            return Err(StateError::InvalidRecord(format!(
                "{n} buckets requested; at most {MAX_OVERVIEW_BUCKETS}"
            )));
        }
        let rows = sqlx::query(OPENED_SQL)
            .bind(tenant.as_str())
            .bind(ts(range.start))
            .bind(ts(range.end))
            .bind(range.start.timestamp())
            .bind(bucket_secs)
            .bind(pack.map(|p| p.as_str()))
            .bind(crate::records::json_list(
                exclude_pack_ids.iter().map(|p| p.as_str()),
            ))
            .bind(max_rank)
            .fetch_all(db.conn())
            .await?;
        let mut buckets: Vec<TimeBucket> = (0..n)
            .map(|i| {
                let start = range.start + Duration::seconds(i * bucket_secs);
                TimeBucket {
                    start,
                    end: (start + bucket).min(range.end).max(start),
                    counts: SeverityCounts::default(),
                }
            })
            .collect();
        for r in rows {
            let b: i64 = r.try_get("b")?;
            let severity: Severity =
                serde_json::from_value(serde_json::Value::String(r.try_get("severity")?))
                    .map_err(|e| StateError::Corrupt(e.to_string()))?;
            let count = to_u64(r.try_get("n")?, "count")?;
            if let Some(slot) = usize::try_from(b).ok().and_then(|i| buckets.get_mut(i)) {
                slot.counts.add(severity, count);
            }
        }
        Ok(buckets)
    }

    /// Finding counts by severity and status (same as [`Findings::counts`]).
    pub async fn finding_counts<D: Db>(db: &mut D, tenant: &TenantId) -> Result<Vec<FindingCount>> {
        Findings::counts(db, tenant).await
    }

    /// [`Overview::finding_counts`] leaving out findings of `exclude_pack_ids`.
    pub async fn finding_counts_excluding<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        exclude_pack_ids: &[PackId],
    ) -> Result<Vec<FindingCount>> {
        Findings::counts_excluding(db, tenant, exclude_pack_ids).await
    }

    /// [`Overview::finding_counts_excluding`] for a reader cleared up to `max`.
    pub async fn finding_counts_cleared<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        exclude_pack_ids: &[PackId],
        max: sfd_contracts::EffectiveClassification,
    ) -> Result<Vec<FindingCount>> {
        Findings::counts_cleared(db, tenant, exclude_pack_ids, max).await
    }

    pub async fn recent_findings_cleared<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        limit: u32,
        exclude_pack_ids: &[PackId],
        max: sfd_contracts::EffectiveClassification,
    ) -> Result<Vec<Finding>> {
        let extras = FindingQueryExtras {
            exclude_pack_ids: exclude_pack_ids.to_vec(),
            ..Default::default()
        };
        Ok(Findings::list_cleared(
            db,
            tenant,
            &FindingFilter::default(),
            &extras,
            FindingSort::CreatedDesc,
            None,
            limit.min(100),
            max,
        )
        .await?
        .items)
    }

    pub async fn investigation_counts_cleared<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        max: sfd_contracts::EffectiveClassification,
    ) -> Result<Vec<(InvestigationStatus, u64)>> {
        Investigations::counts_by_status_cleared(db, tenant, max).await
    }

    /// [`Overview::active_investigations`] for a reader cleared up to `max`.
    pub async fn active_investigations_cleared<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        max: sfd_contracts::EffectiveClassification,
    ) -> Result<u64> {
        Ok(Self::investigation_counts_cleared(db, tenant, max)
            .await?
            .into_iter()
            .filter(|(s, _)| {
                matches!(
                    s,
                    InvestigationStatus::Queued
                        | InvestigationStatus::Running
                        | InvestigationStatus::Waiting
                )
            })
            .map(|(_, n)| n)
            .sum())
    }

    pub async fn delivery_failures_cleared<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        max: sfd_contracts::EffectiveClassification,
    ) -> Result<DeliveryFailures> {
        Ok(failures(Outbox::stats_cleared(db, tenant, max).await?))
    }

    /// [`Overview::recent_findings`] leaving out findings of `exclude_pack_ids`.
    pub async fn recent_findings_excluding<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        limit: u32,
        exclude_pack_ids: &[PackId],
    ) -> Result<Vec<Finding>> {
        let extras = FindingQueryExtras {
            exclude_pack_ids: exclude_pack_ids.to_vec(),
            ..Default::default()
        };
        Ok(Findings::list_with(
            db,
            tenant,
            &FindingFilter::default(),
            &extras,
            FindingSort::CreatedDesc,
            None,
            limit.min(100),
        )
        .await?
        .items)
    }

    /// The most recently created findings (at most 100).
    pub async fn recent_findings<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        limit: u32,
    ) -> Result<Vec<Finding>> {
        Ok(Findings::list(
            db,
            tenant,
            &FindingFilter::default(),
            FindingSort::CreatedDesc,
            None,
            limit.min(100),
        )
        .await?
        .items)
    }

    /// Investigation counts per status (see [`Investigations::counts_by_status`]).
    pub async fn investigation_counts<D: Db>(
        db: &mut D,
        tenant: &TenantId,
    ) -> Result<Vec<(InvestigationStatus, u64)>> {
        Investigations::counts_by_status(db, tenant).await
    }

    /// Active (queued, running or waiting) investigations.
    pub async fn active_investigations<D: Db>(db: &mut D, tenant: &TenantId) -> Result<u64> {
        let n: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM investigations WHERE tenant_id = ? \
               AND status IN ('queued', 'running', 'waiting')",
        )
        .bind(tenant.as_str())
        .fetch_one(db.conn())
        .await?;
        to_u64(n, "count")
    }

    /// Dead-lettered and pending deliveries per sink (from [`Outbox::stats`]).
    pub async fn delivery_failures<D: Db>(
        db: &mut D,
        tenant: &TenantId,
    ) -> Result<DeliveryFailures> {
        Ok(failures(Outbox::stats(db, tenant).await?))
    }
}

fn failures(stats: Vec<SinkOutboxStats>) -> DeliveryFailures {
    let sinks: Vec<SinkOutboxStats> = stats
        .into_iter()
        .filter(|s| s.dead > 0 || s.pending > 0)
        .collect();
    DeliveryFailures {
        dead_total: sinks.iter().map(|s| s.dead).sum(),
        pending_total: sinks.iter().map(|s| s.pending).sum(),
        oldest_pending_age: sinks.iter().filter_map(|s| s.oldest_pending_age).max(),
        sinks,
    }
}

/// The findings-opened histogram.
pub(crate) const OPENED_SQL: &str = "SELECT (unixepoch(created_at) - ?4) / ?5 AS b, severity, \
     COUNT(*) AS n FROM findings \
     WHERE tenant_id = ?1 AND created_at >= ?2 AND (created_at < ?3 OR (?2 = ?3 AND created_at = ?2)) \
       AND (?6 IS NULL OR pack_id = ?6) \
       AND pack_id NOT IN (SELECT value FROM json_each(?7)) \
       AND (?8 IS NULL OR classification_rank <= ?8) \
     GROUP BY b, severity";
