//! Durable delivery outbox.

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sfd_contracts::canonical::canonical_json;
use sfd_contracts::finding::ExternalRef;
use sfd_contracts::{FindingId, IdempotencyKey, SinkId, TenantId};
use sqlx::Row;
use sqlx::sqlite::SqliteRow;

use crate::auth::Role;
use crate::change_feed::{ChangeFeed, NewChange};
use crate::error::{Result, StateError, to_u64};
use crate::findings::Findings;
use crate::records::{page_limit, parse_opt_ts, ts};
use crate::store::sealed::Sealed;
use crate::store::{Db, WriteTx};
use crate::time;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutboxState {
    Pending,
    Leased,
    Delivered,
    Dead,
}

impl OutboxState {
    pub const fn as_str(self) -> &'static str {
        match self {
            OutboxState::Pending => "pending",
            OutboxState::Leased => "leased",
            OutboxState::Delivered => "delivered",
            OutboxState::Dead => "dead",
        }
    }

    fn parse(s: &str) -> Result<Self> {
        Ok(match s {
            "pending" => OutboxState::Pending,
            "leased" => OutboxState::Leased,
            "delivered" => OutboxState::Delivered,
            "dead" => OutboxState::Dead,
            other => {
                return Err(StateError::Corrupt(format!(
                    "unknown outbox state {other:?}"
                )));
            }
        })
    }
}

/// A delivery to enqueue.
#[derive(Debug, Clone, PartialEq)]
pub struct NewDelivery {
    pub sink_id: SinkId,
    pub finding_id: FindingId,
    pub revision: u32,
    pub event_type: String,
    pub event_id: String,
    pub idempotency_key: IdempotencyKey,
    pub payload: Value,
}

/// The lease a worker holds on a claimed delivery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Lease {
    pub worker: String,
    pub attempt: u32,
    pub leased_until: DateTime<Utc>,
}

/// A stored delivery.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Delivery {
    pub tenant_id: TenantId,
    pub event_id: String,
    pub seq: u64,
    pub sink_id: SinkId,
    pub finding_id: FindingId,
    pub revision: u32,
    pub event_type: String,
    pub idempotency_key: IdempotencyKey,
    pub payload: Value,
    pub state: OutboxState,
    pub attempts: u32,
    pub next_attempt_at: DateTime<Utc>,
    pub lease: Option<Lease>,
    pub last_error: Option<String>,
    pub dead_reason: Option<String>,
    pub external_id: Option<String>,
    pub external_url: Option<String>,
    pub receipt_detail: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub delivered_at: Option<DateTime<Utc>>,
}

/// What the sink reported on success.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliverySuccess {
    pub external_id: Option<String>,
    pub external_url: Option<String>,
    pub detail: Option<String>,
}

/// What happened to the external reference in [`Outbox::record_success_checked`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExternalMapping {
    NotProvided,
    Recorded,
    ConflictsWith { finding_id: FindingId },
}

/// Result of [`Outbox::record_success_checked`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SuccessOutcome {
    pub delivery: Delivery,
    pub mapping: ExternalMapping,
}

/// Result of [`Outbox::retry_dead_checked`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RetryOutcome {
    Retried,
    NotDead { state: OutboxState },
    Superseded { delivered_revision: u32 },
}

/// Result of [`Outbox::record_failure`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FailureOutcome {
    WillRetry { next_attempt_at: DateTime<Utc> },
    DeadLettered,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboxFilter {
    pub state: Option<OutboxState>,
    pub sink_id: Option<SinkId>,
    pub finding_id: Option<FindingId>,
}

/// Newest first by enqueue order.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OutboxPage {
    pub items: Vec<Delivery>,
    pub next_before: Option<u64>,
}

/// Per-sink health figures.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SinkOutboxStats {
    pub sink_id: SinkId,
    pub pending: u64,
    pub leased: u64,
    pub dead: u64,
    pub delivered: u64,
    pub oldest_pending_at: Option<DateTime<Utc>>,
    pub oldest_pending_age: Option<Duration>,
}

/// Outbox repository.
#[derive(Debug, Clone, Copy)]
pub struct Outbox;

const COLUMNS: &str = "tenant_id, event_id, seq, sink_id, finding_id, revision, event_type, \
    idempotency_key, payload, state, attempts, next_attempt_at, lease_owner, leased_until, \
    last_error, dead_reason, external_id, external_url, receipt_detail, created_at, updated_at, \
    delivered_at";

impl Outbox {
    /// Enqueues a delivery inside the caller's transaction, due immediately.
    pub async fn enqueue(tx: &mut WriteTx, tenant: &TenantId, d: &NewDelivery) -> Result<bool> {
        check_text("event_id", &d.event_id, 256)?;
        check_text("event_type", &d.event_type, 128)?;
        if d.revision == 0 {
            return Err(StateError::InvalidRecord("revision starts at 1".into()));
        }
        let exists: Option<i64> = sqlx::query_scalar(
            "SELECT 1 FROM outbox WHERE tenant_id = ? AND sink_id = ? AND finding_id = ? \
               AND revision = ? AND event_type = ?",
        )
        .bind(tenant.as_str())
        .bind(d.sink_id.as_str())
        .bind(d.finding_id.as_str())
        .bind(i64::from(d.revision))
        .bind(&d.event_type)
        .fetch_optional(tx.conn())
        .await?;
        if exists.is_some() {
            return Ok(false);
        }
        let now = ts(tx.now());
        sqlx::query(
            "INSERT INTO outbox \
             (tenant_id, event_id, seq, sink_id, finding_id, revision, event_type, idempotency_key, \
              payload, state, attempts, next_attempt_at, created_at, updated_at) \
             VALUES (?1, ?2, (SELECT COALESCE(MAX(seq), 0) + 1 FROM outbox WHERE tenant_id = ?1), \
                     ?3, ?4, ?5, ?6, ?7, ?8, 'pending', 0, ?9, ?9, ?9)",
        )
        .bind(tenant.as_str())
        .bind(&d.event_id)
        .bind(d.sink_id.as_str())
        .bind(d.finding_id.as_str())
        .bind(i64::from(d.revision))
        .bind(&d.event_type)
        .bind(d.idempotency_key.as_str())
        .bind(canonical_json(&d.payload))
        .bind(&now)
        .execute(tx.conn())
        .await
        .map_err(|e| match &e {
            sqlx::Error::Database(db) if db.is_unique_violation() => {
                StateError::OutboxEventIdConflict(d.event_id.clone())
            }
            _ => StateError::Database(e),
        })?;
        Ok(true)
    }

    pub async fn claim(
        tx: &mut WriteTx,
        tenant: &TenantId,
        worker: &str,
        sink_id: Option<&SinkId>,
        lease_for: Duration,
        limit: u32,
    ) -> Result<Vec<Delivery>> {
        check_text("worker", worker, 128)?;
        let now = tx.now();
        let until = now + lease_for;
        let sql = format!(
            "UPDATE outbox SET state = 'leased', lease_owner = ?1, leased_until = ?2, \
               attempts = attempts + 1, updated_at = ?3 \
             WHERE tenant_id = ?4 AND event_id IN ( \
               SELECT o.event_id FROM outbox o \
               WHERE o.tenant_id = ?4 AND (?5 IS NULL OR o.sink_id = ?5) \
                 AND o.next_attempt_at <= ?3 \
                 AND (o.state = 'pending' OR (o.state = 'leased' AND o.leased_until <= ?3)) \
                 AND NOT EXISTS ( \
                   SELECT 1 FROM outbox p \
                   WHERE p.tenant_id = o.tenant_id AND p.sink_id = o.sink_id \
                     AND p.finding_id = o.finding_id AND p.state IN ('pending', 'leased') \
                     AND (p.revision < o.revision OR (p.revision = o.revision AND p.seq < o.seq))) \
               ORDER BY o.next_attempt_at, o.seq LIMIT ?6) \
             RETURNING {COLUMNS}"
        );
        let rows = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(worker)
            .bind(ts(until))
            .bind(ts(now))
            .bind(tenant.as_str())
            .bind(sink_id.map(|s| s.as_str()))
            .bind(i64::from(page_limit(limit)))
            .fetch_all(tx.conn())
            .await?;
        let mut out = rows.iter().map(decode).collect::<Result<Vec<_>>>()?;
        out.sort_by_key(|d| (d.next_attempt_at, d.seq));
        Ok(out)
    }

    /// Marks a leased delivery delivered with its receipt, inside `tx`.
    pub async fn record_success(
        tx: &mut WriteTx,
        tenant: &TenantId,
        event_id: &str,
        lease: &Lease,
        success: &DeliverySuccess,
    ) -> Result<Delivery> {
        Ok(Self::complete(tx, tenant, event_id, lease, success, false)
            .await?
            .delivery)
    }

    pub async fn record_success_checked(
        tx: &mut WriteTx,
        tenant: &TenantId,
        event_id: &str,
        lease: &Lease,
        success: &DeliverySuccess,
    ) -> Result<SuccessOutcome> {
        Self::complete(tx, tenant, event_id, lease, success, true).await
    }

    async fn complete(
        tx: &mut WriteTx,
        tenant: &TenantId,
        event_id: &str,
        lease: &Lease,
        success: &DeliverySuccess,
        tolerate_mapping_conflict: bool,
    ) -> Result<SuccessOutcome> {
        let now = tx.now();
        let d = Self::leased(tx, tenant, event_id, lease).await?;
        sqlx::query(
            "UPDATE outbox SET state = 'delivered', lease_owner = NULL, leased_until = NULL, \
               external_id = ?, external_url = ?, receipt_detail = ?, delivered_at = ?, updated_at = ? \
             WHERE tenant_id = ? AND event_id = ?",
        )
        .bind(&success.external_id)
        .bind(&success.external_url)
        .bind(&success.detail)
        .bind(ts(now))
        .bind(ts(now))
        .bind(tenant.as_str())
        .bind(event_id)
        .execute(tx.conn())
        .await?;
        let mut mapping = ExternalMapping::NotProvided;
        if let Some(external_id) = &success.external_id {
            let owner = Findings::find_by_external_ref(tx, tenant, &d.sink_id, external_id).await?;
            match owner {
                Some(other) if other != d.finding_id && tolerate_mapping_conflict => {
                    mapping = ExternalMapping::ConflictsWith { finding_id: other };
                }
                _ => {
                    Findings::record_external_ref(
                        tx,
                        tenant,
                        &d.finding_id,
                        &ExternalRef {
                            sink_id: d.sink_id.clone(),
                            external_id: external_id.clone(),
                            url: success.external_url.clone(),
                            delivered_revision: d.revision,
                            delivered_at: Some(now),
                        },
                    )
                    .await?;
                    mapping = ExternalMapping::Recorded;
                }
            }
        }
        let delivery = Self::require(tx, tenant, event_id).await?;
        if delivery.attempts > 1 {
            feed(tx, tenant, &delivery, "delivery.recovered").await?;
        }
        Ok(SuccessOutcome { delivery, mapping })
    }

    /// Records a retryable failure of a leased delivery inside `tx`.
    pub async fn record_failure(
        tx: &mut WriteTx,
        tenant: &TenantId,
        event_id: &str,
        lease: &Lease,
        error: &str,
        next_attempt_at: DateTime<Utc>,
        max_attempts: u32,
    ) -> Result<FailureOutcome> {
        let now = tx.now();
        let d = Self::leased(tx, tenant, event_id, lease).await?;
        if d.attempts >= max_attempts {
            Self::kill(
                tx,
                tenant,
                event_id,
                error,
                &format!("attempts exhausted ({}): {error}", d.attempts),
                now,
            )
            .await?;
            return Ok(FailureOutcome::DeadLettered);
        }
        let next = next_attempt_at.max(now);
        sqlx::query(
            "UPDATE outbox SET state = 'pending', lease_owner = NULL, leased_until = NULL, \
               last_error = ?, next_attempt_at = ?, updated_at = ? \
             WHERE tenant_id = ? AND event_id = ?",
        )
        .bind(error)
        .bind(ts(next))
        .bind(ts(now))
        .bind(tenant.as_str())
        .bind(event_id)
        .execute(tx.conn())
        .await?;
        Ok(FailureOutcome::WillRetry {
            next_attempt_at: next,
        })
    }

    /// Moves a leased delivery to the dead-letter queue after a permanent failure.
    pub async fn dead_letter(
        tx: &mut WriteTx,
        tenant: &TenantId,
        event_id: &str,
        lease: &Lease,
        reason: &str,
    ) -> Result<()> {
        let now = tx.now();
        Self::leased(tx, tenant, event_id, lease).await?;
        Self::kill(
            tx,
            tenant,
            event_id,
            reason,
            &format!("permanent failure: {reason}"),
            now,
        )
        .await
    }

    pub async fn retry_dead(tx: &mut WriteTx, tenant: &TenantId, event_id: &str) -> Result<bool> {
        let now = ts(tx.now());
        let done = sqlx::query(
            "UPDATE outbox SET state = 'pending', attempts = 0, next_attempt_at = ?1, \
               dead_reason = NULL, updated_at = ?1 \
             WHERE tenant_id = ?2 AND event_id = ?3 AND state = 'dead'",
        )
        .bind(&now)
        .bind(tenant.as_str())
        .bind(event_id)
        .execute(tx.conn())
        .await?;
        Ok(done.rows_affected() == 1)
    }

    pub async fn retry_dead_checked(
        tx: &mut WriteTx,
        tenant: &TenantId,
        event_id: &str,
    ) -> Result<RetryOutcome> {
        let Some(d) = Self::get(tx, tenant, event_id).await? else {
            return Err(StateError::NotFound {
                kind: "outbox delivery",
                id: event_id.to_owned(),
            });
        };
        if d.state != OutboxState::Dead {
            return Ok(RetryOutcome::NotDead { state: d.state });
        }
        let newer: Option<i64> = sqlx::query_scalar(
            "SELECT MAX(revision) FROM outbox WHERE tenant_id = ? AND sink_id = ? AND finding_id = ? \
               AND state = 'delivered' AND revision > ?",
        )
        .bind(tenant.as_str())
        .bind(d.sink_id.as_str())
        .bind(d.finding_id.as_str())
        .bind(i64::from(d.revision))
        .fetch_one(tx.conn())
        .await?;
        if let Some(rev) = newer {
            return Ok(RetryOutcome::Superseded {
                delivered_revision: u32::try_from(rev)
                    .map_err(|_| StateError::Corrupt("revision out of range".into()))?,
            });
        }
        Self::retry_dead(tx, tenant, event_id).await?;
        Ok(RetryOutcome::Retried)
    }

    /// Extends a held lease to `extend_to` (a long delivery that is still in progress).
    pub async fn renew(
        tx: &mut WriteTx,
        tenant: &TenantId,
        event_id: &str,
        lease: &Lease,
        extend_to: DateTime<Utc>,
    ) -> Result<Lease> {
        let now = tx.now();
        Self::leased(tx, tenant, event_id, lease).await?;
        if extend_to <= now {
            return Err(StateError::InvalidRecord(
                "a lease can only be extended into the future".into(),
            ));
        }
        sqlx::query(
            "UPDATE outbox SET leased_until = ?, updated_at = ? WHERE tenant_id = ? AND event_id = ?",
        )
        .bind(ts(extend_to))
        .bind(ts(now))
        .bind(tenant.as_str())
        .bind(event_id)
        .execute(tx.conn())
        .await?;
        Ok(Lease {
            worker: lease.worker.clone(),
            attempt: lease.attempt,
            leased_until: extend_to,
        })
    }

    pub async fn dead_letter_sink(
        tx: &mut WriteTx,
        tenant: &TenantId,
        sink_id: &SinkId,
        reason: &str,
        limit: u32,
    ) -> Result<u64> {
        let now = tx.now();
        let ids: Vec<String> = sqlx::query_scalar(
            "SELECT event_id FROM outbox WHERE tenant_id = ? AND sink_id = ? \
               AND state IN ('pending', 'leased') ORDER BY seq LIMIT ?",
        )
        .bind(tenant.as_str())
        .bind(sink_id.as_str())
        .bind(i64::from(limit))
        .fetch_all(tx.conn())
        .await?;
        for id in &ids {
            Self::kill(
                tx,
                tenant,
                id,
                reason,
                &format!("sink removed: {reason}"),
                now,
            )
            .await?;
        }
        Ok(ids.len() as u64)
    }

    /// Whether any delivery (in any state) exists for this sink and finding.
    pub async fn has_delivery<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        sink_id: &SinkId,
        finding_id: &FindingId,
    ) -> Result<bool> {
        let hit: Option<i64> = sqlx::query_scalar(
            "SELECT 1 FROM outbox WHERE tenant_id = ? AND sink_id = ? AND finding_id = ? LIMIT 1",
        )
        .bind(tenant.as_str())
        .bind(sink_id.as_str())
        .bind(finding_id.as_str())
        .fetch_optional(db.conn())
        .await?;
        Ok(hit.is_some())
    }

    pub async fn get<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        event_id: &str,
    ) -> Result<Option<Delivery>> {
        let sql = format!("SELECT {COLUMNS} FROM outbox WHERE tenant_id = ? AND event_id = ?");
        let row = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(tenant.as_str())
            .bind(event_id)
            .fetch_optional(db.conn())
            .await?;
        row.as_ref().map(decode).transpose()
    }

    /// Deliveries matching `filter`, newest enqueued first.
    pub async fn list<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        filter: &OutboxFilter,
        before: Option<u64>,
        limit: u32,
    ) -> Result<OutboxPage> {
        Self::list_inner(db, tenant, filter, before, limit, None).await
    }

    pub async fn list_cleared<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        filter: &OutboxFilter,
        before: Option<u64>,
        limit: u32,
        max: sfd_contracts::EffectiveClassification,
    ) -> Result<OutboxPage> {
        let rank = crate::records::clearance_rank(max);
        Self::list_inner(db, tenant, filter, before, limit, Some(rank)).await
    }

    async fn list_inner<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        filter: &OutboxFilter,
        before: Option<u64>,
        limit: u32,
        max_rank: Option<i64>,
    ) -> Result<OutboxPage> {
        let limit = page_limit(limit);
        let sql = list_sql();
        let rows = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(tenant.as_str())
            .bind(filter.state.map(OutboxState::as_str))
            .bind(filter.sink_id.as_ref().map(|s| s.as_str()))
            .bind(filter.finding_id.as_ref().map(|f| f.as_str()))
            .bind(before.map(|b| i64::try_from(b).unwrap_or(i64::MAX)))
            .bind(i64::from(limit) + 1)
            .bind(max_rank)
            .fetch_all(db.conn())
            .await?;
        let mut items = rows.iter().map(decode).collect::<Result<Vec<_>>>()?;
        let next_before = if items.len() > limit as usize {
            items.truncate(limit as usize);
            items.last().map(|d| d.seq)
        } else {
            None
        };
        Ok(OutboxPage { items, next_before })
    }

    /// Per-sink counts and oldest undelivered age, at the store clock's "now".
    pub async fn stats<D: Db>(db: &mut D, tenant: &TenantId) -> Result<Vec<SinkOutboxStats>> {
        Self::stats_inner(db, tenant, None).await
    }

    /// [`Outbox::stats`] counting only deliveries of findings a reader cleared up to `max` may see.
    pub async fn stats_cleared<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        max: sfd_contracts::EffectiveClassification,
    ) -> Result<Vec<SinkOutboxStats>> {
        Self::stats_inner(db, tenant, Some(crate::records::clearance_rank(max))).await
    }

    async fn stats_inner<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        max_rank: Option<i64>,
    ) -> Result<Vec<SinkOutboxStats>> {
        let now = db.now();
        let rows = sqlx::query(
            "SELECT sink_id, \
               SUM(state = 'pending' OR (state = 'leased' AND leased_until <= ?2)) AS pending, \
               SUM(state = 'leased' AND leased_until > ?2) AS leased, \
               SUM(state = 'dead') AS dead, \
               SUM(state = 'delivered') AS delivered, \
               MIN(CASE WHEN state IN ('pending', 'leased') THEN created_at END) AS oldest \
             FROM outbox o WHERE tenant_id = ?1 \
               AND (?3 IS NULL OR COALESCE((SELECT f.classification_rank FROM findings f \
                 WHERE f.tenant_id = o.tenant_id AND f.finding_id = o.finding_id), 3) <= ?3) \
             GROUP BY sink_id ORDER BY sink_id",
        )
        .bind(tenant.as_str())
        .bind(ts(now))
        .bind(max_rank)
        .fetch_all(db.conn())
        .await?;
        rows.iter()
            .map(|r| {
                let oldest = parse_opt_ts(r.try_get("oldest")?)?;
                Ok(SinkOutboxStats {
                    sink_id: SinkId::new(r.try_get::<String, _>("sink_id")?)
                        .map_err(|e| StateError::Corrupt(e.to_string()))?,
                    pending: to_u64(r.try_get("pending")?, "count")?,
                    leased: to_u64(r.try_get("leased")?, "count")?,
                    dead: to_u64(r.try_get("dead")?, "count")?,
                    delivered: to_u64(r.try_get("delivered")?, "count")?,
                    oldest_pending_at: oldest,
                    oldest_pending_age: oldest.map(|o| now - o),
                })
            })
            .collect()
    }

    /// Retention: deletes up to `limit` delivered deliveries delivered before `cutoff`.
    pub async fn prune_delivered(
        tx: &mut WriteTx,
        tenant: &TenantId,
        cutoff: DateTime<Utc>,
        limit: u32,
    ) -> Result<u64> {
        prune(tx, tenant, "delivered", cutoff, limit).await
    }

    /// Retention: deletes up to `limit` dead-lettered deliveries last changed before `cutoff`.
    pub async fn prune_dead(
        tx: &mut WriteTx,
        tenant: &TenantId,
        cutoff: DateTime<Utc>,
        limit: u32,
    ) -> Result<u64> {
        prune(tx, tenant, "dead", cutoff, limit).await
    }

    async fn leased(
        tx: &mut WriteTx,
        tenant: &TenantId,
        event_id: &str,
        lease: &Lease,
    ) -> Result<Delivery> {
        let d = Self::require(tx, tenant, event_id).await?;
        let held = d.state == OutboxState::Leased
            && d.lease
                .as_ref()
                .is_some_and(|l| l.worker == lease.worker && l.attempt == lease.attempt);
        if held {
            Ok(d)
        } else {
            Err(StateError::LeaseLost {
                event_id: event_id.to_owned(),
                worker: lease.worker.clone(),
                attempt: lease.attempt,
            })
        }
    }

    async fn require(tx: &mut WriteTx, tenant: &TenantId, event_id: &str) -> Result<Delivery> {
        Self::get(tx, tenant, event_id)
            .await?
            .ok_or_else(|| StateError::NotFound {
                kind: "outbox delivery",
                id: event_id.to_owned(),
            })
    }

    async fn kill(
        tx: &mut WriteTx,
        tenant: &TenantId,
        event_id: &str,
        error: &str,
        reason: &str,
        now: DateTime<Utc>,
    ) -> Result<()> {
        sqlx::query(
            "UPDATE outbox SET state = 'dead', lease_owner = NULL, leased_until = NULL, \
               last_error = ?, dead_reason = ?, updated_at = ? WHERE tenant_id = ? AND event_id = ?",
        )
        .bind(error)
        .bind(reason)
        .bind(ts(now))
        .bind(tenant.as_str())
        .bind(event_id)
        .execute(tx.conn())
        .await?;
        let d = Self::require(tx, tenant, event_id).await?;
        feed(tx, tenant, &d, "delivery.dead_lettered").await
    }
}

/// The listing query; `?7` is the reader's clearance rank, or NULL for none.
pub(crate) fn list_sql() -> String {
    format!(
        "SELECT {COLUMNS} FROM outbox o WHERE tenant_id = ?1 AND (?2 IS NULL OR state = ?2) \
           AND (?3 IS NULL OR sink_id = ?3) AND (?4 IS NULL OR finding_id = ?4) \
           AND (?5 IS NULL OR seq < ?5) \
           AND (?7 IS NULL OR COALESCE((SELECT f.classification_rank FROM findings f \
             WHERE f.tenant_id = o.tenant_id AND f.finding_id = o.finding_id), 3) <= ?7) \
         ORDER BY seq DESC LIMIT ?6"
    )
}

async fn feed(tx: &mut WriteTx, tenant: &TenantId, d: &Delivery, kind: &str) -> Result<()> {
    let row = sqlx::query(
        "SELECT pack_id, severity, json_extract(doc, '$.classification') AS classification \
         FROM findings WHERE tenant_id = ? AND finding_id = ?",
    )
    .bind(tenant.as_str())
    .bind(d.finding_id.as_str())
    .fetch_optional(tx.conn())
    .await?;
    let (pack_id, severity, classification) = match row {
        Some(r) => (
            sfd_contracts::PackId::new(r.try_get::<String, _>("pack_id")?).ok(),
            serde_json::from_value(serde_json::Value::String(r.try_get("severity")?)).ok(),
            r.try_get::<Option<String>, _>("classification")?
                .map_or(sfd_contracts::Classification::Unknown, |c| {
                    sfd_contracts::Classification::from_label(&c)
                }),
        ),
        None => (None, None, sfd_contracts::Classification::Unknown),
    };
    ChangeFeed::append_classified(
        tx,
        tenant,
        &NewChange {
            kind: kind.to_owned(),
            subject_type: "delivery".to_owned(),
            subject_id: d.event_id.clone(),
            revision: Some(d.revision),
            pack_id,
            severity,
            status: Some(d.state.as_str().to_owned()),
            entities: Vec::new(),
            min_role: Role::Operator,
            detail: serde_json::json!({
                "sink_id": d.sink_id.as_str(),
                "finding_id": d.finding_id.as_str(),
                "event_type": d.event_type,
                "attempts": d.attempts,
                "dead_reason": d.dead_reason,
            }),
        },
        classification,
    )
    .await?;
    Ok(())
}

async fn prune(
    tx: &mut WriteTx,
    tenant: &TenantId,
    state: &str,
    cutoff: DateTime<Utc>,
    limit: u32,
) -> Result<u64> {
    let done = sqlx::query(
        "DELETE FROM outbox WHERE rowid IN ( \
           SELECT rowid FROM outbox WHERE tenant_id = ? AND state = ? AND updated_at < ? LIMIT ?)",
    )
    .bind(tenant.as_str())
    .bind(state)
    .bind(ts(cutoff))
    .bind(i64::from(limit))
    .execute(tx.conn())
    .await?;
    Ok(done.rows_affected())
}

fn check_text(what: &str, v: &str, max: usize) -> Result<()> {
    if v.is_empty() || v.len() > max || v.chars().any(char::is_control) {
        Err(StateError::InvalidRecord(format!(
            "{what} must be 1-{max} bytes without control characters"
        )))
    } else {
        Ok(())
    }
}

fn decode(r: &SqliteRow) -> Result<Delivery> {
    let corrupt = |e: sfd_contracts::InvalidId| StateError::Corrupt(e.to_string());
    let tenant: String = r.try_get("tenant_id")?;
    let attempts = u32::try_from(r.try_get::<i64, _>("attempts")?)
        .map_err(|_| StateError::Corrupt("attempts out of range".into()))?;
    let owner: Option<String> = r.try_get("lease_owner")?;
    let until = parse_opt_ts(r.try_get("leased_until")?)?;
    let payload: String = r.try_get("payload")?;
    Ok(Delivery {
        tenant_id: TenantId::new(tenant).map_err(|e| StateError::Corrupt(e.to_string()))?,
        event_id: r.try_get("event_id")?,
        seq: to_u64(r.try_get("seq")?, "seq")?,
        sink_id: SinkId::new(r.try_get::<String, _>("sink_id")?).map_err(corrupt)?,
        finding_id: FindingId::new(r.try_get::<String, _>("finding_id")?).map_err(corrupt)?,
        revision: u32::try_from(r.try_get::<i64, _>("revision")?)
            .map_err(|_| StateError::Corrupt("revision out of range".into()))?,
        event_type: r.try_get("event_type")?,
        idempotency_key: IdempotencyKey::new(r.try_get::<String, _>("idempotency_key")?)
            .map_err(corrupt)?,
        payload: serde_json::from_str(&payload)
            .map_err(|e| StateError::Corrupt(format!("outbox payload is not JSON: {e}")))?,
        state: OutboxState::parse(&r.try_get::<String, _>("state")?)?,
        attempts,
        next_attempt_at: time::decode(&r.try_get::<String, _>("next_attempt_at")?)?,
        lease: match (owner, until) {
            (Some(worker), Some(leased_until)) => Some(Lease {
                worker,
                attempt: attempts,
                leased_until,
            }),
            _ => None,
        },
        last_error: r.try_get("last_error")?,
        dead_reason: r.try_get("dead_reason")?,
        external_id: r.try_get("external_id")?,
        external_url: r.try_get("external_url")?,
        receipt_detail: r.try_get("receipt_detail")?,
        created_at: time::decode(&r.try_get::<String, _>("created_at")?)?,
        updated_at: time::decode(&r.try_get::<String, _>("updated_at")?)?,
        delivered_at: parse_opt_ts(r.try_get("delivered_at")?)?,
    })
}
