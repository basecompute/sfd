//! Change feed for the live stream (spec 15 `GET /v1/events/stream`, 15.1 "SSE with reconnect,
//! cursor replay, deduplication and snapshot refresh if history is unavailable").

use chrono::{DateTime, Utc};
use futures::TryStreamExt;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sfd_contracts::canonical::canonical_json;
use sfd_contracts::common::EntityRef;
use sfd_contracts::{Classification, PackId, Severity, TenantId};
use sqlx::Row;
use sqlx::sqlite::SqliteRow;

use crate::auth::{Role, check_dotted, check_opt_text, check_text};
use crate::error::{Result, StateError, to_i64, to_u64};
use crate::records::{from_doc, page_limit, ts};
use crate::store::sealed::Sealed;
use crate::store::{Db, WriteTx, begin_snapshot};
use crate::time;

/// A change to record.
#[derive(Debug, Clone, PartialEq)]
pub struct NewChange {
    pub kind: String,
    pub subject_type: String,
    pub subject_id: String,
    pub revision: Option<u32>,
    pub pack_id: Option<PackId>,
    pub severity: Option<Severity>,
    pub status: Option<String>,
    pub entities: Vec<EntityRef>,
    pub min_role: Role,
    pub detail: Value,
}

/// A stored entry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChangeEntry {
    pub seq: u64,
    pub recorded_at: DateTime<Utc>,
    pub kind: String,
    pub subject_type: String,
    pub subject_id: String,
    pub revision: Option<u32>,
    pub pack_id: Option<PackId>,
    pub severity: Option<Severity>,
    pub status: Option<String>,
    pub entities: Vec<EntityRef>,
    pub min_role: Role,
    pub detail: Value,
    #[serde(default)]
    pub classification: Classification,
}

/// Result of [`ChangeFeed::read_after`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum FeedRead {
    Entries {
        entries: Vec<ChangeEntry>,
        next_cursor: u64,
        head: u64,
    },
    HistoryUnavailable {
        cursor: u64,
        oldest_retained: Option<u64>,
        head: u64,
    },
}

/// Change feed repository.
#[derive(Debug, Clone, Copy)]
pub struct ChangeFeed;

impl ChangeFeed {
    pub async fn append(
        tx: &mut WriteTx,
        tenant: &TenantId,
        change: &NewChange,
    ) -> Result<ChangeEntry> {
        Self::append_classified(tx, tenant, change, Classification::Unknown).await
    }

    pub async fn append_classified(
        tx: &mut WriteTx,
        tenant: &TenantId,
        change: &NewChange,
        classification: Classification,
    ) -> Result<ChangeEntry> {
        check_dotted("kind", &change.kind)?;
        check_dotted("subject_type", &change.subject_type)?;
        check_text("subject_id", &change.subject_id, 256)?;
        check_opt_text("status", change.status.as_deref(), 64, false)?;
        let recorded_at = tx.now();
        let seq: i64 = sqlx::query_scalar(
            "INSERT INTO change_feed_heads (tenant_id, last_seq) VALUES (?, 1) \
             ON CONFLICT (tenant_id) DO UPDATE SET last_seq = last_seq + 1 RETURNING last_seq",
        )
        .bind(tenant.as_str())
        .fetch_one(tx.conn())
        .await?;
        let entities = serde_json::to_value(&change.entities)
            .map_err(|e| StateError::InvalidRecord(e.to_string()))?;
        sqlx::query(
            "INSERT INTO change_feed \
             (tenant_id, seq, recorded_at, kind, subject_type, subject_id, revision, pack_id, \
              severity, status, min_role, entities, detail, classification) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(tenant.as_str())
        .bind(seq)
        .bind(ts(recorded_at))
        .bind(&change.kind)
        .bind(&change.subject_type)
        .bind(&change.subject_id)
        .bind(change.revision.map(i64::from))
        .bind(change.pack_id.as_ref().map(|p| p.as_str()))
        .bind(change.severity.map(Severity::as_str))
        .bind(&change.status)
        .bind(change.min_role.as_str())
        .bind(canonical_json(&entities))
        .bind(canonical_json(&change.detail))
        .bind(classification.as_str())
        .execute(tx.conn())
        .await?;
        Ok(ChangeEntry {
            seq: to_u64(seq, "seq")?,
            recorded_at,
            kind: change.kind.clone(),
            subject_type: change.subject_type.clone(),
            subject_id: change.subject_id.clone(),
            revision: change.revision,
            pack_id: change.pack_id.clone(),
            severity: change.severity,
            status: change.status.clone(),
            entities: change.entities.clone(),
            min_role: change.min_role,
            detail: change.detail.clone(),
            classification,
        })
    }

    pub async fn read_after<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        cursor: u64,
        limit: u32,
    ) -> Result<FeedRead> {
        let limit = page_limit(limit);
        let mut snap = begin_snapshot(db).await?;
        let head = head_in(&mut snap, tenant).await?;
        let oldest = oldest_in(&mut snap, tenant).await?;
        let available = cursor <= head
            && (cursor == head || oldest.is_some_and(|o| o <= cursor.saturating_add(1)));
        let result = if !available {
            FeedRead::HistoryUnavailable {
                cursor,
                oldest_retained: oldest,
                head,
            }
        } else {
            let mut entries = Vec::new();
            {
                let mut rows = sqlx::query(
                    "SELECT * FROM change_feed WHERE tenant_id = ? AND seq > ? ORDER BY seq LIMIT ?",
                )
                .bind(tenant.as_str())
                .bind(to_i64(cursor, "cursor")?)
                .bind(i64::from(limit))
                .fetch(&mut *snap);
                while let Some(row) = rows.try_next().await? {
                    entries.push(decode(&row)?);
                }
            }
            let next_cursor = entries.last().map_or(cursor, |e| e.seq);
            FeedRead::Entries {
                entries,
                next_cursor,
                head,
            }
        };
        snap.commit().await?;
        Ok(result)
    }

    /// The highest sequence assigned so far (0 if none).
    pub async fn head<D: Db>(db: &mut D, tenant: &TenantId) -> Result<u64> {
        head_in(db.conn(), tenant).await
    }

    /// The oldest sequence still retained, or `None` if the feed is empty.
    pub async fn oldest_retained<D: Db>(db: &mut D, tenant: &TenantId) -> Result<Option<u64>> {
        oldest_in(db.conn(), tenant).await
    }

    pub async fn prune_older_than(
        tx: &mut WriteTx,
        tenant: &TenantId,
        cutoff: DateTime<Utc>,
        limit: u32,
    ) -> Result<u64> {
        let upto: Option<i64> = sqlx::query_scalar(
            "SELECT MAX(seq) FROM change_feed WHERE tenant_id = ? AND recorded_at < ?",
        )
        .bind(tenant.as_str())
        .bind(ts(cutoff))
        .fetch_one(tx.conn())
        .await?;
        match upto {
            Some(upto) => delete_prefix(tx, tenant, upto, limit).await,
            None => Ok(0),
        }
    }

    pub async fn prune_to_count(
        tx: &mut WriteTx,
        tenant: &TenantId,
        keep: u64,
        limit: u32,
    ) -> Result<u64> {
        let head = head_in(tx.conn(), tenant).await?;
        if head <= keep {
            return Ok(0);
        }
        delete_prefix(tx, tenant, to_i64(head - keep, "seq")?, limit).await
    }
}

async fn delete_prefix(tx: &mut WriteTx, tenant: &TenantId, upto: i64, limit: u32) -> Result<u64> {
    let done = sqlx::query(
        "DELETE FROM change_feed WHERE tenant_id = ?1 AND seq IN ( \
           SELECT seq FROM change_feed WHERE tenant_id = ?1 AND seq <= ?2 ORDER BY seq LIMIT ?3)",
    )
    .bind(tenant.as_str())
    .bind(upto)
    .bind(i64::from(limit))
    .execute(tx.conn())
    .await?;
    Ok(done.rows_affected())
}

async fn head_in(conn: &mut sqlx::SqliteConnection, tenant: &TenantId) -> Result<u64> {
    let v: Option<i64> =
        sqlx::query_scalar("SELECT last_seq FROM change_feed_heads WHERE tenant_id = ?")
            .bind(tenant.as_str())
            .fetch_optional(conn)
            .await?;
    to_u64(v.unwrap_or(0), "seq")
}

async fn oldest_in(conn: &mut sqlx::SqliteConnection, tenant: &TenantId) -> Result<Option<u64>> {
    let v: Option<i64> = sqlx::query_scalar("SELECT MIN(seq) FROM change_feed WHERE tenant_id = ?")
        .bind(tenant.as_str())
        .fetch_one(conn)
        .await?;
    v.map(|v| to_u64(v, "seq")).transpose()
}

fn decode(r: &SqliteRow) -> Result<ChangeEntry> {
    let corrupt = |e: sfd_contracts::InvalidId| StateError::Corrupt(e.to_string());
    let severity: Option<String> = r.try_get("severity")?;
    Ok(ChangeEntry {
        seq: to_u64(r.try_get("seq")?, "seq")?,
        recorded_at: time::decode(&r.try_get::<String, _>("recorded_at")?)?,
        kind: r.try_get("kind")?,
        subject_type: r.try_get("subject_type")?,
        subject_id: r.try_get("subject_id")?,
        revision: r
            .try_get::<Option<i64>, _>("revision")?
            .map(|v| {
                u32::try_from(v).map_err(|_| StateError::Corrupt("revision out of range".into()))
            })
            .transpose()?,
        pack_id: r
            .try_get::<Option<String>, _>("pack_id")?
            .map(PackId::new)
            .transpose()
            .map_err(corrupt)?,
        severity: severity
            .map(|s| from_doc::<Severity>(&format!("\"{s}\""), "severity"))
            .transpose()?,
        status: r.try_get("status")?,
        entities: from_doc(&r.try_get::<String, _>("entities")?, "feed entities")?,
        min_role: Role::parse(&r.try_get::<String, _>("min_role")?)?,
        detail: from_doc(&r.try_get::<String, _>("detail")?, "feed detail")?,
        classification: Classification::from_label(&r.try_get::<String, _>("classification")?),
    })
}
