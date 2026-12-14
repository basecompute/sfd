//! Change records (operational context): planned activity reported by a source the administrator
//! trusts for context, with an index of what each record affects.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sfd_contracts::common::{EntityRef, TimeRange};
use sfd_contracts::{ChangeRecord, EffectiveClassification, TenantId};
use sqlx::Row;

use crate::error::Result;
use crate::records::{clearance_rank, from_doc, page_limit, to_doc, ts};
use crate::store::sealed::Sealed;
use crate::store::{Db, WriteTx};

/// Default bound on change records kept per tenant.
pub const DEFAULT_MAX_CHANGE_RECORDS: u32 = 5_000;
/// Largest result of [`ChangeRecords::for_entity`].
pub const MAX_CHANGE_QUERY_LIMIT: u32 = 64;

/// What [`ChangeRecords::upsert`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChangeUpsert {
    pub created: bool,
    pub evicted: u64,
}

/// Keyset position in [`ChangeRecords::list`] (window end, then change id; newest first).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangeCursor {
    pub ends_at: DateTime<Utc>,
    pub change_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangePage {
    pub items: Vec<ChangeRecord>,
    pub next: Option<ChangeCursor>,
}

/// Change-record repository.
#[derive(Debug, Clone, Copy)]
pub struct ChangeRecords;

impl ChangeRecords {
    pub async fn upsert(
        tx: &mut WriteTx,
        tenant: &TenantId,
        record: &ChangeRecord,
        max_rows: u32,
    ) -> Result<ChangeUpsert> {
        let doc = to_doc(record)?;
        let starts = ts(record.starts_at);
        let ends = ts(record.ends_at);
        let existed: Option<i64> = sqlx::query_scalar(
            "SELECT 1 FROM change_records WHERE tenant_id = ? AND change_id = ?",
        )
        .bind(tenant.as_str())
        .bind(&record.change_id)
        .fetch_optional(tx.conn())
        .await?;
        sqlx::query(
            "INSERT INTO change_records \
             (tenant_id, change_id, kind, starts_at, ends_at, source_id, recorded_at, doc) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?) \
             ON CONFLICT (tenant_id, change_id) DO UPDATE SET kind = excluded.kind, \
               starts_at = excluded.starts_at, ends_at = excluded.ends_at, \
               source_id = excluded.source_id, recorded_at = excluded.recorded_at, \
               doc = excluded.doc",
        )
        .bind(tenant.as_str())
        .bind(&record.change_id)
        .bind(record.kind.as_str())
        .bind(&starts)
        .bind(&ends)
        .bind(record.source_id.as_str())
        .bind(ts(tx.now()))
        .bind(&doc)
        .execute(tx.conn())
        .await?;
        sqlx::query("DELETE FROM change_record_targets WHERE tenant_id = ? AND change_id = ?")
            .bind(tenant.as_str())
            .bind(&record.change_id)
            .execute(tx.conn())
            .await?;
        let targets = record
            .entities
            .iter()
            .map(|e| (e.entity_type.as_str(), "exact", e.id.as_str()))
            .chain(
                record
                    .selectors
                    .iter()
                    .map(|s| (s.entity_type.as_str(), "prefix", s.id_prefix.as_str())),
            );
        for (entity_type, kind, value) in targets {
            sqlx::query(
                "INSERT INTO change_record_targets \
                 (tenant_id, entity_type, match_kind, value, change_id, starts_at, ends_at) \
                 VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING",
            )
            .bind(tenant.as_str())
            .bind(entity_type)
            .bind(kind)
            .bind(value)
            .bind(&record.change_id)
            .bind(&starts)
            .bind(&ends)
            .execute(tx.conn())
            .await?;
        }
        let count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM change_records WHERE tenant_id = ?")
                .bind(tenant.as_str())
                .fetch_one(tx.conn())
                .await?;
        let over = count - i64::from(max_rows.max(1));
        let mut evicted = 0;
        if over > 0 {
            evicted = sqlx::query(
                "DELETE FROM change_records WHERE tenant_id = ?1 AND change_id IN ( \
                   SELECT change_id FROM change_records INDEXED BY change_records_by_end \
                   WHERE tenant_id = ?1 ORDER BY ends_at, change_id LIMIT ?2)",
            )
            .bind(tenant.as_str())
            .bind(over)
            .execute(tx.conn())
            .await?
            .rows_affected();
        }
        Ok(ChangeUpsert {
            created: existed.is_none(),
            evicted,
        })
    }

    pub async fn get<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        change_id: &str,
    ) -> Result<Option<ChangeRecord>> {
        let doc: Option<String> = sqlx::query_scalar(
            "SELECT doc FROM change_records WHERE tenant_id = ? AND change_id = ?",
        )
        .bind(tenant.as_str())
        .bind(change_id)
        .fetch_optional(db.conn())
        .await?;
        doc.map(|d| from_doc(&d, "change record")).transpose()
    }

    pub async fn for_entity<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        entity: &EntityRef,
        window: &TimeRange,
        max: Option<EffectiveClassification>,
        limit: u32,
    ) -> Result<(Vec<ChangeRecord>, bool)> {
        let limit = limit.clamp(1, MAX_CHANGE_QUERY_LIMIT);
        let rows = sqlx::query(for_entity_sql())
            .bind(tenant.as_str())
            .bind(entity.entity_type.as_str())
            .bind(entity.id.as_str())
            .bind(ts(window.start))
            .bind(ts(window.end))
            .bind(max.map(clearance_rank))
            .bind(i64::from(limit) * 2 + 2)
            .fetch_all(db.conn())
            .await?;
        let mut out: Vec<ChangeRecord> = Vec::new();
        for r in &rows {
            let rec: ChangeRecord = from_doc(&r.try_get::<String, _>("doc")?, "change record")?;
            if rec.overlaps(window) && rec.covers(entity) {
                out.push(rec);
            }
        }
        let more = out.len() > limit as usize || rows.len() as i64 == i64::from(limit) * 2 + 2;
        out.truncate(limit as usize);
        Ok((out, more))
    }

    /// Change records, latest window end first, keyset-paginated.
    pub async fn list<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        max: Option<EffectiveClassification>,
        before: Option<&ChangeCursor>,
        limit: u32,
    ) -> Result<ChangePage> {
        let limit = page_limit(limit);
        let rows = sqlx::query(list_sql())
            .bind(tenant.as_str())
            .bind(before.map(|c| ts(c.ends_at)))
            .bind(before.map(|c| c.change_id.as_str()))
            .bind(max.map(clearance_rank))
            .bind(i64::from(limit) + 1)
            .fetch_all(db.conn())
            .await?;
        let mut items = rows
            .iter()
            .map(|r| from_doc(&r.try_get::<String, _>("doc")?, "change record"))
            .collect::<Result<Vec<ChangeRecord>>>()?;
        let next = if items.len() > limit as usize {
            items.truncate(limit as usize);
            items.last().map(|c| ChangeCursor {
                ends_at: c.ends_at,
                change_id: c.change_id.clone(),
            })
        } else {
            None
        };
        Ok(ChangePage { items, next })
    }

    pub async fn count<D: Db>(db: &mut D, tenant: &TenantId) -> Result<u64> {
        let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM change_records WHERE tenant_id = ?")
            .bind(tenant.as_str())
            .fetch_one(db.conn())
            .await?;
        Ok(u64::try_from(n).unwrap_or(0))
    }
}

pub(crate) fn for_entity_sql() -> &'static str {
    "SELECT DISTINCT r.doc AS doc, t.starts_at, t.change_id \
     FROM change_record_targets t INDEXED BY change_record_targets_by_type_end \
     JOIN change_records r ON r.tenant_id = t.tenant_id AND r.change_id = t.change_id \
     WHERE t.tenant_id = ?1 AND t.entity_type = ?2 AND t.ends_at >= ?4 AND t.starts_at <= ?5 \
       AND ((t.match_kind = 'exact' AND t.value = ?3) \
         OR (t.match_kind = 'prefix' AND substr(?3, 1, length(t.value)) = t.value)) \
       AND (?6 IS NULL OR r.classification_rank <= ?6) \
     ORDER BY t.starts_at, t.change_id LIMIT ?7"
}

pub(crate) fn list_sql() -> &'static str {
    "SELECT doc FROM change_records INDEXED BY change_records_by_end \
     WHERE tenant_id = ?1 AND (?2 IS NULL OR (ends_at, change_id) < (?2, ?3)) \
       AND (?4 IS NULL OR classification_rank <= ?4) \
     ORDER BY ends_at DESC, change_id DESC LIMIT ?5"
}
