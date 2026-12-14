//! Processed-ID dedupe window, for idempotent at-least-once processing.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sfd_contracts::TenantId;
use sqlx::Row;

use crate::error::{Result, StateError};
use crate::store::sealed::Sealed;
use crate::store::{Db, WriteTx};
use crate::time;

/// A remembered ID.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessedId {
    pub tenant_id: TenantId,
    pub scope: String,
    pub id: String,
    pub first_seen_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

/// Processed-ID repository.
#[derive(Debug, Clone, Copy)]
pub struct ProcessedIds;

impl ProcessedIds {
    pub async fn insert_if_absent(
        tx: &mut WriteTx,
        tenant: &TenantId,
        scope: &str,
        id: &str,
        expires_at: DateTime<Utc>,
    ) -> Result<bool> {
        let now = time::encode(tx.now());
        let result = sqlx::query(
            "INSERT INTO processed_ids (tenant_id, scope, id, first_seen_at, expires_at) \
             VALUES (?1, ?2, ?3, ?4, ?5) \
             ON CONFLICT (tenant_id, scope, id) DO UPDATE \
             SET first_seen_at = excluded.first_seen_at, expires_at = excluded.expires_at \
             WHERE processed_ids.expires_at <= ?4",
        )
        .bind(tenant.as_str())
        .bind(scope)
        .bind(id)
        .bind(&now)
        .bind(time::encode(expires_at))
        .execute(tx.conn())
        .await?;
        Ok(result.rows_affected() == 1)
    }

    /// Looks up an entry, expired or not.
    pub async fn get<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        scope: &str,
        id: &str,
    ) -> Result<Option<ProcessedId>> {
        let row = sqlx::query(
            "SELECT tenant_id, first_seen_at, expires_at FROM processed_ids \
             WHERE tenant_id = ? AND scope = ? AND id = ?",
        )
        .bind(tenant.as_str())
        .bind(scope)
        .bind(id)
        .fetch_optional(db.conn())
        .await?;
        row.map(|r| -> Result<ProcessedId> {
            let tenant_id: String = r.try_get("tenant_id")?;
            if tenant_id != tenant.as_str() {
                return Err(StateError::Corrupt(
                    "processed id returned for another tenant".into(),
                ));
            }
            Ok(ProcessedId {
                tenant_id: tenant.clone(),
                scope: scope.to_owned(),
                id: id.to_owned(),
                first_seen_at: time::decode(&r.try_get::<String, _>("first_seen_at")?)?,
                expires_at: time::decode(&r.try_get::<String, _>("expires_at")?)?,
            })
        })
        .transpose()
    }

    pub async fn prune(
        tx: &mut WriteTx,
        tenant: &TenantId,
        horizon: DateTime<Utc>,
        limit: u32,
    ) -> Result<u64> {
        let result = sqlx::query(
            "DELETE FROM processed_ids WHERE rowid IN ( \
               SELECT rowid FROM processed_ids WHERE tenant_id = ? AND expires_at <= ? LIMIT ?)",
        )
        .bind(tenant.as_str())
        .bind(time::encode(horizon))
        .bind(i64::from(limit))
        .execute(tx.conn())
        .await?;
        Ok(result.rows_affected())
    }
}
