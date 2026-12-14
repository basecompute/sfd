//! Durable consumer/source positions.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sfd_contracts::TenantId;
use sqlx::Row;
use sqlx::sqlite::SqliteRow;

use crate::error::{Result, StateError};
use crate::store::sealed::Sealed;
use crate::store::{Db, WriteTx};
use crate::time;

/// A stored position.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Checkpoint {
    pub tenant_id: TenantId,
    pub consumer: String,
    pub partition: String,
    pub position: Vec<u8>,
    pub updated_at: DateTime<Utc>,
}

/// Checkpoint repository.
#[derive(Debug, Clone, Copy)]
pub struct Checkpoints;

impl Checkpoints {
    pub async fn put(
        tx: &mut WriteTx,
        tenant: &TenantId,
        consumer: &str,
        partition: &str,
        position: &[u8],
    ) -> Result<Checkpoint> {
        let updated_at = tx.now();
        sqlx::query(
            "INSERT INTO checkpoints (tenant_id, consumer, partition, position, updated_at) \
             VALUES (?, ?, ?, ?, ?) \
             ON CONFLICT (tenant_id, consumer, partition) \
             DO UPDATE SET position = excluded.position, updated_at = excluded.updated_at",
        )
        .bind(tenant.as_str())
        .bind(consumer)
        .bind(partition)
        .bind(position)
        .bind(time::encode(updated_at))
        .execute(tx.conn())
        .await?;
        Ok(Checkpoint {
            tenant_id: tenant.clone(),
            consumer: consumer.to_owned(),
            partition: partition.to_owned(),
            position: position.to_vec(),
            updated_at,
        })
    }

    pub async fn get<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        consumer: &str,
        partition: &str,
    ) -> Result<Option<Checkpoint>> {
        let row = sqlx::query(
            "SELECT tenant_id, consumer, partition, position, updated_at FROM checkpoints \
             WHERE tenant_id = ? AND consumer = ? AND partition = ?",
        )
        .bind(tenant.as_str())
        .bind(consumer)
        .bind(partition)
        .fetch_optional(db.conn())
        .await?;
        row.map(|r| decode(&r, tenant)).transpose()
    }

    /// All partitions of a consumer, ordered by partition.
    pub async fn list<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        consumer: &str,
    ) -> Result<Vec<Checkpoint>> {
        let rows = sqlx::query(
            "SELECT tenant_id, consumer, partition, position, updated_at FROM checkpoints \
             WHERE tenant_id = ? AND consumer = ? ORDER BY partition",
        )
        .bind(tenant.as_str())
        .bind(consumer)
        .fetch_all(db.conn())
        .await?;
        rows.iter().map(|r| decode(r, tenant)).collect()
    }
}

fn decode(row: &SqliteRow, tenant: &TenantId) -> Result<Checkpoint> {
    let tenant_id: String = row.try_get("tenant_id")?;
    if tenant_id != tenant.as_str() {
        return Err(StateError::Corrupt(
            "checkpoint row returned for another tenant".into(),
        ));
    }
    Ok(Checkpoint {
        tenant_id: tenant.clone(),
        consumer: row.try_get("consumer")?,
        partition: row.try_get("partition")?,
        position: row.try_get("position")?,
        updated_at: time::decode(&row.try_get::<String, _>("updated_at")?)?,
    })
}
