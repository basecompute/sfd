//! The bounded raw-event buffer.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sfd_contracts::canonical::{canonical_json, sha256_hex};
use sfd_contracts::{Classification, TenantId};
use sqlx::Row;
use sqlx::sqlite::SqliteRow;

use crate::error::{Result, StateError};
use crate::records::ts;
use crate::storage::{DataClass, QuotaRefusal, check_admission};
use crate::store::sealed::Sealed;
use crate::store::{Db, WriteTx};
use crate::time;

/// Largest payload accepted, in bytes of canonical JSON.
pub const MAX_RAW_EVENT_BYTES: usize = 256 * 1024;

/// An event to buffer.
#[derive(Debug, Clone, PartialEq)]
pub struct NewRawEvent {
    pub event_id: String,
    pub source_id: String,
    pub event_time: DateTime<Utc>,
    pub classification: Classification,
    pub payload: Value,
}

/// A buffered event.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RawEvent {
    pub event_id: String,
    pub source_id: String,
    pub event_time: DateTime<Utc>,
    pub buffered_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub classification: Classification,
    pub content_hash: String,
    pub payload: Value,
}

/// Result of [`RawEventBuffer::put`].
#[derive(Debug, Clone, PartialEq)]
pub enum RawPut {
    Stored(RawEvent),
    Existing(RawEvent),
    Refused(QuotaRefusal),
}

/// Raw-event buffer repository.
#[derive(Debug, Clone, Copy)]
pub struct RawEventBuffer;

impl RawEventBuffer {
    pub async fn put(
        tx: &mut WriteTx,
        tenant: &TenantId,
        event: &NewRawEvent,
        expires_at: DateTime<Utc>,
    ) -> Result<RawPut> {
        crate::auth::check_text("event id", &event.event_id, 512)?;
        crate::auth::check_text("source id", &event.source_id, 256)?;
        let now = tx.now();
        if expires_at <= now {
            return Err(StateError::InvalidRecord(
                "raw event expires_at must be in the future".into(),
            ));
        }
        if let Some(existing) = get_any(tx, tenant, &event.event_id).await? {
            return Ok(RawPut::Existing(existing));
        }
        let payload = canonical_json(&event.payload);
        if payload.len() > MAX_RAW_EVENT_BYTES {
            return Err(StateError::InvalidRecord(format!(
                "raw event payload is {} bytes, above {MAX_RAW_EVENT_BYTES}",
                payload.len()
            )));
        }
        let quotas = tx.storage.quotas();
        if let Some(refusal) = check_admission(
            tx.conn(),
            &quotas,
            tenant,
            DataClass::RawEvents,
            payload.len() as u64,
        )
        .await?
        {
            tx.storage.refused();
            return Ok(RawPut::Refused(refusal));
        }
        let hash = sha256_hex(payload.as_bytes());
        sqlx::query(
            "INSERT INTO raw_event_buffer (tenant_id, event_id, source_id, event_time, \
               buffered_at, expires_at, classification, content_hash, payload) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(tenant.as_str())
        .bind(&event.event_id)
        .bind(&event.source_id)
        .bind(ts(event.event_time))
        .bind(ts(now))
        .bind(ts(expires_at))
        .bind(classification_str(event.classification))
        .bind(&hash)
        .bind(&payload)
        .execute(tx.conn())
        .await?;
        Ok(RawPut::Stored(RawEvent {
            event_id: event.event_id.clone(),
            source_id: event.source_id.clone(),
            event_time: event.event_time,
            buffered_at: now,
            expires_at,
            classification: event.classification,
            content_hash: hash,
            payload: serde_json::from_str(&payload)
                .map_err(|e| StateError::Corrupt(e.to_string()))?,
        }))
    }

    pub async fn get<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        event_id: &str,
    ) -> Result<Option<RawEvent>> {
        let now = db.now();
        Ok(get_any(db, tenant, event_id)
            .await?
            .filter(|e| e.expires_at > now))
    }

    /// Retention: deletes up to `limit` events whose expiry has passed (store clock).
    pub async fn prune_expired(tx: &mut WriteTx, tenant: &TenantId, limit: u32) -> Result<u64> {
        let now = ts(tx.now());
        let done = sqlx::query(
            "DELETE FROM raw_event_buffer WHERE rowid IN ( \
               SELECT rowid FROM raw_event_buffer WHERE tenant_id = ? AND expires_at <= ? LIMIT ?)",
        )
        .bind(tenant.as_str())
        .bind(now)
        .bind(i64::from(limit))
        .execute(tx.conn())
        .await?;
        Ok(done.rows_affected())
    }
}

async fn get_any<D: Db>(db: &mut D, tenant: &TenantId, event_id: &str) -> Result<Option<RawEvent>> {
    let row = sqlx::query(
        "SELECT event_id, source_id, event_time, buffered_at, expires_at, classification, \
           content_hash, payload FROM raw_event_buffer WHERE tenant_id = ? AND event_id = ?",
    )
    .bind(tenant.as_str())
    .bind(event_id)
    .fetch_optional(db.conn())
    .await?;
    row.as_ref().map(decode).transpose()
}

fn classification_str(c: Classification) -> &'static str {
    match c {
        Classification::Public => "public",
        Classification::Internal => "internal",
        Classification::Confidential => "confidential",
        Classification::Restricted => "restricted",
        Classification::Unknown => "unknown",
    }
}

fn parse_classification(s: &str) -> Classification {
    match s {
        "public" => Classification::Public,
        "internal" => Classification::Internal,
        "confidential" => Classification::Confidential,
        "restricted" => Classification::Restricted,
        _ => Classification::Unknown,
    }
}

fn decode(r: &SqliteRow) -> Result<RawEvent> {
    let t = |name: &str| -> Result<DateTime<Utc>> { time::decode(&r.try_get::<String, _>(name)?) };
    Ok(RawEvent {
        event_id: r.try_get("event_id")?,
        source_id: r.try_get("source_id")?,
        event_time: t("event_time")?,
        buffered_at: t("buffered_at")?,
        expires_at: t("expires_at")?,
        classification: parse_classification(&r.try_get::<String, _>("classification")?),
        content_hash: r.try_get("content_hash")?,
        payload: serde_json::from_str(&r.try_get::<String, _>("payload")?)
            .map_err(|e| StateError::Corrupt(format!("raw event payload: {e}")))?,
    })
}
