//! Hash-chained, append-only audit log.

use chrono::{DateTime, Utc};
use futures::TryStreamExt;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sfd_contracts::TenantId;
use sfd_contracts::canonical::canonical_json;
use sha2::{Digest, Sha256};
use sqlx::Row;
use sqlx::sqlite::SqliteRow;

use crate::error::{Result, StateError, to_i64, to_u64};
use crate::store::sealed::Sealed;
use crate::store::{Db, WriteTx, begin_snapshot};
use crate::time;

/// `prev_hash` of the first record in a chain.
pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

const DOMAIN_TAG: &[u8] = b"SFD-AUDIT-V1";

/// The fields covered by a record hash, as stored.
#[derive(Debug, Clone, Copy)]
pub struct AuditHashInput<'a> {
    pub tenant_id: &'a str,
    pub seq: u64,
    pub recorded_at: &'a str,
    pub actor: &'a str,
    pub action: &'a str,
    pub target: &'a str,
    pub detail: &'a str,
    pub prev_hash: &'a str,
}

impl AuditHashInput<'_> {
    /// The exact byte string that is hashed (see the module docs).
    pub fn preimage(&self) -> Vec<u8> {
        let fields = [
            self.tenant_id,
            self.recorded_at,
            self.actor,
            self.action,
            self.target,
            self.detail,
            self.prev_hash,
        ];
        let mut out = Vec::with_capacity(
            DOMAIN_TAG.len() + 8 + fields.iter().map(|f| 8 + f.len()).sum::<usize>(),
        );
        out.extend_from_slice(DOMAIN_TAG);
        out.extend_from_slice(&self.seq.to_be_bytes());
        for field in fields {
            out.extend_from_slice(&(field.len() as u64).to_be_bytes());
            out.extend_from_slice(field.as_bytes());
        }
        out
    }

    /// Lowercase hex SHA-256 of [`Self::preimage`].
    pub fn hash_hex(&self) -> String {
        hex::encode(Sha256::digest(self.preimage()))
    }
}

/// An audit record to append.
#[derive(Debug, Clone, PartialEq)]
pub struct NewAuditRecord {
    pub actor: String,
    pub action: String,
    pub target: String,
    pub detail: Value,
}

impl NewAuditRecord {
    pub fn new(
        actor: impl Into<String>,
        action: impl Into<String>,
        target: impl Into<String>,
        detail: Value,
    ) -> Self {
        Self {
            actor: actor.into(),
            action: action.into(),
            target: target.into(),
            detail,
        }
    }
}

/// A stored audit record.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuditRecord {
    pub tenant_id: TenantId,
    pub seq: u64,
    pub recorded_at: DateTime<Utc>,
    pub actor: String,
    pub action: String,
    pub target: String,
    pub detail: Value,
    pub prev_hash: String,
    pub hash: String,
}

/// Filters for [`AuditLog::list_desc`]; `None` matches everything.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditFilter {
    pub actor: Option<String>,
    pub action_prefix: Option<String>,
    pub target: Option<String>,
    pub from: Option<DateTime<Utc>>,
    pub to: Option<DateTime<Utc>>,
}

/// Newest first.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuditPage {
    pub items: Vec<AuditRecord>,
    pub next_before: Option<u64>,
}

/// Latest record of a chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainHead {
    pub seq: u64,
    pub hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditAnchor {
    pub seq: u64,
    pub hash: String,
    pub anchor_recorded_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub policy: String,
    pub pruned_total: u64,
}

/// Result of [`AuditLog::prune_before`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditPrune {
    pub deleted: u64,
    pub anchor: Option<AuditAnchor>,
}

/// Result of [`AuditLog::verify_chain`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ChainStatus {
    Intact {
        records: u64,
        head: Option<ChainHead>,
    },
    Broken {
        seq: u64,
        reason: BreakReason,
    },
}

impl ChainStatus {
    pub fn is_intact(&self) -> bool {
        matches!(self, ChainStatus::Intact { .. })
    }
}

/// Why verification failed at a sequence number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BreakReason {
    Missing,
    PrevHashMismatch,
    HashMismatch,
    HeadMismatch,
}

/// Audit log repository.
#[derive(Debug, Clone, Copy)]
pub struct AuditLog;

impl AuditLog {
    /// Appends a record to `tenant`'s chain inside `tx`.
    pub async fn append(
        tx: &mut WriteTx,
        tenant: &TenantId,
        record: NewAuditRecord,
    ) -> Result<AuditRecord> {
        let recorded_at = tx.now();
        let conn = tx.conn();
        let head = sqlx::query("SELECT last_seq, last_hash FROM audit_heads WHERE tenant_id = ?")
            .bind(tenant.as_str())
            .fetch_optional(&mut *conn)
            .await?;
        let (prev_seq, prev_hash) = match head {
            Some(row) => (
                to_u64(row.try_get("last_seq")?, "seq")?,
                row.try_get::<String, _>("last_hash")?,
            ),
            None => (0, GENESIS_HASH.to_owned()),
        };
        let seq = prev_seq + 1;
        let seq_i64 = to_i64(seq, "audit sequence")?;
        let recorded_at_text = time::encode(recorded_at);
        let detail_text = canonical_json(&record.detail);
        let hash = AuditHashInput {
            tenant_id: tenant.as_str(),
            seq,
            recorded_at: &recorded_at_text,
            actor: &record.actor,
            action: &record.action,
            target: &record.target,
            detail: &detail_text,
            prev_hash: &prev_hash,
        }
        .hash_hex();

        let (mac, key_id) = match &tx.audit_key {
            Some(k) => (
                Some(k.mac(tenant.as_str(), seq, &hash)),
                Some(k.key_id().to_owned()),
            ),
            None => (None, None),
        };
        let conn = tx.conn();
        sqlx::query(
            "INSERT INTO audit_log \
             (tenant_id, seq, recorded_at, actor, action, target, detail, prev_hash, hash, mac, \
              key_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(tenant.as_str())
        .bind(seq_i64)
        .bind(&recorded_at_text)
        .bind(&record.actor)
        .bind(&record.action)
        .bind(&record.target)
        .bind(&detail_text)
        .bind(&prev_hash)
        .bind(&hash)
        .bind(&mac)
        .bind(&key_id)
        .execute(&mut *conn)
        .await?;
        sqlx::query(
            "INSERT INTO audit_heads (tenant_id, last_seq, last_hash) VALUES (?, ?, ?) \
             ON CONFLICT (tenant_id) DO UPDATE SET last_seq = excluded.last_seq, last_hash = excluded.last_hash",
        )
        .bind(tenant.as_str())
        .bind(seq_i64)
        .bind(&hash)
        .execute(&mut *conn)
        .await?;

        Ok(AuditRecord {
            tenant_id: tenant.clone(),
            seq,
            recorded_at,
            actor: record.actor,
            action: record.action,
            target: record.target,
            detail: record.detail,
            prev_hash,
            hash,
        })
    }

    /// Fetches one record.
    pub async fn get<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        seq: u64,
    ) -> Result<Option<AuditRecord>> {
        let row = sqlx::query(
            "SELECT tenant_id, seq, recorded_at, actor, action, target, detail, prev_hash, hash \
             FROM audit_log WHERE tenant_id = ? AND seq = ?",
        )
        .bind(tenant.as_str())
        .bind(to_i64(seq, "audit sequence")?)
        .fetch_optional(db.conn())
        .await?;
        row.map(|r| decode_record(&r, tenant)).transpose()
    }

    pub async fn head<D: Db>(db: &mut D, tenant: &TenantId) -> Result<Option<ChainHead>> {
        let row = sqlx::query("SELECT last_seq, last_hash FROM audit_heads WHERE tenant_id = ?")
            .bind(tenant.as_str())
            .fetch_optional(db.conn())
            .await?;
        row.map(|r| -> Result<ChainHead> {
            Ok(ChainHead {
                seq: to_u64(r.try_get("last_seq")?, "seq")?,
                hash: r.try_get("last_hash")?,
            })
        })
        .transpose()
    }

    pub async fn list_desc<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        filter: &AuditFilter,
        before: Option<u64>,
        limit: u32,
    ) -> Result<AuditPage> {
        let limit = limit.clamp(1, 1000);
        // Only the filters that are present become predicates (fixed SQL fragments, values bound),
        // so SQLite can use the matching index instead of scanning the chain.
        enum Arg {
            Text(String),
            Int(i64),
        }
        let mut sql = String::from(
            "SELECT tenant_id, seq, recorded_at, actor, action, target, detail, prev_hash, hash \
             FROM audit_log WHERE tenant_id = ?",
        );
        let mut args = vec![Arg::Text(tenant.as_str().to_owned())];
        if let Some(actor) = &filter.actor {
            sql.push_str(" AND actor = ?");
            args.push(Arg::Text(actor.clone()));
        }
        if let Some(prefix) = &filter.action_prefix {
            sql.push_str(" AND action >= ?");
            args.push(Arg::Text(prefix.clone()));
            if let Some(end) = crate::records::prefix_successor(prefix) {
                sql.push_str(" AND action < ?");
                args.push(Arg::Text(end));
            }
        }
        if let Some(target) = &filter.target {
            sql.push_str(" AND target = ?");
            args.push(Arg::Text(target.clone()));
        }
        if let Some(from) = filter.from {
            sql.push_str(" AND recorded_at >= ?");
            args.push(Arg::Text(time::encode(from)));
        }
        if let Some(to) = filter.to {
            sql.push_str(" AND recorded_at < ?");
            args.push(Arg::Text(time::encode(to)));
        }
        if let Some(before) = before {
            sql.push_str(" AND seq < ?");
            args.push(Arg::Int(to_i64(before, "audit sequence")?));
        }
        sql.push_str(" ORDER BY seq DESC LIMIT ?");
        args.push(Arg::Int(i64::from(limit) + 1));
        let mut q = sqlx::query(sqlx::AssertSqlSafe(sql));
        for a in args {
            q = match a {
                Arg::Text(v) => q.bind(v),
                Arg::Int(v) => q.bind(v),
            };
        }
        let rows = q.fetch_all(db.conn()).await?;
        let mut items = rows
            .iter()
            .map(|r| decode_record(r, tenant))
            .collect::<Result<Vec<_>>>()?;
        let next_before = if items.len() > limit as usize {
            items.truncate(limit as usize);
            items.last().map(|r| r.seq)
        } else {
            None
        };
        Ok(AuditPage { items, next_before })
    }

    /// Records with `seq > after_seq`, ascending, at most `limit` (clamped to 1..=1000).
    pub async fn list<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        after_seq: u64,
        limit: u32,
    ) -> Result<Vec<AuditRecord>> {
        let rows = sqlx::query(
            "SELECT tenant_id, seq, recorded_at, actor, action, target, detail, prev_hash, hash \
             FROM audit_log WHERE tenant_id = ? AND seq > ? ORDER BY seq LIMIT ?",
        )
        .bind(tenant.as_str())
        .bind(to_i64(after_seq, "audit sequence")?)
        .bind(i64::from(limit.clamp(1, 1000)))
        .fetch_all(db.conn())
        .await?;
        rows.iter().map(|r| decode_record(r, tenant)).collect()
    }

    /// The tenant's retention anchor, if retention or a purge has removed records.
    pub async fn anchor<D: Db>(db: &mut D, tenant: &TenantId) -> Result<Option<AuditAnchor>> {
        anchor_in(db.conn(), tenant).await
    }

    pub async fn prune_before(
        tx: &mut WriteTx,
        tenant: &TenantId,
        cutoff: DateTime<Utc>,
        keep_min: u64,
        limit: u32,
        policy: &str,
    ) -> Result<AuditPrune> {
        let now = tx.now();
        let anchor = anchor_in(tx.conn(), tenant).await?;
        let base = anchor.as_ref().map_or(0, |a| a.seq);
        let Some(head) = Self::head(tx, tenant).await? else {
            return Ok(AuditPrune { deleted: 0, anchor });
        };
        let mut upto = head
            .seq
            .saturating_sub(keep_min)
            .min(base + u64::from(limit));
        let first_kept: Option<i64> = sqlx::query_scalar(
            "SELECT MIN(seq) FROM audit_log WHERE tenant_id = ? AND seq > ? AND recorded_at >= ?",
        )
        .bind(tenant.as_str())
        .bind(to_i64(base, "audit sequence")?)
        .bind(time::encode(cutoff))
        .fetch_one(tx.conn())
        .await?;
        if let Some(k) = first_kept {
            upto = upto.min(to_u64(k, "seq")?.saturating_sub(1));
        }
        if upto <= base {
            return Ok(AuditPrune { deleted: 0, anchor });
        }
        let mut expected = base + 1;
        let mut prev = anchor
            .as_ref()
            .map_or_else(|| GENESIS_HASH.to_owned(), |a| a.hash.clone());
        let mut last_recorded_at = String::new();
        {
            let mut rows = sqlx::query(
                "SELECT seq, recorded_at, actor, action, target, detail, prev_hash, hash \
                 FROM audit_log WHERE tenant_id = ? AND seq > ? AND seq <= ? ORDER BY seq",
            )
            .bind(tenant.as_str())
            .bind(to_i64(base, "audit sequence")?)
            .bind(to_i64(upto, "audit sequence")?)
            .fetch(tx.conn());
            while let Some(row) = rows.try_next().await? {
                let seq = to_u64(row.try_get("seq")?, "seq")?;
                let stored_prev: String = row.try_get("prev_hash")?;
                let stored_hash: String = row.try_get("hash")?;
                let recorded_at: String = row.try_get("recorded_at")?;
                let actor: String = row.try_get("actor")?;
                let action: String = row.try_get("action")?;
                let target: String = row.try_get("target")?;
                let detail: String = row.try_get("detail")?;
                let computed = AuditHashInput {
                    tenant_id: tenant.as_str(),
                    seq,
                    recorded_at: &recorded_at,
                    actor: &actor,
                    action: &action,
                    target: &target,
                    detail: &detail,
                    prev_hash: &stored_prev,
                }
                .hash_hex();
                if seq != expected || stored_prev != prev || computed != stored_hash {
                    return Err(StateError::Corrupt(format!(
                        "audit chain of tenant {tenant} fails verification at seq {expected}; \
                         refusing to prune it"
                    )));
                }
                prev = stored_hash;
                last_recorded_at = recorded_at;
                expected += 1;
            }
        }
        if expected != upto + 1 {
            return Err(StateError::Corrupt(format!(
                "audit chain of tenant {tenant} is missing seq {expected}; refusing to prune it"
            )));
        }
        let deleted = upto - base;
        let (anchor_mac, anchor_key_id): (Option<String>, Option<String>) =
            sqlx::query_as("SELECT mac, key_id FROM audit_log WHERE tenant_id = ? AND seq = ?")
                .bind(tenant.as_str())
                .bind(to_i64(upto, "audit sequence")?)
                .fetch_one(tx.conn())
                .await?;
        let pruned_total = anchor.as_ref().map_or(0, |a| a.pruned_total) + deleted;
        sqlx::query(
            "INSERT INTO audit_anchors (tenant_id, anchor_seq, anchor_hash, anchor_recorded_at, \
               updated_at, policy, pruned_total, anchor_mac, anchor_key_id) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9) \
             ON CONFLICT (tenant_id) DO UPDATE SET anchor_seq = ?2, anchor_hash = ?3, \
               anchor_recorded_at = ?4, updated_at = ?5, policy = ?6, pruned_total = ?7, \
               anchor_mac = ?8, anchor_key_id = ?9",
        )
        .bind(tenant.as_str())
        .bind(to_i64(upto, "audit sequence")?)
        .bind(&prev)
        .bind(&last_recorded_at)
        .bind(time::encode(now))
        .bind(policy)
        .bind(to_i64(pruned_total, "audit pruned total")?)
        .bind(&anchor_mac)
        .bind(&anchor_key_id)
        .execute(tx.conn())
        .await?;
        let done =
            sqlx::query("DELETE FROM audit_log WHERE tenant_id = ? AND seq > ? AND seq <= ?")
                .bind(tenant.as_str())
                .bind(to_i64(base, "audit sequence")?)
                .bind(to_i64(upto, "audit sequence")?)
                .execute(tx.conn())
                .await?;
        debug_assert_eq!(done.rows_affected(), deleted);
        Ok(AuditPrune {
            deleted,
            anchor: anchor_in(tx.conn(), tenant).await?,
        })
    }

    /// Verifies `tenant`'s whole chain in one consistent snapshot, streaming the records.
    pub async fn verify_chain<D: Db>(db: &mut D, tenant: &TenantId) -> Result<ChainStatus> {
        let mut snap = begin_snapshot(db).await?;
        let anchor = anchor_in(&mut snap, tenant).await?;

        let head = sqlx::query("SELECT last_seq, last_hash FROM audit_heads WHERE tenant_id = ?")
            .bind(tenant.as_str())
            .fetch_optional(&mut *snap)
            .await?
            .map(|row| -> Result<ChainHead> {
                Ok(ChainHead {
                    seq: to_u64(row.try_get("last_seq")?, "seq")?,
                    hash: row.try_get("last_hash")?,
                })
            })
            .transpose()?;

        let base = anchor.as_ref().map_or(0, |a| a.seq);
        let mut expected_seq: u64 = base + 1;
        let mut prev_hash = anchor
            .as_ref()
            .map_or_else(|| GENESIS_HASH.to_owned(), |a| a.hash.clone());
        let mut broken = None;
        {
            let mut rows = sqlx::query(
                "SELECT seq, recorded_at, actor, action, target, detail, prev_hash, hash \
                 FROM audit_log WHERE tenant_id = ? AND seq > ? ORDER BY seq",
            )
            .bind(tenant.as_str())
            .bind(to_i64(base, "audit sequence")?)
            .fetch(&mut *snap);
            while let Some(row) = rows.try_next().await? {
                let seq: i64 = row.try_get("seq")?;
                let seq = to_u64(seq, "seq")?;
                if seq != expected_seq {
                    broken = Some((expected_seq, BreakReason::Missing));
                    break;
                }
                let stored_prev: String = row.try_get("prev_hash")?;
                let stored_hash: String = row.try_get("hash")?;
                if stored_prev != prev_hash {
                    broken = Some((seq, BreakReason::PrevHashMismatch));
                    break;
                }
                let recorded_at: String = row.try_get("recorded_at")?;
                let actor: String = row.try_get("actor")?;
                let action: String = row.try_get("action")?;
                let target: String = row.try_get("target")?;
                let detail: String = row.try_get("detail")?;
                let computed = AuditHashInput {
                    tenant_id: tenant.as_str(),
                    seq,
                    recorded_at: &recorded_at,
                    actor: &actor,
                    action: &action,
                    target: &target,
                    detail: &detail,
                    prev_hash: &stored_prev,
                }
                .hash_hex();
                if computed != stored_hash {
                    broken = Some((seq, BreakReason::HashMismatch));
                    break;
                }
                prev_hash = stored_hash;
                expected_seq += 1;
            }
        }
        snap.commit().await?;

        if let Some((seq, reason)) = broken {
            return Ok(ChainStatus::Broken { seq, reason });
        }
        let last_seq = expected_seq - 1;
        let records = last_seq - base;
        let last = (last_seq > 0).then_some(ChainHead {
            seq: last_seq,
            hash: prev_hash,
        });
        match (&head, &last) {
            (None, None) => Ok(ChainStatus::Intact {
                records,
                head: None,
            }),
            (Some(h), Some(l)) if h == l => Ok(ChainStatus::Intact {
                records,
                head: last,
            }),
            (Some(h), _) if h.seq > last_seq => Ok(ChainStatus::Broken {
                seq: last_seq + 1,
                reason: BreakReason::Missing,
            }),
            (Some(h), Some(_)) if h.seq < last_seq => Ok(ChainStatus::Broken {
                seq: h.seq + 1,
                reason: BreakReason::HeadMismatch,
            }),
            (Some(h), _) => Ok(ChainStatus::Broken {
                seq: h.seq,
                reason: BreakReason::HeadMismatch,
            }),
            (None, Some(_)) => Ok(ChainStatus::Broken {
                seq: base + 1,
                reason: BreakReason::HeadMismatch,
            }),
        }
    }
}

async fn anchor_in(
    conn: &mut sqlx::SqliteConnection,
    tenant: &TenantId,
) -> Result<Option<AuditAnchor>> {
    let row = sqlx::query(
        "SELECT anchor_seq, anchor_hash, anchor_recorded_at, updated_at, policy, pruned_total \
         FROM audit_anchors WHERE tenant_id = ?",
    )
    .bind(tenant.as_str())
    .fetch_optional(conn)
    .await?;
    row.map(|r| -> Result<AuditAnchor> {
        Ok(AuditAnchor {
            seq: to_u64(r.try_get("anchor_seq")?, "seq")?,
            hash: r.try_get("anchor_hash")?,
            anchor_recorded_at: time::decode(&r.try_get::<String, _>("anchor_recorded_at")?)?,
            updated_at: time::decode(&r.try_get::<String, _>("updated_at")?)?,
            policy: r.try_get("policy")?,
            pruned_total: to_u64(r.try_get("pruned_total")?, "pruned total")?,
        })
    })
    .transpose()
}

fn decode_record(row: &SqliteRow, tenant: &TenantId) -> Result<AuditRecord> {
    let tenant_id: String = row.try_get("tenant_id")?;
    if tenant_id != tenant.as_str() {
        return Err(StateError::Corrupt(
            "audit row returned for another tenant".into(),
        ));
    }
    let detail: String = row.try_get("detail")?;
    Ok(AuditRecord {
        tenant_id: tenant.clone(),
        seq: to_u64(row.try_get("seq")?, "seq")?,
        recorded_at: time::decode(&row.try_get::<String, _>("recorded_at")?)?,
        actor: row.try_get("actor")?,
        action: row.try_get("action")?,
        target: row.try_get("target")?,
        detail: serde_json::from_str(&detail)
            .map_err(|e| StateError::Corrupt(format!("audit detail is not JSON: {e}")))?,
        prev_hash: row.try_get("prev_hash")?,
        hash: row.try_get("hash")?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_encoding_is_pinned() {
        let detail = canonical_json(&serde_json::json!({"s": "é\n", "b": 0.5, "a": 1.0}));
        assert_eq!(detail, "{\"a\":1,\"b\":0.5,\"s\":\"é\\n\"}");
        let input = AuditHashInput {
            tenant_id: "t1",
            seq: 1,
            recorded_at: "2026-01-01T00:00:00.000000000Z",
            actor: "alice",
            action: "config.commit",
            target: "config/revision/1",
            detail: &detail,
            prev_hash: GENESIS_HASH,
        };

        let mut expected = Vec::new();
        expected.extend_from_slice(b"SFD-AUDIT-V1");
        expected.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 1]);
        for field in [
            "t1",
            "2026-01-01T00:00:00.000000000Z",
            "alice",
            "config.commit",
            "config/revision/1",
            "{\"a\":1,\"b\":0.5,\"s\":\"é\\n\"}",
            GENESIS_HASH,
        ] {
            expected.extend_from_slice(&(field.len() as u64).to_be_bytes());
            expected.extend_from_slice(field.as_bytes());
        }
        assert_eq!(input.preimage(), expected);
        assert_eq!(input.hash_hex(), GOLDEN);
    }

    const GOLDEN: &str = "969c10a3a0727b9ece96f1b74a28d487e54f42c4c2b1e61d38431d6de02864b3";

    #[test]
    fn every_field_affects_the_hash() {
        let base = AuditHashInput {
            tenant_id: "t1",
            seq: 7,
            recorded_at: "2026-01-01T00:00:00.000000000Z",
            actor: "a",
            action: "b",
            target: "c",
            detail: "{}",
            prev_hash: GENESIS_HASH,
        };
        let h = base.hash_hex();
        assert_ne!(
            h,
            AuditHashInput {
                tenant_id: "t2",
                ..base
            }
            .hash_hex()
        );
        assert_ne!(h, AuditHashInput { seq: 8, ..base }.hash_hex());
        assert_ne!(
            h,
            AuditHashInput {
                recorded_at: "2026-01-01T00:00:00.000000001Z",
                ..base
            }
            .hash_hex()
        );
        assert_ne!(h, AuditHashInput { actor: "x", ..base }.hash_hex());
        assert_ne!(
            h,
            AuditHashInput {
                action: "x",
                ..base
            }
            .hash_hex()
        );
        assert_ne!(
            h,
            AuditHashInput {
                target: "x",
                ..base
            }
            .hash_hex()
        );
        assert_ne!(
            h,
            AuditHashInput {
                detail: "[]",
                ..base
            }
            .hash_hex()
        );
        assert_ne!(
            AuditHashInput {
                actor: "ab",
                action: "",
                ..base
            }
            .hash_hex(),
            AuditHashInput {
                actor: "a",
                action: "b",
                ..base
            }
            .hash_hex()
        );
    }
}
