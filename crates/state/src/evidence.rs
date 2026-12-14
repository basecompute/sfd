//! Evidence records, with excerpt expiry and a per-tenant excerpt byte count.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sfd_contracts::canonical::canonical_json;
use sfd_contracts::{
    Evidence, EvidenceAvailability, EvidenceId, Finding, FindingId, Observation, ObservationId,
    TenantId,
};
use sqlx::Row;

use crate::error::{Result, StateError, to_u64};
use crate::records::{check_tenant, from_doc, invalid, json_list, opt_ts, to_doc, ts};
use crate::store::sealed::Sealed;
use crate::store::{Db, WriteTx};

/// Records found for a set of ids, in the requested order, and the ids with no record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceSet {
    pub records: Vec<Evidence>,
    /// Ids with no stored record (never stored, or deleted by [`EvidenceStore::prune_expired`]).
    pub missing: Vec<EvidenceId>,
    pub tombstones: Vec<EvidenceTombstone>,
}

/// What remains of a deleted evidence record (see the module docs).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceTombstone {
    pub evidence_id: EvidenceId,
    pub source_id: String,
    pub content_hash: Option<String>,
    pub retrieved_at: DateTime<Utc>,
    pub expired_at: Option<DateTime<Utc>>,
    pub deleted_at: DateTime<Utc>,
    pub policy: String,
    pub reason: String,
    #[serde(default)]
    pub classification: sfd_contracts::Classification,
}

/// Evidence repository.
#[derive(Debug, Clone, Copy)]
pub struct EvidenceStore;

impl EvidenceStore {
    /// Stores `evidence` inside `tx`.
    pub async fn insert(tx: &mut WriteTx, tenant: &TenantId, evidence: &Evidence) -> Result<bool> {
        check_tenant(tenant, &evidence.tenant_id)?;
        evidence.validate().map_err(invalid)?;
        let excerpt_bytes = excerpt_bytes(evidence);
        let done = sqlx::query(
            "INSERT INTO evidence \
             (tenant_id, evidence_id, source_id, retrieved_at, source_expires_at, availability, \
              excerpt_bytes, expired_at, doc) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) \
             ON CONFLICT (tenant_id, evidence_id) DO NOTHING",
        )
        .bind(tenant.as_str())
        .bind(evidence.evidence_id.as_str())
        .bind(evidence.source_id.as_str())
        .bind(ts(evidence.retrieved_at))
        .bind(opt_ts(evidence.source_expires_at))
        .bind(availability_str(evidence.availability))
        .bind(excerpt_bytes)
        .bind((evidence.availability == EvidenceAvailability::Expired).then(|| ts(tx.now())))
        .bind(to_doc(evidence)?)
        .execute(tx.conn())
        .await?;
        Ok(done.rows_affected() == 1)
    }

    /// One record, with availability evaluated at the store clock's "now".
    pub async fn get<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        id: &EvidenceId,
    ) -> Result<Option<Evidence>> {
        let doc: Option<String> =
            sqlx::query_scalar("SELECT doc FROM evidence WHERE tenant_id = ? AND evidence_id = ?")
                .bind(tenant.as_str())
                .bind(id.as_str())
                .fetch_optional(db.conn())
                .await?;
        let now = db.now();
        doc.map(|d| decode(&d, tenant, now)).transpose()
    }

    /// Several records in the order of `ids` (duplicates collapsed).
    pub async fn get_many<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        ids: &[EvidenceId],
    ) -> Result<EvidenceSet> {
        let now = db.now();
        let rows = sqlx::query(
            "SELECT evidence_id, doc FROM evidence \
             WHERE tenant_id = ? AND evidence_id IN (SELECT value FROM json_each(?))",
        )
        .bind(tenant.as_str())
        .bind(json_list(ids.iter().map(|i| i.as_str())))
        .fetch_all(db.conn())
        .await?;
        let mut found = std::collections::HashMap::new();
        for row in rows {
            let id: String = row.try_get("evidence_id")?;
            found.insert(id, decode(&row.try_get::<String, _>("doc")?, tenant, now)?);
        }
        let mut seen = std::collections::HashSet::new();
        let mut set = EvidenceSet {
            records: Vec::new(),
            missing: Vec::new(),
            tombstones: Vec::new(),
        };
        for id in ids {
            if !seen.insert(id.as_str()) {
                continue;
            }
            match found.remove(id.as_str()) {
                Some(e) => set.records.push(e),
                None => set.missing.push(id.clone()),
            }
        }
        if !set.missing.is_empty() {
            let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
                "SELECT {TOMBSTONE_COLUMNS} FROM evidence_tombstones \
                 WHERE tenant_id = ? AND evidence_id IN (SELECT value FROM json_each(?))"
            )))
            .bind(tenant.as_str())
            .bind(json_list(set.missing.iter().map(|i| i.as_str())))
            .fetch_all(db.conn())
            .await?;
            let mut stones = std::collections::HashMap::new();
            for row in &rows {
                let t = decode_tombstone(row)?;
                stones.insert(t.evidence_id.as_str().to_owned(), t);
            }
            set.tombstones = set
                .missing
                .iter()
                .filter_map(|id| stones.remove(id.as_str()))
                .collect();
        }
        Ok(set)
    }

    /// The tombstone of a deleted record, if retention deleted it.
    pub async fn tombstone<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        id: &EvidenceId,
    ) -> Result<Option<EvidenceTombstone>> {
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {TOMBSTONE_COLUMNS} FROM evidence_tombstones \
             WHERE tenant_id = ? AND evidence_id = ?"
        )))
        .bind(tenant.as_str())
        .bind(id.as_str())
        .fetch_optional(db.conn())
        .await?;
        row.as_ref().map(decode_tombstone).transpose()
    }

    /// The evidence cited by an observation (its `evidence_refs`).
    pub async fn list_for_observation<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        observation_id: &ObservationId,
    ) -> Result<EvidenceSet> {
        let doc: Option<String> = sqlx::query_scalar(
            "SELECT doc FROM observations WHERE tenant_id = ? AND observation_id = ?",
        )
        .bind(tenant.as_str())
        .bind(observation_id.as_str())
        .fetch_optional(db.conn())
        .await?;
        let doc = doc.ok_or_else(|| StateError::NotFound {
            kind: "observation",
            id: observation_id.to_string(),
        })?;
        let obs: Observation = from_doc(&doc, "observation")?;
        Self::get_many(db, tenant, &obs.evidence_refs).await
    }

    /// The evidence cited by a finding's current revision (its `evidence_refs`).
    pub async fn list_for_finding<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        finding_id: &FindingId,
    ) -> Result<EvidenceSet> {
        let doc: Option<String> =
            sqlx::query_scalar("SELECT doc FROM findings WHERE tenant_id = ? AND finding_id = ?")
                .bind(tenant.as_str())
                .bind(finding_id.as_str())
                .fetch_optional(db.conn())
                .await?;
        let doc = doc.ok_or_else(|| StateError::NotFound {
            kind: "finding",
            id: finding_id.to_string(),
        })?;
        let finding: Finding = from_doc(&doc, "finding")?;
        Self::get_many(db, tenant, &finding.evidence_refs).await
    }

    /// Expiry sweep, inside `tx`, for at most `limit` records.
    pub async fn expire_lapsed(
        tx: &mut WriteTx,
        tenant: &TenantId,
        excerpt_retention_cutoff: Option<DateTime<Utc>>,
        limit: u32,
    ) -> Result<u64> {
        Self::expire_lapsed_with(tx, tenant, excerpt_retention_cutoff, false, limit).await
    }

    pub async fn expire_lapsed_with(
        tx: &mut WriteTx,
        tenant: &TenantId,
        excerpt_retention_cutoff: Option<DateTime<Utc>>,
        keep_active_finding_excerpts: bool,
        limit: u32,
    ) -> Result<u64> {
        let now = tx.now();
        let mut candidates: Vec<(String, String, &'static str)> = Vec::new();
        if let Some(cutoff) = excerpt_retention_cutoff {
            let protect = if keep_active_finding_excerpts {
                " AND NOT EXISTS (SELECT 1 FROM finding_evidence fe CROSS JOIN findings f \
                    ON f.tenant_id = fe.tenant_id AND f.finding_id = fe.finding_id \
                  WHERE fe.tenant_id = e.tenant_id AND fe.evidence_id = e.evidence_id \
                    AND f.status IN ('open', 'acknowledged', 'investigating'))"
            } else {
                ""
            };
            let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
                "SELECT e.evidence_id, e.doc FROM evidence e \
                 WHERE e.tenant_id = ? AND e.expired_at IS NULL AND e.retrieved_at < ? \
                   AND e.excerpt_bytes > 0{protect} \
                 LIMIT ?"
            )))
            .bind(tenant.as_str())
            .bind(ts(cutoff))
            .bind(i64::from(limit))
            .fetch_all(tx.conn())
            .await?;
            for r in rows {
                candidates.push((
                    r.try_get("evidence_id")?,
                    r.try_get("doc")?,
                    "excerpt retention lapsed",
                ));
            }
        }
        let remaining = i64::from(limit) - candidates.len() as i64;
        if remaining > 0 {
            let rows = sqlx::query(
                "SELECT evidence_id, doc FROM evidence \
                 WHERE tenant_id = ? AND expired_at IS NULL AND source_expires_at IS NOT NULL \
                   AND source_expires_at <= ? AND excerpt_bytes = 0 \
                 LIMIT ?",
            )
            .bind(tenant.as_str())
            .bind(ts(now))
            .bind(remaining)
            .fetch_all(tx.conn())
            .await?;
            for r in rows {
                candidates.push((
                    r.try_get("evidence_id")?,
                    r.try_get("doc")?,
                    "source data expired",
                ));
            }
        }

        let count = candidates.len() as u64;
        for (id, doc, why) in candidates {
            let mut ev: Evidence = from_doc(&doc, "evidence")?;
            ev.excerpt = None;
            if ev.availability != EvidenceAvailability::Unavailable {
                ev.availability = EvidenceAvailability::Expired;
            }
            ev.availability_note = Some(format!("{why}; marked expired at {}", ts(now)));
            sqlx::query(
                "UPDATE evidence SET doc = ?, availability = ?, excerpt_bytes = 0, expired_at = ? \
                 WHERE tenant_id = ? AND evidence_id = ?",
            )
            .bind(to_doc(&ev)?)
            .bind(availability_str(ev.availability))
            .bind(ts(now))
            .bind(tenant.as_str())
            .bind(&id)
            .execute(tx.conn())
            .await?;
        }
        Ok(count)
    }

    /// Total bytes of stored excerpts (their canonical JSON) for `tenant`.
    pub async fn stored_excerpt_bytes<D: Db>(db: &mut D, tenant: &TenantId) -> Result<u64> {
        let total: i64 = sqlx::query_scalar(
            "SELECT COALESCE(SUM(excerpt_bytes), 0) FROM evidence WHERE tenant_id = ?",
        )
        .bind(tenant.as_str())
        .fetch_one(db.conn())
        .await?;
        to_u64(total, "excerpt bytes")
    }

    pub async fn prune_expired(
        tx: &mut WriteTx,
        tenant: &TenantId,
        cutoff: DateTime<Utc>,
        limit: u32,
    ) -> Result<u64> {
        Self::prune_expired_as(tx, tenant, cutoff, limit, "evidence.prune_expired").await
    }

    /// [`EvidenceStore::prune_expired`] with the policy label recorded in the tombstones.
    pub async fn prune_expired_as(
        tx: &mut WriteTx,
        tenant: &TenantId,
        cutoff: DateTime<Utc>,
        limit: u32,
        policy: &str,
    ) -> Result<u64> {
        let rowids: Vec<i64> = sqlx::query_scalar(
            "SELECT e.rowid FROM evidence e WHERE e.tenant_id = ?1 AND e.expired_at IS NOT NULL \
               AND e.expired_at < ?2 \
               AND NOT EXISTS (SELECT 1 FROM finding_evidence fe \
                               WHERE fe.tenant_id = ?1 AND fe.evidence_id = e.evidence_id) \
             LIMIT ?3",
        )
        .bind(tenant.as_str())
        .bind(ts(cutoff))
        .bind(i64::from(limit))
        .fetch_all(tx.conn())
        .await?;
        delete_with_tombstones(tx, &rowids, policy, "expired and retention lapsed").await
    }

    /// Retention: deletes up to `limit` tombstones written before `cutoff`.
    pub async fn prune_tombstones(
        tx: &mut WriteTx,
        tenant: &TenantId,
        cutoff: DateTime<Utc>,
        limit: u32,
    ) -> Result<u64> {
        let done = sqlx::query(
            "DELETE FROM evidence_tombstones WHERE tenant_id = ?1 AND evidence_id IN ( \
               SELECT evidence_id FROM evidence_tombstones WHERE tenant_id = ?1 AND deleted_at < ?2 \
               LIMIT ?3)",
        )
        .bind(tenant.as_str())
        .bind(ts(cutoff))
        .bind(i64::from(limit))
        .execute(tx.conn())
        .await?;
        Ok(done.rows_affected())
    }
}

const TOMBSTONE_COLUMNS: &str = "evidence_id, source_id, content_hash, retrieved_at, expired_at, \
     deleted_at, policy, reason, classification";

fn decode_tombstone(r: &sqlx::sqlite::SqliteRow) -> Result<EvidenceTombstone> {
    let opt = |v: Option<String>| v.map(|t| crate::time::decode(&t)).transpose();
    Ok(EvidenceTombstone {
        evidence_id: EvidenceId::new(r.try_get::<String, _>("evidence_id")?)
            .map_err(|e| StateError::Corrupt(e.to_string()))?,
        source_id: r.try_get("source_id")?,
        content_hash: r.try_get("content_hash")?,
        retrieved_at: crate::time::decode(&r.try_get::<String, _>("retrieved_at")?)?,
        expired_at: opt(r.try_get("expired_at")?)?,
        deleted_at: crate::time::decode(&r.try_get::<String, _>("deleted_at")?)?,
        policy: r.try_get("policy")?,
        reason: r.try_get("reason")?,
        classification: sfd_contracts::Classification::from_label(
            &r.try_get::<String, _>("classification")?,
        ),
    })
}

/// Deletes the evidence rows `rowids`, writing a tombstone for each first (same transaction).
pub(crate) async fn delete_with_tombstones(
    tx: &mut WriteTx,
    rowids: &[i64],
    policy: &str,
    reason: &str,
) -> Result<u64> {
    if rowids.is_empty() {
        return Ok(0);
    }
    let ids = serde_json::to_string(rowids).map_err(|e| StateError::Corrupt(e.to_string()))?;
    let now = ts(tx.now());
    sqlx::query(
        "INSERT OR REPLACE INTO evidence_tombstones (tenant_id, evidence_id, source_id, \
           content_hash, retrieved_at, expired_at, deleted_at, policy, reason, classification) \
         SELECT tenant_id, evidence_id, source_id, json_extract(doc, '$.content_hash'), \
           retrieved_at, expired_at, ?2, ?3, ?4, \
           CASE json_extract(doc, '$.classification') \
             WHEN 'public' THEN 'public' WHEN 'internal' THEN 'internal' \
             WHEN 'confidential' THEN 'confidential' WHEN 'restricted' THEN 'restricted' \
             ELSE 'unknown' END \
         FROM evidence WHERE rowid IN (SELECT value FROM json_each(?1))",
    )
    .bind(&ids)
    .bind(&now)
    .bind(policy)
    .bind(reason)
    .execute(tx.conn())
    .await?;
    let done = sqlx::query("DELETE FROM evidence WHERE rowid IN (SELECT value FROM json_each(?))")
        .bind(&ids)
        .execute(tx.conn())
        .await?;
    Ok(done.rows_affected())
}

fn excerpt_bytes(e: &Evidence) -> i64 {
    e.excerpt
        .as_ref()
        .map(|x| canonical_json(&x.content).len() as i64)
        .unwrap_or(0)
}

fn availability_str(a: EvidenceAvailability) -> &'static str {
    match a {
        EvidenceAvailability::Available => "available",
        EvidenceAvailability::Partial => "partial",
        EvidenceAvailability::Stale => "stale",
        EvidenceAvailability::Unavailable => "unavailable",
        EvidenceAvailability::Expired => "expired",
    }
}

fn decode(doc: &str, tenant: &TenantId, now: DateTime<Utc>) -> Result<Evidence> {
    let mut e: Evidence = from_doc(doc, "evidence")?;
    check_tenant(tenant, &e.tenant_id)?;
    e.availability = e.availability_at(now);
    Ok(e)
}
