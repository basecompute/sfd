//! Knowledge datasets, the cache of live lookups, and environment facts (migration 0019).

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sfd_contracts::common::EntityRef;
use sfd_contracts::{Classification, EffectiveClassification, TenantId};
use sqlx::Row;

use crate::auth::check_text;
use crate::error::{Result, StateError};
use crate::records::{
    clearance_rank, from_doc, new_id, opt_ts, page_limit, parse_opt_ts, to_doc, ts,
};
use crate::store::sealed::Sealed;
use crate::store::{Db, Store, WriteTx};
use crate::time;

pub const MAX_KNOWLEDGE_LOOKUP_LIMIT: u32 = 64;
pub const MAX_KNOWLEDGE_KEY_BYTES: usize = 512;
pub const MAX_KNOWLEDGE_RECORD_BYTES: usize = 64 * 1024;
pub const DEFAULT_MAX_CACHE_ROWS: u32 = 50_000;
pub const DEFAULT_MAX_ENVIRONMENT_FACTS: u32 = 5_000;
pub const MAX_FACT_STATEMENT_CHARS: usize = 500;
/// The shortest `prefix` scope, as for change-record selectors.
pub const MIN_FACT_PREFIX_CHARS: usize = sfd_contracts::ops_change::MIN_PREFIX_CHARS;
pub const MAX_FACT_QUERY_LIMIT: u32 = 32;

const OWNER: &str = "knowledge.load";

#[derive(Debug, Clone, PartialEq)]
pub struct NewKnowledgeRecord {
    pub kind: String,
    pub key: String,
    pub lookup_keys: Vec<String>,
    pub data: Value,
    pub classification: Classification,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KnowledgeRecord {
    pub source_id: String,
    pub kind: String,
    pub key: String,
    pub data: Value,
    pub classification: Classification,
    pub loaded_at: DateTime<Utc>,
}

#[derive(Serialize, Deserialize)]
struct RecordDoc {
    data: Value,
    classification: Classification,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnowledgeSourceState {
    pub source_id: String,
    pub kind: String,
    pub loaded_at: Option<DateTime<Utc>>,
    pub records: u64,
    pub content_hash: Option<String>,
    pub origin: Option<String>,
    pub last_attempt_at: Option<DateTime<Utc>>,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CachedLookup {
    pub hit: bool,
    pub data: Value,
    pub classification: Classification,
    pub fetched_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KnowledgeLoad {
    pub records: u64,
    pub removed: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct KnowledgeStore;

fn check_key(what: &str, k: &str) -> Result<()> {
    if k.is_empty() || k.len() > MAX_KNOWLEDGE_KEY_BYTES {
        return Err(StateError::InvalidRecord(format!(
            "knowledge {what} must be 1-{MAX_KNOWLEDGE_KEY_BYTES} bytes"
        )));
    }
    Ok(())
}

impl KnowledgeStore {
    #[allow(clippy::too_many_arguments)]
    pub async fn load(
        store: &Store,
        tenant: &TenantId,
        source_id: &str,
        kind: &str,
        origin: &str,
        content_hash: Option<&str>,
        records: &[NewKnowledgeRecord],
        batch: usize,
    ) -> Result<KnowledgeLoad> {
        check_text("knowledge source id", source_id, 128)?;
        let mut docs = Vec::with_capacity(records.len());
        for r in records {
            check_key("record kind", &r.kind)?;
            check_key("record key", &r.key)?;
            for k in &r.lookup_keys {
                check_key("lookup key", k)?;
            }
            let doc = to_doc(&RecordDoc {
                data: r.data.clone(),
                classification: r.classification,
            })?;
            if doc.len() > MAX_KNOWLEDGE_RECORD_BYTES {
                return Err(StateError::InvalidRecord(format!(
                    "knowledge record {:?} is larger than {MAX_KNOWLEDGE_RECORD_BYTES} bytes",
                    r.key
                )));
            }
            docs.push(doc);
        }
        let batch = batch.clamp(1, 5_000);
        let generation: i64 = {
            let mut tx = store.begin_write_as(OWNER).await?;
            let now = ts(tx.now());
            sqlx::query(
                "INSERT INTO knowledge_sources (tenant_id, source_id, kind, generation, last_attempt_at) \
                 VALUES (?, ?, ?, 1, ?) \
                 ON CONFLICT (tenant_id, source_id) DO UPDATE SET kind = excluded.kind, \
                   generation = generation + 1, last_attempt_at = excluded.last_attempt_at",
            )
            .bind(tenant.as_str())
            .bind(source_id)
            .bind(kind)
            .bind(&now)
            .execute(tx.conn())
            .await?;
            let g = sqlx::query_scalar(
                "SELECT generation FROM knowledge_sources WHERE tenant_id = ? AND source_id = ?",
            )
            .bind(tenant.as_str())
            .bind(source_id)
            .fetch_one(tx.conn())
            .await?;
            tx.commit().await?;
            g
        };
        for (chunk, chunk_docs) in records.chunks(batch).zip(docs.chunks(batch)) {
            let mut tx = store.begin_write_as(OWNER).await?;
            let now = ts(tx.now());
            for (r, doc) in chunk.iter().zip(chunk_docs) {
                sqlx::query(
                    "INSERT INTO knowledge_records \
                     (tenant_id, source_id, record_kind, record_key, loaded_at, generation, doc) \
                     VALUES (?, ?, ?, ?, ?, ?, ?) \
                     ON CONFLICT (tenant_id, source_id, record_kind, record_key) DO UPDATE SET \
                       loaded_at = excluded.loaded_at, generation = excluded.generation, \
                       doc = excluded.doc",
                )
                .bind(tenant.as_str())
                .bind(source_id)
                .bind(&r.kind)
                .bind(&r.key)
                .bind(&now)
                .bind(generation)
                .bind(doc)
                .execute(tx.conn())
                .await?;
                for k in std::iter::once(&r.key).chain(r.lookup_keys.iter()) {
                    sqlx::query(
                        "INSERT INTO knowledge_index \
                         (tenant_id, record_kind, lookup_key, source_id, record_key, generation) \
                         VALUES (?, ?, ?, ?, ?, ?) \
                         ON CONFLICT (tenant_id, record_kind, lookup_key, source_id, record_key) \
                         DO UPDATE SET generation = excluded.generation",
                    )
                    .bind(tenant.as_str())
                    .bind(&r.kind)
                    .bind(k)
                    .bind(source_id)
                    .bind(&r.key)
                    .bind(generation)
                    .execute(tx.conn())
                    .await?;
                }
            }
            tx.commit().await?;
        }
        let removed = Self::delete_generations(store, tenant, source_id, generation, batch).await?;
        let mut tx = store.begin_write_as(OWNER).await?;
        let now = ts(tx.now());
        let n: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM knowledge_records WHERE tenant_id = ? AND source_id = ?",
        )
        .bind(tenant.as_str())
        .bind(source_id)
        .fetch_one(tx.conn())
        .await?;
        sqlx::query(
            "UPDATE knowledge_sources SET loaded_at = ?, records = ?, content_hash = ?, \
               origin = ?, last_attempt_at = ?, last_error = NULL \
             WHERE tenant_id = ? AND source_id = ?",
        )
        .bind(&now)
        .bind(n)
        .bind(content_hash)
        .bind(origin)
        .bind(&now)
        .bind(tenant.as_str())
        .bind(source_id)
        .execute(tx.conn())
        .await?;
        tx.commit().await?;
        Ok(KnowledgeLoad {
            records: u64::try_from(n).unwrap_or(0),
            removed,
        })
    }

    async fn delete_generations(
        store: &Store,
        tenant: &TenantId,
        source_id: &str,
        keep: i64,
        batch: usize,
    ) -> Result<u64> {
        let mut removed = 0;
        for (table, key) in [
            (
                "knowledge_index",
                "record_kind, lookup_key, source_id, record_key",
            ),
            ("knowledge_records", "record_kind, record_key"),
        ] {
            let index = if table == "knowledge_index" {
                "knowledge_index_by_source"
            } else {
                "knowledge_records_by_generation"
            };
            loop {
                let mut tx = store.begin_write_as(OWNER).await?;
                let n = sqlx::query(sqlx::AssertSqlSafe(format!(
                    "DELETE FROM {table} WHERE tenant_id = ?1 AND source_id = ?2 AND ({key}) IN ( \
                       SELECT {key} FROM {table} INDEXED BY {index} \
                       WHERE tenant_id = ?1 AND source_id = ?2 AND generation <> ?3 LIMIT ?4)"
                )))
                .bind(tenant.as_str())
                .bind(source_id)
                .bind(keep)
                .bind(batch as i64)
                .execute(tx.conn())
                .await?
                .rows_affected();
                tx.commit().await?;
                if table == "knowledge_records" {
                    removed += n;
                }
                if n < batch as u64 {
                    break;
                }
            }
        }
        Ok(removed)
    }

    pub async fn touch(store: &Store, tenant: &TenantId, source_id: &str) -> Result<()> {
        let mut tx = store.begin_write_as(OWNER).await?;
        let now = ts(tx.now());
        sqlx::query(
            "UPDATE knowledge_sources SET loaded_at = ?, last_attempt_at = ?, last_error = NULL \
             WHERE tenant_id = ? AND source_id = ?",
        )
        .bind(&now)
        .bind(&now)
        .bind(tenant.as_str())
        .bind(source_id)
        .execute(tx.conn())
        .await?;
        tx.commit().await
    }

    pub async fn note_failure(
        tx: &mut WriteTx,
        tenant: &TenantId,
        source_id: &str,
        kind: &str,
        error: &str,
    ) -> Result<()> {
        check_text("knowledge source id", source_id, 128)?;
        let now = ts(tx.now());
        let error: String = error.chars().take(300).collect();
        sqlx::query(
            "INSERT INTO knowledge_sources (tenant_id, source_id, kind, last_attempt_at, last_error) \
             VALUES (?, ?, ?, ?, ?) \
             ON CONFLICT (tenant_id, source_id) DO UPDATE SET \
               last_attempt_at = excluded.last_attempt_at, last_error = excluded.last_error",
        )
        .bind(tenant.as_str())
        .bind(source_id)
        .bind(kind)
        .bind(&now)
        .bind(&error)
        .execute(tx.conn())
        .await?;
        Ok(())
    }

    pub async fn remove_source(store: &Store, tenant: &TenantId, source_id: &str) -> Result<u64> {
        let removed = Self::delete_generations(store, tenant, source_id, -1, 1000).await?;
        let mut tx = store.begin_write_as(OWNER).await?;
        for sql in [
            "DELETE FROM knowledge_cache WHERE tenant_id = ? AND source_id = ?",
            "DELETE FROM knowledge_sources WHERE tenant_id = ? AND source_id = ?",
        ] {
            sqlx::query(sql)
                .bind(tenant.as_str())
                .bind(source_id)
                .execute(tx.conn())
                .await?;
        }
        tx.commit().await?;
        Ok(removed)
    }

    pub async fn source<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        source_id: &str,
    ) -> Result<Option<KnowledgeSourceState>> {
        let row =
            sqlx::query("SELECT * FROM knowledge_sources WHERE tenant_id = ? AND source_id = ?")
                .bind(tenant.as_str())
                .bind(source_id)
                .fetch_optional(db.conn())
                .await?;
        row.as_ref().map(decode_source).transpose()
    }

    pub async fn sources<D: Db>(
        db: &mut D,
        tenant: &TenantId,
    ) -> Result<Vec<KnowledgeSourceState>> {
        let rows = sqlx::query(
            "SELECT * FROM knowledge_sources WHERE tenant_id = ? ORDER BY source_id LIMIT 1000",
        )
        .bind(tenant.as_str())
        .fetch_all(db.conn())
        .await?;
        rows.iter().map(decode_source).collect()
    }

    pub async fn lookup<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        kind: &str,
        lookup_key: &str,
        sources: Option<&[String]>,
        max: Option<EffectiveClassification>,
        limit: u32,
    ) -> Result<Vec<KnowledgeRecord>> {
        let limit = limit.clamp(1, MAX_KNOWLEDGE_LOOKUP_LIMIT);
        let list = sources.map(|s| serde_json::to_string(s).unwrap_or_else(|_| "[]".into()));
        let rows = sqlx::query(lookup_sql())
            .bind(tenant.as_str())
            .bind(kind)
            .bind(lookup_key)
            .bind(list)
            .bind(max.map(clearance_rank))
            .bind(i64::from(limit))
            .fetch_all(db.conn())
            .await?;
        rows.iter()
            .map(|r| {
                let doc: RecordDoc = from_doc(&r.try_get::<String, _>("doc")?, "knowledge record")?;
                Ok(KnowledgeRecord {
                    source_id: r.try_get("source_id")?,
                    kind: kind.to_owned(),
                    key: r.try_get("record_key")?,
                    data: doc.data,
                    classification: doc.classification,
                    loaded_at: time::decode(&r.try_get::<String, _>("loaded_at")?)?,
                })
            })
            .collect()
    }

    pub async fn cache_get<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        source_id: &str,
        indicator_key: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<CachedLookup>> {
        let row = sqlx::query(
            "SELECT outcome, fetched_at, expires_at, doc FROM knowledge_cache \
             WHERE tenant_id = ? AND source_id = ? AND indicator_key = ? AND expires_at > ?",
        )
        .bind(tenant.as_str())
        .bind(source_id)
        .bind(indicator_key)
        .bind(ts(now))
        .fetch_optional(db.conn())
        .await?;
        let Some(r) = row else { return Ok(None) };
        let doc: RecordDoc = from_doc(&r.try_get::<String, _>("doc")?, "cached lookup")?;
        Ok(Some(CachedLookup {
            hit: r.try_get::<String, _>("outcome")? == "hit",
            data: doc.data,
            classification: doc.classification,
            fetched_at: time::decode(&r.try_get::<String, _>("fetched_at")?)?,
            expires_at: time::decode(&r.try_get::<String, _>("expires_at")?)?,
        }))
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn cache_put(
        tx: &mut WriteTx,
        tenant: &TenantId,
        source_id: &str,
        indicator_key: &str,
        hit: bool,
        data: &Value,
        classification: Classification,
        expires_at: DateTime<Utc>,
        max_rows: u32,
    ) -> Result<()> {
        check_key("indicator key", indicator_key)?;
        let doc = to_doc(&RecordDoc {
            data: data.clone(),
            classification,
        })?;
        if doc.len() > MAX_KNOWLEDGE_RECORD_BYTES {
            return Err(StateError::InvalidRecord(
                "cached lookup result is too large".into(),
            ));
        }
        let now = ts(tx.now());
        sqlx::query(
            "INSERT INTO knowledge_cache \
             (tenant_id, source_id, indicator_key, outcome, fetched_at, expires_at, doc) \
             VALUES (?, ?, ?, ?, ?, ?, ?) \
             ON CONFLICT (tenant_id, source_id, indicator_key) DO UPDATE SET \
               outcome = excluded.outcome, fetched_at = excluded.fetched_at, \
               expires_at = excluded.expires_at, doc = excluded.doc",
        )
        .bind(tenant.as_str())
        .bind(source_id)
        .bind(indicator_key)
        .bind(if hit { "hit" } else { "miss" })
        .bind(&now)
        .bind(ts(expires_at))
        .bind(&doc)
        .execute(tx.conn())
        .await?;
        let count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM knowledge_cache WHERE tenant_id = ?")
                .bind(tenant.as_str())
                .fetch_one(tx.conn())
                .await?;
        let over = count - i64::from(max_rows.max(1));
        if over > 0 {
            sqlx::query(
                "DELETE FROM knowledge_cache WHERE rowid IN ( \
                   SELECT rowid FROM knowledge_cache INDEXED BY knowledge_cache_by_expiry \
                   WHERE tenant_id = ?1 ORDER BY expires_at LIMIT ?2)",
            )
            .bind(tenant.as_str())
            .bind(over)
            .execute(tx.conn())
            .await?;
        }
        Ok(())
    }

    pub async fn cache_count<D: Db>(db: &mut D, tenant: &TenantId) -> Result<u64> {
        let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM knowledge_cache WHERE tenant_id = ?")
            .bind(tenant.as_str())
            .fetch_one(db.conn())
            .await?;
        Ok(u64::try_from(n).unwrap_or(0))
    }
}

fn decode_source(r: &sqlx::sqlite::SqliteRow) -> Result<KnowledgeSourceState> {
    Ok(KnowledgeSourceState {
        source_id: r.try_get("source_id")?,
        kind: r.try_get("kind")?,
        loaded_at: parse_opt_ts(r.try_get("loaded_at")?)?,
        records: u64::try_from(r.try_get::<i64, _>("records")?).unwrap_or(0),
        content_hash: r.try_get("content_hash")?,
        origin: r.try_get("origin")?,
        last_attempt_at: parse_opt_ts(r.try_get("last_attempt_at")?)?,
        last_error: r.try_get("last_error")?,
    })
}

pub(crate) fn lookup_sql() -> &'static str {
    "SELECT r.source_id AS source_id, r.record_key AS record_key, r.loaded_at AS loaded_at, \
            r.doc AS doc \
     FROM knowledge_index i \
     JOIN knowledge_records r ON r.tenant_id = i.tenant_id AND r.source_id = i.source_id \
       AND r.record_kind = i.record_kind AND r.record_key = i.record_key \
     WHERE i.tenant_id = ?1 AND i.record_kind = ?2 AND i.lookup_key = ?3 \
       AND (?4 IS NULL OR i.source_id IN (SELECT value FROM json_each(?4))) \
       AND (?5 IS NULL OR r.classification_rank <= ?5) \
     ORDER BY i.source_id, i.record_key LIMIT ?6"
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FactStatus {
    Proposed,
    Confirmed,
    Rejected,
}

impl FactStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Proposed => "proposed",
            Self::Confirmed => "confirmed",
            Self::Rejected => "rejected",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        [Self::Proposed, Self::Confirmed, Self::Rejected]
            .into_iter()
            .find(|x| x.as_str() == s)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FactScope {
    pub entity_type: String,
    pub match_kind: String,
    pub value: String,
}

impl FactScope {
    pub fn exact(e: &EntityRef) -> Self {
        Self {
            entity_type: e.entity_type.to_string(),
            match_kind: "exact".into(),
            value: e.id.to_string(),
        }
    }

    /// `prefix` needs at least [`MIN_FACT_PREFIX_CHARS`] characters to be stored.
    pub fn prefix(entity_type: &str, prefix: &str) -> Self {
        Self {
            entity_type: entity_type.to_owned(),
            match_kind: "prefix".into(),
            value: prefix.to_owned(),
        }
    }

    pub fn covers(&self, e: &EntityRef) -> bool {
        self.entity_type == e.entity_type.as_str()
            && match self.match_kind.as_str() {
                "exact" => self.value == e.id.as_str(),
                "prefix" => e.id.as_str().starts_with(&self.value),
                _ => false,
            }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FactProvenance {
    pub investigation_id: String,
    pub stage: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finding_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvironmentFact {
    pub fact_id: String,
    pub status: FactStatus,
    pub scope: FactScope,
    pub statement: String,
    pub author: String,
    pub classification: Classification,
    pub created_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<FactProvenance>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decided_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decided_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewEnvironmentFact {
    pub status: FactStatus,
    pub scope: FactScope,
    pub statement: String,
    pub author: String,
    pub classification: Classification,
    pub expires_at: Option<DateTime<Utc>>,
    pub provenance: Option<FactProvenance>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FactCursor {
    pub created_at: DateTime<Utc>,
    pub fact_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FactPage {
    pub items: Vec<EnvironmentFact>,
    pub next: Option<FactCursor>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FactDecision {
    Decided(EnvironmentFact),
    NotProposed(EnvironmentFact),
    NotFound,
}

#[derive(Debug, Clone, Copy)]
pub struct EnvironmentFacts;

impl EnvironmentFacts {
    pub async fn insert(
        tx: &mut WriteTx,
        tenant: &TenantId,
        new: &NewEnvironmentFact,
        max_rows: u32,
    ) -> Result<EnvironmentFact> {
        check_text("author", &new.author, 128)?;
        check_text("entity type", &new.scope.entity_type, 128)?;
        check_text("scope value", &new.scope.value, 256)?;
        if !matches!(new.scope.match_kind.as_str(), "exact" | "prefix") {
            return Err(StateError::InvalidRecord(
                "fact scope is `exact` or `prefix`".into(),
            ));
        }
        if new.scope.match_kind == "prefix"
            && new.scope.value.chars().count() < MIN_FACT_PREFIX_CHARS
        {
            return Err(StateError::InvalidRecord(format!(
                "a prefix scope needs at least {MIN_FACT_PREFIX_CHARS} characters"
            )));
        }
        let statement = new.statement.trim();
        if statement.is_empty() || statement.chars().count() > MAX_FACT_STATEMENT_CHARS {
            return Err(StateError::InvalidRecord(format!(
                "a fact statement is 1-{MAX_FACT_STATEMENT_CHARS} characters"
            )));
        }
        let now = tx.now();
        if new.expires_at.is_some_and(|e| e <= now) {
            return Err(StateError::InvalidRecord(
                "a fact's expiry must be in the future".into(),
            ));
        }
        let max_rows = i64::from(max_rows.max(1));
        let count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM environment_facts WHERE tenant_id = ?")
                .bind(tenant.as_str())
                .fetch_one(tx.conn())
                .await?;
        if count >= max_rows {
            let over = count - max_rows + 1;
            let freed = sqlx::query(
                "DELETE FROM environment_facts WHERE rowid IN ( \
                   SELECT rowid FROM environment_facts WHERE tenant_id = ?1 \
                     AND (status <> 'confirmed' OR (expires_at IS NOT NULL AND expires_at <= ?2)) \
                   ORDER BY CASE status WHEN 'rejected' THEN 0 WHEN 'confirmed' THEN 1 ELSE 2 END, \
                            created_at, fact_id LIMIT ?3)",
            )
            .bind(tenant.as_str())
            .bind(ts(now))
            .bind(over)
            .execute(tx.conn())
            .await?
            .rows_affected();
            if i64::try_from(freed).unwrap_or(0) < over {
                return Err(StateError::InvalidRecord(format!(
                    "the tenant already holds {max_rows} environment facts; remove some first"
                )));
            }
        }
        let fact = EnvironmentFact {
            fact_id: new_id("fct_", now),
            status: new.status,
            scope: new.scope.clone(),
            statement: statement.to_owned(),
            author: new.author.clone(),
            classification: new.classification,
            created_at: now,
            expires_at: new.expires_at,
            provenance: new.provenance.clone(),
            decided_by: None,
            decided_at: None,
        };
        write(tx, tenant, &fact, true).await?;
        audit(tx, tenant, &new.author, &fact, fact.status.as_str()).await?;
        Ok(fact)
    }

    pub async fn get<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        fact_id: &str,
    ) -> Result<Option<EnvironmentFact>> {
        let doc: Option<String> = sqlx::query_scalar(
            "SELECT doc FROM environment_facts WHERE tenant_id = ? AND fact_id = ?",
        )
        .bind(tenant.as_str())
        .bind(fact_id)
        .fetch_optional(db.conn())
        .await?;
        doc.map(|d| from_doc(&d, "environment fact")).transpose()
    }

    pub async fn decide(
        tx: &mut WriteTx,
        tenant: &TenantId,
        fact_id: &str,
        confirm: bool,
        actor: &str,
        expires_at: Option<DateTime<Utc>>,
    ) -> Result<FactDecision> {
        check_text("actor", actor, 128)?;
        let Some(mut fact) = Self::get(tx, tenant, fact_id).await? else {
            return Ok(FactDecision::NotFound);
        };
        if fact.status != FactStatus::Proposed {
            return Ok(FactDecision::NotProposed(fact));
        }
        let now = tx.now();
        fact.status = if confirm {
            FactStatus::Confirmed
        } else {
            FactStatus::Rejected
        };
        fact.decided_by = Some(actor.to_owned());
        fact.decided_at = Some(now);
        if confirm {
            fact.expires_at = expires_at.filter(|e| *e > now);
        }
        write(tx, tenant, &fact, false).await?;
        audit(tx, tenant, actor, &fact, fact.status.as_str()).await?;
        Ok(FactDecision::Decided(fact))
    }

    pub async fn remove(
        tx: &mut WriteTx,
        tenant: &TenantId,
        fact_id: &str,
        actor: &str,
    ) -> Result<bool> {
        check_text("actor", actor, 128)?;
        let Some(fact) = Self::get(tx, tenant, fact_id).await? else {
            return Ok(false);
        };
        sqlx::query("DELETE FROM environment_facts WHERE tenant_id = ? AND fact_id = ?")
            .bind(tenant.as_str())
            .bind(fact_id)
            .execute(tx.conn())
            .await?;
        audit(tx, tenant, actor, &fact, "removed").await?;
        Ok(true)
    }

    pub async fn for_entity<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        entity: &EntityRef,
        now: DateTime<Utc>,
        max: Option<EffectiveClassification>,
        limit: u32,
    ) -> Result<Vec<EnvironmentFact>> {
        let limit = limit.clamp(1, MAX_FACT_QUERY_LIMIT);
        let rows = sqlx::query(facts_for_entity_sql())
            .bind(tenant.as_str())
            .bind(entity.entity_type.as_str())
            .bind(entity.id.as_str())
            .bind(ts(now))
            .bind(max.map(clearance_rank))
            .bind(i64::from(limit))
            .fetch_all(db.conn())
            .await?;
        rows.iter()
            .map(|r| from_doc(&r.try_get::<String, _>("doc")?, "environment fact"))
            .collect()
    }

    pub async fn list<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        status: Option<FactStatus>,
        max: Option<EffectiveClassification>,
        before: Option<&FactCursor>,
        limit: u32,
    ) -> Result<FactPage> {
        let limit = page_limit(limit);
        let sql = if status.is_some() {
            facts_list_by_status_sql()
        } else {
            facts_list_sql()
        };
        let rows = sqlx::query(sql)
            .bind(tenant.as_str())
            .bind(status.map(FactStatus::as_str))
            .bind(before.map(|c| ts(c.created_at)))
            .bind(before.map(|c| c.fact_id.as_str()))
            .bind(max.map(clearance_rank))
            .bind(i64::from(limit) + 1)
            .fetch_all(db.conn())
            .await?;
        let mut items = rows
            .iter()
            .map(|r| from_doc(&r.try_get::<String, _>("doc")?, "environment fact"))
            .collect::<Result<Vec<EnvironmentFact>>>()?;
        let next = if items.len() > limit as usize {
            items.truncate(limit as usize);
            items.last().map(|f| FactCursor {
                created_at: f.created_at,
                fact_id: f.fact_id.clone(),
            })
        } else {
            None
        };
        Ok(FactPage { items, next })
    }

    pub async fn proposed_by_investigation<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        investigation_id: &str,
    ) -> Result<u64> {
        let n: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM environment_facts INDEXED BY environment_facts_by_status \
             WHERE tenant_id = ? AND status = 'proposed' \
               AND json_extract(doc, '$.provenance.investigation_id') = ?",
        )
        .bind(tenant.as_str())
        .bind(investigation_id)
        .fetch_one(db.conn())
        .await?;
        Ok(u64::try_from(n).unwrap_or(0))
    }

    pub async fn count<D: Db>(db: &mut D, tenant: &TenantId, status: FactStatus) -> Result<u64> {
        let n: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM environment_facts INDEXED BY environment_facts_by_status \
             WHERE tenant_id = ? AND status = ?",
        )
        .bind(tenant.as_str())
        .bind(status.as_str())
        .fetch_one(db.conn())
        .await?;
        Ok(u64::try_from(n).unwrap_or(0))
    }
}

async fn write(
    tx: &mut WriteTx,
    tenant: &TenantId,
    fact: &EnvironmentFact,
    insert: bool,
) -> Result<()> {
    let doc = to_doc(fact)?;
    if insert {
        sqlx::query(
            "INSERT INTO environment_facts (tenant_id, fact_id, status, entity_type, match_kind, \
               value, created_at, expires_at, doc) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(tenant.as_str())
        .bind(&fact.fact_id)
        .bind(fact.status.as_str())
        .bind(&fact.scope.entity_type)
        .bind(&fact.scope.match_kind)
        .bind(&fact.scope.value)
        .bind(ts(fact.created_at))
        .bind(opt_ts(fact.expires_at))
        .bind(&doc)
        .execute(tx.conn())
        .await?;
    } else {
        sqlx::query(
            "UPDATE environment_facts SET status = ?, expires_at = ?, doc = ? \
             WHERE tenant_id = ? AND fact_id = ?",
        )
        .bind(fact.status.as_str())
        .bind(opt_ts(fact.expires_at))
        .bind(&doc)
        .bind(tenant.as_str())
        .bind(&fact.fact_id)
        .execute(tx.conn())
        .await?;
    }
    Ok(())
}

async fn audit(
    tx: &mut WriteTx,
    tenant: &TenantId,
    actor: &str,
    fact: &EnvironmentFact,
    what: &str,
) -> Result<()> {
    crate::audit::AuditLog::append(
        tx,
        tenant,
        crate::audit::NewAuditRecord::new(
            actor,
            format!("knowledge.fact.{what}"),
            format!("knowledge/fact/{}", fact.fact_id),
            serde_json::json!({
                "status": fact.status.as_str(),
                "entity_type": fact.scope.entity_type,
                "match_kind": fact.scope.match_kind,
                "classification": fact.classification,
                "investigation_id": fact.provenance.as_ref().map(|p| p.investigation_id.clone()),
                "expires_at": fact.expires_at.map(|t| t.to_rfc3339()),
            }),
        ),
    )
    .await?;
    Ok(())
}

pub(crate) fn facts_for_entity_sql() -> &'static str {
    "SELECT doc FROM environment_facts INDEXED BY environment_facts_by_scope \
     WHERE tenant_id = ?1 AND status = 'confirmed' AND entity_type = ?2 \
       AND ((match_kind = 'exact' AND value = ?3) \
         OR (match_kind = 'prefix' AND substr(?3, 1, length(value)) = value)) \
       AND (expires_at IS NULL OR expires_at > ?4) \
       AND (?5 IS NULL OR classification_rank <= ?5) \
     ORDER BY match_kind, created_at, fact_id LIMIT ?6"
}

pub(crate) fn facts_list_by_status_sql() -> &'static str {
    "SELECT doc FROM environment_facts INDEXED BY environment_facts_by_status \
     WHERE tenant_id = ?1 AND status = ?2 \
       AND (?3 IS NULL OR (created_at, fact_id) < (?3, ?4)) \
       AND (?5 IS NULL OR classification_rank <= ?5) \
     ORDER BY created_at DESC, fact_id DESC LIMIT ?6"
}

pub(crate) fn facts_list_sql() -> &'static str {
    "SELECT doc FROM environment_facts INDEXED BY environment_facts_by_created \
     WHERE tenant_id = ?1 AND (?2 IS NULL OR status = ?2) \
       AND (?3 IS NULL OR (created_at, fact_id) < (?3, ?4)) \
       AND (?5 IS NULL OR classification_rank <= ?5) \
     ORDER BY created_at DESC, fact_id DESC LIMIT ?6"
}
