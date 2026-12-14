//! Versioned configuration documents (spec 9.4: changes are versioned, auditable, validated before
//! activation and reversible; investigations pin a revision).

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sfd_contracts::TenantId;
use sfd_contracts::canonical::{canonical_json, sha256_hex};
use sqlx::Row;
use sqlx::sqlite::SqliteRow;

use crate::audit::{AuditLog, NewAuditRecord};
use crate::error::{Result, StateError, to_i64, to_u64};
use crate::store::sealed::Sealed;
use crate::store::{Db, Store, WriteTx};
use crate::time;

/// Audit action written by [`ConfigRevisions::commit`].
pub const AUDIT_ACTION_COMMIT: &str = "config.commit";
/// Audit action written by [`ConfigRevisions::rollback`].
pub const AUDIT_ACTION_ROLLBACK: &str = "config.rollback";

/// Reasons a document was rejected by a [`ConfigValidator`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
#[error("configuration is invalid: {}", .0.join("; "))]
pub struct ValidationErrors(pub Vec<String>);

impl ValidationErrors {
    pub fn single(message: impl Into<String>) -> Self {
        Self(vec![message.into()])
    }
}

/// Decides whether a document may become a tenant's current configuration.
pub trait ConfigValidator: Send + Sync {
    fn validate(&self, tenant: &TenantId, document: &Value) -> Result<(), ValidationErrors>;
}

impl<F> ConfigValidator for F
where
    F: Fn(&TenantId, &Value) -> Result<(), ValidationErrors> + Send + Sync,
{
    fn validate(&self, tenant: &TenantId, document: &Value) -> Result<(), ValidationErrors> {
        self(tenant, document)
    }
}

/// Validator that accepts every document.
#[derive(Debug, Clone, Copy, Default)]
pub struct AcceptAll;

impl ConfigValidator for AcceptAll {
    fn validate(&self, _: &TenantId, _: &Value) -> Result<(), ValidationErrors> {
        Ok(())
    }
}

/// A proposed new revision.
#[derive(Debug, Clone, PartialEq)]
pub struct NewConfigRevision {
    pub base_revision: Option<u64>,
    pub document: Value,
    pub author: String,
    pub comment: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigRollback {
    /// Must be the current revision (optimistic concurrency, as for commits).
    pub base_revision: u64,
    pub target_revision: u64,
    pub author: String,
    pub comment: String,
}

/// Revision metadata without the document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigRevisionSummary {
    pub tenant_id: TenantId,
    pub revision: u64,
    pub based_on: Option<u64>,
    pub restored_from: Option<u64>,
    pub content_hash: String,
    pub author: String,
    pub comment: String,
    pub created_at: DateTime<Utc>,
}

/// A full revision.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConfigRevision {
    #[serde(flatten)]
    pub summary: ConfigRevisionSummary,
    pub document: Value,
}

/// One page of [`ConfigRevisions::list`], newest first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigRevisionPage {
    pub items: Vec<ConfigRevisionSummary>,
    pub next_before: Option<u64>,
}

/// Configuration revision repository.
#[derive(Debug, Clone, Copy)]
pub struct ConfigRevisions;

impl ConfigRevisions {
    /// Validates and appends a new revision inside `tx`, with its audit record.
    pub async fn commit(
        tx: &mut WriteTx,
        tenant: &TenantId,
        change: NewConfigRevision,
        validator: &dyn ConfigValidator,
    ) -> Result<ConfigRevision> {
        let current = current_revision_number(tx, tenant).await?;
        if current != change.base_revision {
            return Err(StateError::RevisionConflict {
                expected: change.base_revision,
                actual: current,
            });
        }
        validator.validate(tenant, &change.document)?;
        let text = canonical_json(&change.document);
        let document = parse_document(&text)?;
        let summary = insert(
            tx,
            tenant,
            current,
            None,
            &text,
            &change.author,
            &change.comment,
        )
        .await?;
        AuditLog::append(
            tx,
            tenant,
            NewAuditRecord::new(
                &summary.author,
                AUDIT_ACTION_COMMIT,
                format!("config/revision/{}", summary.revision),
                json!({
                    "revision": summary.revision,
                    "based_on": summary.based_on,
                    "content_hash": summary.content_hash,
                    "comment": summary.comment,
                }),
            ),
        )
        .await?;
        Ok(ConfigRevision { summary, document })
    }

    pub async fn rollback(
        tx: &mut WriteTx,
        tenant: &TenantId,
        rollback: ConfigRollback,
        validator: &dyn ConfigValidator,
    ) -> Result<ConfigRevision> {
        let current = current_revision_number(tx, tenant).await?;
        if current != Some(rollback.base_revision) {
            return Err(StateError::RevisionConflict {
                expected: Some(rollback.base_revision),
                actual: current,
            });
        }
        let target = Self::get(tx, tenant, rollback.target_revision)
            .await?
            .ok_or(StateError::RevisionNotFound(rollback.target_revision))?;
        validator.validate(tenant, &target.document)?;
        let text: String = sqlx::query_scalar(
            "SELECT document FROM config_revisions WHERE tenant_id = ? AND revision = ?",
        )
        .bind(tenant.as_str())
        .bind(to_i64(rollback.target_revision, "revision")?)
        .fetch_one(tx.conn())
        .await?;
        let summary = insert(
            tx,
            tenant,
            current,
            Some(rollback.target_revision),
            &text,
            &rollback.author,
            &rollback.comment,
        )
        .await?;
        AuditLog::append(
            tx,
            tenant,
            NewAuditRecord::new(
                &summary.author,
                AUDIT_ACTION_ROLLBACK,
                format!("config/revision/{}", summary.revision),
                json!({
                    "revision": summary.revision,
                    "based_on": summary.based_on,
                    "restored_from": summary.restored_from,
                    "content_hash": summary.content_hash,
                    "comment": summary.comment,
                }),
            ),
        )
        .await?;
        Ok(ConfigRevision {
            summary,
            document: target.document,
        })
    }

    /// The current (highest) revision, if any.
    pub async fn current<D: Db>(db: &mut D, tenant: &TenantId) -> Result<Option<ConfigRevision>> {
        let row = sqlx::query(
            "SELECT * FROM config_revisions WHERE tenant_id = ? ORDER BY revision DESC LIMIT 1",
        )
        .bind(tenant.as_str())
        .fetch_optional(db.conn())
        .await?;
        row.map(|r| decode_full(&r, tenant)).transpose()
    }

    /// A specific revision, e.g. the one an investigation is pinned to.
    pub async fn get<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        revision: u64,
    ) -> Result<Option<ConfigRevision>> {
        let row =
            sqlx::query("SELECT * FROM config_revisions WHERE tenant_id = ? AND revision = ?")
                .bind(tenant.as_str())
                .bind(to_i64(revision, "revision")?)
                .fetch_optional(db.conn())
                .await?;
        row.map(|r| decode_full(&r, tenant)).transpose()
    }

    pub async fn list<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        before: Option<u64>,
        limit: u32,
    ) -> Result<ConfigRevisionPage> {
        let limit = limit.clamp(1, 500);
        let before = match before {
            Some(b) => to_i64(b, "revision")?,
            None => i64::MAX,
        };
        let rows = sqlx::query(
            "SELECT tenant_id, revision, based_on, restored_from, content_hash, author, comment, created_at \
             FROM config_revisions WHERE tenant_id = ? AND revision < ? ORDER BY revision DESC LIMIT ?",
        )
        .bind(tenant.as_str())
        .bind(before)
        .bind(i64::from(limit) + 1)
        .fetch_all(db.conn())
        .await?;
        let mut items = rows
            .iter()
            .map(|r| decode_summary(r, tenant))
            .collect::<Result<Vec<_>>>()?;
        let next_before = if items.len() > limit as usize {
            items.truncate(limit as usize);
            items.last().map(|s| s.revision)
        } else {
            None
        };
        Ok(ConfigRevisionPage { items, next_before })
    }
}

impl Store {
    /// Convenience: [`ConfigRevisions::commit`] in its own transaction.
    pub async fn commit_config(
        &self,
        tenant: &TenantId,
        change: NewConfigRevision,
        validator: &dyn ConfigValidator,
    ) -> Result<ConfigRevision> {
        let mut tx = self.begin_write().await?;
        let rev = ConfigRevisions::commit(&mut tx, tenant, change, validator).await?;
        tx.commit().await?;
        Ok(rev)
    }

    /// Convenience: [`ConfigRevisions::rollback`] in its own transaction.
    pub async fn rollback_config(
        &self,
        tenant: &TenantId,
        rollback: ConfigRollback,
        validator: &dyn ConfigValidator,
    ) -> Result<ConfigRevision> {
        let mut tx = self.begin_write().await?;
        let rev = ConfigRevisions::rollback(&mut tx, tenant, rollback, validator).await?;
        tx.commit().await?;
        Ok(rev)
    }
}

async fn current_revision_number(tx: &mut WriteTx, tenant: &TenantId) -> Result<Option<u64>> {
    let max: Option<i64> =
        sqlx::query_scalar("SELECT MAX(revision) FROM config_revisions WHERE tenant_id = ?")
            .bind(tenant.as_str())
            .fetch_one(tx.conn())
            .await?;
    max.map(|v| to_u64(v, "revision")).transpose()
}

async fn insert(
    tx: &mut WriteTx,
    tenant: &TenantId,
    based_on: Option<u64>,
    restored_from: Option<u64>,
    document_text: &str,
    author: &str,
    comment: &str,
) -> Result<ConfigRevisionSummary> {
    let revision = based_on.unwrap_or(0) + 1;
    let created_at = tx.now();
    let content_hash = sha256_hex(document_text.as_bytes());
    sqlx::query(
        "INSERT INTO config_revisions \
         (tenant_id, revision, based_on, restored_from, document, content_hash, author, comment, created_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(tenant.as_str())
    .bind(to_i64(revision, "revision")?)
    .bind(based_on.map(|v| to_i64(v, "revision")).transpose()?)
    .bind(restored_from.map(|v| to_i64(v, "revision")).transpose()?)
    .bind(document_text)
    .bind(&content_hash)
    .bind(author)
    .bind(comment)
    .bind(time::encode(created_at))
    .execute(tx.conn())
    .await?;
    Ok(ConfigRevisionSummary {
        tenant_id: tenant.clone(),
        revision,
        based_on,
        restored_from,
        content_hash,
        author: author.to_owned(),
        comment: comment.to_owned(),
        created_at,
    })
}

fn decode_summary(row: &SqliteRow, tenant: &TenantId) -> Result<ConfigRevisionSummary> {
    let tenant_id: String = row.try_get("tenant_id")?;
    if tenant_id != tenant.as_str() {
        return Err(StateError::Corrupt(
            "config row returned for another tenant".into(),
        ));
    }
    let opt = |name: &str| -> Result<Option<u64>> {
        row.try_get::<Option<i64>, _>(name)?
            .map(|v| to_u64(v, "revision"))
            .transpose()
    };
    Ok(ConfigRevisionSummary {
        tenant_id: tenant.clone(),
        revision: to_u64(row.try_get("revision")?, "revision")?,
        based_on: opt("based_on")?,
        restored_from: opt("restored_from")?,
        content_hash: row.try_get("content_hash")?,
        author: row.try_get("author")?,
        comment: row.try_get("comment")?,
        created_at: time::decode(&row.try_get::<String, _>("created_at")?)?,
    })
}

fn decode_full(row: &SqliteRow, tenant: &TenantId) -> Result<ConfigRevision> {
    let summary = decode_summary(row, tenant)?;
    let text: String = row.try_get("document")?;
    if sha256_hex(text.as_bytes()) != summary.content_hash {
        return Err(StateError::Corrupt(format!(
            "configuration revision {} does not match its content hash",
            summary.revision
        )));
    }
    let document = parse_document(&text)?;
    Ok(ConfigRevision { summary, document })
}

fn parse_document(text: &str) -> Result<Value> {
    serde_json::from_str(text)
        .map_err(|e| StateError::Corrupt(format!("configuration document is not JSON: {e}")))
}
