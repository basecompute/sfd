//! Scoped, revocable service tokens for machine clients (spec 14: "stored hashed"; spec 15
//! `/v1/tokens`: "the secret is shown once at creation").

use std::collections::BTreeSet;

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sfd_contracts::TenantId;
use sqlx::Row;
use sqlx::sqlite::SqliteRow;

use crate::audit::{AuditLog, NewAuditRecord};
use crate::auth::{TokenScope, check_text};
use crate::error::{Result, StateError};
use crate::records::{from_doc, new_id, opt_ts, page_limit, parse_opt_ts, to_doc, ts};
use crate::sessions::check_token_hash;
use crate::store::sealed::Sealed;
use crate::store::{Db, WriteTx};
use crate::time;

#[derive(Clone, PartialEq, Eq)]
pub struct NewServiceToken {
    pub name: String,
    pub token_hash: Vec<u8>,
    pub scopes: BTreeSet<TokenScope>,
    pub expires_at: Option<DateTime<Utc>>,
}

impl std::fmt::Debug for NewServiceToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NewServiceToken")
            .field("name", &self.name)
            .field("scopes", &self.scopes)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

/// A service token's metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceToken {
    pub tenant_id: TenantId,
    pub token_id: String,
    pub name: String,
    pub scopes: BTreeSet<TokenScope>,
    pub created_by: String,
    pub created_at: DateTime<Utc>,
    pub expires_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub last_used_at: Option<DateTime<Utc>>,
}

impl ServiceToken {
    pub fn has_scope(&self, scope: TokenScope) -> bool {
        self.scopes.contains(&scope)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenDetails {
    pub source_ids: Option<Vec<String>>,
    pub legacy_unbound: bool,
    pub revoked_reason: Option<String>,
}

/// Whether a token may push to a source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SourcePermit {
    Allowed,
    NotListed,
    Unbound { legacy: bool },
}

impl TokenDetails {
    pub fn permits(&self, source_id: &str) -> SourcePermit {
        match &self.source_ids {
            Some(ids) if ids.iter().any(|s| s == source_id) => SourcePermit::Allowed,
            Some(_) => SourcePermit::NotListed,
            None => SourcePermit::Unbound {
                legacy: self.legacy_unbound,
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceTokenPage {
    pub items: Vec<ServiceToken>,
    pub next_after: Option<String>,
}

/// Service token repository.
#[derive(Debug, Clone, Copy)]
pub struct ServiceTokens;

const COLUMNS: &str = "tenant_id, token_id, name, scopes, created_by, created_at, expires_at, revoked_at, last_used_at";

impl ServiceTokens {
    /// Stores a new token inside `tx`, audited as `token.created` by `created_by`.
    pub async fn create(
        tx: &mut WriteTx,
        tenant: &TenantId,
        new: &NewServiceToken,
        created_by: &str,
    ) -> Result<ServiceToken> {
        check_text("name", &new.name, 128)?;
        check_text("created_by", created_by, 128)?;
        check_token_hash(&new.token_hash)?;
        if new.scopes.is_empty() {
            return Err(StateError::InvalidRecord(
                "a service token needs at least one scope".into(),
            ));
        }
        let now = tx.now();
        if new.expires_at.is_some_and(|e| e <= now) {
            return Err(StateError::InvalidRecord(
                "token must expire in the future".into(),
            ));
        }
        let token_id = new_id("tok_", now);
        let sql = format!(
            "INSERT INTO service_tokens (tenant_id, token_id, name, token_hash, scopes, created_by, \
               created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?) RETURNING {COLUMNS}"
        );
        let row = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(tenant.as_str())
            .bind(&token_id)
            .bind(&new.name)
            .bind(&new.token_hash)
            .bind(to_doc(&new.scopes)?)
            .bind(created_by)
            .bind(ts(now))
            .bind(opt_ts(new.expires_at))
            .fetch_one(tx.conn())
            .await
            .map_err(|e| match &e {
                sqlx::Error::Database(db) if db.is_unique_violation() => {
                    StateError::InvalidRecord("token hash already in use".into())
                }
                _ => StateError::Database(e),
            })?;
        let token = decode(&row)?;
        AuditLog::append(
            tx,
            tenant,
            NewAuditRecord::new(
                created_by,
                "token.created",
                format!("token/{token_id}"),
                json!({
                    "name": token.name,
                    "scopes": token.scopes.iter().map(|s| s.as_str()).collect::<Vec<_>>(),
                    "expires_at": opt_ts(token.expires_at),
                }),
            ),
        )
        .await?;
        Ok(token)
    }

    pub async fn lookup_valid<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        token_hash: &[u8],
    ) -> Result<Option<ServiceToken>> {
        let now = ts(db.now());
        let sql = format!(
            "SELECT {COLUMNS} FROM service_tokens st WHERE tenant_id = ?1 AND token_hash = ?2 \
               AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?3) {CREATOR_LIVE}"
        );
        let row = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(tenant.as_str())
            .bind(token_hash)
            .bind(&now)
            .fetch_optional(db.conn())
            .await?;
        row.as_ref().map(decode).transpose()
    }

    pub async fn lookup_valid_with_details<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        token_hash: &[u8],
    ) -> Result<Option<(ServiceToken, TokenDetails)>> {
        let now = ts(db.now());
        let sql = format!(
            "SELECT {COLUMNS}, source_ids, legacy_unbound, revoked_reason FROM service_tokens st \
             WHERE tenant_id = ?1 AND token_hash = ?2 \
               AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?3) {CREATOR_LIVE}"
        );
        let row = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(tenant.as_str())
            .bind(token_hash)
            .bind(&now)
            .fetch_optional(db.conn())
            .await?;
        row.as_ref()
            .map(|r| Ok((decode(r)?, decode_details(r)?)))
            .transpose()
    }

    /// A token's [`TokenDetails`] (any state).
    pub async fn details<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        token_id: &str,
    ) -> Result<Option<TokenDetails>> {
        let row = sqlx::query(
            "SELECT source_ids, legacy_unbound, revoked_reason FROM service_tokens \
             WHERE tenant_id = ? AND token_id = ?",
        )
        .bind(tenant.as_str())
        .bind(token_id)
        .fetch_optional(db.conn())
        .await?;
        row.as_ref().map(decode_details).transpose()
    }

    pub async fn create_bound(
        tx: &mut WriteTx,
        tenant: &TenantId,
        new: &NewServiceToken,
        created_by: &str,
        source_ids: &[String],
    ) -> Result<ServiceToken> {
        let token = Self::create(tx, tenant, new, created_by).await?;
        Self::set_sources(tx, tenant, &token.token_id, Some(source_ids), created_by).await?;
        Ok(token)
    }

    /// Binds a token to `source_ids` (`None`: unbinds it), clearing the legacy flag.
    pub async fn set_sources(
        tx: &mut WriteTx,
        tenant: &TenantId,
        token_id: &str,
        source_ids: Option<&[String]>,
        actor: &str,
    ) -> Result<()> {
        check_text("actor", actor, 128)?;
        let list = match source_ids {
            Some(ids) => {
                if ids.is_empty() || ids.len() > 64 {
                    return Err(StateError::InvalidRecord(
                        "a token is bound to 1-64 source ids".into(),
                    ));
                }
                for id in ids {
                    check_text("source id", id, 256)?;
                }
                let set: BTreeSet<&String> = ids.iter().collect();
                Some(to_doc(&set)?)
            }
            None => None,
        };
        let done = sqlx::query(
            "UPDATE service_tokens SET source_ids = ?, legacy_unbound = 0 \
             WHERE tenant_id = ? AND token_id = ?",
        )
        .bind(&list)
        .bind(tenant.as_str())
        .bind(token_id)
        .execute(tx.conn())
        .await?;
        if done.rows_affected() == 0 {
            return Err(StateError::NotFound {
                kind: "service token",
                id: token_id.to_owned(),
            });
        }
        AuditLog::append(
            tx,
            tenant,
            NewAuditRecord::new(
                actor,
                "token.sources_changed",
                format!("token/{token_id}"),
                json!({"source_ids": source_ids}),
            ),
        )
        .await?;
        Ok(())
    }

    pub async fn revoke_created_by(
        tx: &mut WriteTx,
        tenant: &TenantId,
        creator: &str,
        reason: &str,
        actor: &str,
    ) -> Result<u64> {
        let now = ts(tx.now());
        let ids: Vec<String> = sqlx::query_scalar(
            "WITH RECURSIVE doomed(token_id) AS ( \
               SELECT token_id FROM service_tokens WHERE tenant_id = ?1 AND created_by = ?2 \
               UNION \
               SELECT s.token_id FROM service_tokens s JOIN doomed d \
                 ON s.created_by = 'token:' || d.token_id WHERE s.tenant_id = ?1) \
             SELECT s.token_id FROM service_tokens s JOIN doomed d ON d.token_id = s.token_id \
             WHERE s.tenant_id = ?1 AND s.revoked_at IS NULL ORDER BY s.token_id",
        )
        .bind(tenant.as_str())
        .bind(creator)
        .fetch_all(tx.conn())
        .await?;
        for id in &ids {
            sqlx::query(
                "UPDATE service_tokens SET revoked_at = ?, revoked_reason = ? \
                 WHERE tenant_id = ? AND token_id = ?",
            )
            .bind(&now)
            .bind(reason)
            .bind(tenant.as_str())
            .bind(id)
            .execute(tx.conn())
            .await?;
            AuditLog::append(
                tx,
                tenant,
                NewAuditRecord::new(
                    actor,
                    "token.revoked",
                    format!("token/{id}"),
                    json!({"reason": reason, "creator": creator}),
                ),
            )
            .await?;
        }
        Ok(ids.len() as u64)
    }

    pub async fn get<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        token_id: &str,
    ) -> Result<Option<ServiceToken>> {
        let sql =
            format!("SELECT {COLUMNS} FROM service_tokens WHERE tenant_id = ? AND token_id = ?");
        let row = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(tenant.as_str())
            .bind(token_id)
            .fetch_optional(db.conn())
            .await?;
        row.as_ref().map(decode).transpose()
    }

    /// All tokens (including revoked and expired) ordered by token id, after `after`.
    pub async fn list<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        after: Option<&str>,
        limit: u32,
    ) -> Result<ServiceTokenPage> {
        let limit = page_limit(limit);
        let sql = format!(
            "SELECT {COLUMNS} FROM service_tokens WHERE tenant_id = ?1 \
               AND (?2 IS NULL OR token_id > ?2) ORDER BY token_id LIMIT ?3"
        );
        let rows = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(tenant.as_str())
            .bind(after)
            .bind(i64::from(limit) + 1)
            .fetch_all(db.conn())
            .await?;
        let mut items = rows.iter().map(decode).collect::<Result<Vec<_>>>()?;
        let next_after = if items.len() > limit as usize {
            items.truncate(limit as usize);
            items.last().map(|t| t.token_id.clone())
        } else {
            None
        };
        Ok(ServiceTokenPage { items, next_after })
    }

    /// Revokes a token inside `tx`, audited as `token.revoked`.
    pub async fn revoke(
        tx: &mut WriteTx,
        tenant: &TenantId,
        token_id: &str,
        actor: &str,
    ) -> Result<bool> {
        check_text("actor", actor, 128)?;
        let now = tx.now();
        let done = sqlx::query(
            "UPDATE service_tokens SET revoked_at = ?, revoked_reason = 'revoked' \
             WHERE tenant_id = ? AND token_id = ? AND revoked_at IS NULL",
        )
        .bind(ts(now))
        .bind(tenant.as_str())
        .bind(token_id)
        .execute(tx.conn())
        .await?;
        if done.rows_affected() == 0 {
            return Ok(false);
        }
        AuditLog::append(
            tx,
            tenant,
            NewAuditRecord::new(
                actor,
                "token.revoked",
                format!("token/{token_id}"),
                json!({}),
            ),
        )
        .await?;
        Ok(true)
    }

    pub async fn touch_last_used(
        tx: &mut WriteTx,
        tenant: &TenantId,
        token_id: &str,
        min_interval: Duration,
    ) -> Result<bool> {
        let now = tx.now();
        let done = sqlx::query(
            "UPDATE service_tokens SET last_used_at = ?1 WHERE tenant_id = ?2 AND token_id = ?3 \
               AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?1) \
               AND (last_used_at IS NULL OR last_used_at <= ?4)",
        )
        .bind(ts(now))
        .bind(tenant.as_str())
        .bind(token_id)
        .bind(ts(now - min_interval))
        .execute(tx.conn())
        .await?;
        Ok(done.rows_affected() == 1)
    }

    /// Retention: deletes up to `limit` tokens revoked or expired before `cutoff`.
    pub async fn prune(
        tx: &mut WriteTx,
        tenant: &TenantId,
        cutoff: DateTime<Utc>,
        limit: u32,
    ) -> Result<u64> {
        let done = sqlx::query(
            "DELETE FROM service_tokens WHERE rowid IN ( \
               SELECT rowid FROM service_tokens WHERE tenant_id = ?1 \
                 AND ((revoked_at IS NOT NULL AND revoked_at < ?2) \
                   OR (expires_at IS NOT NULL AND expires_at < ?2)) LIMIT ?3)",
        )
        .bind(tenant.as_str())
        .bind(ts(cutoff))
        .bind(i64::from(limit))
        .execute(tx.conn())
        .await?;
        let n = done.rows_affected();
        if n > 0 {
            AuditLog::append(
                tx,
                tenant,
                NewAuditRecord::new("retention", "token.pruned", "token", json!({"count": n})),
            )
            .await?;
        }
        Ok(n)
    }
}

const CREATOR_LIVE: &str = "AND NOT (st.created_by LIKE 'user:%' AND NOT EXISTS ( \
       SELECT 1 FROM users u WHERE u.tenant_id = st.tenant_id \
         AND u.user_id = substr(st.created_by, 6) AND u.disabled = 0 \
         AND u.role = 'administrator')) \
   AND NOT (st.created_by LIKE 'token:%' AND NOT EXISTS ( \
       SELECT 1 FROM service_tokens p WHERE p.tenant_id = st.tenant_id \
         AND p.token_id = substr(st.created_by, 7) AND p.revoked_at IS NULL \
         AND (p.expires_at IS NULL OR p.expires_at > ?3)))";

fn decode_details(r: &SqliteRow) -> Result<TokenDetails> {
    let ids: Option<String> = r.try_get("source_ids")?;
    Ok(TokenDetails {
        source_ids: ids.map(|t| from_doc(&t, "token source ids")).transpose()?,
        legacy_unbound: r.try_get::<i64, _>("legacy_unbound")? != 0,
        revoked_reason: r.try_get("revoked_reason")?,
    })
}

fn decode(r: &SqliteRow) -> Result<ServiceToken> {
    Ok(ServiceToken {
        tenant_id: TenantId::new(r.try_get::<String, _>("tenant_id")?)
            .map_err(|e| StateError::Corrupt(e.to_string()))?,
        token_id: r.try_get("token_id")?,
        name: r.try_get("name")?,
        scopes: from_doc(&r.try_get::<String, _>("scopes")?, "token scopes")?,
        created_by: r.try_get("created_by")?,
        created_at: time::decode(&r.try_get::<String, _>("created_at")?)?,
        expires_at: parse_opt_ts(r.try_get("expires_at")?)?,
        revoked_at: parse_opt_ts(r.try_get("revoked_at")?)?,
        last_used_at: parse_opt_ts(r.try_get("last_used_at")?)?,
    })
}
