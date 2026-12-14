//! Browser sessions (spec 15 `/v1/auth/*`, 15.1 "secure sessions, CSRF protections").

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sfd_contracts::TenantId;
use sqlx::Row;

use crate::audit::{AuditLog, NewAuditRecord};
use crate::auth::{check_opt_text, check_text};
use crate::error::{Result, StateError};
use crate::records::{parse_opt_ts, ts};
use crate::store::sealed::Sealed;
use crate::store::{Db, WriteTx};
use crate::time;
use crate::users::{User, Users};

/// Accepted length of a token hash, in bytes (e.g. 32 for SHA-256).
pub const TOKEN_HASH_BYTES: std::ops::RangeInclusive<usize> = 16..=64;

pub(crate) fn check_token_hash(hash: &[u8]) -> Result<()> {
    if TOKEN_HASH_BYTES.contains(&hash.len()) {
        Ok(())
    } else {
        Err(StateError::InvalidRecord(
            "token hash must be 16-64 bytes".into(),
        ))
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct NewSession {
    pub token_hash: Vec<u8>,
    pub user_id: String,
    pub expires_at: DateTime<Utc>,
    pub idle_timeout: Option<Duration>,
    pub csrf_secret: Vec<u8>,
    pub user_agent: Option<String>,
    pub client_ip: Option<String>,
}

impl std::fmt::Debug for NewSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NewSession")
            .field("user_id", &self.user_id)
            .field("expires_at", &self.expires_at)
            .field("idle_timeout", &self.idle_timeout)
            .finish_non_exhaustive()
    }
}

/// A stored session.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Session {
    pub tenant_id: TenantId,
    pub user_id: String,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub idle_timeout: Option<Duration>,
    pub idle_expires_at: Option<DateTime<Utc>>,
    pub last_seen_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub csrf_secret: Vec<u8>,
    pub user_agent: Option<String>,
    pub client_ip: Option<String>,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("user_id", &self.user_id)
            .field("expires_at", &self.expires_at)
            .field("idle_expires_at", &self.idle_expires_at)
            .field("last_seen_at", &self.last_seen_at)
            .field("revoked_at", &self.revoked_at)
            .finish_non_exhaustive()
    }
}

/// Result of [`Sessions::touch_with_expiry`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TouchOutcome {
    Touched {
        idle_expires_at: Option<DateTime<Utc>>,
    },
    NotDue,
    Invalid,
}

/// A valid session with its (enabled) user.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidSession {
    pub session: Session,
    pub user: User,
}

/// Session repository.
#[derive(Debug, Clone, Copy)]
pub struct Sessions;

impl Sessions {
    /// Creates a session inside `tx` for an existing, enabled user, audited as `session.created`.
    pub async fn create(tx: &mut WriteTx, tenant: &TenantId, new: &NewSession) -> Result<Session> {
        check_token_hash(&new.token_hash)?;
        if new.csrf_secret.is_empty() || new.csrf_secret.len() > 128 {
            return Err(StateError::InvalidRecord(
                "csrf secret must be 1-128 bytes".into(),
            ));
        }
        check_opt_text("user_agent", new.user_agent.as_deref(), 256, false)?;
        check_opt_text("client_ip", new.client_ip.as_deref(), 64, false)?;
        let now = tx.now();
        if new.expires_at <= now {
            return Err(StateError::InvalidRecord(
                "session must expire in the future".into(),
            ));
        }
        let idle_secs = match new.idle_timeout {
            Some(d) if d <= Duration::zero() => {
                return Err(StateError::InvalidRecord(
                    "idle timeout must be positive".into(),
                ));
            }
            Some(d) => Some(d.num_seconds().max(1)),
            None => None,
        };
        let user =
            Users::get(tx, tenant, &new.user_id)
                .await?
                .ok_or_else(|| StateError::NotFound {
                    kind: "user",
                    id: new.user_id.clone(),
                })?;
        if user.disabled {
            return Err(StateError::InvalidRecord("user is disabled".into()));
        }
        let idle_expires_at = idle_secs.map(|s| now + Duration::seconds(s));
        sqlx::query(
            "INSERT INTO sessions (tenant_id, token_hash, user_id, created_at, expires_at, \
               idle_timeout_secs, idle_expires_at, last_seen_at, csrf_secret, user_agent, client_ip) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?4, ?8, ?9, ?10)",
        )
        .bind(tenant.as_str())
        .bind(&new.token_hash)
        .bind(&new.user_id)
        .bind(ts(now))
        .bind(ts(new.expires_at))
        .bind(idle_secs)
        .bind(idle_expires_at.map(ts))
        .bind(&new.csrf_secret)
        .bind(&new.user_agent)
        .bind(&new.client_ip)
        .execute(tx.conn())
        .await?;
        AuditLog::append(
            tx,
            tenant,
            NewAuditRecord::new(
                format!("user:{}", new.user_id),
                "session.created",
                format!("user/{}", new.user_id),
                json!({"expires_at": ts(new.expires_at), "client_ip": new.client_ip}),
            ),
        )
        .await?;
        Ok(Session {
            tenant_id: tenant.clone(),
            user_id: new.user_id.clone(),
            created_at: now,
            expires_at: new.expires_at,
            idle_timeout: idle_secs.map(Duration::seconds),
            idle_expires_at,
            last_seen_at: now,
            revoked_at: None,
            csrf_secret: new.csrf_secret.clone(),
            user_agent: new.user_agent.clone(),
            client_ip: new.client_ip.clone(),
        })
    }

    pub async fn get_valid<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        token_hash: &[u8],
    ) -> Result<Option<ValidSession>> {
        let now = ts(db.now());
        let row = sqlx::query(
            "SELECT s.user_id AS s_user_id, s.created_at AS s_created_at, s.expires_at, \
               s.idle_timeout_secs, s.idle_expires_at, s.last_seen_at, s.revoked_at, s.csrf_secret, \
               s.user_agent, s.client_ip, \
               u.tenant_id, u.user_id, u.username, u.role, u.disabled, u.version, u.created_at, \
               u.updated_at, u.password_changed_at, u.last_login_at, u.failed_logins, u.locked_until \
             FROM sessions s JOIN users u ON u.tenant_id = s.tenant_id AND u.user_id = s.user_id \
             WHERE s.tenant_id = ?1 AND s.token_hash = ?2 AND s.revoked_at IS NULL \
               AND s.expires_at > ?3 AND (s.idle_expires_at IS NULL OR s.idle_expires_at > ?3) \
               AND u.disabled = 0",
        )
        .bind(tenant.as_str())
        .bind(token_hash)
        .bind(&now)
        .fetch_optional(db.conn())
        .await?;
        let Some(r) = row else { return Ok(None) };
        let user = crate::users::decode(&r)?;
        let session = Session {
            tenant_id: tenant.clone(),
            user_id: r.try_get("s_user_id")?,
            created_at: time::decode(&r.try_get::<String, _>("s_created_at")?)?,
            expires_at: time::decode(&r.try_get::<String, _>("expires_at")?)?,
            idle_timeout: r
                .try_get::<Option<i64>, _>("idle_timeout_secs")?
                .map(Duration::seconds),
            idle_expires_at: parse_opt_ts(r.try_get("idle_expires_at")?)?,
            last_seen_at: time::decode(&r.try_get::<String, _>("last_seen_at")?)?,
            revoked_at: parse_opt_ts(r.try_get("revoked_at")?)?,
            csrf_secret: r.try_get("csrf_secret")?,
            user_agent: r.try_get("user_agent")?,
            client_ip: r.try_get("client_ip")?,
        };
        Ok(Some(ValidSession { session, user }))
    }

    pub async fn touch(
        tx: &mut WriteTx,
        tenant: &TenantId,
        token_hash: &[u8],
        min_interval: Duration,
    ) -> Result<bool> {
        let now = tx.now();
        let due: Option<Option<i64>> = sqlx::query_scalar(
            "SELECT idle_timeout_secs FROM sessions \
             WHERE tenant_id = ?2 AND token_hash = ?3 AND revoked_at IS NULL \
               AND expires_at > ?1 AND (idle_expires_at IS NULL OR idle_expires_at > ?1) \
               AND last_seen_at <= ?4",
        )
        .bind(ts(now))
        .bind(tenant.as_str())
        .bind(token_hash)
        .bind(ts(now - min_interval))
        .fetch_optional(tx.conn())
        .await?;
        let Some(idle_secs) = due else {
            return Ok(false);
        };
        sqlx::query(
            "UPDATE sessions SET last_seen_at = ?, idle_expires_at = ? WHERE tenant_id = ? AND token_hash = ?",
        )
        .bind(ts(now))
        .bind(idle_secs.map(|s| ts(now + Duration::seconds(s))))
        .bind(tenant.as_str())
        .bind(token_hash)
        .execute(tx.conn())
        .await?;
        Ok(true)
    }

    pub async fn touch_with_expiry(
        tx: &mut WriteTx,
        tenant: &TenantId,
        token_hash: &[u8],
        min_interval: Duration,
    ) -> Result<TouchOutcome> {
        let now = tx.now();
        let valid: Option<(Option<i64>, String)> = sqlx::query_as(
            "SELECT idle_timeout_secs, last_seen_at FROM sessions \
             WHERE tenant_id = ?2 AND token_hash = ?3 AND revoked_at IS NULL \
               AND expires_at > ?1 AND (idle_expires_at IS NULL OR idle_expires_at > ?1)",
        )
        .bind(ts(now))
        .bind(tenant.as_str())
        .bind(token_hash)
        .fetch_optional(tx.conn())
        .await?;
        let Some((idle_secs, last_seen)) = valid else {
            return Ok(TouchOutcome::Invalid);
        };
        if time::decode(&last_seen)? > now - min_interval {
            return Ok(TouchOutcome::NotDue);
        }
        let idle_expires_at = idle_secs.map(|s| now + Duration::seconds(s));
        sqlx::query(
            "UPDATE sessions SET last_seen_at = ?, idle_expires_at = ? WHERE tenant_id = ? AND token_hash = ?",
        )
        .bind(ts(now))
        .bind(idle_expires_at.map(ts))
        .bind(tenant.as_str())
        .bind(token_hash)
        .execute(tx.conn())
        .await?;
        Ok(TouchOutcome::Touched { idle_expires_at })
    }

    /// Revokes one session (sign-out) inside `tx`, audited as `session.revoked`.
    pub async fn revoke(
        tx: &mut WriteTx,
        tenant: &TenantId,
        token_hash: &[u8],
        actor: &str,
    ) -> Result<bool> {
        check_text("actor", actor, 128)?;
        let now = tx.now();
        let user_id: Option<String> = sqlx::query_scalar(
            "UPDATE sessions SET revoked_at = ? WHERE tenant_id = ? AND token_hash = ? \
               AND revoked_at IS NULL RETURNING user_id",
        )
        .bind(ts(now))
        .bind(tenant.as_str())
        .bind(token_hash)
        .fetch_optional(tx.conn())
        .await?;
        let Some(user_id) = user_id else {
            return Ok(false);
        };
        AuditLog::append(
            tx,
            tenant,
            NewAuditRecord::new(
                actor,
                "session.revoked",
                format!("user/{user_id}"),
                json!({}),
            ),
        )
        .await?;
        Ok(true)
    }

    pub async fn revoke_all_for_user(
        tx: &mut WriteTx,
        tenant: &TenantId,
        user_id: &str,
        actor: &str,
    ) -> Result<u64> {
        check_text("actor", actor, 128)?;
        let now = tx.now();
        let done = sqlx::query(
            "UPDATE sessions SET revoked_at = ? WHERE tenant_id = ? AND user_id = ? AND revoked_at IS NULL",
        )
        .bind(ts(now))
        .bind(tenant.as_str())
        .bind(user_id)
        .execute(tx.conn())
        .await?;
        let n = done.rows_affected();
        if n > 0 {
            AuditLog::append(
                tx,
                tenant,
                NewAuditRecord::new(
                    actor,
                    "session.revoked_all",
                    format!("user/{user_id}"),
                    json!({"count": n}),
                ),
            )
            .await?;
        }
        Ok(n)
    }

    pub async fn prune_expired(
        tx: &mut WriteTx,
        tenant: &TenantId,
        cutoff: DateTime<Utc>,
        limit: u32,
    ) -> Result<u64> {
        let done = sqlx::query(
            "DELETE FROM sessions WHERE rowid IN ( \
               SELECT rowid FROM sessions WHERE tenant_id = ?1 AND (expires_at <= ?2 \
                 OR (idle_expires_at IS NOT NULL AND idle_expires_at <= ?2) \
                 OR (revoked_at IS NOT NULL AND revoked_at <= ?2)) LIMIT ?3)",
        )
        .bind(tenant.as_str())
        .bind(ts(cutoff))
        .bind(i64::from(limit))
        .execute(tx.conn())
        .await?;
        Ok(done.rows_affected())
    }
}
