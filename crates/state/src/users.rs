//! Local users (spec 15 `/v1/setup`, `/v1/users`, `/v1/auth/*`; 15.1 roles).

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sfd_contracts::TenantId;
use sqlx::Row;
use sqlx::sqlite::SqliteRow;

use crate::audit::{AuditLog, NewAuditRecord};
use crate::auth::{Role, check_text};
use crate::error::{Result, StateError, to_u64};
use crate::records::{new_id, opt_ts, page_limit, parse_opt_ts, ts};
use crate::sessions::Sessions;
use crate::store::sealed::Sealed;
use crate::store::{Db, WriteTx};
use crate::time;

/// Longest username, in bytes.
pub const MAX_USERNAME_BYTES: usize = 64;

/// Checks a username: 1-64 bytes of `[A-Za-z0-9._@+-]`, starting with a letter or digit.
pub fn validate_username(username: &str) -> Result<()> {
    let b = username.as_bytes();
    let ok = !b.is_empty()
        && b.len() <= MAX_USERNAME_BYTES
        && b[0].is_ascii_alphanumeric()
        && b.iter()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'@' | b'+' | b'-'));
    if ok {
        Ok(())
    } else {
        Err(StateError::InvalidRecord(format!(
            "username must be 1-{MAX_USERNAME_BYTES} bytes of [A-Za-z0-9._@+-] starting with a letter or digit"
        )))
    }
}

fn validate_password_hash(hash: &str) -> Result<()> {
    let mut parts = hash.split('$');
    let ok = hash.len() <= 512
        && parts.next() == Some("")
        && parts.next().is_some_and(|alg| {
            !alg.is_empty()
                && alg
                    .bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        })
        && parts.next().is_some()
        && !hash.chars().any(|c| c.is_whitespace() || c.is_control());
    if ok {
        Ok(())
    } else {
        Err(StateError::InvalidRecord(
            "password hash must be a PHC string ($alg$...)".into(),
        ))
    }
}

/// A user, without the password hash.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct User {
    pub tenant_id: TenantId,
    pub user_id: String,
    pub username: String,
    pub role: Role,
    pub disabled: bool,
    pub version: u64,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub password_changed_at: DateTime<Utc>,
    pub last_login_at: Option<DateTime<Utc>>,
    pub failed_logins: u32,
    pub locked_until: Option<DateTime<Utc>>,
}

impl User {
    /// Whether a lockout is in force at `at`.
    pub fn is_locked_at(&self, at: DateTime<Utc>) -> bool {
        self.locked_until.is_some_and(|until| at < until)
    }
}

/// A user with the stored password hash, for verifying a login.
#[derive(Clone, PartialEq, Eq)]
pub struct UserCredentials {
    pub user: User,
    pub password_hash: String,
}

impl std::fmt::Debug for UserCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UserCredentials")
            .field("user", &self.user)
            .field("password_hash", &"<redacted>")
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct NewUser {
    pub username: String,
    pub password_hash: String,
    pub role: Role,
}

impl std::fmt::Debug for NewUser {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NewUser")
            .field("username", &self.username)
            .field("role", &self.role)
            .finish_non_exhaustive()
    }
}

/// An administrative change; `None` leaves a field unchanged.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct UserChange {
    pub role: Option<Role>,
    pub disabled: Option<bool>,
    pub password_hash: Option<String>,
}

impl std::fmt::Debug for UserChange {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UserChange")
            .field("role", &self.role)
            .field("disabled", &self.disabled)
            .field(
                "password_hash",
                &self.password_hash.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

/// Result of [`Users::update`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserUpdate {
    pub user: User,
    /// Sessions revoked because the password, role or enabled state changed.
    pub sessions_revoked: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LockoutPolicy {
    pub max_failures: u32,
    pub lock_for: Duration,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserPage {
    pub items: Vec<User>,
    pub next_after: Option<String>,
}

/// User repository.
#[derive(Debug, Clone, Copy)]
pub struct Users;

const COLUMNS: &str = "tenant_id, user_id, username, role, disabled, version, created_at, \
    updated_at, password_changed_at, last_login_at, failed_logins, locked_until";

impl Users {
    /// Creates a user inside `tx`, audited as `user.created` by `actor`.
    pub async fn create(
        tx: &mut WriteTx,
        tenant: &TenantId,
        new: &NewUser,
        actor: &str,
    ) -> Result<User> {
        check_text("actor", actor, 128)?;
        let user = insert(tx, tenant, new).await?;
        audit(
            tx,
            tenant,
            actor,
            "user.created",
            &user,
            json!({"role": user.role.as_str()}),
        )
        .await?;
        Ok(user)
    }

    pub async fn create_initial_administrator(
        tx: &mut WriteTx,
        tenant: &TenantId,
        username: &str,
        password_hash: &str,
    ) -> Result<User> {
        let any: Option<i64> =
            sqlx::query_scalar("SELECT 1 FROM users WHERE tenant_id = ? LIMIT 1")
                .bind(tenant.as_str())
                .fetch_optional(tx.conn())
                .await?;
        if any.is_some() {
            return Err(StateError::SetupAlreadyDone);
        }
        let new = NewUser {
            username: username.to_owned(),
            password_hash: password_hash.to_owned(),
            role: Role::Administrator,
        };
        let user = insert(tx, tenant, &new).await?;
        audit(
            tx,
            tenant,
            "setup",
            "user.initial_administrator_created",
            &user,
            json!({}),
        )
        .await?;
        Ok(user)
    }

    /// Whether the tenant has any user (first-run status, `GET /v1/setup`).
    pub async fn has_users<D: Db>(db: &mut D, tenant: &TenantId) -> Result<bool> {
        let any: Option<i64> =
            sqlx::query_scalar("SELECT 1 FROM users WHERE tenant_id = ? LIMIT 1")
                .bind(tenant.as_str())
                .fetch_optional(db.conn())
                .await?;
        Ok(any.is_some())
    }

    pub async fn get<D: Db>(db: &mut D, tenant: &TenantId, user_id: &str) -> Result<Option<User>> {
        let sql = format!("SELECT {COLUMNS} FROM users WHERE tenant_id = ? AND user_id = ?");
        let row = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(tenant.as_str())
            .bind(user_id)
            .fetch_optional(db.conn())
            .await?;
        row.as_ref().map(decode).transpose()
    }

    /// Lookup ignoring ASCII case.
    pub async fn get_by_username<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        username: &str,
    ) -> Result<Option<User>> {
        let sql = format!("SELECT {COLUMNS} FROM users WHERE tenant_id = ? AND username_key = ?");
        let row = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(tenant.as_str())
            .bind(username.to_ascii_lowercase())
            .fetch_optional(db.conn())
            .await?;
        row.as_ref().map(decode).transpose()
    }

    /// The user and password hash, for login verification only.
    pub async fn credentials_by_username<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        username: &str,
    ) -> Result<Option<UserCredentials>> {
        let sql = format!(
            "SELECT {COLUMNS}, password_hash FROM users WHERE tenant_id = ? AND username_key = ?"
        );
        let row = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(tenant.as_str())
            .bind(username.to_ascii_lowercase())
            .fetch_optional(db.conn())
            .await?;
        row.map(|r| {
            Ok(UserCredentials {
                user: decode(&r)?,
                password_hash: r.try_get("password_hash")?,
            })
        })
        .transpose()
    }

    /// Users ordered by case-folded username, after `after`.
    pub async fn list<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        after: Option<&str>,
        limit: u32,
    ) -> Result<UserPage> {
        let limit = page_limit(limit);
        let sql = format!(
            "SELECT {COLUMNS}, username_key FROM users WHERE tenant_id = ?1 \
               AND (?2 IS NULL OR username_key > ?2) ORDER BY username_key LIMIT ?3"
        );
        let rows = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(tenant.as_str())
            .bind(after.map(str::to_ascii_lowercase))
            .bind(i64::from(limit) + 1)
            .fetch_all(db.conn())
            .await?;
        let mut items = rows.iter().map(decode).collect::<Result<Vec<_>>>()?;
        let next_after = if items.len() > limit as usize {
            items.truncate(limit as usize);
            items.last().map(|u| u.username.to_ascii_lowercase())
        } else {
            None
        };
        Ok(UserPage { items, next_after })
    }

    /// Number of enabled administrators.
    pub async fn count_enabled_administrators<D: Db>(db: &mut D, tenant: &TenantId) -> Result<u64> {
        let n: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM users WHERE tenant_id = ? AND role = 'administrator' AND disabled = 0",
        )
        .bind(tenant.as_str())
        .fetch_one(db.conn())
        .await?;
        to_u64(n, "count")
    }

    pub async fn update(
        tx: &mut WriteTx,
        tenant: &TenantId,
        user_id: &str,
        expected_version: u64,
        change: &UserChange,
        actor: &str,
    ) -> Result<UserUpdate> {
        check_text("actor", actor, 128)?;
        if let Some(h) = &change.password_hash {
            validate_password_hash(h)?;
        }
        let user = Self::require(tx, tenant, user_id).await?;
        if user.version != expected_version {
            return Err(StateError::UserVersionConflict {
                user_id: user_id.to_owned(),
                expected: expected_version,
                actual: user.version,
            });
        }
        let role = change.role.unwrap_or(user.role);
        let disabled = change.disabled.unwrap_or(user.disabled);
        let password_changed = change.password_hash.is_some();
        let role_changed = role != user.role;
        let disabled_changed = disabled != user.disabled;
        if !password_changed && !role_changed && !disabled_changed {
            return Ok(UserUpdate {
                user,
                sessions_revoked: 0,
            });
        }
        let was_enabled_admin = user.role == Role::Administrator && !user.disabled;
        let stays_enabled_admin = role == Role::Administrator && !disabled;
        if was_enabled_admin && !stays_enabled_admin {
            ensure_other_enabled_admin(tx, tenant, user_id).await?;
        }

        let now = tx.now();
        let sql = format!(
            "UPDATE users SET role = ?1, disabled = ?2, version = version + 1, updated_at = ?3, \
               password_hash = COALESCE(?4, password_hash), \
               password_changed_at = CASE WHEN ?4 IS NULL THEN password_changed_at ELSE ?3 END, \
               failed_logins = CASE WHEN ?4 IS NULL THEN failed_logins ELSE 0 END, \
               locked_until = CASE WHEN ?4 IS NULL THEN locked_until ELSE NULL END \
             WHERE tenant_id = ?5 AND user_id = ?6 AND version = ?7 RETURNING {COLUMNS}"
        );
        let row = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(role.as_str())
            .bind(i64::from(disabled))
            .bind(ts(now))
            .bind(&change.password_hash)
            .bind(tenant.as_str())
            .bind(user_id)
            .bind(i64::try_from(expected_version).map_err(|_| StateError::OutOfRange("version"))?)
            .fetch_one(tx.conn())
            .await?;
        let updated = decode(&row)?;
        let sessions_revoked = Sessions::revoke_all_for_user(tx, tenant, user_id, actor).await?;
        let reason = if disabled_changed && disabled {
            Some("creator disabled")
        } else if role_changed && role_rank(role) < role_rank(user.role) {
            Some("creator demoted")
        } else {
            None
        };
        if let Some(reason) = reason {
            crate::tokens::ServiceTokens::revoke_created_by(
                tx,
                tenant,
                &format!("user:{user_id}"),
                reason,
                actor,
            )
            .await?;
        }
        let mut changes = serde_json::Map::new();
        if role_changed {
            changes.insert(
                "role".into(),
                json!({"from": user.role.as_str(), "to": role.as_str()}),
            );
        }
        if disabled_changed {
            changes.insert(
                "disabled".into(),
                json!({"from": user.disabled, "to": disabled}),
            );
        }
        if password_changed {
            changes.insert("password".into(), json!("changed"));
        }
        audit(
            tx,
            tenant,
            actor,
            "user.updated",
            &updated,
            json!({"changes": changes, "sessions_revoked": sessions_revoked}),
        )
        .await?;
        Ok(UserUpdate {
            user: updated,
            sessions_revoked,
        })
    }

    pub async fn delete(
        tx: &mut WriteTx,
        tenant: &TenantId,
        user_id: &str,
        expected_version: u64,
        actor: &str,
    ) -> Result<()> {
        check_text("actor", actor, 128)?;
        let user = Self::require(tx, tenant, user_id).await?;
        if user.version != expected_version {
            return Err(StateError::UserVersionConflict {
                user_id: user_id.to_owned(),
                expected: expected_version,
                actual: user.version,
            });
        }
        if user.role == Role::Administrator && !user.disabled {
            ensure_other_enabled_admin(tx, tenant, user_id).await?;
        }
        sqlx::query("DELETE FROM users WHERE tenant_id = ? AND user_id = ?")
            .bind(tenant.as_str())
            .bind(user_id)
            .execute(tx.conn())
            .await?;
        crate::tokens::ServiceTokens::revoke_created_by(
            tx,
            tenant,
            &format!("user:{user_id}"),
            "creator removed",
            actor,
        )
        .await?;
        audit(tx, tenant, actor, "user.deleted", &user, json!({})).await
    }

    /// Successful login: records the time and clears failed logins and any lockout.
    pub async fn record_login_success(
        tx: &mut WriteTx,
        tenant: &TenantId,
        user_id: &str,
    ) -> Result<User> {
        let now = tx.now();
        let sql = format!(
            "UPDATE users SET last_login_at = ?, failed_logins = 0, locked_until = NULL \
             WHERE tenant_id = ? AND user_id = ? RETURNING {COLUMNS}"
        );
        let row = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(ts(now))
            .bind(tenant.as_str())
            .bind(user_id)
            .fetch_optional(tx.conn())
            .await?;
        let user = decode(&row.ok_or_else(|| not_found(user_id))?)?;
        audit(
            tx,
            tenant,
            &format!("user:{user_id}"),
            "auth.login_succeeded",
            &user,
            json!({}),
        )
        .await?;
        Ok(user)
    }

    pub async fn record_login_failure(
        tx: &mut WriteTx,
        tenant: &TenantId,
        user_id: &str,
        policy: &LockoutPolicy,
    ) -> Result<User> {
        let now = tx.now();
        let sql = format!(
            "UPDATE users SET failed_logins = failed_logins + 1, \
               locked_until = CASE WHEN ?1 > 0 AND failed_logins + 1 >= ?1 THEN ?2 ELSE locked_until END \
             WHERE tenant_id = ?3 AND user_id = ?4 RETURNING {COLUMNS}"
        );
        let row = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(i64::from(policy.max_failures))
            .bind(ts(now + policy.lock_for))
            .bind(tenant.as_str())
            .bind(user_id)
            .fetch_optional(tx.conn())
            .await?;
        let user = decode(&row.ok_or_else(|| not_found(user_id))?)?;
        audit(
            tx,
            tenant,
            &format!("user:{user_id}"),
            "auth.login_failed",
            &user,
            json!({"failed_logins": user.failed_logins, "locked_until": opt_ts(user.locked_until)}),
        )
        .await?;
        Ok(user)
    }

    pub async fn rehash_password(
        tx: &mut WriteTx,
        tenant: &TenantId,
        user_id: &str,
        expected_version: u64,
        new_hash: &str,
    ) -> Result<User> {
        validate_password_hash(new_hash)?;
        let user = Self::require(tx, tenant, user_id).await?;
        if user.version != expected_version {
            return Err(StateError::UserVersionConflict {
                user_id: user_id.to_owned(),
                expected: expected_version,
                actual: user.version,
            });
        }
        sqlx::query("UPDATE users SET password_hash = ? WHERE tenant_id = ? AND user_id = ? AND version = ?")
            .bind(new_hash)
            .bind(tenant.as_str())
            .bind(user_id)
            .bind(i64::try_from(expected_version).map_err(|_| StateError::OutOfRange("version"))?)
            .execute(tx.conn())
            .await?;
        let algorithm = new_hash.split('$').nth(1).unwrap_or_default().to_owned();
        audit(
            tx,
            tenant,
            &format!("user:{user_id}"),
            "auth.password_rehashed",
            &user,
            json!({"algorithm": algorithm}),
        )
        .await?;
        Ok(user)
    }

    /// An administrator clears a user's failed-login count and lockout.
    pub async fn unlock(
        tx: &mut WriteTx,
        tenant: &TenantId,
        user_id: &str,
        actor: &str,
    ) -> Result<User> {
        check_text("actor", actor, 128)?;
        let before = Self::require(tx, tenant, user_id).await?;
        let sql = format!(
            "UPDATE users SET failed_logins = 0, locked_until = NULL WHERE tenant_id = ? AND user_id = ? \
             RETURNING {COLUMNS}"
        );
        let row = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(tenant.as_str())
            .bind(user_id)
            .fetch_one(tx.conn())
            .await?;
        let user = decode(&row)?;
        audit(
            tx,
            tenant,
            actor,
            "user.unlocked",
            &user,
            json!({"failed_logins_cleared": before.failed_logins, "was_locked_until": opt_ts(before.locked_until)}),
        )
        .await?;
        Ok(user)
    }

    async fn require(tx: &mut WriteTx, tenant: &TenantId, user_id: &str) -> Result<User> {
        Self::get(tx, tenant, user_id)
            .await?
            .ok_or_else(|| not_found(user_id))
    }
}

fn not_found(user_id: &str) -> StateError {
    StateError::NotFound {
        kind: "user",
        id: user_id.to_owned(),
    }
}

async fn ensure_other_enabled_admin(
    tx: &mut WriteTx,
    tenant: &TenantId,
    user_id: &str,
) -> Result<()> {
    let others: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM users WHERE tenant_id = ? AND role = 'administrator' \
           AND disabled = 0 AND user_id != ?",
    )
    .bind(tenant.as_str())
    .bind(user_id)
    .fetch_one(tx.conn())
    .await?;
    if others == 0 {
        Err(StateError::LastAdministrator)
    } else {
        Ok(())
    }
}

async fn insert(tx: &mut WriteTx, tenant: &TenantId, new: &NewUser) -> Result<User> {
    validate_username(&new.username)?;
    validate_password_hash(&new.password_hash)?;
    let now = tx.now();
    let user_id = new_id("usr_", now);
    let sql = format!(
        "INSERT INTO users (tenant_id, user_id, username, username_key, password_hash, role, \
           disabled, version, created_at, updated_at, password_changed_at, failed_logins) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, 1, ?7, ?7, ?7, 0) RETURNING {COLUMNS}"
    );
    let row = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(tenant.as_str())
        .bind(&user_id)
        .bind(&new.username)
        .bind(new.username.to_ascii_lowercase())
        .bind(&new.password_hash)
        .bind(new.role.as_str())
        .bind(ts(now))
        .fetch_one(tx.conn())
        .await
        .map_err(|e| match &e {
            sqlx::Error::Database(db) if db.is_unique_violation() => {
                StateError::UsernameTaken(new.username.clone())
            }
            _ => StateError::Database(e),
        })?;
    decode(&row)
}

async fn audit(
    tx: &mut WriteTx,
    tenant: &TenantId,
    actor: &str,
    action: &str,
    user: &User,
    mut detail: serde_json::Value,
) -> Result<()> {
    detail["username"] = json!(user.username);
    AuditLog::append(
        tx,
        tenant,
        NewAuditRecord::new(actor, action, format!("user/{}", user.user_id), detail),
    )
    .await?;
    Ok(())
}

pub(crate) fn decode(r: &SqliteRow) -> Result<User> {
    Ok(User {
        tenant_id: TenantId::new(r.try_get::<String, _>("tenant_id")?)
            .map_err(|e| StateError::Corrupt(e.to_string()))?,
        user_id: r.try_get("user_id")?,
        username: r.try_get("username")?,
        role: Role::parse(&r.try_get::<String, _>("role")?)?,
        disabled: r.try_get::<i64, _>("disabled")? != 0,
        version: to_u64(r.try_get("version")?, "version")?,
        created_at: time::decode(&r.try_get::<String, _>("created_at")?)?,
        updated_at: time::decode(&r.try_get::<String, _>("updated_at")?)?,
        password_changed_at: time::decode(&r.try_get::<String, _>("password_changed_at")?)?,
        last_login_at: parse_opt_ts(r.try_get("last_login_at")?)?,
        failed_logins: u32::try_from(r.try_get::<i64, _>("failed_logins")?)
            .map_err(|_| StateError::Corrupt("failed_logins out of range".into()))?,
        locked_until: parse_opt_ts(r.try_get("locked_until")?)?,
    })
}

fn role_rank(r: Role) -> u8 {
    match r {
        Role::Viewer => 0,
        Role::Operator => 1,
        Role::Administrator => 2,
    }
}
