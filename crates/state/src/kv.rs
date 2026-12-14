//! Namespaced key-value state (spec 7 `StateProvider`: namespaced state and tenant isolation).

use chrono::{DateTime, Utc};
use futures::TryStreamExt;
use serde::{Deserialize, Serialize};
use sfd_contracts::TenantId;
use sha2::{Digest, Sha256};
use sqlx::Row;
use sqlx::sqlite::SqliteRow;

use crate::error::{Result, StateError, to_i64, to_u64};
use crate::store::sealed::Sealed;
use crate::store::{Db, WriteTx, begin_snapshot};
use crate::time;

/// Longest namespace, in bytes.
pub const KV_MAX_NAMESPACE_BYTES: usize = 128;
/// Longest key (and scan prefix), in bytes.
pub const KV_MAX_KEY_BYTES: usize = 1024;

const DIGEST_TAG: &[u8] = b"SFD-KV-DIGEST-V1";

/// Precondition for a write.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum KvExpect {
    Any,
    /// The key must not exist.
    Absent,
    /// The key must exist with exactly this version.
    Version(u64),
}

/// A stored entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KvEntry {
    pub key: String,
    pub value: Vec<u8>,
    pub version: u64,
    pub updated_at: DateTime<Utc>,
}

/// One page of [`KvState::scan`], ascending by key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KvPage {
    pub entries: Vec<KvEntry>,
    pub next_after: Option<String>,
}

/// One page of [`KvState::list_namespaces`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KvNamespacePage {
    pub namespaces: Vec<String>,
    pub next_after: Option<String>,
}

/// Key-value state repository.
#[derive(Debug, Clone, Copy)]
pub struct KvState;

impl KvState {
    pub async fn get<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        namespace: &str,
        key: &str,
    ) -> Result<Option<KvEntry>> {
        validate_namespace(namespace)?;
        validate_key(key)?;
        let now = time::encode(db.now());
        let row = sqlx::query(
            "SELECT key, value, version, updated_at FROM kv_state \
             WHERE tenant_id = ? AND namespace = ? AND key = ? \
               AND (expires_at IS NULL OR expires_at > ?)",
        )
        .bind(tenant.as_str())
        .bind(namespace)
        .bind(key.as_bytes())
        .bind(now)
        .fetch_optional(db.conn())
        .await?;
        row.map(|r| decode(&r)).transpose()
    }

    /// Writes `value` under `key` inside `tx` if `expect` holds, and returns the new entry.
    pub async fn put(
        tx: &mut WriteTx,
        tenant: &TenantId,
        namespace: &str,
        key: &str,
        value: &[u8],
        expect: KvExpect,
    ) -> Result<KvEntry> {
        Self::put_inner(tx, tenant, namespace, key, value, expect, None).await
    }

    pub async fn put_with_expiry(
        tx: &mut WriteTx,
        tenant: &TenantId,
        namespace: &str,
        key: &str,
        value: &[u8],
        expect: KvExpect,
        expires_at: DateTime<Utc>,
    ) -> Result<KvEntry> {
        Self::put_inner(tx, tenant, namespace, key, value, expect, Some(expires_at)).await
    }

    /// When a live entry expires (`None`: never, or no live entry).
    pub async fn expires_at<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        namespace: &str,
        key: &str,
    ) -> Result<Option<DateTime<Utc>>> {
        validate_namespace(namespace)?;
        validate_key(key)?;
        let now = time::encode(db.now());
        let v: Option<Option<String>> = sqlx::query_scalar(
            "SELECT expires_at FROM kv_state WHERE tenant_id = ? AND namespace = ? AND key = ? \
               AND (expires_at IS NULL OR expires_at > ?)",
        )
        .bind(tenant.as_str())
        .bind(namespace)
        .bind(key.as_bytes())
        .bind(now)
        .fetch_optional(db.conn())
        .await?;
        v.flatten().as_deref().map(time::decode).transpose()
    }

    pub async fn prune_namespace_older_than(
        tx: &mut WriteTx,
        tenant: &TenantId,
        namespace: &str,
        cutoff: DateTime<Utc>,
        limit: u32,
    ) -> Result<u64> {
        validate_namespace(namespace)?;
        let done = sqlx::query(
            "DELETE FROM kv_state WHERE tenant_id = ?1 AND namespace = ?2 AND key IN ( \
               SELECT key FROM kv_state WHERE tenant_id = ?1 AND namespace = ?2 \
                 AND updated_at < ?3 ORDER BY updated_at LIMIT ?4)",
        )
        .bind(tenant.as_str())
        .bind(namespace)
        .bind(time::encode(cutoff))
        .bind(i64::from(limit))
        .execute(tx.conn())
        .await?;
        Ok(done.rows_affected())
    }

    pub async fn prune_namespace_to_count(
        tx: &mut WriteTx,
        tenant: &TenantId,
        namespace: &str,
        keep: u64,
        limit: u32,
    ) -> Result<u64> {
        validate_namespace(namespace)?;
        let keep = i64::try_from(keep).unwrap_or(i64::MAX);
        let done = sqlx::query(
            "DELETE FROM kv_state WHERE tenant_id = ?1 AND namespace = ?2 AND key IN ( \
               SELECT key FROM kv_state WHERE tenant_id = ?1 AND namespace = ?2 \
                 ORDER BY updated_at DESC, key DESC LIMIT ?4 OFFSET ?3)",
        )
        .bind(tenant.as_str())
        .bind(namespace)
        .bind(keep)
        .bind(i64::from(limit))
        .execute(tx.conn())
        .await?;
        Ok(done.rows_affected())
    }

    pub async fn prune_expired(
        tx: &mut WriteTx,
        tenant: &TenantId,
        namespace: &str,
        limit: u32,
    ) -> Result<u64> {
        validate_namespace(namespace)?;
        let now = time::encode(tx.now());
        let done = sqlx::query(
            "DELETE FROM kv_state WHERE tenant_id = ?1 AND namespace = ?2 AND key IN ( \
               SELECT key FROM kv_state WHERE tenant_id = ?1 AND namespace = ?2 \
                 AND expires_at IS NOT NULL AND expires_at <= ?3 LIMIT ?4)",
        )
        .bind(tenant.as_str())
        .bind(namespace)
        .bind(now)
        .bind(i64::from(limit))
        .execute(tx.conn())
        .await?;
        Ok(done.rows_affected())
    }

    async fn put_inner(
        tx: &mut WriteTx,
        tenant: &TenantId,
        namespace: &str,
        key: &str,
        value: &[u8],
        expect: KvExpect,
        expires_at: Option<DateTime<Utc>>,
    ) -> Result<KvEntry> {
        validate_namespace(namespace)?;
        validate_key(key)?;
        if value.len() > tx.kv_max_value_bytes {
            return Err(StateError::KvValueTooLarge {
                size: value.len(),
                max: tx.kv_max_value_bytes,
            });
        }
        let current = current_version(tx, tenant, namespace, key).await?;
        check(expect, current, namespace, key)?;

        let version: i64 = sqlx::query_scalar(
            "INSERT INTO kv_namespaces (tenant_id, namespace, last_version) VALUES (?, ?, 1) \
             ON CONFLICT (tenant_id, namespace) DO UPDATE SET last_version = last_version + 1 \
             RETURNING last_version",
        )
        .bind(tenant.as_str())
        .bind(namespace)
        .fetch_one(tx.conn())
        .await?;
        let updated_at = tx.now();
        sqlx::query(
            "INSERT INTO kv_state (tenant_id, namespace, key, value, version, updated_at, expires_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?) \
             ON CONFLICT (tenant_id, namespace, key) DO UPDATE \
             SET value = excluded.value, version = excluded.version, updated_at = excluded.updated_at, \
                 expires_at = excluded.expires_at",
        )
        .bind(tenant.as_str())
        .bind(namespace)
        .bind(key.as_bytes())
        .bind(value)
        .bind(version)
        .bind(time::encode(updated_at))
        .bind(expires_at.map(time::encode))
        .execute(tx.conn())
        .await?;
        Ok(KvEntry {
            key: key.to_owned(),
            value: value.to_vec(),
            version: to_u64(version, "kv version")?,
            updated_at,
        })
    }

    /// Deletes `key` inside `tx` if `expect` holds.
    pub async fn delete(
        tx: &mut WriteTx,
        tenant: &TenantId,
        namespace: &str,
        key: &str,
        expect: KvExpect,
    ) -> Result<bool> {
        validate_namespace(namespace)?;
        validate_key(key)?;
        let current = current_version(tx, tenant, namespace, key).await?;
        check(expect, current, namespace, key)?;
        if current.is_none() {
            return Ok(false);
        }
        let result =
            sqlx::query("DELETE FROM kv_state WHERE tenant_id = ? AND namespace = ? AND key = ?")
                .bind(tenant.as_str())
                .bind(namespace)
                .bind(key.as_bytes())
                .execute(tx.conn())
                .await?;
        Ok(result.rows_affected() == 1)
    }

    pub async fn scan<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        namespace: &str,
        prefix: &str,
        after: Option<&str>,
        limit: u32,
    ) -> Result<KvPage> {
        validate_namespace(namespace)?;
        if !prefix.is_empty() {
            validate_key(prefix)?;
        }
        if let Some(after) = after {
            validate_key(after)?;
        }
        let limit = limit.clamp(1, 1000);
        let now = time::encode(db.now());
        let rows = sqlx::query(
            "SELECT key, value, version, updated_at FROM kv_state \
             WHERE tenant_id = ?1 AND namespace = ?2 AND key >= ?3 \
               AND (?4 IS NULL OR key < ?4) AND (?5 IS NULL OR key > ?5) \
               AND (expires_at IS NULL OR expires_at > ?7) \
             ORDER BY key LIMIT ?6",
        )
        .bind(tenant.as_str())
        .bind(namespace)
        .bind(prefix.as_bytes())
        .bind(prefix_upper_bound(prefix.as_bytes()))
        .bind(after.map(str::as_bytes))
        .bind(i64::from(limit) + 1)
        .bind(now)
        .fetch_all(db.conn())
        .await?;
        let mut entries = rows.iter().map(decode).collect::<Result<Vec<_>>>()?;
        let next_after = if entries.len() > limit as usize {
            entries.truncate(limit as usize);
            entries.last().map(|e| e.key.clone())
        } else {
            None
        };
        Ok(KvPage {
            entries,
            next_after,
        })
    }

    pub async fn list_namespaces<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        prefix: &str,
        after: Option<&str>,
        limit: u32,
    ) -> Result<KvNamespacePage> {
        if prefix.len() > KV_MAX_NAMESPACE_BYTES || prefix.chars().any(char::is_control) {
            return Err(StateError::InvalidKvName(format!(
                "namespace prefix {prefix:?} is invalid"
            )));
        }
        let limit = limit.clamp(1, 1000);
        let rows: Vec<String> = sqlx::query_scalar(
            "SELECT namespace FROM kv_namespaces WHERE tenant_id = ?1 AND namespace >= ?2 \
               AND (?3 IS NULL OR namespace < ?3) AND (?4 IS NULL OR namespace > ?4) \
             ORDER BY namespace LIMIT ?5",
        )
        .bind(tenant.as_str())
        .bind(prefix)
        .bind(crate::records::prefix_successor(prefix))
        .bind(after)
        .bind(i64::from(limit) + 1)
        .fetch_all(db.conn())
        .await?;
        let mut namespaces = rows;
        let next_after = if namespaces.len() > limit as usize {
            namespaces.truncate(limit as usize);
            namespaces.last().cloned()
        } else {
            None
        };
        Ok(KvNamespacePage {
            namespaces,
            next_after,
        })
    }

    /// Content digest of the namespace (see the module docs), computed in one consistent snapshot.
    pub async fn digest<D: Db>(db: &mut D, tenant: &TenantId, namespace: &str) -> Result<String> {
        validate_namespace(namespace)?;
        let now = time::encode(db.now());
        let mut snap = begin_snapshot(db).await?;
        let mut hasher = Sha256::new();
        hasher.update(DIGEST_TAG);
        {
            let mut rows = sqlx::query(
                "SELECT key, value FROM kv_state WHERE tenant_id = ? AND namespace = ? \
                   AND (expires_at IS NULL OR expires_at > ?) ORDER BY key",
            )
            .bind(tenant.as_str())
            .bind(namespace)
            .bind(now)
            .fetch(&mut *snap);
            while let Some(row) = rows.try_next().await? {
                let key: Vec<u8> = row.try_get("key")?;
                let value: Vec<u8> = row.try_get("value")?;
                hasher.update((key.len() as u64).to_be_bytes());
                hasher.update(&key);
                hasher.update((value.len() as u64).to_be_bytes());
                hasher.update(&value);
            }
        }
        snap.commit().await?;
        Ok(hex::encode(hasher.finalize()))
    }
}

/// Checks a namespace against the rules in the module docs.
pub fn validate_namespace(namespace: &str) -> Result<()> {
    let bytes = namespace.as_bytes();
    let first_ok = bytes
        .first()
        .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
    let ok = first_ok
        && bytes.len() <= KV_MAX_NAMESPACE_BYTES
        && bytes.iter().all(|b| {
            b.is_ascii_lowercase()
                || b.is_ascii_digit()
                || matches!(b, b'_' | b'.' | b':' | b'/' | b'-')
        });
    if ok {
        Ok(())
    } else {
        Err(StateError::InvalidKvName(format!(
            "namespace {namespace:?} must be 1-{KV_MAX_NAMESPACE_BYTES} bytes of [a-z0-9_.:/-] starting with [a-z0-9]"
        )))
    }
}

/// Checks a key against the rules in the module docs.
pub fn validate_key(key: &str) -> Result<()> {
    if key.is_empty() || key.len() > KV_MAX_KEY_BYTES || key.chars().any(char::is_control) {
        Err(StateError::InvalidKvName(format!(
            "key {key:?} must be 1-{KV_MAX_KEY_BYTES} bytes without control characters"
        )))
    } else {
        Ok(())
    }
}

fn prefix_upper_bound(prefix: &[u8]) -> Option<Vec<u8>> {
    let mut bound = prefix.to_vec();
    while let Some(last) = bound.pop() {
        if last < 0xFF {
            bound.push(last + 1);
            return Some(bound);
        }
    }
    None
}

async fn current_version(
    tx: &mut WriteTx,
    tenant: &TenantId,
    namespace: &str,
    key: &str,
) -> Result<Option<u64>> {
    let v: Option<i64> = sqlx::query_scalar(
        "SELECT version FROM kv_state WHERE tenant_id = ? AND namespace = ? AND key = ? \
           AND (expires_at IS NULL OR expires_at > ?)",
    )
    .bind(tenant.as_str())
    .bind(namespace)
    .bind(key.as_bytes())
    .bind(time::encode(tx.now()))
    .fetch_optional(tx.conn())
    .await?;
    v.map(|v| to_u64(v, "kv version")).transpose()
}

fn check(expect: KvExpect, current: Option<u64>, namespace: &str, key: &str) -> Result<()> {
    let ok = match expect {
        KvExpect::Any => true,
        KvExpect::Absent => current.is_none(),
        KvExpect::Version(v) => {
            // Reject versions that cannot be stored rather than silently never matching.
            to_i64(v, "kv version")?;
            current == Some(v)
        }
    };
    if ok {
        Ok(())
    } else {
        Err(StateError::KvVersionConflict {
            namespace: namespace.to_owned(),
            key: key.to_owned(),
            expected: expect,
            actual: current,
        })
    }
}

fn decode(row: &SqliteRow) -> Result<KvEntry> {
    let key: Vec<u8> = row.try_get("key")?;
    Ok(KvEntry {
        key: String::from_utf8(key)
            .map_err(|_| StateError::Corrupt("kv key is not UTF-8".into()))?,
        value: row.try_get("value")?,
        version: to_u64(row.try_get("version")?, "kv version")?,
        updated_at: time::decode(&row.try_get::<String, _>("updated_at")?)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upper_bound() {
        assert_eq!(prefix_upper_bound(b""), None);
        assert_eq!(prefix_upper_bound(b"ab"), Some(b"ac".to_vec()));
        assert_eq!(prefix_upper_bound(b"a\xFF"), Some(b"b".to_vec()));
        assert_eq!(prefix_upper_bound(b"\xFF\xFF"), None);
    }

    #[test]
    fn names() {
        assert!(validate_namespace("detector.brute_force/v1").is_ok());
        assert!(validate_namespace("0:a-b").is_ok());
        for bad in [
            "",
            "Upper",
            "-lead",
            "sp ace",
            "é",
            &"a".repeat(KV_MAX_NAMESPACE_BYTES + 1),
        ] {
            assert!(validate_namespace(bad).is_err(), "{bad:?}");
        }
        assert!(validate_namespace(&"a".repeat(KV_MAX_NAMESPACE_BYTES)).is_ok());
        assert!(validate_key("user:alice@example.com").is_ok());
        assert!(validate_key("ключ with spaces").is_ok());
        assert!(validate_key(&"k".repeat(KV_MAX_KEY_BYTES)).is_ok());
        for bad in [
            "",
            "a\nb",
            "a\0",
            "\u{7f}",
            "\u{85}",
            &"k".repeat(KV_MAX_KEY_BYTES + 1),
        ] {
            assert!(validate_key(bad).is_err(), "{bad:?}");
        }
    }
}
