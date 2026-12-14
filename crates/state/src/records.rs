//! Helpers shared by the record repositories (observations, evidence, entities, findings, outbox):
//! canonical documents, tenant checks and filter parameters.

use chrono::{DateTime, Utc};
use serde::Serialize;
use serde::de::DeserializeOwned;
use sfd_contracts::TenantId;
use sfd_contracts::canonical::canonical_json;

use crate::error::{Result, StateError};
use crate::time;

/// Largest page any list operation returns.
pub const MAX_PAGE_SIZE: u32 = 1000;

pub(crate) fn page_limit(limit: u32) -> u32 {
    limit.clamp(1, MAX_PAGE_SIZE)
}

/// Serialises a contract object as SFD canonical JSON text.
pub(crate) fn to_doc<T: Serialize>(value: &T) -> Result<String> {
    let v = serde_json::to_value(value)
        .map_err(|e| StateError::InvalidRecord(format!("not serialisable: {e}")))?;
    Ok(canonical_json(&v))
}

pub(crate) fn from_doc<T: DeserializeOwned>(text: &str, what: &str) -> Result<T> {
    serde_json::from_str(text)
        .map_err(|e| StateError::Corrupt(format!("stored {what} does not decode: {e}")))
}

/// A record's own tenant must be the tenant the caller is acting for.
pub(crate) fn check_tenant(expected: &TenantId, found: &TenantId) -> Result<()> {
    if expected == found {
        Ok(())
    } else {
        Err(StateError::TenantMismatch {
            expected: expected.to_string(),
            found: found.to_string(),
        })
    }
}

pub(crate) fn invalid(e: impl std::fmt::Display) -> StateError {
    StateError::InvalidRecord(e.to_string())
}

pub(crate) fn check_opaque_json(v: &serde_json::Value, max: usize, what: &str) -> Result<String> {
    fn walk(v: &serde_json::Value) -> Option<&str> {
        match v {
            serde_json::Value::Object(m) => m.iter().find_map(|(k, v)| {
                if crate::FORBIDDEN_USAGE_KEYS.contains(&k.as_str()) {
                    Some(k.as_str())
                } else {
                    walk(v)
                }
            }),
            serde_json::Value::Array(a) => a.iter().find_map(walk),
            _ => None,
        }
    }
    if let Some(k) = walk(v) {
        return Err(StateError::InvalidRecord(format!(
            "{what} must not contain prompt or completion text (key {k:?})"
        )));
    }
    let text = canonical_json(v);
    if text.len() > max {
        return Err(StateError::InvalidRecord(format!(
            "{what} is {} bytes; at most {max}",
            text.len()
        )));
    }
    Ok(text)
}

/// A bound SQL value for [`SqlBuilder`].
pub(crate) enum SqlArg {
    Text(String),
    Int(i64),
}

pub(crate) struct SqlBuilder {
    sql: String,
    args: Vec<SqlArg>,
}

impl SqlBuilder {
    pub(crate) fn new(sql: &str) -> Self {
        Self {
            sql: sql.to_owned(),
            args: Vec::new(),
        }
    }

    /// Appends a fixed fragment (never caller input) and its values.
    pub(crate) fn push(&mut self, fragment: &str, args: impl IntoIterator<Item = SqlArg>) {
        self.sql.push_str(fragment);
        self.args.extend(args);
    }

    /// ` AND col IN (?, ...)` (or `NOT IN`) when `values` is not empty.
    pub(crate) fn and_in(&mut self, col: &str, values: Vec<String>, negate: bool) {
        if values.is_empty() {
            return;
        }
        let marks = vec!["?"; values.len()].join(", ");
        let not = if negate { "NOT " } else { "" };
        self.sql.push_str(&format!(" AND {col} {not}IN ({marks})"));
        self.args.extend(values.into_iter().map(SqlArg::Text));
    }

    /// The same query prefixed with `EXPLAIN QUERY PLAN` (tests).
    #[cfg(test)]
    pub(crate) fn explain(
        mut self,
    ) -> sqlx_core::query::Query<'static, sqlx::Sqlite, sqlx::sqlite::SqliteArguments> {
        self.sql = format!("EXPLAIN QUERY PLAN {}", self.sql);
        self.query()
    }

    pub(crate) fn query(
        self,
    ) -> sqlx_core::query::Query<'static, sqlx::Sqlite, sqlx::sqlite::SqliteArguments> {
        let mut q = sqlx::query(sqlx::AssertSqlSafe(self.sql));
        for a in self.args {
            q = match a {
                SqlArg::Text(v) => q.bind(v),
                SqlArg::Int(v) => q.bind(v),
            };
        }
        q
    }
}

pub(crate) fn json_list<I, S>(items: I) -> String
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    serde_json::Value::Array(
        items
            .into_iter()
            .map(|s| serde_json::Value::String(s.as_ref().to_owned()))
            .collect(),
    )
    .to_string()
}

pub(crate) fn ts(t: DateTime<Utc>) -> String {
    time::encode(t)
}

pub(crate) fn opt_ts(t: Option<DateTime<Utc>>) -> Option<String> {
    t.map(time::encode)
}

pub(crate) fn parse_opt_ts(t: Option<String>) -> Result<Option<DateTime<Utc>>> {
    t.as_deref().map(time::decode).transpose()
}

pub(crate) fn prefix_successor(prefix: &str) -> Option<String> {
    let mut chars: Vec<char> = prefix.chars().collect();
    while let Some(last) = chars.pop() {
        let mut next = last as u32 + 1;
        if (0xD800..=0xDFFF).contains(&next) {
            next = 0xE000;
        }
        if let Some(c) = char::from_u32(next) {
            chars.push(c);
            return Some(chars.into_iter().collect());
        }
    }
    None
}

pub(crate) fn new_id(prefix: &str, at: DateTime<Utc>) -> String {
    let secs = u64::try_from(at.timestamp()).unwrap_or(0);
    let ts = uuid::Timestamp::from_unix(uuid::NoContext, secs, at.timestamp_subsec_nanos());
    format!("{prefix}{}", uuid::Uuid::new_v7(ts).simple())
}

pub(crate) fn like_contains(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('%');
    for c in text.chars() {
        if matches!(c, '%' | '_' | '\\') {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('%');
    out
}

pub(crate) fn clearance_rank(c: sfd_contracts::EffectiveClassification) -> i64 {
    match c {
        sfd_contracts::EffectiveClassification::Public => 0,
        sfd_contracts::EffectiveClassification::Internal => 1,
        sfd_contracts::EffectiveClassification::Confidential => 2,
        sfd_contracts::EffectiveClassification::Restricted => 3,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn successor() {
        assert_eq!(prefix_successor(""), None);
        assert_eq!(prefix_successor("ab").as_deref(), Some("ac"));
        assert_eq!(prefix_successor("a\u{D7FF}").as_deref(), Some("a\u{E000}"));
        assert_eq!(prefix_successor("a\u{10FFFF}").as_deref(), Some("b"));
        assert_eq!(prefix_successor("\u{10FFFF}"), None);
        for p in ["ab", "x\u{e9}", "a\u{D7FF}"] {
            let s = prefix_successor(p).unwrap();
            assert!(s.as_bytes() > p.as_bytes());
            assert!(format!("{p}\u{10FFFF}").as_bytes() < s.as_bytes());
        }
    }

    #[test]
    fn like_escaping() {
        assert_eq!(like_contains("50%_a\\b"), "%50\\%\\_a\\\\b%");
    }
}
