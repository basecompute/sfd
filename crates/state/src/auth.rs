//! Role and scope vocabularies shared by users, sessions, service tokens and the change feed (spec
//! 14, 15.1 "Access and security").

use serde::{Deserialize, Serialize};

use crate::error::{Result, StateError};

/// Dashboard and API roles, ordered by privilege: `Viewer < Operator < Administrator`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Viewer,
    Operator,
    Administrator,
}

impl Role {
    pub const fn as_str(self) -> &'static str {
        match self {
            Role::Viewer => "viewer",
            Role::Operator => "operator",
            Role::Administrator => "administrator",
        }
    }

    pub(crate) fn parse(s: &str) -> Result<Self> {
        match s {
            "viewer" => Ok(Role::Viewer),
            "operator" => Ok(Role::Operator),
            "administrator" => Ok(Role::Administrator),
            other => Err(StateError::Corrupt(format!("unknown role {other:?}"))),
        }
    }

    /// Whether this role may see something that requires `required`.
    pub fn satisfies(self, required: Role) -> bool {
        self >= required
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenScope {
    Ingest,
    ReadFindings,
    /// Read everything a viewer can, including configuration (never secrets).
    ReadAll,
    Operate,
    Admin,
    Metrics,
}

impl TokenScope {
    pub const fn as_str(self) -> &'static str {
        match self {
            TokenScope::Ingest => "ingest",
            TokenScope::ReadFindings => "read_findings",
            TokenScope::ReadAll => "read_all",
            TokenScope::Operate => "operate",
            TokenScope::Admin => "admin",
            TokenScope::Metrics => "metrics",
        }
    }
}

/// Checks a bounded, single-line text field.
pub(crate) fn check_text(what: &str, v: &str, max: usize) -> Result<()> {
    if v.is_empty() || v.len() > max || v.chars().any(char::is_control) {
        Err(StateError::InvalidRecord(format!(
            "{what} must be 1-{max} bytes without control characters"
        )))
    } else {
        Ok(())
    }
}

pub(crate) fn check_opt_text(
    what: &str,
    v: Option<&str>,
    max: usize,
    multiline: bool,
) -> Result<()> {
    let Some(v) = v else { return Ok(()) };
    let bad_char = v
        .chars()
        .any(|c| c.is_control() && !(multiline && matches!(c, '\n' | '\r' | '\t')));
    if v.len() > max || bad_char {
        Err(StateError::InvalidRecord(format!(
            "{what} must be at most {max} bytes without control characters"
        )))
    } else {
        Ok(())
    }
}

/// A dotted lowercase name such as `finding.created`: segments of `[a-z0-9_-]`, 1-64 bytes.
pub(crate) fn check_dotted(what: &str, v: &str) -> Result<()> {
    let ok = !v.is_empty()
        && v.len() <= 64
        && v.split('.').all(|seg| {
            !seg.is_empty()
                && seg
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
        });
    if ok {
        Ok(())
    } else {
        Err(StateError::InvalidRecord(format!(
            "{what} {v:?} must be dot-separated segments of [a-z0-9_-], at most 64 bytes"
        )))
    }
}
