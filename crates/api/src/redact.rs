//! Defensive redaction of configuration documents and checks for plaintext secrets.

use serde_json::{Map, Value};

use crate::control::{ConfigDiffEntry, DiffOp};

const SECRET_KEY_PARTS: &[&str] = &[
    "password",
    "passwd",
    "secret",
    "token",
    "credential",
    "api_key",
    "apikey",
    "private_key",
    "authorization",
    "cookie",
    "signing_key",
];

/// Placeholder for redacted values.
pub const REDACTED: &str = "<redacted>";

fn is_secret_key(key: &str) -> bool {
    let k = key.to_ascii_lowercase().replace('-', "_");
    SECRET_KEY_PARTS.iter().any(|p| k.contains(p))
}

fn is_reference(v: &Value) -> bool {
    v.as_str().is_some_and(|s| s.starts_with("secret://"))
}

/// Replaces every non-reference value under a secret-like key.
pub fn redact(v: &Value) -> Value {
    match v {
        Value::Object(m) => Value::Object(
            m.iter()
                .map(|(k, v)| {
                    let v = if is_secret_key(k) && !is_reference(v) && !v.is_null() {
                        match v {
                            Value::Object(_) | Value::Array(_) => redact_all(v),
                            Value::Bool(_) => v.clone(),
                            _ => Value::String(REDACTED.into()),
                        }
                    } else {
                        redact(v)
                    };
                    (k.clone(), v)
                })
                .collect::<Map<_, _>>(),
        ),
        Value::Array(a) => Value::Array(a.iter().map(redact).collect()),
        Value::String(s) => Value::String(redact_url(s)),
        other => other.clone(),
    }
}

pub fn redact_url(s: &str) -> String {
    if !looks_like_url(s) {
        return s.to_owned();
    }
    let out = sfd_connectors::outbound::redact_url(s);
    if out == "<invalid URL>" {
        let (scheme, rest) = s.split_once("://").unwrap_or(("", s));
        let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
        let host = authority.rsplit('@').next().unwrap_or_default();
        return format!("{scheme}://{host}/{REDACTED}");
    }
    out
}

fn looks_like_url(s: &str) -> bool {
    let Some((scheme, rest)) = s.split_once("://") else {
        return false;
    };
    !scheme.is_empty()
        && scheme
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
        && scheme
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic())
        && !scheme.eq_ignore_ascii_case("secret")
        && !rest.is_empty()
        && !s.chars().any(char::is_whitespace)
}

pub fn redact_text_urls(text: &str) -> String {
    if !text.contains("://") {
        return text.to_owned();
    }
    let mut out = String::with_capacity(text.len());
    let mut token = String::new();
    let flush = |token: &mut String, out: &mut String| {
        if !token.is_empty() {
            let trimmed = token.trim_end_matches(['.', ',', ';', ')', ']', '"', '\'']);
            let tail = &token[trimmed.len()..];
            let lead_len =
                trimmed.len() - trimmed.trim_start_matches(['(', '[', '"', '\'', '<']).len();
            let (lead, core) = trimmed.split_at(lead_len);
            out.push_str(lead);
            out.push_str(&redact_url(core));
            out.push_str(tail);
            token.clear();
        }
    };
    for c in text.chars() {
        if c.is_whitespace() {
            flush(&mut token, &mut out);
            out.push(c);
        } else {
            token.push(c);
        }
    }
    flush(&mut token, &mut out);
    out
}

pub const FILE_ONLY_SECTIONS: &[&str] = &["secrets"];

pub const FILE_ONLY_SETTINGS: &[&str] =
    &["secrets", "workers", "worker_detectors", "packs.directory"];

/// The file-only setting a path (JSON pointer `/workers/0` or dotted `packs.directory`) is in.
pub fn file_only_setting(path: &str) -> Option<&'static str> {
    let pointer = if path.starts_with('/') {
        path.to_owned()
    } else {
        format!("/{}", path.replace('.', "/"))
    };
    FILE_ONLY_SETTINGS.iter().copied().find(|s| {
        let p = format!("/{}", s.replace('.', "/"));
        pointer == p || pointer.starts_with(&format!("{p}/"))
    })
}

/// Whether a path is inside a file-only setting (see [`FILE_ONLY_SETTINGS`]).
pub fn in_file_only_section(path: &str) -> bool {
    file_only_setting(path).is_some()
}

/// Whether a path is inside a section hidden from views (see [`FILE_ONLY_SECTIONS`]).
pub fn in_hidden_section(pointer: &str) -> bool {
    FILE_ONLY_SECTIONS
        .iter()
        .any(|s| pointer == format!("/{s}") || pointer.starts_with(&format!("/{s}/")))
}

fn present(v: Option<&Value>) -> Option<&Value> {
    v.filter(|v| match v {
        Value::Null => false,
        Value::Array(a) => !a.is_empty(),
        Value::Object(m) => !m.is_empty(),
        _ => true,
    })
}

fn packs_directory(doc: &Value) -> Option<Value> {
    match doc.get("packs")? {
        Value::Null => None,
        Value::Array(_) => Some(Value::from("<default>")),
        v => Some(
            v.get("directory")
                .cloned()
                .unwrap_or_else(|| Value::from("<default>")),
        ),
    }
}

pub fn file_only_changes(current: &Value, proposed: &Value) -> Vec<&'static str> {
    FILE_ONLY_SETTINGS
        .iter()
        .copied()
        .filter(|s| match *s {
            "packs.directory" => {
                let p = packs_directory(proposed);
                p.is_some() && p != packs_directory(current)
            }
            key => present(proposed.get(key)) != present(current.get(key)),
        })
        .collect()
}

/// A configuration document without its file-only sections.
pub fn without_file_only(doc: &Value) -> Value {
    let mut d = doc.clone();
    if let Some(m) = d.as_object_mut() {
        for s in FILE_ONLY_SECTIONS {
            m.remove(*s);
        }
    }
    d
}

/// The refusal (422) for a change to file-only settings, naming each.
pub fn file_only_refusal(settings: &[&str]) -> crate::error::ApiError {
    let names = settings
        .iter()
        .map(|s| format!("`{s}`"))
        .collect::<Vec<_>>()
        .join(", ");
    crate::error::ApiError::invalid_field(
        settings.first().copied().unwrap_or("secrets"),
        format!(
            "{names} can only be changed in the configuration file, never through the API \
             (rollbacks included): edit the file, then `sfd config adopt-file` and restart"
        ),
    )
}

pub fn redact_report(r: &mut crate::control::ValidationReport) {
    r.changes.retain(|c| !in_hidden_section(&c.path));
    for c in &mut r.changes {
        c.before = c.before.as_ref().map(redact);
        c.after = c.after.as_ref().map(redact);
    }
}

/// Whether `s` is a URL carrying credentials in its userinfo (`scheme://user:pass@host`).
pub fn url_has_userinfo(s: &str) -> bool {
    s.split_once("://").is_some_and(|(scheme, rest)| {
        !scheme.eq_ignore_ascii_case("secret")
            && rest
                .split(['/', '?', '#'])
                .next()
                .is_some_and(|a| a.contains('@'))
    })
}

fn redact_all(v: &Value) -> Value {
    match v {
        Value::Object(m) => {
            Value::Object(m.iter().map(|(k, v)| (k.clone(), redact_all(v))).collect())
        }
        Value::Array(a) => Value::Array(a.iter().map(redact_all).collect()),
        v if is_reference(v) || v.is_null() || v.is_boolean() => v.clone(),
        _ => Value::String(REDACTED.into()),
    }
}

/// JSON-pointer paths of plaintext values under secret-like keys.
pub fn plaintext_secrets(v: &Value) -> Vec<String> {
    let mut out = Vec::new();
    walk(v, String::new(), false, &mut out);
    out
}

fn walk(v: &Value, path: String, under_secret: bool, out: &mut Vec<String>) {
    match v {
        Value::Object(m) => {
            for (k, v) in m {
                walk(
                    v,
                    format!("{path}/{}", escape(k)),
                    under_secret || is_secret_key(k),
                    out,
                );
            }
        }
        Value::Array(a) => {
            for (i, v) in a.iter().enumerate() {
                walk(v, format!("{path}/{i}"), under_secret, out);
            }
        }
        Value::String(_) | Value::Number(_) if under_secret && !is_reference(v) => {
            out.push(if path.is_empty() { "/".into() } else { path })
        }
        Value::String(s) if url_has_userinfo(s) => {
            out.push(if path.is_empty() { "/".into() } else { path })
        }
        _ => {}
    }
}

fn escape(k: &str) -> String {
    k.replace('~', "~0").replace('/', "~1")
}

/// Differences from `before` to `after` (both already redacted), objects by key, arrays by index.
pub fn diff(before: &Value, after: &Value, max: usize) -> Vec<ConfigDiffEntry> {
    let mut out = Vec::new();
    diff_at(before, after, String::new(), &mut out, max);
    out
}

fn diff_at(a: &Value, b: &Value, path: String, out: &mut Vec<ConfigDiffEntry>, max: usize) {
    if out.len() >= max || a == b {
        return;
    }
    match (a, b) {
        (Value::Object(x), Value::Object(y)) => {
            let keys: std::collections::BTreeSet<&String> = x.keys().chain(y.keys()).collect();
            for k in keys {
                let p = format!("{path}/{}", escape(k));
                match (x.get(k), y.get(k)) {
                    (Some(va), Some(vb)) => diff_at(va, vb, p, out, max),
                    (Some(va), None) => push(out, p, DiffOp::Removed, Some(va), None, max),
                    (None, Some(vb)) => push(out, p, DiffOp::Added, None, Some(vb), max),
                    (None, None) => {}
                }
            }
        }
        (Value::Array(x), Value::Array(y)) => {
            for i in 0..x.len().max(y.len()) {
                let p = format!("{path}/{i}");
                match (x.get(i), y.get(i)) {
                    (Some(va), Some(vb)) => diff_at(va, vb, p, out, max),
                    (Some(va), None) => push(out, p, DiffOp::Removed, Some(va), None, max),
                    (None, Some(vb)) => push(out, p, DiffOp::Added, None, Some(vb), max),
                    (None, None) => {}
                }
            }
        }
        _ => push(out, path, DiffOp::Changed, Some(a), Some(b), max),
    }
}

fn push(
    out: &mut Vec<ConfigDiffEntry>,
    path: String,
    op: DiffOp,
    before: Option<&Value>,
    after: Option<&Value>,
    max: usize,
) {
    if out.len() < max {
        out.push(ConfigDiffEntry {
            path: if path.is_empty() { "/".into() } else { path },
            op,
            before: before.cloned(),
            after: after.cloned(),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn url_credentials_and_query_values_are_redacted_and_refused() {
        let v = json!({"endpoint": "https://user:PROBE_PW@hooks.example.com:8443/x?access_key=PROBE_URL_SECRET_123&mode=a#frag",
                       "plain": "https://hooks.example.com/path", "ref": "secret://hook"});
        let r = redact(&v);
        let e = r["endpoint"].as_str().unwrap();
        assert!(
            !e.contains("PROBE_PW") && !e.contains("PROBE_URL_SECRET_123"),
            "{e}"
        );
        assert!(
            e.starts_with(
                "https://REDACTED@hooks.example.com:8443/x?access_key=REDACTED&mode=REDACTED"
            ),
            "{e}"
        );
        assert!(!e.contains("frag"), "{e}");
        assert_eq!(
            redact_text_urls("refused by https://u:p@h.test/x?t=SECRET, retrying"),
            "refused by https://REDACTED@h.test/x?t=REDACTED, retrying"
        );
        assert_eq!(r["plain"], "https://hooks.example.com/path");
        assert_eq!(r["ref"], "secret://hook");
        assert_eq!(plaintext_secrets(&v), vec!["/endpoint".to_owned()]);
        assert!(
            plaintext_secrets(&json!({"endpoint": "https://hooks.example.com/?q=1"})).is_empty()
        );
    }

    #[test]
    fn redacts_and_detects() {
        let v = json!({"outputs": [{"id": "w", "signing_key": "hunter2", "auth": {"token": "secret://vault/x"}},
                                    {"headers": {"Authorization": "Bearer abc"}}]});
        let r = redact(&v);
        assert_eq!(r["outputs"][0]["signing_key"], "<redacted>");
        assert_eq!(r["outputs"][0]["auth"]["token"], "secret://vault/x");
        assert_eq!(r["outputs"][1]["headers"]["Authorization"], "<redacted>");
        let p = plaintext_secrets(&v);
        assert_eq!(
            p,
            vec!["/outputs/0/signing_key", "/outputs/1/headers/Authorization"]
        );
        assert!(!serde_json::to_string(&r).unwrap().contains("hunter2"));
    }

    #[test]
    fn diffs() {
        let d = diff(
            &json!({"a": 1, "b": [1, 2]}),
            &json!({"a": 2, "b": [1], "c": true}),
            10,
        );
        assert_eq!(d.len(), 3);
    }
}
