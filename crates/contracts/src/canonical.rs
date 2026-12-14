//! Canonical JSON and content hashing, used for deterministic event ids and evidence
//! content hashes.

use serde_json::Value;
use sha2::{Digest, Sha256};

/// Serialises `value` in SFD canonical form v1 (see module docs).
pub fn canonical_json(value: &Value) -> String {
    let mut out = String::new();
    write_value(value, &mut out);
    out
}

pub fn canonicalise(value: Value) -> Value {
    match value {
        Value::Number(n) => match integral_float(&n) {
            Some(i) => Value::Number(i.into()),
            None => Value::Number(n),
        },
        Value::Array(items) => Value::Array(items.into_iter().map(canonicalise).collect()),
        Value::Object(map) => {
            Value::Object(map.into_iter().map(|(k, v)| (k, canonicalise(v))).collect())
        }
        other => other,
    }
}

pub fn canonical_eq(a: &Value, b: &Value) -> bool {
    canonical_json(a) == canonical_json(b)
}

/// [`canonical_eq`] for whole records: serialises both and compares canonically.
pub fn canonical_eq_as_json<T: serde::Serialize + ?Sized>(a: &T, b: &T) -> bool {
    match (serde_json::to_value(a), serde_json::to_value(b)) {
        (Ok(a), Ok(b)) => canonical_eq(&a, &b),
        _ => false,
    }
}

const MAX_SAFE: f64 = 9_007_199_254_740_992.0;

fn integral_float(n: &serde_json::Number) -> Option<i64> {
    if n.is_f64() {
        let f = n.as_f64()?;
        if f.fract() == 0.0 && f.abs() < MAX_SAFE {
            return Some(f as i64);
        }
    }
    None
}

fn write_value(value: &Value, out: &mut String) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => write_number(n, out),
        Value::String(s) => write_string(s, out),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_value(item, out);
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
            out.push('{');
            for (i, (k, v)) in entries.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_string(k, out);
                out.push(':');
                write_value(v, out);
            }
            out.push('}');
        }
    }
}

fn write_string(s: &str, out: &mut String) {
    // Serialising a &str to JSON cannot fail.
    out.push_str(&serde_json::to_string(s).unwrap_or_default());
}

fn write_number(n: &serde_json::Number, out: &mut String) {
    const MAX_SAFE: f64 = 9_007_199_254_740_992.0;
    if let Some(i) = n.as_i64() {
        out.push_str(&i.to_string());
    } else if let Some(u) = n.as_u64() {
        out.push_str(&u.to_string());
    } else if let Some(f) = n.as_f64() {
        if f.fract() == 0.0 && f.abs() < MAX_SAFE {
            out.push_str(&(f as i64).to_string());
        } else {
            out.push_str(&n.to_string());
        }
    } else {
        out.push_str(&n.to_string());
    }
}

pub(crate) struct IdHasher(Sha256);

impl IdHasher {
    pub(crate) fn new(domain: &str) -> Self {
        let mut h = Self(Sha256::new());
        h.field(domain.as_bytes());
        h
    }

    pub(crate) fn field(&mut self, bytes: &[u8]) {
        self.0.update((bytes.len() as u64).to_be_bytes());
        self.0.update(bytes);
    }

    /// A timestamp field: RFC 3339 UTC with exactly 9 fractional digits and `Z`.
    pub(crate) fn time(&mut self, t: chrono::DateTime<chrono::Utc>) {
        let s = t.to_rfc3339_opts(chrono::SecondsFormat::Nanos, true);
        self.field(s.as_bytes());
    }

    /// An optional field: tag `"none"`, or tag `"some"` followed by the field(s).
    pub(crate) fn option<T>(&mut self, v: Option<T>, mut write: impl FnMut(&mut Self, T)) {
        match v {
            None => self.field(b"none"),
            Some(x) => {
                self.field(b"some");
                write(self, x);
            }
        }
    }

    pub(crate) fn finish_hex(self) -> String {
        hex::encode(self.0.finalize())
    }
}

/// Lowercase hex SHA-256 of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}
