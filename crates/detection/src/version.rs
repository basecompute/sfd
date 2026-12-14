//! Detector versions that change with the configuration.

use serde::Serialize;

/// Hex digits of the config hash.
pub const CONFIG_HASH_LEN: usize = 12;

/// First 12 hex digits of SHA-256 over the canonical JSON of `normalized`.
pub fn config_hash<T: Serialize>(normalized: &T) -> String {
    let v = serde_json::to_value(normalized).unwrap_or(serde_json::Value::Null);
    let text = sfd_contracts::canonical::canonical_json(&v);
    let mut h = sfd_contracts::canonical::sha256_hex(text.as_bytes());
    h.truncate(CONFIG_HASH_LEN);
    h
}

/// `<implementation>+cfg.<hash>`.
pub fn versioned<T: Serialize>(implementation: &str, normalized: &T) -> String {
    format!("{implementation}+cfg.{}", config_hash(normalized))
}

/// Splits a detector version into the implementation version and the config hash (if any).
pub fn split_version(version: &str) -> (&str, Option<&str>) {
    match version.split_once("+cfg.") {
        Some((i, h)) => (i, Some(h)),
        None => (version, None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split() {
        assert_eq!(
            split_version("2+cfg.0123456789ab"),
            ("2", Some("0123456789ab"))
        );
        assert_eq!(split_version("2"), ("2", None));
        assert_eq!(
            config_hash(&serde_json::json!({"b": 1, "a": 2})),
            config_hash(&serde_json::json!({"a": 2, "b": 1}))
        );
        assert_eq!(config_hash(&1).len(), CONFIG_HASH_LEN);
    }
}
