//! Deterministic ids of generated components.

use sfd_contracts::{DetectorId, PackId, SignalType};
use sha2::{Digest, Sha256};

/// Validates a pack or component id.
pub fn check_local_id(id: &str) -> Result<(), String> {
    let b = id.as_bytes();
    if b.is_empty() || b.len() > 64 {
        return Err(format!("id {id:?} must be 1-64 chars"));
    }
    if !b
        .iter()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-' || *c == b'_')
    {
        return Err(format!("id {id:?} may contain only [a-z0-9_-]"));
    }
    let alnum = |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit();
    if !alnum(b[0]) || !alnum(b[b.len() - 1]) {
        return Err(format!(
            "id {id:?} must start and end with a letter or digit"
        ));
    }
    if id.contains("--") {
        return Err(format!(
            "id {id:?} must not contain `--` (reserved as the separator of generated ids)"
        ));
    }
    Ok(())
}

fn shorten(full: String) -> String {
    if full.len() <= 64 {
        return full;
    }
    let h = hex::encode(Sha256::digest(full.as_bytes()));
    format!("{}-{}", &full[..55], &h[..8])
}

fn detector_id(s: String) -> DetectorId {
    DetectorId::new(shorten(s)).expect("generated ids are built from validated local ids")
}

/// `<pack>--<component>`.
pub fn component_id(pack: &PackId, component: &str) -> DetectorId {
    detector_id(format!("{pack}--{component}"))
}

/// `<pack>--<monitor>` (the monitor's composition).
pub fn monitor_join_id(pack: &PackId, monitor: &str) -> DetectorId {
    component_id(pack, monitor)
}

/// `<pack>--<monitor>--trigger`.
pub fn monitor_trigger_id(pack: &PackId, monitor: &str) -> DetectorId {
    detector_id(format!("{pack}--{monitor}--trigger"))
}

/// `<pack>--<monitor>--cond-<name>`.
pub fn monitor_condition_id(pack: &PackId, monitor: &str, name: &str) -> DetectorId {
    detector_id(format!("{pack}--{monitor}--cond-{name}"))
}

fn signal(s: String) -> Result<SignalType, String> {
    SignalType::new(s.clone()).map_err(|e| format!("generated signal {s:?} is invalid: {e}"))
}

/// Default signal of a detector instance: `<pack>.<component>`.
pub fn component_signal(pack: &PackId, component: &str) -> Result<SignalType, String> {
    signal(format!("{pack}.{component}"))
}

pub fn monitor_signal(pack: &PackId, monitor: &str) -> Result<SignalType, String> {
    signal(format!("{pack}.{monitor}"))
}

pub fn monitor_trigger_signal(pack: &PackId, monitor: &str) -> Result<SignalType, String> {
    signal(format!("{pack}.{monitor}.trigger"))
}

pub fn monitor_condition_signal(
    pack: &PackId,
    monitor: &str,
    name: &str,
) -> Result<SignalType, String> {
    signal(format!("{pack}.{monitor}.condition.{name}"))
}

/// First 16 hex digits of SHA-256 of the canonical JSON of a configuration.
pub fn config_hash(config: &serde_json::Value) -> String {
    let text = sfd_contracts::canonical::canonical_json(config);
    hex::encode(Sha256::digest(text.as_bytes()))[..16].to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_ids() {
        assert!(check_local_id("network-security").is_ok());
        assert!(check_local_id("a").is_ok());
        assert!(check_local_id("a--b").is_err());
        assert!(check_local_id("-a").is_err());
        assert!(check_local_id("a_").is_err());
        assert!(check_local_id("A").is_err());
        assert!(check_local_id("a.b").is_err());
        assert!(check_local_id(&"a".repeat(65)).is_err());
    }

    #[test]
    fn generated_ids_are_deterministic_and_bounded() {
        let p = PackId::new("compute-infrastructure").unwrap();
        let a = monitor_trigger_id(&p, "inference-throughput-degradation");
        assert_eq!(
            a,
            monitor_trigger_id(&p, "inference-throughput-degradation")
        );
        assert!(a.as_str().len() <= 64);
        assert_eq!(
            component_id(&p, "thermal-rules").as_str(),
            "compute-infrastructure--thermal-rules"
        );
        let long = monitor_condition_id(&p, &"m".repeat(40), &"c".repeat(40));
        assert_eq!(long.as_str().len(), 64);
        assert_ne!(
            long,
            monitor_condition_id(&p, &"m".repeat(40), &"d".repeat(40))
        );
    }
}
