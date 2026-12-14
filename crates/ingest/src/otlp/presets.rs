//! Ready-made [`OtlpMappingConfig`]s for the bundled packs' signals.

use super::OtlpMappingConfig;

pub const AI_OPERATIONS_JSON: &str = include_str!("../../presets/ai-operations.otlp.json");
pub const COMPUTE_INFRASTRUCTURE_JSON: &str =
    include_str!("../../presets/compute-infrastructure.otlp.json");
pub const NETWORK_SECURITY_JSON: &str = include_str!("../../presets/network-security.otlp.json");

fn parse(s: &str) -> OtlpMappingConfig {
    serde_json::from_str(s).expect("bundled OTLP preset is valid")
}

pub fn ai_operations() -> OtlpMappingConfig {
    parse(AI_OPERATIONS_JSON)
}

pub fn compute_infrastructure() -> OtlpMappingConfig {
    parse(COMPUTE_INFRASTRUCTURE_JSON)
}

pub fn network_security() -> OtlpMappingConfig {
    parse(NETWORK_SECURITY_JSON)
}

/// The three presets in one config, for a single Collector-fed OTLP source.
pub fn packs() -> OtlpMappingConfig {
    let mut c = ai_operations();
    for other in [compute_infrastructure(), network_security()] {
        c.entities.extend(other.entities);
        c.kind_rules.logs.extend(other.kind_rules.logs);
        c.kind_rules.spans.extend(other.kind_rules.spans);
        c.kind_rules.metrics.extend(other.kind_rules.metrics);
        if other.log_native_id_attribute != OtlpMappingConfig::default().log_native_id_attribute {
            c.log_native_id_attribute = other.log_native_id_attribute;
        }
    }
    c
}

#[cfg(test)]
mod tests {
    #[test]
    fn presets_parse_and_validate() {
        for c in [
            super::ai_operations(),
            super::compute_infrastructure(),
            super::network_security(),
            super::packs(),
        ] {
            c.validate().unwrap();
        }
    }
}
