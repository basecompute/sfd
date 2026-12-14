//! Resource limits for rule compilation and evaluation (spec 14: telemetry is untrusted; bounded
//! evaluation; spec 24 "Rules" row).

use serde::{Deserialize, Serialize};
use serde_json::Value as Json;

/// Every field of [`Limits`], in declaration order.
pub const FIELDS: &[&str] = &[
    "max_rules",
    "max_expression_bytes",
    "max_nesting",
    "max_ast_nodes",
    "max_comprehension_nesting",
    "max_iterations",
    "max_regex_pattern_bytes",
    "regex_size_limit",
    "max_total_regex_bytes",
    "max_sigma_conditions",
    "max_input_depth",
    "max_input_nodes",
    "max_input_string_bytes",
    "max_excerpt_value_bytes",
    "max_evidence_events",
    "max_input_bytes",
    "max_cost",
    "max_event_cost",
    "max_batch_cost",
    "max_amplification",
];

/// Limits applied when a rule set is loaded and when it is evaluated.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Limits {
    pub max_rules: usize,
    pub max_expression_bytes: usize,
    pub max_nesting: u16,
    pub max_ast_nodes: usize,
    pub max_comprehension_nesting: usize,
    pub max_iterations: u64,
    pub max_regex_pattern_bytes: usize,
    pub regex_size_limit: usize,
    pub max_total_regex_bytes: usize,
    pub max_sigma_conditions: usize,
    pub max_input_depth: usize,
    pub max_input_nodes: usize,
    pub max_input_string_bytes: usize,
    pub max_excerpt_value_bytes: usize,
    pub max_evidence_events: usize,
    pub max_input_bytes: usize,
    pub max_cost: u64,
    pub max_event_cost: u64,
    pub max_batch_cost: u64,
    pub max_amplification: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_rules: 10_000,
            max_expression_bytes: 16 * 1024,
            max_nesting: 24,
            max_ast_nodes: 5_000,
            max_comprehension_nesting: 2,
            max_iterations: 1_000,
            max_regex_pattern_bytes: 512,
            regex_size_limit: 256 * 1024,
            max_total_regex_bytes: 8 * 1024 * 1024,
            max_sigma_conditions: 16,
            max_input_depth: 16,
            max_input_nodes: 10_000,
            max_input_string_bytes: 64 * 1024,
            max_excerpt_value_bytes: 4 * 1024,
            max_evidence_events: 10,
            max_input_bytes: 1024 * 1024,
            max_cost: 32 * 1024 * 1024,
            max_event_cost: 64 * 1024 * 1024,
            max_batch_cost: 1024 * 1024 * 1024,
            max_amplification: 16,
        }
    }
}

/// Hard ceilings.
pub mod ceilings {
    pub const MAX_RULES: usize = 100_000;
    pub const MAX_EXPRESSION_BYTES: usize = 60_000;
    pub const MAX_NESTING: u16 = 32;
    pub const MAX_AST_NODES: usize = 50_000;
    pub const MAX_COMPREHENSION_NESTING: usize = 3;
    pub const MAX_ITERATIONS: u64 = 100_000;
    pub const MAX_REGEX_PATTERN_BYTES: usize = 4 * 1024;
    pub const REGEX_SIZE_LIMIT: usize = 4 * 1024 * 1024;
    pub const MAX_TOTAL_REGEX_BYTES: usize = 256 * 1024 * 1024;
    pub const MAX_SIGMA_CONDITIONS: usize = 256;
    pub const MAX_INPUT_DEPTH: usize = 32;
    pub const MAX_INPUT_NODES: usize = 1_000_000;
    pub const MAX_INPUT_STRING_BYTES: usize = 16 * 1024 * 1024;
    pub const MAX_EXCERPT_VALUE_BYTES: usize = 1024 * 1024;
    pub const MAX_EVIDENCE_EVENTS: usize = 100;
    pub const MAX_INPUT_BYTES: usize = 64 * 1024 * 1024;
    pub const MAX_COST: u64 = 1024 * 1024 * 1024;
    pub const MAX_EVENT_COST: u64 = 4 * 1024 * 1024 * 1024;
    pub const MAX_BATCH_COST: u64 = 64 * 1024 * 1024 * 1024;
    pub const MAX_AMPLIFICATION: u64 = 4096;
    /// Stack of the thread that parses conditions at load time.
    pub const PARSE_STACK_BYTES: usize = 64 * 1024 * 1024;
}

impl Limits {
    pub fn clamp_to(&self, ceiling: &Limits) -> Limits {
        let (Ok(Json::Object(mine)), Ok(Json::Object(cap))) =
            (serde_json::to_value(self), serde_json::to_value(ceiling))
        else {
            return ceiling.clone();
        };
        let mut out = serde_json::Map::new();
        for (k, v) in mine {
            let m = match (v.as_u64(), cap.get(&k).and_then(Json::as_u64)) {
                (Some(a), Some(b)) => Json::from(a.min(b)),
                _ => cap.get(&k).cloned().unwrap_or(v),
            };
            out.insert(k, m);
        }
        serde_json::from_value(Json::Object(out)).unwrap_or_else(|_| ceiling.clone())
    }

    pub fn exceeding(&self, ceiling: &Limits) -> Vec<&'static str> {
        let (Ok(Json::Object(mine)), Ok(Json::Object(cap))) =
            (serde_json::to_value(self), serde_json::to_value(ceiling))
        else {
            return Vec::new();
        };
        FIELDS
            .iter()
            .copied()
            .filter(|f| {
                matches!(
                    (mine.get(*f).and_then(Json::as_u64), cap.get(*f).and_then(Json::as_u64)),
                    (Some(a), Some(b)) if a > b
                )
            })
            .collect()
    }

    /// Errors if a limit is zero where zero makes no sense, or above its ceiling.
    pub fn validate(&self) -> Result<(), String> {
        use ceilings::*;
        fn check<T: PartialOrd + Copy + std::fmt::Display + Default>(
            name: &str,
            value: T,
            max: T,
        ) -> Result<(), String> {
            if value == T::default() {
                return Err(format!("limits.{name} must be greater than zero"));
            }
            if value > max {
                return Err(format!("limits.{name} = {value} exceeds the ceiling {max}"));
            }
            Ok(())
        }
        check("max_rules", self.max_rules, MAX_RULES)?;
        check(
            "max_expression_bytes",
            self.max_expression_bytes,
            MAX_EXPRESSION_BYTES,
        )?;
        check("max_nesting", self.max_nesting, MAX_NESTING)?;
        check("max_ast_nodes", self.max_ast_nodes, MAX_AST_NODES)?;
        check(
            "max_comprehension_nesting",
            self.max_comprehension_nesting,
            MAX_COMPREHENSION_NESTING,
        )?;
        check("max_iterations", self.max_iterations, MAX_ITERATIONS)?;
        check(
            "max_regex_pattern_bytes",
            self.max_regex_pattern_bytes,
            MAX_REGEX_PATTERN_BYTES,
        )?;
        check("regex_size_limit", self.regex_size_limit, REGEX_SIZE_LIMIT)?;
        check(
            "max_total_regex_bytes",
            self.max_total_regex_bytes,
            MAX_TOTAL_REGEX_BYTES,
        )?;
        check(
            "max_sigma_conditions",
            self.max_sigma_conditions,
            MAX_SIGMA_CONDITIONS,
        )?;
        check("max_input_depth", self.max_input_depth, MAX_INPUT_DEPTH)?;
        check("max_input_nodes", self.max_input_nodes, MAX_INPUT_NODES)?;
        check(
            "max_input_string_bytes",
            self.max_input_string_bytes,
            MAX_INPUT_STRING_BYTES,
        )?;
        check(
            "max_excerpt_value_bytes",
            self.max_excerpt_value_bytes,
            MAX_EXCERPT_VALUE_BYTES,
        )?;
        check(
            "max_evidence_events",
            self.max_evidence_events,
            MAX_EVIDENCE_EVENTS,
        )?;
        check("max_input_bytes", self.max_input_bytes, MAX_INPUT_BYTES)?;
        check("max_cost", self.max_cost, MAX_COST)?;
        check("max_event_cost", self.max_event_cost, MAX_EVENT_COST)?;
        check("max_batch_cost", self.max_batch_cost, MAX_BATCH_COST)?;
        check(
            "max_amplification",
            self.max_amplification,
            MAX_AMPLIFICATION,
        )?;
        Ok(())
    }
}
