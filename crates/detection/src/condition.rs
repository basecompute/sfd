//! Composing condition detectors with trigger detectors (spec 12: "throughput dropped while load
//! was stable").

use sfd_contracts::Observation;
use sfd_contracts::common::TimeRange;

/// The joint state of a monitor's conditions for one trigger window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConditionOutcome {
    Holds,
    Violated,
    Unknown,
}

/// Reads the condition state of a condition observation, if it is one.
pub fn condition_of(obs: &Observation) -> Option<&str> {
    if obs.attributes.get("kind").and_then(|v| v.as_str()) != Some("condition") {
        return None;
    }
    obs.attributes.get("condition").and_then(|v| v.as_str())
}

pub fn evaluate_conditions(
    trigger_window: &TimeRange,
    conditions: &[Observation],
) -> ConditionOutcome {
    let mut any = false;
    let mut unknown = false;
    for o in conditions {
        if !trigger_window.overlaps(&o.window) {
            continue;
        }
        match condition_of(o) {
            Some("violated") => return ConditionOutcome::Violated,
            Some("holds") => any = true,
            Some(_) => unknown = true,
            None => {}
        }
    }
    if unknown || !any {
        ConditionOutcome::Unknown
    } else {
        ConditionOutcome::Holds
    }
}
