//! Per-rule evaluation metrics and errors.

use serde::Serialize;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

/// Why a rule failed to evaluate on an event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EvalErrorKind {
    MissingField,
    TypeMismatch,
    NonBoolean,
    IterationBudget,
    CostBudget,
    EventCostBudget,
    BatchCostBudget,
    InputLimit,
    Internal,
    /// Any other runtime error (division by zero, overflow, invalid argument).
    Other,
}

/// An evaluation error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvalError {
    pub kind: EvalErrorKind,
    pub message: String,
}

impl EvalError {
    pub fn new(kind: EvalErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct RuleCounters {
    pub evaluations: u64,
    pub matches: u64,
    pub errors: BTreeMap<EvalErrorKind, u64>,
    pub last_error: Option<String>,
    pub emitted: u64,
    /// Matches not emitted because the dedupe key was in its cooldown period.
    pub suppressed: u64,
    /// Matches not counted towards a threshold because a group-by field was missing.
    pub missing_group_key: u64,
    pub beyond_retention: u64,
    pub late_closed_window: u64,
    pub max_cost: u64,
    pub future_events: u64,
    /// Corrections not counted towards a threshold (thresholds do not declare correction support).
    pub corrections_not_counted: u64,
}

impl RuleCounters {
    pub fn error_total(&self) -> u64 {
        self.errors.values().sum()
    }

    fn merge(&mut self, o: &RuleCounters) {
        self.evaluations += o.evaluations;
        self.matches += o.matches;
        for (k, v) in &o.errors {
            *self.errors.entry(*k).or_default() += v;
        }
        if o.last_error.is_some() {
            self.last_error.clone_from(&o.last_error);
        }
        self.emitted += o.emitted;
        self.suppressed += o.suppressed;
        self.missing_group_key += o.missing_group_key;
        self.beyond_retention += o.beyond_retention;
        self.late_closed_window += o.late_closed_window;
        self.max_cost = self.max_cost.max(o.max_cost);
        self.future_events += o.future_events;
        self.corrections_not_counted += o.corrections_not_counted;
    }
}

/// A point-in-time copy of all counters, keyed by rule id.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct DiagnosticsSnapshot {
    pub rules: BTreeMap<String, RuleCounters>,
}

impl DiagnosticsSnapshot {
    /// Rules that have failed at least once, with their error totals.
    pub fn failing_rules(&self) -> Vec<(&str, u64)> {
        self.rules
            .iter()
            .filter(|(_, c)| c.error_total() > 0)
            .map(|(id, c)| (id.as_str(), c.error_total()))
            .collect()
    }
}

/// A shared handle to the counters of one rule detector.
#[derive(Debug, Clone, Default)]
pub struct Diagnostics {
    inner: Arc<Mutex<BTreeMap<String, RuleCounters>>>,
}

impl Diagnostics {
    pub fn snapshot(&self) -> DiagnosticsSnapshot {
        let g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        DiagnosticsSnapshot { rules: g.clone() }
    }

    /// Merges a batch's counters.
    pub(crate) fn merge(&self, batch: BTreeMap<String, RuleCounters>) {
        let mut g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        for (id, c) in batch {
            let entry = g.entry(id.clone()).or_default();
            if entry.error_total() == 0 && c.error_total() > 0 {
                tracing::warn!(
                    rule_id = %id,
                    error = c.last_error.as_deref().unwrap_or(""),
                    "rule failed to evaluate; it is treated as not matching the affected events"
                );
            }
            entry.merge(&c);
        }
    }
}
