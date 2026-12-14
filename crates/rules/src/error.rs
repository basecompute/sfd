//! Load-time errors.

use std::fmt;

/// Where inside a rule definition a problem is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Location {
    Field(String),
    Condition { line: u32, column: u32 },
    Rule,
    RuleSet,
}

impl fmt::Display for Location {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Location::Field(name) => write!(f, "field `{name}`"),
            Location::Condition { line, column } => {
                write!(f, "condition at line {line}, column {column}")
            }
            Location::Rule => f.write_str("rule"),
            Location::RuleSet => f.write_str("rule set"),
        }
    }
}

/// One problem found while loading a rule set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleError {
    pub index: Option<usize>,
    pub rule_id: Option<String>,
    pub location: Location,
    pub message: String,
}

impl RuleError {
    pub(crate) fn rule(
        index: usize,
        rule_id: Option<&str>,
        location: Location,
        message: impl Into<String>,
    ) -> Self {
        Self {
            index: Some(index),
            rule_id: rule_id.map(str::to_owned),
            location,
            message: message.into(),
        }
    }

    pub(crate) fn field(
        index: usize,
        rule_id: Option<&str>,
        field: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self::rule(index, rule_id, Location::Field(field.into()), message)
    }

    pub(crate) fn set(message: impl Into<String>) -> Self {
        Self {
            index: None,
            rule_id: None,
            location: Location::RuleSet,
            message: message.into(),
        }
    }
}

impl fmt::Display for RuleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (&self.rule_id, self.index) {
            (Some(id), Some(i)) => write!(f, "rule `{id}` (#{i}), ")?,
            (Some(id), None) => write!(f, "rule `{id}`, ")?,
            (None, Some(i)) => write!(f, "rule #{i}, ")?,
            (None, None) => {}
        }
        write!(f, "{}: {}", self.location, self.message)
    }
}

/// All problems found while loading a rule set.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub struct LoadError {
    pub errors: Vec<RuleError>,
}

impl LoadError {
    pub(crate) fn one(e: RuleError) -> Self {
        Self { errors: vec![e] }
    }
}

impl fmt::Display for LoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} rule error(s)", self.errors.len())?;
        for e in &self.errors {
            write!(f, "; {e}")?;
        }
        Ok(())
    }
}
