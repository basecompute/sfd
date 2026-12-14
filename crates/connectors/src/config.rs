//! Configuration helpers shared by connectors: field-naming validation errors and durations written
//! the way the runtime configuration writes them (`"10s"`, `"500ms"`, spec 16).

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;
use std::time::Duration;

/// A configuration problem, naming the field: `outputs[local-workflow].endpoint: ...`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{}: {message}", self.path())]
pub struct ConfigError {
    pub section: String,
    pub field: String,
    pub message: String,
}

impl ConfigError {
    pub fn new(
        section: impl Into<String>,
        field: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            section: section.into(),
            field: field.into(),
            message: message.into(),
        }
    }

    /// `section.field`.
    pub fn path(&self) -> String {
        if self.section.is_empty() {
            self.field.clone()
        } else if self.field.is_empty() {
            self.section.clone()
        } else {
            format!("{}.{}", self.section, self.field)
        }
    }
}

/// A duration written as `<integer><unit>` with unit `ms`, `s`, `m`, `h` or `d` (e.g. `"10s"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ConfigDuration(pub Duration);

impl ConfigDuration {
    pub const fn secs(s: u64) -> Self {
        Self(Duration::from_secs(s))
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        let s = s.trim();
        let split = s
            .find(|c: char| !c.is_ascii_digit())
            .ok_or_else(|| format!("{s:?}: missing unit (ms, s, m, h or d)"))?;
        let (num, unit) = s.split_at(split);
        if num.is_empty() {
            return Err(format!("{s:?}: expected <integer><unit>, e.g. 10s"));
        }
        let n: u64 = num
            .parse()
            .map_err(|_| format!("{s:?}: number too large"))?;
        let ms = match unit {
            "ms" => Some(n),
            "s" => n.checked_mul(1_000),
            "m" => n.checked_mul(60_000),
            "h" => n.checked_mul(3_600_000),
            "d" => n.checked_mul(86_400_000),
            _ => return Err(format!("{s:?}: unknown unit {unit:?} (ms, s, m, h or d)")),
        }
        .ok_or_else(|| format!("{s:?}: duration too large"))?;
        Ok(Self(Duration::from_millis(ms)))
    }
}

impl fmt::Display for ConfigDuration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let ms = self.0.as_millis();
        if ms != 0 && ms.is_multiple_of(3_600_000) {
            write!(f, "{}h", ms / 3_600_000)
        } else if ms != 0 && ms.is_multiple_of(60_000) {
            write!(f, "{}m", ms / 60_000)
        } else if ms.is_multiple_of(1_000) {
            write!(f, "{}s", ms / 1_000)
        } else {
            write!(f, "{ms}ms")
        }
    }
}

impl schemars::JsonSchema for ConfigDuration {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "Duration".into()
    }

    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "type": "string",
            "description": "A duration: a whole number followed by one unit, ms, s, m, h or d.",
            "pattern": "^[0-9]+(ms|s|m|h|d)$",
            "examples": ["10s", "500ms", "5m", "1h", "7d"]
        })
    }
}

impl Serialize for ConfigDuration {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for ConfigDuration {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        Self::parse(&s).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations_round_trip() {
        for (s, ms) in [
            ("500ms", 500),
            ("10s", 10_000),
            ("2m", 120_000),
            ("1h", 3_600_000),
        ] {
            let d = ConfigDuration::parse(s).unwrap();
            assert_eq!(d.0.as_millis(), ms);
            assert_eq!(d.to_string(), s);
        }
        for bad in ["10", "s", "10 sec", "-1s", "1.5s", "99999999999999999999h"] {
            assert!(ConfigDuration::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn error_names_the_field() {
        let e = ConfigError::new("outputs[hook]", "timeout", "must be at most 300s");
        assert_eq!(e.to_string(), "outputs[hook].timeout: must be at most 300s");
    }
}
