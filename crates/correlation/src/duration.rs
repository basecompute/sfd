//! Human-readable durations for definitions: `"90s"`, `"30m"`, `"2h"`, `"1d"`, `"1h30m"`,
//! `"500ms"`.

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// A positive duration written as text in definitions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Span(chrono::Duration);

impl Span {
    pub fn new(d: chrono::Duration) -> Option<Self> {
        (d > chrono::Duration::zero()).then_some(Self(d))
    }

    pub fn seconds(s: i64) -> Self {
        Self(chrono::Duration::seconds(s))
    }

    pub fn minutes(m: i64) -> Self {
        Self(chrono::Duration::minutes(m))
    }

    pub fn hours(h: i64) -> Self {
        Self(chrono::Duration::hours(h))
    }

    pub fn as_duration(self) -> chrono::Duration {
        self.0
    }

    pub fn parse(text: &str) -> Result<Self, String> {
        let t = text.trim();
        if t.is_empty() {
            return Err("empty duration".into());
        }
        let mut total_ms: i64 = 0;
        let bytes = t.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            if start == i {
                return Err(format!("`{text}`: expected a number at offset {start}"));
            }
            let n: i64 = t[start..i]
                .parse()
                .map_err(|_| format!("`{text}`: number out of range"))?;
            let ustart = i;
            while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
                i += 1;
            }
            let unit_ms: i64 = match &t[ustart..i] {
                "ms" => 1,
                "s" => 1_000,
                "m" => 60_000,
                "h" => 3_600_000,
                "d" => 86_400_000,
                "" => return Err(format!("`{text}`: missing unit (ms, s, m, h, d)")),
                u => return Err(format!("`{text}`: unknown unit `{u}` (ms, s, m, h, d)")),
            };
            total_ms = n
                .checked_mul(unit_ms)
                .and_then(|v| total_ms.checked_add(v))
                .ok_or_else(|| format!("`{text}`: duration out of range"))?;
        }
        // Bound to 400 days so time arithmetic never overflows.
        if total_ms <= 0 {
            return Err(format!("`{text}`: duration must be positive"));
        }
        if total_ms > 400 * 86_400_000 {
            return Err(format!("`{text}`: duration must be at most 400d"));
        }
        Ok(Self(chrono::Duration::milliseconds(total_ms)))
    }
}

impl fmt::Display for Span {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut ms = self.0.num_milliseconds();
        let mut wrote = false;
        for (unit, size) in [
            ("d", 86_400_000),
            ("h", 3_600_000),
            ("m", 60_000),
            ("s", 1_000),
            ("ms", 1),
        ] {
            if ms >= size {
                write!(f, "{}{}", ms / size, unit)?;
                ms %= size;
                wrote = true;
            }
        }
        if !wrote {
            f.write_str("0ms")?;
        }
        Ok(())
    }
}

impl Serialize for Span {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for Span {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let text = String::deserialize(d)?;
        Span::parse(&text).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_prints() {
        assert_eq!(Span::parse("30m").unwrap(), Span::minutes(30));
        assert_eq!(Span::parse("1h30m").unwrap(), Span::minutes(90));
        assert_eq!(Span::parse("1d").unwrap(), Span::hours(24));
        assert_eq!(Span::parse("1h30m").unwrap().to_string(), "1h30m");
        assert_eq!(Span::parse("1500ms").unwrap().to_string(), "1s500ms");
        for bad in ["", "30", "m", "0s", "5w", "-5m", "401d"] {
            assert!(Span::parse(bad).is_err(), "{bad} should fail");
        }
    }
}
