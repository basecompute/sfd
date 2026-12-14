//! Event-time parsing.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// An accepted event-time encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TimeFormat {
    /// An RFC 3339 string, e.g. `2026-12-12T06:00:00.5+10:00`.
    Rfc3339,
    /// ISO 8601 as security tools write it: `T` or a space between date and time, an optional
    /// fraction, and a zone `Z`, `+hh:mm`, `+hhmm` or none (then UTC), e.g. Suricata's
    /// `2026-12-12T06:00:00.123456+0000` or NXLog's `2026-12-12 06:00:00`.
    Iso8601,
    /// Seconds since the Unix epoch, a JSON number or a numeric string; a fractional part is
    /// read exactly as decimal digits (to nanosecond precision), e.g. Zeek's `1765519200.123456`.
    EpochSeconds,
    EpochMillis,
    EpochMicros,
    EpochNanos,
}

impl TimeFormat {
    fn epoch_unit_nanos(self) -> Option<i128> {
        match self {
            TimeFormat::Rfc3339 | TimeFormat::Iso8601 => None,
            TimeFormat::EpochSeconds => Some(1_000_000_000),
            TimeFormat::EpochMillis => Some(1_000_000),
            TimeFormat::EpochMicros => Some(1_000),
            TimeFormat::EpochNanos => Some(1),
        }
    }

    pub(crate) fn is_epoch(self) -> bool {
        self.epoch_unit_nanos().is_some()
    }
}

/// Parses `value` with the first of `formats` that accepts it.
pub(crate) fn parse_time(value: &Value, formats: &[TimeFormat]) -> Result<DateTime<Utc>, String> {
    for f in formats {
        let parsed = match (f, value) {
            (TimeFormat::Rfc3339, Value::String(s)) => DateTime::parse_from_rfc3339(s)
                .ok()
                .map(|d| d.with_timezone(&Utc)),
            (TimeFormat::Iso8601, Value::String(s)) => iso8601(s),
            (f, Value::Number(n)) if f.is_epoch() => {
                epoch_from_decimal(&n.to_string(), f.epoch_unit_nanos().unwrap_or(1))
            }
            (f, Value::String(s)) if f.is_epoch() => {
                epoch_from_decimal(s, f.epoch_unit_nanos().unwrap_or(1))
            }
            _ => None,
        };
        if let Some(t) = parsed {
            return Ok(t);
        }
    }
    let shown = match value {
        Value::String(s) if s.len() > 64 => format!("{:?}...", &s[..s.floor_char_boundary(64)]),
        other => {
            let s = other.to_string();
            if s.len() > 64 {
                format!("{}...", &s[..s.floor_char_boundary(64)])
            } else {
                s
            }
        }
    };
    Err(format!(
        "{shown} does not match any of the formats {formats:?}"
    ))
}

fn iso8601(s: &str) -> Option<DateTime<Utc>> {
    let s = s.trim();
    if s.len() < 10 || s.len() > 64 {
        return None;
    }
    if let Ok(t) = DateTime::parse_from_rfc3339(s) {
        return Some(t.with_timezone(&Utc));
    }
    for f in ["%Y-%m-%dT%H:%M:%S%.f%z", "%Y-%m-%d %H:%M:%S%.f%z"] {
        if let Ok(t) = DateTime::parse_from_str(s, f) {
            return Some(t.with_timezone(&Utc));
        }
    }
    let body = s.strip_suffix('Z').unwrap_or(s);
    for f in ["%Y-%m-%dT%H:%M:%S%.f", "%Y-%m-%d %H:%M:%S%.f"] {
        if let Ok(n) = chrono::NaiveDateTime::parse_from_str(body, f) {
            return Some(n.and_utc());
        }
    }
    None
}

fn epoch_from_decimal(s: &str, unit: i128) -> Option<DateTime<Utc>> {
    let s = s.trim();
    if s.is_empty() || s.len() > 64 {
        return None;
    }
    let nanos: i128 = if s.contains(['e', 'E']) {
        let f: f64 = s.parse().ok()?;
        if !f.is_finite() {
            return None;
        }
        let n = (f * unit as f64).round();
        if n.abs() > 9.2e18 {
            return None;
        }
        n as i128
    } else {
        let (neg, body) = match s.strip_prefix('-') {
            Some(b) => (true, b),
            None => (false, s),
        };
        let (int, frac) = body.split_once('.').unwrap_or((body, ""));
        if int.is_empty() || !int.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        if !frac.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        if int.len() > 20 {
            return None;
        }
        let whole: i128 = int.parse().ok()?;
        let mut total = whole.checked_mul(unit)?;
        let mut scale = unit;
        for d in frac.bytes() {
            scale /= 10;
            if scale == 0 {
                break;
            }
            total = total.checked_add(i128::from(d - b'0') * scale)?;
        }
        if neg { -total } else { total }
    };
    let nanos = i64::try_from(nanos).ok()?;
    Some(DateTime::<Utc>::from_timestamp_nanos(nanos))
}

/// Converts OTLP `*_unix_nano` fields.
pub(crate) fn from_unix_nanos(n: u64) -> Result<Option<DateTime<Utc>>, String> {
    if n == 0 {
        return Ok(None);
    }
    let n = i64::try_from(n).map_err(|_| format!("timestamp {n} ns is out of range"))?;
    Ok(Some(DateTime::<Utc>::from_timestamp_nanos(n)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn t(s: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc)
    }

    #[test]
    fn rfc3339_with_offset() {
        let got = parse_time(
            &json!("2026-12-12T16:00:00.25+10:00"),
            &[TimeFormat::Rfc3339],
        );
        assert_eq!(got.unwrap(), t("2026-12-12T06:00:00.25Z"));
    }

    #[test]
    fn epoch_units() {
        let want = t("2026-12-12T06:00:00.123456789Z");
        let s = want.timestamp();
        let cases = [
            (TimeFormat::EpochSeconds, json!(format!("{s}.123456789"))),
            (TimeFormat::EpochMillis, json!(format!("{s}123.456789"))),
            (TimeFormat::EpochMicros, json!(format!("{s}123456.789"))),
            (
                TimeFormat::EpochNanos,
                json!(want.timestamp_nanos_opt().unwrap()),
            ),
        ];
        for (f, v) in cases {
            assert_eq!(parse_time(&v, &[f]).unwrap(), want, "{f:?}");
        }
        let v: Value = serde_json::from_str(&format!("{s}.123456")).unwrap();
        assert_eq!(
            parse_time(&v, &[TimeFormat::EpochSeconds]).unwrap(),
            t("2026-12-12T06:00:00.123456Z")
        );
        assert_eq!(
            parse_time(&json!(s * 1000), &[TimeFormat::EpochMillis]).unwrap(),
            t("2026-12-12T06:00:00Z")
        );
        assert_eq!(
            parse_time(&json!(1.7e9), &[TimeFormat::EpochSeconds]).unwrap(),
            DateTime::<Utc>::from_timestamp(1_700_000_000, 0).unwrap()
        );
    }

    #[test]
    fn order_and_failures() {
        let fmts = [TimeFormat::Rfc3339, TimeFormat::EpochSeconds];
        assert!(parse_time(&json!("2026-12-12T06:00:00Z"), &fmts).is_ok());
        assert!(parse_time(&json!("1765519200"), &fmts).is_ok());
        assert!(parse_time(&json!("yesterday"), &fmts).is_err());
        assert!(parse_time(&json!(true), &fmts).is_err());
        assert!(parse_time(&json!({"t": 1}), &fmts).is_err());
        assert!(parse_time(&json!("1e400"), &fmts).is_err());
        assert!(parse_time(&json!("99999999999999999999999"), &fmts).is_err());
        assert!(parse_time(&json!("2026-12-12T06:00:00Z"), &[TimeFormat::EpochSeconds]).is_err());
        let long = "9".repeat(10_000);
        let err = parse_time(&json!(long), &fmts).unwrap_err();
        assert!(err.len() < 300);
    }
}
