//! Timestamp storage format.

use chrono::{DateTime, SecondsFormat, Utc};

use crate::error::{Result, StateError};

/// Encodes a timestamp in the storage format.
pub fn encode(ts: DateTime<Utc>) -> String {
    ts.to_rfc3339_opts(SecondsFormat::Nanos, true)
}

/// Decodes a timestamp written by [`encode`].
pub fn decode(text: &str) -> Result<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(text)
        .map(|t| t.with_timezone(&Utc))
        .map_err(|e| StateError::Corrupt(format!("bad timestamp {text:?}: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn fixed_width_and_round_trip() {
        let a = Utc.with_ymd_and_hms(2026, 1, 2, 3, 4, 5).unwrap();
        let b = a + chrono::Duration::nanoseconds(123_456_789);
        assert_eq!(encode(a), "2026-01-02T03:04:05.000000000Z");
        assert_eq!(encode(b), "2026-01-02T03:04:05.123456789Z");
        assert!(encode(a) < encode(b));
        assert_eq!(decode(&encode(b)).unwrap(), b);
    }
}
