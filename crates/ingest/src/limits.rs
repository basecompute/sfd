//! Size limits for untrusted telemetry (spec 14: logs and alerts are adversarial input).

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Per-record structural limits, applied to every parsed record before it is mapped and to
/// the attribute map that results.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct RecordLimits {
    /// Serialised size of one record, in bytes, as JSON-escaped (a control character counts
    /// six bytes, as `\u0001`).
    #[schemars(range(min = 1))]
    pub max_record_bytes: usize,
    /// Maximum container nesting. The record object itself is depth 1.
    #[schemars(range(min = 1))]
    pub max_depth: usize,
    /// Maximum keys in any one object (this bounds the attribute count at every level).
    #[schemars(range(min = 1))]
    pub max_object_keys: usize,
    /// Maximum elements in any one array.
    #[schemars(range(min = 1))]
    pub max_array_len: usize,
    /// Maximum bytes in any one string value or object key.
    #[schemars(range(min = 1))]
    pub max_string_bytes: usize,
    /// Maximum entity references extracted from one record.
    #[schemars(range(min = 1))]
    pub max_entities: usize,
    /// Maximum bytes of a native record id, event kind value or entity id taken from a record.
    #[schemars(range(min = 1))]
    pub max_id_bytes: usize,
    /// An event time more than this many seconds ahead of the ingest time is replaced by the
    /// ingest time; the original is kept in the attribute `sfd.event_time_adjusted` and the
    /// event counted (`event_time_adjusted`). No event leaves ingest with an event time beyond
    /// ingest time plus this skew.
    #[serde(skip_serializing_if = "is_default_skew")]
    #[schemars(!skip_serializing_if, range(max = 604800))]
    pub max_future_skew_secs: u64,
    /// Largest event, in bytes, as it is published to the event stream (JSON, after
    /// escaping, payload included). A larger event is rejected on its own (counted, with its
    /// size), never sent to the stream where it would fail the whole batch. Keep it below the
    /// stream's message limit (1 MiB by default).
    #[serde(skip_serializing_if = "is_default_event_bytes")]
    #[schemars(!skip_serializing_if, range(min = 1024))]
    pub max_event_bytes: usize,
}

const DEFAULT_FUTURE_SKEW_SECS: u64 = 300;
const DEFAULT_MAX_EVENT_BYTES: usize = 1_000_000;

fn is_default_skew(v: &u64) -> bool {
    *v == DEFAULT_FUTURE_SKEW_SECS
}

fn is_default_event_bytes(v: &usize) -> bool {
    *v == DEFAULT_MAX_EVENT_BYTES
}

fn escaped_len(s: &str) -> usize {
    s.bytes()
        .map(|b| match b {
            b'"' | b'\\' | b'\n' | b'\r' | b'\t' | 0x08 | 0x0c => 2,
            0..=0x1f => 6,
            _ => 1,
        })
        .sum()
}

impl Default for RecordLimits {
    fn default() -> Self {
        Self {
            max_record_bytes: 256 * 1024,
            max_depth: 32,
            max_object_keys: 512,
            max_array_len: 4096,
            max_string_bytes: 64 * 1024,
            max_entities: 64,
            max_id_bytes: 512,
            max_future_skew_secs: DEFAULT_FUTURE_SKEW_SECS,
            max_event_bytes: DEFAULT_MAX_EVENT_BYTES,
        }
    }
}

impl RecordLimits {
    pub(crate) fn validate(&self) -> Result<(), String> {
        let fields = [
            ("max_record_bytes", self.max_record_bytes),
            ("max_depth", self.max_depth),
            ("max_object_keys", self.max_object_keys),
            ("max_array_len", self.max_array_len),
            ("max_string_bytes", self.max_string_bytes),
            ("max_entities", self.max_entities),
            ("max_id_bytes", self.max_id_bytes),
        ];
        for (name, v) in fields {
            if v == 0 {
                return Err(format!("limits.{name} must be greater than zero"));
            }
        }
        if self.max_future_skew_secs > 604_800 {
            return Err("limits.max_future_skew_secs must be at most 604800 (7 days)".into());
        }
        if self.max_event_bytes < 1024 {
            return Err("limits.max_event_bytes must be at least 1024".into());
        }
        Ok(())
    }

    pub fn check(&self, value: &Value) -> Result<(), String> {
        let mut stack: Vec<(&Value, usize)> = vec![(value, 1)];
        let mut size: usize = 0;
        while let Some((v, depth)) = stack.pop() {
            match v {
                Value::Null | Value::Bool(_) => size += 5,
                Value::Number(_) => size += 24,
                Value::String(s) => {
                    if s.len() > self.max_string_bytes {
                        return Err(format!(
                            "string of {} bytes exceeds max_string_bytes {}",
                            s.len(),
                            self.max_string_bytes
                        ));
                    }
                    size += escaped_len(s) + 2;
                }
                Value::Array(items) => {
                    if depth > self.max_depth {
                        return Err(format!("nesting exceeds max_depth {}", self.max_depth));
                    }
                    if items.len() > self.max_array_len {
                        return Err(format!(
                            "array of {} elements exceeds max_array_len {}",
                            items.len(),
                            self.max_array_len
                        ));
                    }
                    size += 2 + items.len();
                    stack.extend(items.iter().map(|i| (i, depth + 1)));
                }
                Value::Object(map) => {
                    if depth > self.max_depth {
                        return Err(format!("nesting exceeds max_depth {}", self.max_depth));
                    }
                    if map.len() > self.max_object_keys {
                        return Err(format!(
                            "object with {} keys exceeds max_object_keys {}",
                            map.len(),
                            self.max_object_keys
                        ));
                    }
                    size += 2;
                    for (k, item) in map {
                        if k.len() > self.max_string_bytes {
                            return Err(format!(
                                "key of {} bytes exceeds max_string_bytes {}",
                                k.len(),
                                self.max_string_bytes
                            ));
                        }
                        size += escaped_len(k) + 4;
                        stack.push((item, depth + 1));
                    }
                }
            }
            if size > self.max_record_bytes {
                return Err(format!(
                    "record exceeds max_record_bytes {}",
                    self.max_record_bytes
                ));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn accepts_ordinary_record() {
        RecordLimits::default()
            .check(&json!({"a": [1, 2, {"b": "c"}]}))
            .unwrap();
    }

    #[test]
    fn rejects_each_limit() {
        let l = RecordLimits {
            max_record_bytes: 100,
            max_depth: 3,
            max_object_keys: 2,
            max_array_len: 2,
            max_string_bytes: 5,
            ..RecordLimits::default()
        };
        assert!(l.check(&json!({"a": {"b": {"c": {}}}})).is_err());
        assert!(l.check(&json!({"a": 1, "b": 2, "c": 3})).is_err());
        assert!(l.check(&json!({"a": [1, 2, 3]})).is_err());
        assert!(l.check(&json!({"a": "toolong"})).is_err());
        assert!(l.check(&json!({"toolongkey": 1})).is_err());
        assert!(
            l.check(&json!({"a": "xxxxx", "b": ["xxxxx", "xxxxx"]}))
                .is_ok()
        );
        let big = RecordLimits {
            max_record_bytes: 10,
            ..RecordLimits::default()
        };
        assert!(big.check(&json!({"a": "0123456789"})).is_err());
    }
}
