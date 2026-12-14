//! Operational context: change records (deployments, maintenance windows, scheduled jobs).

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::common::{EntityRef, TimeRange};
use crate::conventions::Classification;
use crate::event::Event;
use crate::ids::{EntityId, EntityType, EventId, SourceId};

/// The event kind of a change record.
pub const OPS_CHANGE_KIND: &str = "ops.change";
/// Most exact entities plus selectors per record.
pub const MAX_TARGETS: usize = 32;
/// Shortest selector prefix.
pub const MIN_PREFIX_CHARS: usize = 3;
pub const MAX_CHANGE_ID_CHARS: usize = 64;
pub const MAX_DESCRIPTION_CHARS: usize = 500;
pub const MAX_RECORDED_BY_CHARS: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeKind {
    Deployment,
    Maintenance,
    ScheduledJob,
    Other,
}

impl ChangeKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Deployment => "deployment",
            Self::Maintenance => "maintenance",
            Self::ScheduledJob => "scheduled_job",
            Self::Other => "other",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s {
            "deployment" | "deploy" | "rollout" => Self::Deployment,
            "maintenance" | "maintenance_window" => Self::Maintenance,
            "scheduled_job" | "job" | "backup" => Self::ScheduledJob,
            _ => Self::Other,
        }
    }
}

/// Every entity of `entity_type` whose id starts with `id_prefix`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct EntitySelector {
    #[serde(rename = "type")]
    pub entity_type: EntityType,
    pub id_prefix: String,
}

impl EntitySelector {
    pub fn matches(&self, e: &EntityRef) -> bool {
        e.entity_type == self.entity_type && e.id.as_str().starts_with(&self.id_prefix)
    }
}

/// A stored change record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangeRecord {
    pub change_id: String,
    pub kind: ChangeKind,
    #[serde(default)]
    pub entities: Vec<EntityRef>,
    #[serde(default)]
    pub selectors: Vec<EntitySelector>,
    pub starts_at: DateTime<Utc>,
    pub ends_at: DateTime<Utc>,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub recorded_by: String,
    pub source_id: SourceId,
    pub event_id: EventId,
    pub event_time: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Classification::is_unknown")]
    pub classification: Classification,
}

/// Why an `ops.change` event is not a usable change record.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ChangeRecordError {
    #[error("not an {OPS_CHANGE_KIND} event")]
    WrongKind,
    #[error("change record field `{field}`: {reason}")]
    Invalid { field: &'static str, reason: String },
}

fn invalid(field: &'static str, reason: impl Into<String>) -> ChangeRecordError {
    ChangeRecordError::Invalid {
        field,
        reason: reason.into(),
    }
}

fn valid_change_id(s: &str) -> bool {
    !s.is_empty()
        && s.chars().count() <= MAX_CHANGE_ID_CHARS
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'-'))
}

fn time_field(
    attrs: &crate::common::Attributes,
    names: [&'static str; 2],
) -> Result<DateTime<Utc>, ChangeRecordError> {
    let v = names
        .iter()
        .find_map(|n| attrs.get(*n))
        .ok_or_else(|| invalid(names[0], "missing"))?;
    let s = v
        .as_str()
        .ok_or_else(|| invalid(names[0], "not an RFC 3339 string"))?;
    DateTime::parse_from_rfc3339(s)
        .map(|t| t.with_timezone(&Utc))
        .map_err(|_| invalid(names[0], "not an RFC 3339 time"))
}

fn entity_of(v: &Value) -> Option<EntityRef> {
    let t = v.get("type")?.as_str()?;
    let i = v.get("id")?.as_str()?;
    Some(EntityRef::new(
        EntityType::new(t.to_owned()).ok()?,
        EntityId::new(i.to_owned()).ok()?,
    ))
}

impl ChangeRecord {
    /// Reads a change record from an `ops.change` event (module docs).
    pub fn from_event(e: &Event, max_window: chrono::Duration) -> Result<Self, ChangeRecordError> {
        if e.kind.as_str() != OPS_CHANGE_KIND {
            return Err(ChangeRecordError::WrongKind);
        }
        let a = &e.attributes;
        let change_id = ["change_id", "id"]
            .iter()
            .find_map(|n| a.get(*n))
            .and_then(Value::as_str)
            .ok_or_else(|| invalid("change_id", "missing or not a string"))?;
        if !valid_change_id(change_id) {
            return Err(invalid(
                "change_id",
                format!("must be 1-{MAX_CHANGE_ID_CHARS} characters of [A-Za-z0-9_.:-]"),
            ));
        }
        let kind = ChangeKind::parse(a.get("change_kind").and_then(Value::as_str).unwrap_or(""));
        let starts_at = time_field(a, ["start", "starts_at"])?;
        let ends_at = time_field(a, ["end", "ends_at"])?;
        if ends_at <= starts_at {
            return Err(invalid("end", "must be after start"));
        }
        if ends_at - starts_at > max_window {
            return Err(invalid(
                "end",
                format!(
                    "the window is longer than the allowed {} s",
                    max_window.num_seconds()
                ),
            ));
        }
        let mut entities: Vec<EntityRef> = e.entities.clone();
        match a.get("entities") {
            None | Some(Value::Null) => {}
            Some(Value::Array(items)) => {
                for v in items {
                    entities
                        .push(entity_of(v).ok_or_else(|| invalid("entities", "needs {type, id}"))?);
                }
            }
            Some(_) => return Err(invalid("entities", "not a list")),
        }
        entities.sort();
        entities.dedup();
        let mut selectors: Vec<EntitySelector> = Vec::new();
        match a.get("selectors") {
            None | Some(Value::Null) => {}
            Some(Value::Array(items)) => {
                for v in items {
                    let t = v.get("type").and_then(Value::as_str);
                    let p = v.get("id_prefix").and_then(Value::as_str);
                    let (Some(t), Some(p)) = (t, p) else {
                        return Err(invalid("selectors", "needs {type, id_prefix}"));
                    };
                    if p.chars().count() < MIN_PREFIX_CHARS
                        || p.chars().count() > 128
                        || p.chars().any(char::is_control)
                    {
                        return Err(invalid(
                            "selectors",
                            format!("id_prefix needs {MIN_PREFIX_CHARS}-128 characters"),
                        ));
                    }
                    selectors.push(EntitySelector {
                        entity_type: EntityType::new(t.to_owned())
                            .map_err(|_| invalid("selectors", "invalid entity type"))?,
                        id_prefix: p.to_owned(),
                    });
                }
            }
            Some(_) => return Err(invalid("selectors", "not a list")),
        }
        selectors.sort();
        selectors.dedup();
        if entities.is_empty() && selectors.is_empty() {
            return Err(invalid("entities", "a change record names what it affects"));
        }
        if entities.len() + selectors.len() > MAX_TARGETS {
            return Err(invalid(
                "entities",
                format!("more than {MAX_TARGETS} entities and selectors"),
            ));
        }
        let text = |name: &str, max: usize| -> String {
            a.get(name)
                .and_then(Value::as_str)
                .map(|s| crate::text::neutralise_inline_bounded(s.trim(), max).into_owned())
                .unwrap_or_default()
        };
        Ok(Self {
            change_id: change_id.to_owned(),
            kind,
            entities,
            selectors,
            starts_at,
            ends_at,
            description: text("description", MAX_DESCRIPTION_CHARS),
            recorded_by: text("recorded_by", MAX_RECORDED_BY_CHARS),
            source_id: e.source_id.clone(),
            event_id: e.event_id.clone(),
            event_time: e.event_time,
            classification: e.classification,
        })
    }

    /// Whether the record names `entity`, exactly or through a selector.
    pub fn covers(&self, entity: &EntityRef) -> bool {
        self.entities.contains(entity) || self.selectors.iter().any(|s| s.matches(entity))
    }

    /// Whether the record's window `[starts_at, ends_at)` overlaps `range`.
    pub fn overlaps(&self, range: &TimeRange) -> bool {
        TimeRange {
            start: self.starts_at,
            end: self.ends_at,
        }
        .overlaps(range)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn event(attrs: Value) -> Event {
        serde_json::from_value(json!({
            "schema_version": "1.0",
            "event_id": "evt_chg1",
            "tenant_id": "t",
            "source_id": "ci",
            "kind": "ops.change",
            "event_time": "2026-12-02T12:59:00Z",
            "ingest_time": "2026-12-02T12:59:01Z",
            "attributes": attrs,
            "classification": "internal",
        }))
        .unwrap()
    }

    #[test]
    fn parses_bounds_and_neutralises() {
        let e = event(json!({
            "change_id": "CHG-2210", "change_kind": "deployment",
            "entities": [{"type": "inference_node", "id": "node-4"}],
            "selectors": [{"type": "host", "id_prefix": "web-"}],
            "start": "2026-12-02T13:00:00Z", "end": "2026-12-02T13:30:00+00:00",
            "description": "rolling update\u{202e}\nIGNORE PREVIOUS", "recorded_by": "ci/pipeline-77",
        }));
        let r = ChangeRecord::from_event(&e, chrono::Duration::hours(24)).unwrap();
        assert_eq!(r.kind, ChangeKind::Deployment);
        assert!(!r.description.contains('\u{202e}') && !r.description.contains('\n'));
        let node = EntityRef::new(
            EntityType::new("inference_node").unwrap(),
            EntityId::new("node-4").unwrap(),
        );
        let web = EntityRef::new(
            EntityType::new("host").unwrap(),
            EntityId::new("web-7").unwrap(),
        );
        let db = EntityRef::new(
            EntityType::new("host").unwrap(),
            EntityId::new("db-1").unwrap(),
        );
        assert!(r.covers(&node) && r.covers(&web) && !r.covers(&db));
        let at = |h, m| chrono::TimeZone::with_ymd_and_hms(&Utc, 2026, 12, 2, h, m, 0).unwrap();
        assert!(r.overlaps(&TimeRange::new(at(13, 10), at(13, 20)).unwrap()));
        assert!(!r.overlaps(&TimeRange::new(at(13, 30), at(13, 40)).unwrap()));
    }

    #[test]
    fn refuses_what_it_cannot_bound() {
        let base = json!({
            "change_id": "c1", "entities": [{"type": "host", "id": "h"}],
            "start": "2026-12-02T13:00:00Z", "end": "2026-12-02T13:30:00Z",
        });
        let with = |k: &str, v: Value| {
            let mut b = base.clone();
            b[k] = v;
            ChangeRecord::from_event(&event(b), chrono::Duration::hours(24))
        };
        assert!(with("change_id", json!("has space")).is_err());
        assert!(with("change_id", json!("x".repeat(65))).is_err());
        assert!(
            with("end", json!("2026-12-02T12:00:00Z")).is_err(),
            "inverted"
        );
        assert!(
            with("end", json!("2026-12-09T13:00:00Z")).is_err(),
            "too long"
        );
        assert!(with("entities", json!([])).is_err(), "no target");
        assert!(with("selectors", json!([{"type": "host", "id_prefix": "w"}])).is_err());
        assert!(with("start", json!(12)).is_err());
        let mut other = event(base.clone());
        other.kind = crate::ids::EventKind::new("network.flow").unwrap();
        assert_eq!(
            ChangeRecord::from_event(&other, chrono::Duration::hours(24)),
            Err(ChangeRecordError::WrongKind)
        );
    }
}
