//! Source-independent normalisation of parsed JSON records into [`Event`]s.

pub mod path;
pub mod shape;
pub mod time;

use std::sync::Arc;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sfd_contracts::{
    Attributes, Classification, EntityId, EntityRef, EntityType, Event, EventId, EventIdBasis,
    EventKind, PayloadRef, SchemaVersion, SourceId, TenantId,
};

pub use path::FieldPath;
pub use shape::{
    Condition, DecodeFormat, DecodeStep, Derive, MappingRule, SplitRule, Transform, UnwrapRule,
};
pub use time::TimeFormat;

use crate::limits::RecordLimits;

/// Attribute added when the event time was stamped from the ingest clock by policy.
pub const EVENT_TIME_SOURCE_ATTR: &str = "sfd.event_time_source";

/// Declarative per-source mapping from a JSON record to an [`Event`]. See the module docs.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(
    title = "Mapping",
    description = "How a JSON record becomes an event: kind, event time, entities, attributes, identity, classification, payload and limits."
)]
#[serde(deny_unknown_fields)]
pub struct MappingConfig {
    /// The event kind: a fixed kind such as network.flow, or {field, prefix, default} to take
    /// it from the record.
    pub kind: KindMapping,
    /// Where the event time is and how it is written. A present but unparseable time always
    /// rejects the record.
    pub event_time: EventTimeMapping,
    /// Entities to extract (host, user, ...), each from a field; a field holding an array
    /// yields one entity per element.
    #[serde(default)]
    pub entities: Vec<EntityMapping>,
    /// Which parts of the record become event attributes (default: the whole record).
    #[serde(default)]
    pub attributes: AttributeSelection,
    /// How event ids are derived: from a native record id, the record content, or the file
    /// offset.
    #[serde(default)]
    pub identity: IdentityConfig,
    /// Where a record may carry its own classification label; it can only raise the source's
    /// default, never lower it.
    #[serde(default)]
    pub classification: ClassificationMapping,
    /// embed: the original record is kept in the event; reference: only a reference is kept.
    #[serde(default)]
    pub payload: PayloadMode,
    /// Size limits on each record; a record over any limit is rejected and counted, never
    /// truncated.
    #[serde(default)]
    pub limits: RecordLimits,
    /// Where a record carries an external reference (e.g. a ticket id) that the loop guard
    /// looks up in delivery receipts (see [`crate::loop_guard`]). Not used for mapping.
    #[schemars(
        description = "A field holding an external reference (e.g. a ticket id) that is checked against SFD's own delivery receipts, so SFD's alerts returning through this source are recognised and not re-analysed. Not used for mapping."
    )]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_ref_field: Option<FieldPath>,
    /// The bundled preset this mapping was expanded from (set by `{preset: name}`; kept for
    /// provenance, not used for mapping).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preset: Option<String>,
    /// A record that is an object with exactly one key holding an object is replaced by that
    /// object, the key stored under `key_into` (zeek-kafka output).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unwrap: Option<UnwrapRule>,
    /// Parse string fields (JSON, CEF, LEEF) into objects before mapping.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub decode: Vec<DecodeStep>,
    /// Array fields holding several records (CloudTrail Records, Kubernetes EventList items):
    /// each element is mapped as a record of its own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub split: Option<SplitRule>,
    /// Top-level keys set from the first present of several fields (vendor shapes mapped onto
    /// one set of names), applied before rules and mapping.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub derive: Vec<Derive>,
    /// Ordered rules; the first whose conditions hold overrides kind, event time, entities,
    /// attributes and identity for that record, or drops it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<MappingRule>,
}

/// The event kind: a fixed kind, or taken from a field.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(untagged)]
pub enum KindMapping {
    Fixed(#[schemars(schema_with = "crate::schema::event_kind")] EventKind),
    Field(KindFromField),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct KindFromField {
    /// The field whose value (prefixed) is the kind.
    pub field: FieldPath,
    /// Prepended to the field's value, e.g. `zeek.` + `conn`.
    #[serde(default)]
    pub prefix: String,
    /// Used when the field is missing or its value is not a valid kind. Without a default
    /// such a record is rejected.
    #[serde(default)]
    #[schemars(schema_with = "crate::schema::opt_event_kind")]
    pub default: Option<EventKind>,
    /// Field values mapped to kinds (exact match), tried before `prefix` + value.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    #[schemars(schema_with = "crate::schema::kind_map")]
    pub map: std::collections::BTreeMap<String, EventKind>,
    /// Normalise the value into the kind alphabet first: lower-cased, every character outside
    /// `[a-z0-9_.-]` replaced by `_`, empty dot-segments dropped.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub normalise: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EventTimeMapping {
    /// The field holding the event time.
    pub field: FieldPath,
    /// Accepted encodings, tried in order. At most one epoch_* unit may be listed (a number
    /// would be ambiguous otherwise).
    #[serde(default = "default_formats")]
    #[schemars(length(min = 1))]
    pub formats: Vec<TimeFormat>,
    /// What to do when the time field is absent or null: reject (default) or use the ingest
    /// time (marked sfd.event_time_source; not replay-stable).
    #[serde(default)]
    pub missing: MissingTimePolicy,
    /// Fields tried, in order, when `field` is absent or null.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fallback_fields: Vec<FieldPath>,
}

fn default_formats() -> Vec<TimeFormat> {
    vec![TimeFormat::Rfc3339, TimeFormat::EpochSeconds]
}

/// What to do with a record that has no event time. A time that is present but unparseable is
/// always rejected; this policy only covers absence (missing field or `null`).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, schemars::JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum MissingTimePolicy {
    /// Reject the record (counted and surfaced). The default.
    #[default]
    Reject,
    /// Use `ingest_time` as the event time and mark the event with attribute
    /// `sfd.event_time_source = "ingest_time"`. Such events are not replay-stable: their event
    /// time, and their id under the content basis, depend on when they were ingested.
    IngestTime,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EntityMapping {
    /// The entity type.
    #[serde(rename = "type")]
    #[schemars(schema_with = "crate::schema::entity_type")]
    pub entity_type: EntityType,
    /// A string or integer yields one entity; an array of them yields one entity each.
    pub field: FieldPath,
    /// Reject records where the field is missing or `null`.
    #[serde(default)]
    pub required: bool,
}

/// Which parts of the record become event attributes.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct AttributeSelection {
    /// Without `include` the attributes are the whole record. With it, each listed path that
    /// resolves becomes one attribute keyed by the path as written.
    pub include: Option<Vec<FieldPath>>,
    /// Paths removed from the result (resolved against the attribute map, after `include`).
    pub exclude: Vec<FieldPath>,
}

/// How `event_id` is derived.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(
    description = "How event ids are derived. Ids make redelivery and replay idempotent: the same record always gets the same id."
)]
#[serde(default, deny_unknown_fields)]
pub struct IdentityConfig {
    /// auto (default): native id when native_id_field is present, else content. native requires
    /// native_id_field. offset works only for file sources.
    pub basis: IdentityBasis,
    /// The field holding the source's own record id (a string or integer).
    pub native_id_field: Option<FieldPath>,
    /// Fields whose values prefix the native id (`<scope 1>:...:<native id>`), so ids unique
    /// only within a log type, host or stage stay unique across them. A missing scope field
    /// counts as empty.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub scope: Vec<FieldPath>,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, schemars::JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum IdentityBasis {
    /// The native id when `native_id_field` is present in the record, else content.
    #[default]
    Auto,
    /// Always the native id; records without it are rejected.
    Native,
    /// A hash of the canonical record and its event time.
    ///
    /// **Trade-off:** two byte-identical records (after canonicalisation: key order and
    /// whitespace do not matter) with the same event time get the same id and collapse into
    /// one event downstream (the second counts as a duplicate). That is right for redelivery
    /// and replay, but a source that legitimately emits identical records at the same instant
    /// (e.g. two identical counters in one second) loses the multiplicity. Use a native id
    /// where the source has one, or the offset basis for files where multiplicity matters.
    Content,
    /// The record's position (file partition + byte offset of the line). Stable across
    /// re-reads of the same file, but **transport-dependent**: the same record pushed over
    /// HTTP has no offset (it is rejected), and a copy of the file under another identity
    /// yields different ids. Not suitable when live/replay equivalence across transports is
    /// required.
    Offset,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct ClassificationMapping {
    /// Where the record carries a classification label, if anywhere.
    pub field: Option<FieldPath>,
    /// A present but unrecognised label means unknown (handled as restricted; default), or is
    /// ignored in favour of the source default.
    pub unrecognised: UnrecognisedLabel,
    /// A minimum classification for this mapping's events (presets set one for sensitive
    /// telemetry): joined with the source's default, so it can raise but never lower it.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "crate::schema::opt_classification")]
    pub default: Option<Classification>,
}

/// What a present but unrecognised classification label means.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, schemars::JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum UnrecognisedLabel {
    /// Spec 6.0: an unrecognised label is `unknown`, handled as restricted. The event is
    /// labelled `unknown` (or `restricted` if that is the default). The default.
    #[default]
    Unknown,
    /// Ignore the label and use the source default.
    Default,
}

/// Whether the original record is embedded in the event or only referenced.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, schemars::JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum PayloadMode {
    /// `payload` is the original record.
    #[default]
    Embed,
    /// `payload_ref` is `{source: <source id>, id: <native id, else the event id>}`; the
    /// record itself stays in the source system or archive.
    Reference,
}

/// Configuration errors, found when a mapping is compiled (at source construction).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid mapping: {0}")]
pub struct MappingError(pub String);

impl MappingConfig {
    pub fn validate(&self) -> Result<(), MappingError> {
        let e = |s: String| MappingError(s);
        validate_time(&self.event_time).map_err(e)?;
        validate_identity(&self.identity).map_err(e)?;
        validate_kind(&self.kind).map_err(e)?;
        shape::validate(self).map_err(e)?;
        self.limits.validate().map_err(e)?;
        Ok(())
    }
}

pub(crate) fn validate_time(t: &EventTimeMapping) -> Result<(), String> {
    if t.formats.is_empty() {
        return Err("event_time.formats must not be empty".into());
    }
    if t.formats.iter().filter(|f| f.is_epoch()).count() > 1 {
        return Err(
            "event_time.formats may list at most one epoch_* unit (a number would be ambiguous)"
                .into(),
        );
    }
    if t.fallback_fields.len() > 8 {
        return Err("event_time.fallback_fields: at most 8".into());
    }
    Ok(())
}

pub(crate) fn validate_identity(i: &IdentityConfig) -> Result<(), String> {
    if i.basis == IdentityBasis::Native && i.native_id_field.is_none() {
        return Err("identity.basis native requires identity.native_id_field".into());
    }
    if i.scope.len() > 4 {
        return Err("identity.scope: at most 4 fields".into());
    }
    Ok(())
}

pub(crate) fn validate_kind(k: &KindMapping) -> Result<(), String> {
    if let KindMapping::Field(k) = k {
        if k.prefix.len() > 64 {
            return Err("kind.prefix is too long".into());
        }
        if k.map.len() > 1024 {
            return Err("kind.map: at most 1024 entries".into());
        }
    }
    Ok(())
}

/// Where a record sits in a partitioned log; only used by [`IdentityBasis::Offset`].
#[derive(Debug, Clone, Copy)]
pub struct RecordOffset<'a> {
    pub partition: &'a str,
    pub offset: u64,
}

/// Per-record inputs that are not part of the record.
#[derive(Debug, Clone, Copy)]
pub struct RecordContext<'a> {
    pub ingest_time: DateTime<Utc>,
    pub default_classification: Classification,
    pub offset: Option<RecordOffset<'a>>,
}

/// Why a record could not be normalised.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct NormaliseError(pub String);

fn err<T>(s: impl Into<String>) -> Result<T, NormaliseError> {
    Err(NormaliseError(s.into()))
}

/// A compiled mapping bound to a tenant and source.
#[derive(Debug, Clone)]
pub struct Normaliser {
    tenant: TenantId,
    source_id: SourceId,
    mapping: Arc<MappingConfig>,
}

impl Normaliser {
    pub fn new(
        tenant: TenantId,
        source_id: SourceId,
        mapping: MappingConfig,
    ) -> Result<Self, MappingError> {
        mapping.validate()?;
        Ok(Self {
            tenant,
            source_id,
            mapping: Arc::new(mapping),
        })
    }

    pub fn source_id(&self) -> &SourceId {
        &self.source_id
    }

    pub fn tenant_id(&self) -> &TenantId {
        &self.tenant
    }

    pub fn mapping(&self) -> &MappingConfig {
        &self.mapping
    }

    /// Maps one parsed record to a validated event.
    pub fn normalise(
        &self,
        record: &Value,
        rc: &RecordContext<'_>,
    ) -> Result<Event, NormaliseError> {
        let mut all = self.normalise_all(record, rc)?;
        if all.len() != 1 {
            return err(format!(
                "the record holds {} records; map it with normalise_all",
                all.len()
            ));
        }
        all.pop()
            .unwrap_or_else(|| err("no record"))?
            .ok_or_else(|| NormaliseError("the record is dropped by a mapping rule".into()))
    }

    pub fn normalise_all(
        &self,
        record: &Value,
        rc: &RecordContext<'_>,
    ) -> Result<Vec<Result<Option<Event>, NormaliseError>>, NormaliseError> {
        Ok(self
            .expand(record)?
            .into_iter()
            .map(|r| r.and_then(|rec| self.map_one(&rec, rc)))
            .collect())
    }

    pub fn expand<'a>(
        &self,
        record: &'a Value,
    ) -> Result<Vec<Result<std::borrow::Cow<'a, Value>, NormaliseError>>, NormaliseError> {
        let m = &*self.mapping;
        if !record.is_object() {
            return err("record is not a JSON object");
        }
        m.limits.check(record).map_err(NormaliseError)?;
        shape::expand(record, m)
    }

    /// Maps one record that [`Self::expand`] produced.
    pub fn map_one(
        &self,
        record: &Value,
        rc: &RecordContext<'_>,
    ) -> Result<Option<Event>, NormaliseError> {
        let m = &*self.mapping;
        if !record.is_object() {
            return err("record is not a JSON object");
        }
        let rule = shape::select(&m.rules, record);
        if rule.is_some_and(|r| r.drop) {
            return Ok(None);
        }
        let t = rule
            .and_then(|r| r.event_time.as_ref())
            .unwrap_or(&m.event_time);
        let kind_map = rule.and_then(|r| r.kind.as_ref()).unwrap_or(&m.kind);
        let entity_maps = rule
            .and_then(|r| r.entities.as_deref())
            .unwrap_or(&m.entities);
        let attribute_sel = rule
            .and_then(|r| r.attributes.as_ref())
            .unwrap_or(&m.attributes);
        let identity = rule
            .and_then(|r| r.identity.as_ref())
            .unwrap_or(&m.identity);

        let found = std::iter::once(&t.field)
            .chain(&t.fallback_fields)
            .find_map(|f| f.lookup(record).filter(|v| !v.is_null()).map(|v| (f, v)));
        let (event_time, stamped) = match found {
            None => match t.missing {
                MissingTimePolicy::Reject => {
                    return err(format!("missing event time field {}", t.field));
                }
                MissingTimePolicy::IngestTime => (rc.ingest_time, true),
            },
            Some((f, v)) => (
                time::parse_time(v, &t.formats)
                    .map_err(|e| NormaliseError(format!("invalid event time in {f}: {e}")))?,
                false,
            ),
        };

        let kind = match kind_map {
            KindMapping::Fixed(k) => k.clone(),
            KindMapping::Field(k) => {
                let mapped = k
                    .field
                    .lookup(record)
                    .and_then(shape::as_text)
                    .and_then(|v| k.map.get(v.as_ref()).cloned());
                let from_field = match (mapped, k.field.lookup(record)) {
                    (Some(kind), _) => Ok(kind),
                    (None, Some(v @ (Value::String(_) | Value::Number(_))))
                        if (v.is_string() || k.normalise)
                            && shape::as_text(v)
                                .is_some_and(|t| t.len() <= m.limits.max_id_bytes) =>
                    {
                        let text = shape::as_text(v).unwrap_or_default();
                        let text = if k.normalise {
                            std::borrow::Cow::Owned(normalise_kind_text(&text))
                        } else {
                            text
                        };
                        EventKind::new(format!("{}{text}", k.prefix)).map_err(|e| e.to_string())
                    }
                    (None, Some(Value::String(_))) => Err("kind value too long".to_owned()),
                    (None, None | Some(Value::Null)) => {
                        Err(format!("missing kind field {}", k.field))
                    }
                    (None, Some(_)) => Err(format!("kind field {} is not a string", k.field)),
                };
                match (from_field, &k.default) {
                    (Ok(kind), _) => kind,
                    (Err(_), Some(d)) => d.clone(),
                    (Err(e), None) => return err(e),
                }
            }
        };

        let native_id = match &identity.native_id_field {
            Some(f) if identity.basis != IdentityBasis::Content => match f.lookup(record) {
                None | Some(Value::Null) => None,
                Some(v) => {
                    let id = scalar_id(v, m.limits.max_id_bytes)
                        .map_err(|e| NormaliseError(format!("invalid native id in {f}: {e}")))?;
                    if identity.scope.is_empty() {
                        Some(id)
                    } else {
                        let mut parts: Vec<String> = identity
                            .scope
                            .iter()
                            .map(|s| {
                                s.lookup(record)
                                    .and_then(shape::as_text)
                                    .map(|t| t.chars().take(128).collect())
                                    .unwrap_or_default()
                            })
                            .collect();
                        parts.push(id);
                        Some(parts.join(":"))
                    }
                }
            },
            _ => None,
        };
        let basis = match (identity.basis, &native_id) {
            (IdentityBasis::Native | IdentityBasis::Auto, Some(id)) => {
                EventIdBasis::NativeRecordId(id)
            }
            (IdentityBasis::Native, None) => {
                return err("missing native record id");
            }
            (IdentityBasis::Offset, _) => match rc.offset {
                Some(o) => EventIdBasis::Offset {
                    partition: o.partition,
                    offset: o.offset,
                },
                None => {
                    return err("identity basis offset needs a record offset (file sources only)");
                }
            },
            (IdentityBasis::Auto | IdentityBasis::Content, _) => EventIdBasis::Content {
                payload: record,
                event_time,
            },
        };
        let event_id = EventId::derive(&self.tenant, &self.source_id, basis)
            .map_err(|e| NormaliseError(e.to_string()))?;

        let mut entities: Vec<EntityRef> = Vec::new();
        for em in entity_maps {
            match em.field.lookup(record) {
                None | Some(Value::Null) => {
                    if em.required {
                        return err(format!(
                            "missing required entity field {} ({})",
                            em.field, em.entity_type
                        ));
                    }
                }
                Some(Value::Array(items)) => {
                    for item in items {
                        push_entity(&mut entities, &em.entity_type, item, &m.limits)
                            .map_err(|e| NormaliseError(format!("entity {}: {e}", em.field)))?;
                    }
                }
                Some(v) => push_entity(&mut entities, &em.entity_type, v, &m.limits)
                    .map_err(|e| NormaliseError(format!("entity {}: {e}", em.field)))?,
            }
        }

        let mut attrs = match &attribute_sel.include {
            None => record.clone(),
            Some(paths) => {
                let mut map = Attributes::new();
                for p in paths {
                    if let Some(v) = p.lookup(record) {
                        map.insert(p.as_str().to_owned(), v.clone());
                    }
                }
                Value::Object(map)
            }
        };
        for p in &attribute_sel.exclude {
            p.remove(&mut attrs);
        }
        let mut attributes = match attrs {
            Value::Object(map) => map,
            _ => Attributes::new(),
        };
        if stamped {
            attributes.insert(
                EVENT_TIME_SOURCE_ATTR.to_owned(),
                Value::from("ingest_time"),
            );
        }
        if attributes.len() > m.limits.max_object_keys {
            return err(format!(
                "{} attributes exceed max_object_keys {}",
                attributes.len(),
                m.limits.max_object_keys
            ));
        }

        let label = m
            .classification
            .field
            .as_ref()
            .and_then(|f| f.lookup(record))
            .map(|v| match v {
                Value::String(s) => Classification::from_label(s),
                _ => Classification::Unknown,
            });
        let floor = match m.classification.default {
            Some(d) => rc.default_classification.join(d),
            None => rc.default_classification,
        };
        let classification = apply_label(floor, label, m.classification.unrecognised);

        let (payload, payload_ref) = match m.payload {
            PayloadMode::Embed => (Some(record.clone()), None),
            PayloadMode::Reference => (
                None,
                Some(PayloadRef {
                    source: self.source_id.clone(),
                    id: native_id.clone().unwrap_or_else(|| event_id.to_string()),
                }),
            ),
        };

        let event = Event {
            schema_version: SchemaVersion::CURRENT,
            event_id,
            tenant_id: self.tenant.clone(),
            source_id: self.source_id.clone(),
            kind,
            event_time,
            ingest_time: rc.ingest_time,
            entities,
            attributes,
            payload,
            payload_ref,
            classification,
            corrects: None,
        };
        event
            .validate()
            .map_err(|e| NormaliseError(e.to_string()))?;
        Ok(Some(event))
    }
}

pub(crate) fn normalise_kind_text(s: &str) -> String {
    let mapped: String = s
        .chars()
        .take(128)
        .map(|c| {
            let c = c.to_ascii_lowercase();
            if c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '.' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect();
    mapped
        .split('.')
        .filter(|seg| !seg.is_empty())
        .collect::<Vec<_>>()
        .join(".")
}

/// A string or integer as an id string.
pub(crate) fn scalar_id(v: &Value, max: usize) -> Result<String, String> {
    let s = match v {
        Value::String(s) => s.clone(),
        Value::Number(n) if n.is_i64() || n.is_u64() => n.to_string(),
        _ => return Err("must be a string or an integer".to_owned()),
    };
    if s.is_empty() {
        return Err("is empty".to_owned());
    }
    if s.len() > max {
        return Err(format!("longer than {max} bytes"));
    }
    Ok(s)
}

pub(crate) fn push_entity(
    out: &mut Vec<EntityRef>,
    entity_type: &EntityType,
    v: &Value,
    limits: &RecordLimits,
) -> Result<(), String> {
    let s = scalar_id(v, limits.max_id_bytes)?;
    let id = EntityId::new(s).map_err(|e| e.to_string())?;
    let r = EntityRef::new(entity_type.clone(), id);
    if !out.contains(&r) {
        if out.len() >= limits.max_entities {
            return Err(format!("more than max_entities {}", limits.max_entities));
        }
        out.push(r);
    }
    Ok(())
}

/// Applies a record's classification label to the source default: raise only.
pub fn apply_label(
    default: Classification,
    label: Option<Classification>,
    unrecognised: UnrecognisedLabel,
) -> Classification {
    match label {
        None => default,
        Some(Classification::Unknown) => match unrecognised {
            UnrecognisedLabel::Unknown => default.join(Classification::Unknown),
            UnrecognisedLabel::Default => default,
        },
        Some(l) => default.raise_to(l).unwrap_or(default),
    }
}

#[cfg(test)]
mod tests;
