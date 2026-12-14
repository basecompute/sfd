//! Conversions between the in-process contracts and the wire contract, and validation of everything
//! a worker sends back (worker output is untrusted).

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use sfd_contracts::canonical::canonical_json;
use sfd_contracts::common::{EntityRef, TimeRange};
use sfd_contracts::{
    Classification, DedupeKey, DetectorId, EntityId, EntityType, EventId, EventKind, Severity,
    SignalType, SourceId,
};
use sfd_core::processor::{ClassifiedEvent, DataGap};
use sfd_core::watermark::Timeliness;
use sfd_plugins::{ATTR_MANDATORY, DetectorDescriptor, EvidenceDraft, ObservationDraft};

use crate::config::WorkerLimits;
use crate::error::WorkerError;
use crate::proto;

/// Largest state key, in bytes (the store's `KV_MAX_KEY_BYTES`).
pub const MAX_KEY_BYTES: usize = 1024;

fn invalid(m: impl Into<String>) -> WorkerError {
    WorkerError::InvalidResponse(m.into())
}

pub(crate) fn nanos(t: DateTime<Utc>, what: &str) -> Result<i64, WorkerError> {
    t.timestamp_nanos_opt().ok_or_else(|| {
        WorkerError::RequestTooLarge(format!(
            "{what} {t} is outside the protocol's time range (1677-2262)"
        ))
    })
}

pub(crate) fn from_nanos(n: i64) -> DateTime<Utc> {
    DateTime::from_timestamp_nanos(n)
}

pub(crate) fn event_to_proto(
    ce: &ClassifiedEvent,
    with_payload: bool,
) -> Result<proto::Event, WorkerError> {
    let e = &ce.event;
    Ok(proto::Event {
        event_id: e.event_id.to_string(),
        source_id: e.source_id.to_string(),
        kind: e.kind.to_string(),
        event_time_unix_nanos: nanos(e.event_time, "event_time")?,
        ingest_time_unix_nanos: nanos(e.ingest_time, "ingest_time")?,
        entities: e
            .entities
            .iter()
            .map(|r| proto::EntityRef {
                r#type: r.entity_type.to_string(),
                id: r.id.to_string(),
            })
            .collect(),
        attributes_json: canonical_json(&serde_json::Value::Object(e.attributes.clone())),
        payload_json: if with_payload {
            e.payload.as_ref().map(canonical_json)
        } else {
            None
        },
        payload_ref: e.payload_ref.as_ref().map(|p| proto::PayloadRef {
            source: p.source.to_string(),
            id: p.id.clone(),
        }),
        classification: e.classification.as_str().to_owned(),
        corrects: e.corrects.as_ref().map(ToString::to_string),
        timeliness: match ce.timeliness {
            Timeliness::OnTime => proto::Timeliness::OnTime as i32,
            Timeliness::Late => proto::Timeliness::Late as i32,
        },
        watermark_unix_nanos: ce.watermark.map(|w| nanos(w, "watermark")).transpose()?,
    })
}

pub(crate) fn gap_to_proto(g: &DataGap) -> Result<proto::DataGap, WorkerError> {
    Ok(proto::DataGap {
        source_id: g.source_id.to_string(),
        last_ingest_time_unix_nanos: nanos(g.last_ingest_time, "gap last_ingest_time")?,
        last_event_time_unix_nanos: nanos(g.last_event_time, "gap last_event_time")?,
        idle_deadline_unix_nanos: nanos(g.idle_deadline, "gap idle_deadline")?,
        watermark_before_unix_nanos: nanos(g.watermark_before, "gap watermark_before")?,
        watermark_after_unix_nanos: nanos(g.watermark_after, "gap watermark_after")?,
        resumed_at_unix_nanos: g
            .resumed_at
            .map(|r| nanos(r, "gap resumed_at"))
            .transpose()?,
    })
}

pub(crate) fn gap_anchors(events: &[ClassifiedEvent], gaps: &[DataGap]) -> Vec<Option<usize>> {
    let resume_anchor = |g: &DataGap| -> Option<usize> {
        let r = g.resumed_at?;
        events
            .iter()
            .position(|e| e.event.source_id == g.source_id && e.event.ingest_time == r)
    };
    gaps.iter()
        .map(|g| {
            if g.resumed_at.is_some() {
                resume_anchor(g)
            } else {
                gaps.iter()
                    .filter(|c| {
                        c.resumed_at.is_some()
                            && c.source_id == g.source_id
                            && c.idle_deadline == g.idle_deadline
                    })
                    .find_map(resume_anchor)
            }
        })
        .collect()
}

/// A validated worker descriptor.
#[derive(Debug, Clone, PartialEq)]
pub struct WorkerDescriptor {
    pub detector: DetectorDescriptor,
    pub worker_version: String,
    pub state_prefixes: Vec<String>,
    pub max_state_keys: usize,
    pub max_state_bytes: usize,
    pub needs_payload: bool,
}

fn check_text(what: &str, v: &str, max: usize) -> Result<(), WorkerError> {
    if v.is_empty() || v.len() > max || v.chars().any(char::is_control) || v.trim() != v {
        return Err(WorkerError::Handshake(format!(
            "{what} {v:?} must be 1-{max} bytes without control characters or surrounding \
             whitespace"
        )));
    }
    Ok(())
}

pub(crate) fn validate_key(key: &str) -> Result<(), String> {
    if key.is_empty() || key.len() > MAX_KEY_BYTES || key.chars().any(char::is_control) {
        Err(format!(
            "state key {:?} must be 1-{MAX_KEY_BYTES} bytes without control characters",
            truncate(key, 80)
        ))
    } else {
        Ok(())
    }
}

fn truncate(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_owned();
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &s[..end])
}

/// Validates the handshake descriptor against the configuration.
pub(crate) fn descriptor_from_proto(
    d: &proto::DetectorDescriptor,
    expected: &DetectorId,
    config: &serde_json::Value,
    limits: &WorkerLimits,
) -> Result<WorkerDescriptor, WorkerError> {
    let hs = |m: String| WorkerError::Handshake(m);
    let id = DetectorId::new(d.id.clone()).map_err(|e| hs(format!("descriptor id: {e}")))?;
    if &id != expected {
        return Err(hs(format!(
            "the worker serves detector {id:?}, but the deployment bound it to {:?}",
            expected.as_str()
        )));
    }
    check_text("descriptor version", &d.version, 96)?;
    for (what, n) in [
        ("required_kinds", d.required_kinds.len()),
        ("optional_kinds", d.optional_kinds.len()),
        ("signals", d.signals.len()),
        (
            "state prefixes",
            d.state.as_ref().map_or(0, |s| s.prefixes.len()),
        ),
    ] {
        if n > MAX_DESCRIPTOR_LIST {
            return Err(hs(format!(
                "descriptor declares {n} {what}, more than {MAX_DESCRIPTOR_LIST}"
            )));
        }
    }
    if d.version.contains("+cfg.") {
        return Err(hs(
            "descriptor version must not contain \"+cfg.\": the host appends the config hash"
                .into(),
        ));
    }
    let kinds = |v: &[String], what: &str| -> Result<Vec<EventKind>, WorkerError> {
        let mut seen = BTreeSet::new();
        v.iter()
            .map(|k| {
                let k = EventKind::new(k.clone()).map_err(|e| hs(format!("{what}: {e}")))?;
                if !seen.insert(k.clone()) {
                    return Err(hs(format!("{what}: duplicate kind {k}")));
                }
                Ok(k)
            })
            .collect()
    };
    let required_kinds = kinds(&d.required_kinds, "required_kinds")?;
    let optional_kinds = kinds(&d.optional_kinds, "optional_kinds")?;
    if required_kinds.is_empty() {
        return Err(hs("descriptor declares no required event kind".into()));
    }
    if required_kinds.iter().any(|k| optional_kinds.contains(k)) {
        return Err(hs("a kind is both required and optional".into()));
    }
    let mut signals = Vec::new();
    for s in &d.signals {
        let s = SignalType::new(s.clone()).map_err(|e| hs(format!("signals: {e}")))?;
        if signals.contains(&s) {
            return Err(hs(format!("signals: duplicate {s}")));
        }
        signals.push(s);
    }
    if signals.is_empty() {
        return Err(hs("descriptor declares no signal type".into()));
    }
    let needs = d.state.clone().unwrap_or_default();
    let mut prefixes: Vec<String> = Vec::new();
    for p in &needs.prefixes {
        if p.len() > MAX_KEY_BYTES || p.chars().any(char::is_control) {
            return Err(hs(format!("state prefix {p:?} is not a valid key prefix")));
        }
        prefixes.push(p.clone());
    }
    prefixes.sort();
    prefixes.dedup();
    let mut normal: Vec<String> = Vec::new();
    for p in prefixes {
        if !normal.iter().any(|q| p.starts_with(q.as_str())) {
            normal.push(p);
        }
    }
    let cap = |declared: u64, host: usize| -> usize {
        if declared == 0 {
            host
        } else {
            usize::try_from(declared).unwrap_or(usize::MAX).min(host)
        }
    };
    let version = match config {
        serde_json::Value::Null => d.version.clone(),
        c => format!("{}+cfg.{}", d.version, config_hash(c)),
    };
    Ok(WorkerDescriptor {
        detector: DetectorDescriptor {
            id,
            version,
            required_kinds,
            optional_kinds,
            signals,
        },
        worker_version: d.version.clone(),
        state_prefixes: normal,
        max_state_keys: cap(u64::from(needs.max_keys), limits.max_state_keys),
        max_state_bytes: cap(needs.max_bytes, limits.max_state_bytes),
        needs_payload: d.needs_payload,
    })
}

/// First 12 hex digits of the SHA-256 of the canonical JSON (as `sfd_detection::version`).
pub fn config_hash(config: &serde_json::Value) -> String {
    let mut h = sfd_contracts::canonical::sha256_hex(canonical_json(config).as_bytes());
    h.truncate(12);
    h
}

impl WorkerDescriptor {
    /// Whether `key` lies in the declared state scope.
    pub fn in_scope(&self, key: &str) -> bool {
        self.state_prefixes
            .iter()
            .any(|p| key.starts_with(p.as_str()))
    }
}

/// Most entries in any list of a descriptor (kinds, signals, state prefixes).
pub const MAX_DESCRIPTOR_LIST: usize = 64;
/// Longest `plugin_id`, `plugin_version` and `sdk` accepted in a handshake.
pub const MAX_HANDSHAKE_TEXT: usize = 128;
/// A worker's refusal text is cut to this many characters (and stripped of control characters).
pub const MAX_REFUSAL_CHARS: usize = 512;
/// Most self-reported inherited descriptors accepted in a handshake.
pub const MAX_INHERITED_FDS: usize = 256;
pub const MAX_CONTROL_MESSAGE_BYTES: usize = 64 * 1024;

/// Untrusted text made printable: control characters replaced, cut to `max` characters.
pub fn sanitize(text: &str, max: usize) -> String {
    let mut out: String = text
        .chars()
        .take(max)
        .map(|c| if c.is_control() { '\u{fffd}' } else { c })
        .collect();
    if text.chars().count() > max {
        out.push_str("...");
    }
    out
}

/// Bounds and cleans the free-form fields of a handshake response in place.
pub(crate) fn check_handshake(resp: &mut proto::HandshakeResponse) -> Result<(), WorkerError> {
    for (what, v) in [
        ("plugin_id", &resp.plugin_id),
        ("plugin_version", &resp.plugin_version),
        ("sdk", &resp.sdk),
    ] {
        if v.len() > MAX_HANDSHAKE_TEXT || v.chars().any(char::is_control) {
            return Err(WorkerError::Handshake(format!(
                "{what} must be at most {MAX_HANDSHAKE_TEXT} bytes without control characters \
                 (got {} bytes: {:?})",
                v.len(),
                sanitize(v, 40)
            )));
        }
    }
    if resp.inherited_fds.len() > MAX_INHERITED_FDS {
        return Err(WorkerError::Handshake(format!(
            "the worker reports {} inherited descriptors, more than {MAX_INHERITED_FDS}",
            resp.inherited_fds.len()
        )));
    }
    resp.refusal = if resp.refusal.is_empty() {
        String::new()
    } else {
        sanitize(&resp.refusal, MAX_REFUSAL_CHARS)
    };
    Ok(())
}

struct Wire<'a> {
    b: &'a [u8],
    i: usize,
}

impl<'a> Wire<'a> {
    fn varint(&mut self) -> Result<u64, String> {
        let mut v = 0u64;
        for shift in (0..64).step_by(7) {
            let byte = *self.b.get(self.i).ok_or("truncated varint")?;
            self.i += 1;
            v |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                return Ok(v);
            }
        }
        Err("varint longer than 10 bytes".into())
    }

    fn bytes(&mut self) -> Result<&'a [u8], String> {
        let len = usize::try_from(self.varint()?).map_err(|_| "length overflow")?;
        let end = self.i.checked_add(len).ok_or("length overflow")?;
        let body = self.b.get(self.i..end).ok_or("truncated field")?;
        self.i = end;
        Ok(body)
    }

    fn skip(&mut self, wire: u64) -> Result<(), String> {
        match wire {
            0 => self.varint().map(|_| ()),
            1 => self.advance(8),
            2 => self.bytes().map(|_| ()),
            5 => self.advance(4),
            w => Err(format!("unsupported wire type {w}")),
        }
    }

    fn advance(&mut self, n: usize) -> Result<(), String> {
        let end = self.i.checked_add(n).ok_or("length overflow")?;
        if end > self.b.len() {
            return Err("truncated field".into());
        }
        self.i = end;
        Ok(())
    }

    fn key(&mut self) -> Result<Option<(u64, u64)>, String> {
        if self.i >= self.b.len() {
            return Ok(None);
        }
        let k = self.varint()?;
        Ok(Some((k >> 3, k & 7)))
    }
}

pub fn check_response_shape(
    body: &[u8],
    max_drafts: usize,
    max_writes: usize,
    limits: &WorkerLimits,
) -> Result<(), WorkerError> {
    let bad = |m: String| WorkerError::InvalidResponse(m);
    let mut w = Wire { b: body, i: 0 };
    let (mut drafts, mut writes) = (0usize, 0usize);
    while let Some((field, wire)) = w.key().map_err(bad)? {
        match (field, wire) {
            (1, 2) => {
                drafts += 1;
                if drafts > max_drafts {
                    return Err(bad(format!(
                        "more than {max_drafts} drafts in one batch (counted before decoding)"
                    )));
                }
                let mut d = Wire {
                    b: w.bytes().map_err(bad)?,
                    i: 0,
                };
                let (mut entities, mut evidence) = (0usize, 0usize);
                while let Some((f, wt)) = d.key().map_err(bad)? {
                    match (f, wt) {
                        (3, 2) => entities += 1,
                        (13, 2) => evidence += 1,
                        _ => {}
                    }
                    d.skip(wt).map_err(bad)?;
                }
                if entities > limits.max_entities_per_draft {
                    return Err(bad(format!(
                        "{entities} entities, more than {}",
                        limits.max_entities_per_draft
                    )));
                }
                if evidence > limits.max_evidence_per_draft {
                    return Err(bad(format!(
                        "{evidence} evidence drafts, more than {}",
                        limits.max_evidence_per_draft
                    )));
                }
            }
            (2, 2) => {
                writes += 1;
                if writes > max_writes {
                    return Err(bad(format!(
                        "state write budget exceeded: more than {max_writes} writes in one batch \
                         (counted before decoding)"
                    )));
                }
                w.skip(2).map_err(bad)?;
            }
            (_, wt) => w.skip(wt).map_err(bad)?,
        }
    }
    Ok(())
}

fn parse_json(
    field: &str,
    text: &str,
    limits: &WorkerLimits,
) -> Result<serde_json::Value, WorkerError> {
    if text.len() > limits.max_json_bytes {
        return Err(invalid(format!(
            "{field}: {} bytes of JSON, more than {}",
            text.len(),
            limits.max_json_bytes
        )));
    }
    serde_json::from_str(text).map_err(|e| invalid(format!("{field}: not JSON: {e}")))
}

fn parse_opt_json(
    field: &str,
    text: &Option<String>,
    limits: &WorkerLimits,
) -> Result<Option<serde_json::Value>, WorkerError> {
    text.as_deref()
        .map(|t| parse_json(field, t, limits))
        .transpose()
}

fn classification(field: &str, v: &str) -> Result<Classification, WorkerError> {
    match v {
        "public" | "internal" | "confidential" | "restricted" | "unknown" => {
            Ok(Classification::from_label(v))
        }
        _ => Err(invalid(format!(
            "{field}: invalid classification {:?}",
            truncate(v, 40)
        ))),
    }
}

fn severity(v: &str) -> Result<Option<Severity>, WorkerError> {
    if v.is_empty() {
        return Ok(None);
    }
    Severity::ALL
        .into_iter()
        .find(|s| s.as_str() == v)
        .map(Some)
        .ok_or_else(|| invalid(format!("severity: invalid value {:?}", truncate(v, 40))))
}

fn entity(r: &proto::EntityRef) -> Result<EntityRef, WorkerError> {
    Ok(EntityRef::new(
        EntityType::new(r.r#type.clone()).map_err(|e| invalid(format!("entity type: {e}")))?,
        EntityId::new(r.id.clone()).map_err(|e| invalid(format!("entity id: {e}")))?,
    ))
}

fn evidence(e: &proto::EvidenceDraft, limits: &WorkerLimits) -> Result<EvidenceDraft, WorkerError> {
    let time_range = match (e.time_range_start_unix_nanos, e.time_range_end_unix_nanos) {
        (None, None) => None,
        (Some(s), Some(t)) => Some(
            TimeRange::new(from_nanos(s), from_nanos(t))
                .map_err(|e| invalid(format!("evidence time_range: {e}")))?,
        ),
        _ => {
            return Err(invalid(
                "evidence time_range: start and end must both be set",
            ));
        }
    };
    Ok(EvidenceDraft {
        source_id: SourceId::new(e.source_id.clone())
            .map_err(|e| invalid(format!("evidence source_id: {e}")))?,
        event_id: e
            .event_id
            .as_ref()
            .map(|i| EventId::new(i.clone()))
            .transpose()
            .map_err(|e| invalid(format!("evidence event_id: {e}")))?,
        time_range,
        excerpt: parse_opt_json("evidence excerpt_json", &e.excerpt_json, limits)?,
        classification: classification("evidence classification", &e.classification)?,
    })
}

/// Validates and converts one draft.
pub(crate) fn draft_from_proto(
    d: &proto::ObservationDraft,
    signals: &[SignalType],
    limits: &WorkerLimits,
) -> Result<ObservationDraft, WorkerError> {
    let window = TimeRange::new(
        from_nanos(d.window_start_unix_nanos),
        from_nanos(d.window_end_unix_nanos),
    )
    .map_err(|e| invalid(format!("window: {e}")))?;
    let signal_type =
        SignalType::new(d.signal_type.clone()).map_err(|e| invalid(format!("signal_type: {e}")))?;
    if !signals.contains(&signal_type) {
        return Err(invalid(format!(
            "signal type {signal_type} is not declared by the detector"
        )));
    }
    if !d.score.is_finite() {
        return Err(invalid("score must be finite"));
    }
    if d.entities.len() > limits.max_entities_per_draft {
        return Err(invalid(format!(
            "{} entities, more than {}",
            d.entities.len(),
            limits.max_entities_per_draft
        )));
    }
    if d.evidence.len() > limits.max_evidence_per_draft {
        return Err(invalid(format!(
            "{} evidence drafts, more than {}",
            d.evidence.len(),
            limits.max_evidence_per_draft
        )));
    }
    let entities = d
        .entities
        .iter()
        .map(entity)
        .collect::<Result<Vec<_>, _>>()?;
    let attributes = if d.attributes_json.is_empty() {
        serde_json::Map::new()
    } else {
        match parse_json("attributes_json", &d.attributes_json, limits)? {
            serde_json::Value::Object(m) => m,
            _ => return Err(invalid("attributes_json must be a JSON object")),
        }
    };
    if !limits.allow_mandatory && attributes.contains_key(ATTR_MANDATORY) {
        return Err(invalid(format!(
            "attribute {ATTR_MANDATORY:?} is reserved for built-in rules; a worker may not set it"
        )));
    }
    Ok(ObservationDraft {
        window,
        entities,
        signal_type,
        score: d.score,
        score_calibrated: d.score_calibrated,
        dedupe_key: DedupeKey::new(d.dedupe_key.clone())
            .map_err(|e| invalid(format!("dedupe_key: {e}")))?,
        expected_value: parse_opt_json("expected_value_json", &d.expected_value_json, limits)?,
        observed_value: parse_opt_json("observed_value_json", &d.observed_value_json, limits)?,
        threshold: parse_opt_json("threshold_json", &d.threshold_json, limits)?,
        severity: severity(&d.severity)?,
        classification: classification("classification", &d.classification)?,
        evidence: d
            .evidence
            .iter()
            .map(|e| evidence(e, limits))
            .collect::<Result<Vec<_>, _>>()?,
        attributes,
    })
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct StateView {
    pub entries: BTreeMap<String, Vec<u8>>,
    pub bytes: usize,
}

impl StateView {
    pub fn new(entries: BTreeMap<String, Vec<u8>>) -> Self {
        let bytes = entries.iter().map(|(k, v)| k.len() + v.len()).sum();
        Self { entries, bytes }
    }

    pub fn to_proto(&self) -> Vec<proto::StateEntry> {
        self.entries
            .iter()
            .map(|(k, v)| proto::StateEntry {
                key: k.clone(),
                value: v.clone(),
            })
            .collect()
    }

    /// Applies a response's writes after validating each (scope, key, size).
    pub fn apply(
        &mut self,
        writes: &[proto::StateWrite],
        desc: &WorkerDescriptor,
        limits: &WorkerLimits,
    ) -> Result<(), WorkerError> {
        let mut next = self.clone();
        for w in writes {
            validate_key(&w.key).map_err(invalid)?;
            if !desc.in_scope(&w.key) {
                return Err(invalid(format!(
                    "state write to {:?} outside the declared scope {:?}",
                    truncate(&w.key, 80),
                    desc.state_prefixes
                )));
            }
            if w.delete {
                if let Some(old) = next.entries.remove(&w.key) {
                    next.bytes -= w.key.len() + old.len();
                }
            } else {
                if w.value.len() > limits.max_value_bytes {
                    return Err(invalid(format!(
                        "state value of {} bytes exceeds the maximum of {}",
                        w.value.len(),
                        limits.max_value_bytes
                    )));
                }
                next.bytes += w.key.len() + w.value.len();
                if let Some(old) = next.entries.insert(w.key.clone(), w.value.clone()) {
                    next.bytes -= w.key.len() + old.len();
                }
            }
        }
        if next.entries.len() > desc.max_state_keys {
            return Err(invalid(format!(
                "state would hold {} keys, more than the limit of {}",
                next.entries.len(),
                desc.max_state_keys
            )));
        }
        if next.bytes > desc.max_state_bytes {
            return Err(invalid(format!(
                "state would hold {} bytes, more than the limit of {}",
                next.bytes, desc.max_state_bytes
            )));
        }
        *self = next;
        Ok(())
    }

    pub fn diff(&self, base: &StateView) -> Vec<(String, Option<Vec<u8>>)> {
        let mut out = Vec::new();
        for (k, v) in &self.entries {
            if base.entries.get(k) != Some(v) {
                out.push((k.clone(), Some(v.clone())));
            }
        }
        for k in base.entries.keys() {
            if !self.entries.contains_key(k) {
                out.push((k.clone(), None));
            }
        }
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn desc(prefixes: &[&str]) -> WorkerDescriptor {
        let d = proto::DetectorDescriptor {
            id: "w".into(),
            version: "1".into(),
            required_kinds: vec!["dns.query".into()],
            optional_kinds: vec![],
            signals: vec!["dns.x".into()],
            state: Some(proto::StateNeeds {
                prefixes: prefixes.iter().map(|s| s.to_string()).collect(),
                max_keys: 3,
                max_bytes: 0,
            }),
            needs_payload: false,
        };
        descriptor_from_proto(
            &d,
            &DetectorId::new("w").unwrap(),
            &serde_json::Value::Null,
            &WorkerLimits::default(),
        )
        .unwrap()
    }

    fn put(k: &str, v: &[u8]) -> proto::StateWrite {
        proto::StateWrite {
            key: k.into(),
            value: v.to_vec(),
            delete: false,
        }
    }

    #[test]
    fn amplifying_body_is_refused_before_decoding() {
        let l = WorkerLimits::default();
        let body = [0x0a, 0x00].repeat(4 * 1024 * 1024);
        let e = check_response_shape(&body, l.max_drafts_per_batch, l.max_writes_per_batch, &l)
            .unwrap_err();
        assert!(e.to_string().contains("more than 1000 drafts"), "{e}");
        let mut ok = [0x0a, 0x00].repeat(1000);
        ok.extend([0x12, 0x00].repeat(3));
        check_response_shape(&ok, 1000, 3, &l).unwrap();
        assert!(check_response_shape(&ok, 999, 3, &l).is_err());
        assert!(check_response_shape(&ok, 1000, 2, &l).is_err());
        let mut entity_heavy = vec![0x0a, 0x82, 0x01];
        entity_heavy.extend([0x1a, 0x00].repeat(65));
        assert_eq!(entity_heavy.len() - 3, 130);
        let e = check_response_shape(&entity_heavy, 10, 10, &l).unwrap_err();
        assert!(e.to_string().contains("65 entities"), "{e}");
        assert!(check_response_shape(&[0x0a, 0x05, 0x00], 10, 10, &l).is_err());
        assert!(check_response_shape(&[0xff; 12], 10, 10, &l).is_err());
        assert!(std::mem::size_of::<proto::ObservationDraft>() <= 320);
        assert!(std::mem::size_of::<proto::EntityRef>() <= 48);
        assert!(std::mem::size_of::<proto::EvidenceDraft>() <= 160);
        assert!(std::mem::size_of::<proto::StateWrite>() <= 56);
    }

    #[test]
    fn handshake_text_is_bounded() {
        let mut r = proto::HandshakeResponse {
            plugin_id: "p".repeat(129),
            ..Default::default()
        };
        assert!(check_handshake(&mut r).is_err());
        r.plugin_id = "rogue\u{1b}[31m".into();
        assert!(check_handshake(&mut r).is_err());
        r.plugin_id = "ok".into();
        r.inherited_fds = vec![3; 257];
        assert!(check_handshake(&mut r).is_err());
        r.inherited_fds = vec![3];
        r.refusal = format!("no\u{1b}[2J{}", "r".repeat(5000));
        check_handshake(&mut r).unwrap();
        assert!(r.refusal.starts_with("no\u{fffd}[2J") && r.refusal.chars().count() <= 515);
        let many = proto::DetectorDescriptor {
            id: "w".into(),
            version: "1".into(),
            required_kinds: vec!["dns.query".into()],
            signals: (0..65).map(|i| format!("s.x{i}")).collect(),
            ..Default::default()
        };
        let e = descriptor_from_proto(
            &many,
            &DetectorId::new("w").unwrap(),
            &serde_json::Value::Null,
            &WorkerLimits::default(),
        )
        .unwrap_err();
        assert!(e.to_string().contains("65 signals"), "{e}");
    }

    #[test]
    fn prefixes_are_normalised() {
        let d = desc(&["ab", "a", "b/", "a"]);
        assert_eq!(d.state_prefixes, vec!["a".to_string(), "b/".to_string()]);
        assert_eq!(d.max_state_keys, 3);
        assert!(d.in_scope("abc") && d.in_scope("b/x") && !d.in_scope("b") && !d.in_scope("c"));
    }

    #[test]
    fn writes_outside_scope_and_over_budget_are_refused_atomically() {
        let d = desc(&["w/"]);
        let l = WorkerLimits::default();
        let mut v = StateView::default();
        v.apply(&[put("w/1", b"x")], &d, &l).unwrap();
        let before = v.clone();
        let e = v
            .apply(&[put("w/2", b"y"), put("other", b"z")], &d, &l)
            .unwrap_err();
        assert!(e.to_string().contains("outside the declared scope"), "{e}");
        assert_eq!(v, before);
        let e = v
            .apply(
                &[put("w/2", b"y"), put("w/3", b"y"), put("w/4", b"y")],
                &d,
                &l,
            )
            .unwrap_err();
        assert!(e.to_string().contains("keys"), "{e}");
        assert_eq!(v, before);
        let e = v.apply(&[put("w/\n", b"y")], &d, &l).unwrap_err();
        assert!(e.to_string().contains("control"), "{e}");
    }

    #[test]
    fn diff_is_net() {
        let d = desc(&[""]);
        let l = WorkerLimits::default();
        let base = StateView::new(
            [
                ("a".to_string(), b"1".to_vec()),
                ("b".into(), b"2".to_vec()),
            ]
            .into(),
        );
        let mut v = base.clone();
        v.apply(
            &[
                put("c", b"3"),
                proto::StateWrite {
                    key: "a".into(),
                    value: vec![],
                    delete: true,
                },
                put("b", b"2"),
                put("d", b"x"),
                proto::StateWrite {
                    key: "d".into(),
                    value: vec![],
                    delete: true,
                },
            ],
            &d,
            &l,
        )
        .unwrap();
        assert_eq!(
            v.diff(&base),
            vec![
                ("a".to_string(), None),
                ("c".to_string(), Some(b"3".to_vec()))
            ]
        );
        assert_eq!(v.bytes, 4);
    }

    #[test]
    fn drafts_are_validated() {
        let l = WorkerLimits::default();
        let signals = vec![SignalType::new("dns.x").unwrap()];
        let ok = proto::ObservationDraft {
            window_start_unix_nanos: 0,
            window_end_unix_nanos: 10,
            entities: vec![proto::EntityRef {
                r#type: "host".into(),
                id: "h1".into(),
            }],
            signal_type: "dns.x".into(),
            score: 1.5,
            dedupe_key: "w:h1".into(),
            classification: "internal".into(),
            attributes_json: "{\"a\":1}".into(),
            ..Default::default()
        };
        draft_from_proto(&ok, &signals, &l).unwrap();
        let cases: Vec<(proto::ObservationDraft, &str)> = vec![
            (
                proto::ObservationDraft {
                    signal_type: "dns.y".into(),
                    ..ok.clone()
                },
                "not declared",
            ),
            (
                proto::ObservationDraft {
                    window_end_unix_nanos: -1,
                    ..ok.clone()
                },
                "window",
            ),
            (
                proto::ObservationDraft {
                    score: f64::NAN,
                    ..ok.clone()
                },
                "finite",
            ),
            (
                proto::ObservationDraft {
                    classification: "secret".into(),
                    ..ok.clone()
                },
                "classification",
            ),
            (
                proto::ObservationDraft {
                    classification: String::new(),
                    ..ok.clone()
                },
                "classification",
            ),
            (
                proto::ObservationDraft {
                    severity: "urgent".into(),
                    ..ok.clone()
                },
                "severity",
            ),
            (
                proto::ObservationDraft {
                    attributes_json: "[1]".into(),
                    ..ok.clone()
                },
                "object",
            ),
            (
                proto::ObservationDraft {
                    attributes_json: "{".into(),
                    ..ok.clone()
                },
                "not JSON",
            ),
            (
                proto::ObservationDraft {
                    attributes_json: "{\"mandatory\":true}".into(),
                    ..ok.clone()
                },
                "reserved",
            ),
            (
                proto::ObservationDraft {
                    dedupe_key: String::new(),
                    ..ok.clone()
                },
                "dedupe_key",
            ),
            (
                proto::ObservationDraft {
                    entities: vec![proto::EntityRef {
                        r#type: "Host!".into(),
                        id: "h".into(),
                    }],
                    ..ok.clone()
                },
                "entity type",
            ),
            (
                proto::ObservationDraft {
                    evidence: vec![proto::EvidenceDraft {
                        source_id: "s".into(),
                        time_range_start_unix_nanos: Some(1),
                        classification: "internal".into(),
                        ..Default::default()
                    }],
                    ..ok.clone()
                },
                "both be set",
            ),
            (
                proto::ObservationDraft {
                    evidence: vec![proto::EvidenceDraft {
                        source_id: "s".into(),
                        event_id: Some("not-an-event".into()),
                        classification: "internal".into(),
                        ..Default::default()
                    }],
                    ..ok.clone()
                },
                "event_id",
            ),
        ];
        for (d, want) in cases {
            let e = draft_from_proto(&d, &signals, &l).unwrap_err();
            assert!(e.to_string().contains(want), "{want}: {e}");
            assert!(matches!(e, WorkerError::InvalidResponse(_)));
        }
    }

    #[test]
    fn descriptor_checks() {
        let l = WorkerLimits::default();
        let base = proto::DetectorDescriptor {
            id: "w".into(),
            version: "1".into(),
            required_kinds: vec!["dns.query".into()],
            signals: vec!["dns.x".into()],
            ..Default::default()
        };
        let id = DetectorId::new("w").unwrap();
        let cfg = serde_json::json!({"b": 1, "a": 2});
        let d = descriptor_from_proto(&base, &id, &cfg, &l).unwrap();
        assert_eq!(d.detector.version, format!("1+cfg.{}", config_hash(&cfg)));
        assert!(d.state_prefixes.is_empty());
        let other = DetectorId::new("other").unwrap();
        assert!(descriptor_from_proto(&base, &other, &serde_json::Value::Null, &l).is_err());
        let no_signal = proto::DetectorDescriptor {
            signals: vec![],
            ..base.clone()
        };
        assert!(descriptor_from_proto(&no_signal, &id, &serde_json::Value::Null, &l).is_err());
        let cfg_version = proto::DetectorDescriptor {
            version: "1+cfg.abc".into(),
            ..base
        };
        assert!(descriptor_from_proto(&cfg_version, &id, &serde_json::Value::Null, &l).is_err());
    }
}
