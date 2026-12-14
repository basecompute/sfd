//! The finding event document sent to webhook-style destinations, and the per-sink redaction
//! applied before serialisation.

use chrono::SecondsFormat;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sfd_contracts::canonical::canonical_json;
use sfd_contracts::{Classification, EffectiveClassification};
use sfd_plugins::DeliveryRequest;

use crate::http::token_header;

pub const EVENT_SCHEMA_VERSION: &str = "1.0";
pub const CONTENT_TYPE: &str = "application/cloudevents+json; charset=utf-8";
pub const TRUNCATION_SUFFIX: &str = "…[truncated]";
pub const TEST_TITLE_PREFIX: &str = "[SFD TEST] ";

/// What to do when a finding exceeds the sink's maximum classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RedactionAction {
    #[default]
    #[serde(alias = "omit_excerpts")]
    Omit,
    #[serde(alias = "replace_with_marker")]
    Mark,
    /// Do not deliver (permanent failure).
    Block,
}

impl schemars::JsonSchema for RedactionAction {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "RedactionAction".into()
    }

    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "type": "string",
            "oneOf": [
                {"const": "omit", "title": "Omit", "description": "Remove telemetry-derived content (summary, facts, hypotheses, actions, entities) and use a generic title."},
                {"const": "mark", "title": "Mark", "description": "Replace telemetry-derived content with a [REDACTED] marker, keeping the shape."},
                {"const": "block", "title": "Block", "description": "Do not deliver the finding at all (permanent failure)."},
                {"const": "omit_excerpts", "deprecated": true, "description": "Alias of omit."},
                {"const": "replace_with_marker", "deprecated": true, "description": "Alias of mark."}
            ]
        })
    }
}

impl RedactionAction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Omit => "omit",
            Self::Mark => "mark",
            Self::Block => "block",
        }
    }
}

/// What this output may receive. A finding classified above the maximum (a missing label
/// counts as restricted) is redacted or blocked; the payload always says so.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(title = "Redaction policy")]
pub struct RedactionPolicy {
    /// Highest classification this destination may receive in full.
    #[schemars(
        title = "Maximum classification",
        schema_with = "crate::schema::effective_classification"
    )]
    pub max_classification: EffectiveClassification,
    /// What to do with a finding above the maximum.
    #[serde(default)]
    #[schemars(title = "When exceeded")]
    pub on_exceed: RedactionAction,
}

impl Default for RedactionPolicy {
    fn default() -> Self {
        Self {
            max_classification: EffectiveClassification::Internal,
            on_exceed: RedactionAction::Omit,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PayloadLimits {
    pub max_field_chars: usize,
    pub max_body_bytes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PayloadError {
    #[error(
        "delivery blocked by this output's redaction policy: the finding's classification \
         {label} (handled as {effective}) exceeds the output's max_classification {max} and \
         on_exceed is block"
    )]
    Blocked {
        label: &'static str,
        effective: &'static str,
        max: &'static str,
    },
    #[error("the event payload is {size} bytes, over this output's max_body_bytes ({max})")]
    TooLarge { size: usize, max: usize },
    #[error("invalid delivery request: {0}")]
    InvalidRequest(String),
}

/// A serialised event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncodedEvent {
    pub body: Vec<u8>,
    pub redacted: bool,
    pub truncated_fields: usize,
}

pub(crate) fn effective_str(c: EffectiveClassification) -> &'static str {
    Classification::from(c).as_str()
}

fn event_type_str(t: sfd_plugins::FindingEventType) -> &'static str {
    use sfd_plugins::FindingEventType::*;
    match t {
        Created => "finding.created",
        Updated => "finding.updated",
        Resolved => "finding.resolved",
    }
}

pub fn event_type_name(t: sfd_plugins::FindingEventType) -> &'static str {
    event_type_str(t)
}

pub fn validate_request(req: &DeliveryRequest) -> Result<(), PayloadError> {
    let bad = |m: String| Err(PayloadError::InvalidRequest(m));
    if token_header(&req.event_id).is_none() {
        return bad(
            "event_id must be 1-256 characters of [A-Za-z0-9._:~+/=@-] (it is sent in headers)"
                .into(),
        );
    }
    if req.finding.tenant_id != req.tenant {
        return bad("finding tenant does not match the request tenant".into());
    }
    if req.origin.finding_id != req.finding.finding_id
        || req.origin.revision != req.finding.revision
    {
        return bad("origin marker does not match the finding id and revision".into());
    }
    let d = &req.origin.deployment_id;
    if d.is_empty() || d.len() > 128 || d.chars().any(char::is_control) {
        return bad(
            "origin deployment_id must be 1-128 characters without control characters".into(),
        );
    }
    Ok(())
}

const OMITTED_FIELDS: [&str; 7] = [
    "summary",
    "facts",
    "hypotheses",
    "recommended_actions",
    "entities",
    "dedupe_key",
    "external_refs",
];

fn is_empty_value(v: &Value) -> bool {
    match v {
        Value::Null => true,
        Value::String(s) => s.is_empty(),
        Value::Array(a) => a.is_empty(),
        Value::Object(o) => o.is_empty(),
        _ => false,
    }
}

fn redact(finding: &mut Map<String, Value>, action: RedactionAction, marker: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let finding_type = finding
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or("finding")
        .to_owned();
    if action != RedactionAction::Block
        && let Some(basis) = finding
            .get_mut("disposition")
            .and_then(|d| d.get_mut("basis"))
            .and_then(Value::as_object_mut)
        && basis.contains_key("peer")
    {
        match action {
            RedactionAction::Mark => {
                basis.insert("peer".into(), Value::String(marker.to_owned()));
            }
            _ => {
                basis.remove("peer");
            }
        }
        fields.push("finding.disposition.basis.peer".to_owned());
    }
    match action {
        RedactionAction::Block => {}
        RedactionAction::Omit => {
            finding.insert(
                "title".into(),
                Value::String(format!(
                    "{finding_type} finding (details withheld by redaction)"
                )),
            );
            fields.push("finding.title".to_owned());
            for key in OMITTED_FIELDS {
                if let Some(v) = finding.remove(key)
                    && !is_empty_value(&v)
                {
                    fields.push(format!("finding.{key}"));
                }
            }
        }
        RedactionAction::Mark => {
            let m = || Value::String(marker.to_owned());
            for key in ["title", "summary", "dedupe_key"] {
                if finding.contains_key(key) {
                    finding.insert(key.into(), m());
                    fields.push(format!("finding.{key}"));
                }
            }
            for (key, inner) in [
                ("facts", "claim"),
                ("hypotheses", "claim"),
                ("entities", "id"),
            ] {
                if let Some(Value::Array(items)) = finding.get_mut(key) {
                    for (i, item) in items.iter_mut().enumerate() {
                        if let Some(obj) = item.as_object_mut()
                            && obj.contains_key(inner)
                        {
                            obj.insert(inner.into(), m());
                            fields.push(format!("finding.{key}[{i}].{inner}"));
                        }
                    }
                }
            }
            if let Some(Value::Array(items)) = finding.get_mut("recommended_actions") {
                for (i, item) in items.iter_mut().enumerate() {
                    *item = m();
                    fields.push(format!("finding.recommended_actions[{i}]"));
                }
            }
            if let Some(v) = finding.remove("external_refs")
                && !is_empty_value(&v)
            {
                fields.push("finding.external_refs".to_owned());
            }
        }
    }
    fields
}

fn truncate_strings(v: &mut Value, path: &mut String, max_chars: usize, out: &mut Vec<String>) {
    match v {
        Value::String(s) => {
            if let Some((cut, _)) = s.char_indices().nth(max_chars) {
                s.truncate(cut);
                s.push_str(TRUNCATION_SUFFIX);
                out.push(path.clone());
            }
        }
        Value::Array(items) => {
            for (i, item) in items.iter_mut().enumerate() {
                let len = path.len();
                path.push_str(&format!("[{i}]"));
                truncate_strings(item, path, max_chars, out);
                path.truncate(len);
            }
        }
        Value::Object(map) => {
            for (k, item) in map.iter_mut() {
                let len = path.len();
                path.push('.');
                path.push_str(k);
                truncate_strings(item, path, max_chars, out);
                path.truncate(len);
            }
        }
        _ => {}
    }
}

fn harden(json: &str) -> String {
    let mut out = String::with_capacity(json.len() + 16);
    for c in json.chars() {
        match c {
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            c => out.push(c),
        }
    }
    out
}

fn pct(s: &str) -> String {
    percent_encoding::utf8_percent_encode(s, percent_encoding::NON_ALPHANUMERIC).to_string()
}

/// What the redaction step did, for formatters that state it in their own vocabulary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedactionNotice {
    pub applied: bool,
    pub action: RedactionAction,
    pub finding_classification: Classification,
    pub max_classification: EffectiveClassification,
    pub fields: Vec<String>,
}

impl RedactionNotice {
    /// The operator-facing reason, or `None` if nothing was redacted.
    pub fn reason(&self) -> Option<String> {
        self.applied.then(|| {
            format!(
                "the finding's classification {} (handled as {}) exceeds this output's \
                 max_classification {}",
                self.finding_classification.as_str(),
                effective_str(self.finding_classification.effective()),
                effective_str(self.max_classification),
            )
        })
    }

    fn to_json(&self) -> Value {
        let label = self.finding_classification.as_str();
        let max = effective_str(self.max_classification);
        if self.applied {
            json!({
                "applied": true,
                "action": self.action.as_str(),
                "reason": self.reason(),
                "finding_classification": label,
                "max_classification": max,
                "fields": self.fields,
            })
        } else {
            json!({
                "applied": false,
                "finding_classification": label,
                "max_classification": max,
            })
        }
    }
}

#[derive(Debug, Clone)]
pub struct PreparedFinding {
    pub finding: Map<String, Value>,
    pub redaction: RedactionNotice,
    pub truncated_fields: Vec<String>,
}

impl PreparedFinding {
    /// A top-level string field, if present (absent after `omit` redaction).
    pub fn str_field(&self, key: &str) -> Option<&str> {
        self.finding.get(key).and_then(Value::as_str)
    }

    /// The finding's priority (`normal` or `low`).
    pub fn priority(&self) -> &str {
        self.str_field("priority").unwrap_or("normal")
    }

    /// The disposition in one line: its state and what the host recorded as its basis.
    pub fn disposition_line(&self) -> Option<String> {
        let d = self.finding.get("disposition")?.as_object()?;
        let s = |v: &Value, k: &str| v.get(k).and_then(Value::as_str).unwrap_or("").to_owned();
        let n = |v: &Value, k: &str| v.get(k).and_then(Value::as_u64).unwrap_or(0);
        let whole = Value::Object(d.clone());
        let kind = s(&whole, "kind").replace('_', " ");
        let state = match d.get("cleared").filter(|c| c.is_object()) {
            Some(c) => format!("cleared: {}", s(c, "reason")),
            None => s(&whole, "state"),
        };
        let basis = d.get("basis").cloned().unwrap_or(Value::Null);
        let fact = s(&whole, "fact_ref");
        let what = match s(&basis, "kind").as_str() {
            "recurrence" => format!(
                "seen {} time(s) before on {} day(s), {} at this time of day{}",
                n(&basis, "prior_occurrences"),
                n(&basis, "distinct_days"),
                n(&basis, "days_at_same_time_of_day"),
                match basis.get("peer").and_then(Value::as_str) {
                    Some(p) => format!(", same peer {p}"),
                    None => String::new(),
                }
            ),
            "change_record" => format!(
                "change record {} ({}) from {}, {} to {}",
                s(&basis, "change_id"),
                s(&basis, "change_kind"),
                s(&basis, "source_id"),
                s(&basis, "starts_at"),
                s(&basis, "ends_at"),
            ),
            other => other.to_owned(),
        };
        Some(format!(
            "{kind} ({state}); basis: {what} (host fact {fact})"
        ))
    }

    /// A top-level array field (empty if absent).
    pub fn array_field(&self, key: &str) -> &[Value] {
        self.finding
            .get(key)
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }
}

fn neutralise_text(finding: &mut Map<String, Value>) {
    let fix = |v: &mut Value, keep_newlines: bool| {
        if let Value::String(s) = v
            && s.chars().any(|c| {
                sfd_contracts::text::is_neutralised(c)
                    || (!keep_newlines && (c == '\n' || c == '\t'))
            })
        {
            *s = crate::text::sanitize(s, keep_newlines);
        }
    };
    if let Some(v) = finding.get_mut("title") {
        fix(v, false);
    }
    if let Some(v) = finding.get_mut("summary") {
        fix(v, true);
    }
    for key in ["facts", "hypotheses"] {
        if let Some(Value::Array(items)) = finding.get_mut(key) {
            for item in items {
                if let Some(claim) = item.get_mut("claim") {
                    fix(claim, true);
                }
            }
        }
    }
    if let Some(Value::Array(items)) = finding.get_mut("recommended_actions") {
        for item in items {
            fix(item, true);
        }
    }
}

/// Runs the shared steps (see [`PreparedFinding`]).
pub fn prepare_finding(
    req: &DeliveryRequest,
    policy: &RedactionPolicy,
    max_field_chars: usize,
) -> Result<PreparedFinding, PayloadError> {
    validate_request(req)?;
    let finding = &req.finding;
    let label = finding.classification;
    let exceeds = !label.permits(policy.max_classification);
    let max = effective_str(policy.max_classification);

    if exceeds && policy.on_exceed == RedactionAction::Block {
        return Err(PayloadError::Blocked {
            label: label.as_str(),
            effective: effective_str(label.effective()),
            max,
        });
    }

    let mut finding_value = serde_json::to_value(finding)
        .map_err(|e| PayloadError::InvalidRequest(format!("finding does not serialise: {e}")))?;
    let Value::Object(finding_obj) = &mut finding_value else {
        return Err(PayloadError::InvalidRequest(
            "finding is not an object".into(),
        ));
    };

    let fields = if exceeds {
        let marker = format!(
            "[REDACTED: classification {} exceeds {max}]",
            label.as_str()
        );
        redact(finding_obj, policy.on_exceed, &marker)
    } else {
        Vec::new()
    };
    let redaction = RedactionNotice {
        applied: exceeds,
        action: policy.on_exceed,
        finding_classification: label,
        max_classification: policy.max_classification,
        fields,
    };

    neutralise_text(finding_obj);

    if req.synthetic_test
        && let Some(Value::String(title)) = finding_obj.get_mut("title")
    {
        title.insert_str(0, TEST_TITLE_PREFIX);
    }

    let mut truncated = Vec::new();
    let mut path = String::from("finding");
    truncate_strings(
        &mut finding_value,
        &mut path,
        max_field_chars,
        &mut truncated,
    );
    truncated.sort();

    let Value::Object(finding) = finding_value else {
        unreachable!("checked above")
    };
    Ok(PreparedFinding {
        finding,
        redaction,
        truncated_fields: truncated,
    })
}

/// Builds, redacts and serialises the event for `req` (see module docs).
pub fn encode_finding_event(
    req: &DeliveryRequest,
    policy: &RedactionPolicy,
    limits: &PayloadLimits,
) -> Result<EncodedEvent, PayloadError> {
    let prepared = prepare_finding(req, policy, limits.max_field_chars)?;
    let finding = &req.finding;
    let exceeds = prepared.redaction.applied;
    let truncated_count = prepared.truncated_fields.len();
    let event_type = event_type_str(req.event_type);
    let revision_time = revision_time(req);
    let data = event_data(req, prepared);

    let envelope = json!({
        "specversion": "1.0",
        "id": req.event_id,
        "source": format!(
            "/sfd/deployments/{}/tenants/{}",
            pct(&req.origin.deployment_id),
            req.tenant.as_str()
        ),
        "type": event_type,
        "subject": finding.finding_id.as_str(),
        "time": revision_time,
        "datacontenttype": "application/json",
        "sfdschemaversion": EVENT_SCHEMA_VERSION,
        "sfdtenant": req.tenant.as_str(),
        "sfdrevision": finding.revision,
        "sfdtest": req.synthetic_test,
        "data": data,
    });

    let body = harden(&canonical_json(&envelope)).into_bytes();
    if body.len() > limits.max_body_bytes {
        return Err(PayloadError::TooLarge {
            size: body.len(),
            max: limits.max_body_bytes,
        });
    }
    Ok(EncodedEvent {
        body,
        redacted: exceeds,
        truncated_fields: truncated_count,
    })
}

/// The time of the finding revision (`updated_at`, else `created_at`), RFC 3339 UTC.
pub fn revision_time(req: &DeliveryRequest) -> String {
    req.finding
        .updated_at
        .unwrap_or(req.finding.created_at)
        .to_rfc3339_opts(SecondsFormat::AutoSi, true)
}

pub fn event_data(req: &DeliveryRequest, prepared: PreparedFinding) -> Value {
    let finding = &req.finding;
    let redaction = prepared.redaction.to_json();
    let truncated = prepared.truncated_fields;
    let finding_value = Value::Object(prepared.finding);
    let event_type = event_type_str(req.event_type);
    let mut data = json!({
        "schema_version": EVENT_SCHEMA_VERSION,
        "event_id": req.event_id,
        "event_type": event_type,
        "tenant_id": req.tenant.as_str(),
        "origin": {
            "deployment_id": req.origin.deployment_id,
            "finding_id": req.origin.finding_id.as_str(),
            "revision": req.origin.revision,
        },
        "idempotency_key": req.idempotency_key.as_str(),
        "test": req.synthetic_test,
        "analysis": {
            "state": finding.analysis_state,
            "may_present_as_cleared": finding.analysis_state.may_present_as_cleared(),
        },
        "redaction": redaction,
        "finding": finding_value,
    });
    if let Some(obj) = data.as_object_mut() {
        if let Some(ext) = &req.external_id {
            obj.insert("external_id".into(), Value::String(ext.clone()));
        }
        if !truncated.is_empty() {
            obj.insert("truncated_fields".into(), json!(truncated));
        }
        if let Some(i) = &req.incident_id {
            obj.insert("incident_id".into(), Value::String(i.clone()));
        }
    }
    data
}

#[cfg(test)]
mod disposition_redaction_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn the_disposition_peer_is_withheld_like_entity_ids() {
        let finding = || {
            json!({
                "type": "security.unusual_outbound_volume", "title": "t", "summary": "s",
                "entities": [{"type": "host", "id": "h1"}],
                "disposition": {"kind": "likely_benign", "state": "active", "fact_ref": "k1",
                    "basis": {"kind": "recurrence", "prior_occurrences": 14,
                        "peer": "destination:203.0.113.200"}},
            })
            .as_object()
            .cloned()
            .unwrap()
        };
        let mut marked = finding();
        let fields = redact(&mut marked, RedactionAction::Mark, "[REDACTED]");
        assert_eq!(marked["disposition"]["basis"]["peer"], "[REDACTED]");
        assert_eq!(marked["disposition"]["basis"]["prior_occurrences"], 14);
        assert!(fields.contains(&"finding.disposition.basis.peer".to_owned()));
        let mut omitted = finding();
        let fields = redact(&mut omitted, RedactionAction::Omit, "[REDACTED]");
        assert!(omitted["disposition"]["basis"].get("peer").is_none());
        assert_eq!(omitted["disposition"]["kind"], "likely_benign");
        assert!(fields.contains(&"finding.disposition.basis.peer".to_owned()));
        for v in [&marked, &omitted] {
            assert!(
                !Value::Object(v.clone())
                    .to_string()
                    .contains("203.0.113.200")
            );
        }
    }
}
