use std::collections::HashMap;
use std::sync::Arc;

use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::header;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sfd_contracts::Classification;

use crate::auth::Principal;
use crate::middleware::RouteMeta;
use crate::routes::RouteKind;
use crate::state::AppState;

/// Whether text classified `c` may be shown to a caller with `clearance`.
pub fn visible(c: Classification, clearance: Classification) -> bool {
    c.effective() <= clearance.effective()
}

/// The `withheld` notice (an `ExcerptWithheld`).
pub fn notice(what: &str, c: Classification, clearance: Classification) -> Value {
    json!({
        "reason": "above_clearance",
        "message": format!(
            "this {what} is classified {} and your clearance is {}: metadata only",
            c.as_str(),
            clearance.as_str()
        ),
        "classification": c,
        "clearance": clearance,
    })
}

fn classification_of(m: &serde_json::Map<String, Value>) -> Classification {
    m.get("classification")
        .and_then(Value::as_str)
        .map(Classification::from_label)
        .unwrap_or(Classification::Unknown)
}

fn entity_types(m: &serde_json::Map<String, Value>, key: &str) -> Value {
    let mut types: Vec<String> = m
        .get(key)
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|e| e.get("type").and_then(Value::as_str))
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    types.sort();
    types.dedup();
    json!(types)
}

fn is_finding(m: &serde_json::Map<String, Value>) -> bool {
    m.contains_key("finding_id") && m.contains_key("dedupe_key") && m.contains_key("title")
}

fn is_observation(m: &serde_json::Map<String, Value>) -> bool {
    m.contains_key("observation_id") && m.contains_key("detector_id")
}

fn is_entity(m: &serde_json::Map<String, Value>) -> bool {
    m.contains_key("first_seen") && m.contains_key("id") && m.contains_key("last_seen")
}

/// Classifications of the findings a response refers to (by `finding_id`), for inheritance.
pub type Parents = HashMap<String, Classification>;

tokio::task_local! {
    /// The caller's clearance for the request being handled (set by [`gate_response`]).
    static CALLER_CLEARANCE: Option<Classification>;
}

pub fn hidden(c: Classification) -> bool {
    CALLER_CLEARANCE
        .try_with(|cl| cl.is_some_and(|cl| !visible(c, cl)))
        .unwrap_or(false)
}

const INHERITED_KEEP: &[&str] = &[
    "id",
    "revision",
    "seq",
    "state",
    "status",
    "kind",
    "type",
    "event_type",
    "severity",
    "classification",
    "phase",
    "stage",
    "priority",
    "origin",
    "outcome",
    "decision",
    "approved",
    "attempts",
    "actor_kind",
    "analysis_state",
    "waiting_reason",
    "trigger",
];

fn inherited_keeps(k: &str) -> bool {
    INHERITED_KEEP.contains(&k) || k.ends_with("_at") || (k.ends_with("_id") && k != "external_id")
}

pub fn gate_value(v: &mut Value, clearance: Classification) {
    gate_value_with(v, clearance, &Parents::new(), None);
}

pub fn gate_value_with(
    v: &mut Value,
    clearance: Classification,
    parents: &Parents,
    inherited: Option<Classification>,
) {
    match v {
        Value::Array(a) => a
            .iter_mut()
            .for_each(|x| gate_value_with(x, clearance, parents, inherited)),
        Value::Object(m) => {
            let record = if is_finding(m) {
                Some("finding")
            } else if is_observation(m) {
                Some("observation")
            } else if is_entity(m) {
                Some("entity")
            } else {
                None
            };
            if let Some(kind) = record {
                let own = classification_of(m);
                let c = match inherited {
                    Some(p) if p.effective() > own.effective() => p,
                    _ => own,
                };
                if !visible(c, clearance) {
                    withhold(m, kind, c, clearance);
                    return;
                }
            }
            let mut inherited = inherited;
            if record.is_none()
                && let Some(fid) = m.get("finding_id").and_then(Value::as_str)
            {
                let c = parents.get(fid).copied().unwrap_or(Classification::Unknown);
                inherited = Some(match inherited {
                    Some(p) if p.effective() > c.effective() => p,
                    _ => c,
                });
            }
            let is_notice = m.contains_key("clearance") && m.contains_key("classification");
            if record.is_none()
                && !is_notice
                && let Some(c) = inherited
                && !visible(c, clearance)
            {
                let mut touched = false;
                for (k, x) in m.iter_mut() {
                    if inherited_keeps(k) {
                        continue;
                    }
                    match x {
                        Value::String(t) if !t.is_empty() => {
                            *x = Value::String(String::new());
                            touched = true;
                        }
                        Value::Array(a) if !a.is_empty() => {
                            a.clear();
                            touched = true;
                        }
                        _ => {}
                    }
                }
                if let Some(Value::Object(r)) = m.get_mut("ref")
                    && r.get("id").is_some_and(|id| id.as_str() != Some(""))
                {
                    r.insert("id".into(), Value::String(String::new()));
                    touched = true;
                }
                if touched && m.contains_key("finding_id") {
                    m.insert("withheld".into(), notice("record", c, clearance));
                }
            }
            for (_, x) in m.iter_mut() {
                gate_value_with(x, clearance, parents, inherited);
            }
            if m.get("profile")
                .and_then(|p| p.get("withheld"))
                .is_some_and(Value::is_object)
                && let Some(Value::Object(r)) = m.get_mut("ref")
                && r.contains_key("id")
            {
                r.insert("id".into(), Value::String(String::new()));
            }
        }
        _ => {}
    }
}

fn collect_parents(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::Array(a) => a.iter().for_each(|x| collect_parents(x, out)),
        Value::Object(m) => {
            if !is_finding(m)
                && let Some(f) = m.get("finding_id").and_then(Value::as_str)
                && !out.iter().any(|x| x == f)
            {
                out.push(f.to_owned());
            }
            m.values().for_each(|x| collect_parents(x, out));
        }
        _ => {}
    }
}

fn is_entity_side(path: &str) -> bool {
    path.strip_prefix("/v1/entities/")
        .is_some_and(|rest| rest.split('/').filter(|p| !p.is_empty()).count() >= 2)
}

pub fn drop_withheld_from_lists(v: &mut Value) {
    match v {
        Value::Array(a) => {
            a.retain(|e| {
                !(e.get("withheld").is_some_and(Value::is_object)
                    && (e.get("finding_id").is_some()
                        || e.get("observation_id").is_some()
                        || e.get("investigation_id").is_some()))
            });
            a.iter_mut().for_each(drop_withheld_from_lists);
        }
        Value::Object(m) => m.values_mut().for_each(drop_withheld_from_lists),
        _ => {}
    }
}

fn child_of_finding(path: &str) -> Option<&str> {
    let rest = path.strip_prefix("/v1/findings/")?;
    let (id, child) = rest.split_once('/')?;
    (!child.is_empty() && !child.starts_with("evidence")).then_some(id)
}

/// A finding's classification (`unknown` when it cannot be read).
async fn finding_classification(state: &AppState, id: &str) -> Classification {
    let Ok(fid) = sfd_contracts::FindingId::new(id) else {
        return Classification::Unknown;
    };
    let Ok(mut db) = state.store.read().await else {
        return Classification::Unknown;
    };
    match sfd_state::Findings::get(&mut db, state.tenant(), &fid).await {
        Ok(Some(f)) => f.classification,
        _ => Classification::Unknown,
    }
}

const MAX_PARENTS: usize = 500;

/// The classifications of the findings `v` refers to.
pub async fn parents_of(state: &AppState, v: &Value) -> Parents {
    let mut ids = Vec::new();
    collect_parents(v, &mut ids);
    let mut out = Parents::new();
    if ids.is_empty() {
        return out;
    }
    let Ok(mut db) = state.store.read().await else {
        return out;
    };
    for id in ids.into_iter().take(MAX_PARENTS) {
        let Ok(fid) = sfd_contracts::FindingId::new(id.clone()) else {
            continue;
        };
        if let Ok(Some(f)) = sfd_state::Findings::get(&mut db, state.tenant(), &fid).await {
            out.insert(id, f.classification);
        }
    }
    out
}

const FINDING_KEEP: &[&str] = &[
    "schema_version",
    "finding_id",
    "revision",
    "tenant_id",
    "pack_id",
    "type",
    "severity",
    "confidence",
    "status",
    "first_observed_at",
    "last_observed_at",
    "investigation_id",
    "analysis_state",
    "classification",
    "created_at",
    "updated_at",
    "closed_at",
    "priority",
    "synthetic",
    "external_assertions_pending",
];
const OBSERVATION_KEEP: &[&str] = &[
    "schema_version",
    "observation_id",
    "tenant_id",
    "detector_id",
    "detector_version",
    "window",
    "signal_type",
    "score",
    "score_calibrated",
    "created_at",
    "severity",
    "pack_id",
    "classification",
];
const ENTITY_KEEP: &[&str] = &[
    "schema_version",
    "tenant_id",
    "type",
    "first_seen",
    "last_seen",
    "classification",
    "alias_count",
    "relationship_count",
    "baseline_count",
];

fn withhold(
    m: &mut serde_json::Map<String, Value>,
    kind: &str,
    c: Classification,
    clearance: Classification,
) {
    let types = entity_types(m, "entities");
    let (keep, empty_strings, empty_lists): (&[&str], &[&str], &[&str]) = match kind {
        "finding" => (
            FINDING_KEEP,
            &["title", "summary", "dedupe_key"],
            &[
                "entities",
                "facts",
                "hypotheses",
                "recommended_actions",
                "evidence_refs",
                "external_refs",
            ],
        ),
        "observation" => (
            OBSERVATION_KEEP,
            &["dedupe_key"],
            &["entities", "evidence_refs", "observation_refs"],
        ),
        _ => (
            ENTITY_KEEP,
            &["id"],
            &[
                "aliases",
                "relationships",
                "provenance",
                "observation_refs",
                "baselines",
            ],
        ),
    };
    let had: Vec<String> = m.keys().cloned().collect();
    m.retain(|k, _| keep.contains(&k.as_str()));
    for k in empty_strings {
        if had.iter().any(|h| h == k) {
            m.insert((*k).into(), Value::String(String::new()));
        }
    }
    for k in empty_lists {
        if had.iter().any(|h| h == k) {
            m.insert((*k).into(), Value::Array(Vec::new()));
        }
    }
    if had.iter().any(|h| h == "attributes") {
        m.insert("attributes".into(), json!({}));
    }
    if kind != "entity" {
        m.insert("entity_types".into(), types);
    }
    m.insert("withheld".into(), notice(kind, c, clearance));
}

pub fn blank_key(v: &mut Value, key: &str) {
    match v {
        Value::Array(a) => a.iter_mut().for_each(|x| blank_key(x, key)),
        Value::Object(m) => {
            for (k, x) in m.iter_mut() {
                if k == key && x.is_string() {
                    *x = Value::Null;
                } else {
                    blank_key(x, key);
                }
            }
        }
        _ => {}
    }
}

/// The per-route clearance layer: rewrites every JSON response for an authenticated caller.
pub async fn gate_response(
    State((state, meta)): State<(AppState, RouteMeta)>,
    req: Request,
    next: Next,
) -> Response {
    let principal = req.extensions().get::<Arc<Principal>>().cloned();
    let path = req.uri().path().to_owned();
    let cursor = crate::handlers::CursorContext {
        key: state.cursor_key.clone(),
        binding: format!(
            "{}|{}|{}",
            principal.as_ref().map(|p| p.key()).unwrap_or_default(),
            meta.operation_id,
            crate::handlers::canonical_filters(req.uri().query())
        ),
    };
    let caller = principal.as_ref().map(|p| p.clearance(&state));
    let resp = CALLER_CLEARANCE
        .scope(
            caller,
            crate::handlers::CURSOR_CONTEXT.scope(cursor, next.run(req)),
        )
        .await;
    let Some(principal) = principal else {
        return resp;
    };
    if meta.kind != RouteKind::Json {
        return resp;
    }
    let is_json = resp
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("application/json"));
    if !is_json {
        return resp;
    }
    let clearance = principal.clearance(&state);
    let parent = match child_of_finding(&path) {
        Some(fid) => Some(finding_classification(&state, fid).await),
        None => None,
    };
    let (mut parts, body) = resp.into_parts();
    let bytes = match body.collect().await {
        Ok(b) => b.to_bytes(),
        Err(_) => return crate::error::ApiError::internal("response body").into_response(),
    };
    let Ok(mut v) = serde_json::from_slice::<Value>(&bytes) else {
        return Response::from_parts(parts, Body::from(bytes));
    };
    let parents = parents_of(&state, &v).await;
    gate_value_with(&mut v, clearance, &parents, parent);
    if is_entity_side(&path) {
        drop_withheld_from_lists(&mut v);
    }
    let out = serde_json::to_vec(&v).unwrap_or_else(|_| bytes.to_vec());
    parts.headers.remove(header::CONTENT_LENGTH);
    Response::from_parts(parts, Body::from(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn findings_observations_and_entities_are_reduced_to_metadata() {
        let mut v = json!({"items": [
            {"finding_id": "fnd_1", "dedupe_key": "d:host_1", "title": "secret title", "summary": "s",
             "classification": "restricted", "severity": "high", "facts": [{"claim": "c"}],
             "hypotheses": [], "recommended_actions": ["x"],
             "priority": "low",
             "disposition": {"kind": "likely_benign", "state": "active",
                 "basis": {"kind": "recurrence", "peer": "destination:203.0.113.200"}},
             "entities": [{"type": "host", "id": "host_1"}]},
            {"finding_id": "fnd_2", "dedupe_key": "d", "title": "ok", "classification": "internal"},
            {"finding_id": "fnd_3", "dedupe_key": "d", "title": "no class"}
        ],
        "observation": {"observation_id": "obs_1", "detector_id": "d", "observed_value": 42,
                        "classification": "confidential", "entities": [{"type": "user", "id": "bob"}]},
        "entity": {"type": "host", "id": "db-prod-7", "first_seen": "x", "last_seen": "x", "attributes": {"ip": "10.0.0.1"},
                   "classification": "restricted", "aliases": [{"a": 1}]}});
        gate_value(&mut v, Classification::Internal);
        let f = &v["items"][0];
        assert_eq!(f["title"], "");
        assert_eq!(f["severity"], "high");
        assert_eq!(f["facts"], json!([]));
        assert_eq!(f["entity_types"], json!(["host"]));
        assert_eq!(f["withheld"]["reason"], "above_clearance");
        assert!(f.get("disposition").is_none());
        assert_eq!(f["priority"], "low");
        assert!(!v.to_string().contains("203.0.113.200"));
        assert_eq!(v["items"][1]["title"], "ok");
        assert!(v["items"][1].get("withheld").is_none());
        assert_eq!(
            v["items"][2]["title"], "",
            "missing classification reads as unknown"
        );
        assert!(v["observation"]["observed_value"].is_null());
        assert_eq!(v["entity"]["id"], "");
        assert!(!v.to_string().contains("secret title"));
        assert!(!v.to_string().contains("db-prod-7"));
        assert!(!v.to_string().contains("bob"));
    }
}
