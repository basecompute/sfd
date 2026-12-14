//! `/v1/investigations` and `/v1/escalations`, through the
//! [`crate::analysis::AnalysisPlane`].

use std::sync::Arc;

use axum::Extension;
use axum::extract::{Path, Query, RawQuery, State};
use axum::http::StatusCode;
use axum::response::Response;
use serde_json::Value;
use sfd_contracts::{
    Classification, EntityId, EntityRef, EntityType, EscalationId, FindingId, InvestigationId,
    InvestigationStatus, PackId, ReasonCode, WaitingReason,
};
use sfd_investigation::ops::{
    DecisionOutcome, EscalationRequestOutcome, InvestigationView, StartOutcome, StartRequest,
};
use sfd_state::{
    ApprovalFilter, CancelOutcome, EscalationCursor, Escalations, InvestigationCursor,
    InvestigationFilter, StoredEscalation,
};

use crate::analysis::AnalysisPlane;
use crate::auth::Principal;
use crate::dto::PageParams;
use crate::dto_analysis::*;
use crate::error::{ApiError, ApiResult, ErrorCode, sanitize_message};
use crate::handlers::{
    ApiJson, control, decode_cursor, encode_cursor, limit, parse_enum, parse_time, query_pairs,
    single, values,
};
use crate::middleware::json_response;
use crate::state::AppState;
use crate::write::IdempotencyCtx;

fn not_available(what: &str) -> ApiError {
    ApiError::new(
        StatusCode::NOT_IMPLEMENTED,
        ErrorCode::NotSupported,
        format!("{what} are not available in this deployment"),
    )
}

/// The plane, when investigations run.
pub fn investigations(state: &AppState) -> ApiResult<Arc<dyn AnalysisPlane>> {
    state
        .analysis()
        .filter(|p| p.investigations_available())
        .ok_or_else(|| not_available("investigations"))
}

fn inv_id(id: &str) -> ApiResult<InvestigationId> {
    InvestigationId::new(id).map_err(|_| ApiError::not_found("investigation"))
}

fn to_value<T: serde::Serialize>(v: &T) -> ApiResult<Value> {
    serde_json::to_value(v).map_err(ApiError::internal)
}

fn label<T: serde::Serialize>(v: &T) -> String {
    serde_json::to_value(v)
        .ok()
        .and_then(|x| x.as_str().map(str::to_owned))
        .unwrap_or_default()
}

pub async fn list(
    State(state): State<AppState>,
    Extension(principal): Extension<Arc<Principal>>,
    RawQuery(raw): RawQuery,
) -> ApiResult<Response> {
    let plane = investigations(&state)?;
    let pairs = query_pairs(raw.as_deref())?;
    let list = |key: &str| {
        let v = values(&pairs, key);
        if v.len() > 50 {
            Err(ApiError::invalid_field(key, "at most 50 values"))
        } else {
            Ok(v)
        }
    };
    let filter = InvestigationFilter {
        statuses: list("status")?
            .iter()
            .map(|s| parse_enum::<InvestigationStatus>("status", s))
            .collect::<ApiResult<_>>()?,
        waiting_reasons: list("waiting_reason")?
            .iter()
            .map(|s| parse_enum::<WaitingReason>("waiting_reason", s))
            .collect::<ApiResult<_>>()?,
        trigger_kinds: list("trigger")?
            .into_iter()
            .map(|t| {
                if matches!(
                    t.as_str(),
                    "observation" | "external_alert" | "schedule" | "manual"
                ) {
                    Ok(t)
                } else {
                    Err(ApiError::invalid_field("trigger", "unknown trigger kind"))
                }
            })
            .collect::<ApiResult<_>>()?,
        pack_ids: list("pack")?
            .into_iter()
            .map(|p| PackId::new(p).map_err(|_| ApiError::invalid_field("pack", "invalid pack id")))
            .collect::<ApiResult<_>>()?,
        finding_id: single(&pairs, "finding")
            .map(|f| {
                FindingId::new(f)
                    .map_err(|_| ApiError::invalid_field("finding", "invalid finding id"))
            })
            .transpose()?,
        entity: match (single(&pairs, "entity_type"), single(&pairs, "entity_id")) {
            (Some(t), Some(i)) => Some(EntityRef {
                entity_type: EntityType::new(t)
                    .map_err(|_| ApiError::invalid_field("entity_type", "invalid entity type"))?,
                id: EntityId::new(i)
                    .map_err(|_| ApiError::invalid_field("entity_id", "invalid entity id"))?,
            }),
            (None, None) => None,
            _ => {
                return Err(ApiError::invalid_field(
                    "entity_id",
                    "entity_type and entity_id go together",
                ));
            }
        },
        from: single(&pairs, "from")
            .map(|v| parse_time("from", &v))
            .transpose()?,
        to: single(&pairs, "to")
            .map(|v| parse_time("to", &v))
            .transpose()?,
    };
    let sampled = match single(&pairs, "sampled").as_deref() {
        None | Some("false") => false,
        Some("true") => true,
        Some(_) => {
            return Err(ApiError::invalid_field(
                "sampled",
                "sampled is true or false",
            ));
        }
    };
    let page = PageParams {
        limit: single(&pairs, "limit")
            .map(|l| {
                l.parse()
                    .map_err(|_| ApiError::invalid_field("limit", "limit must be a number"))
            })
            .transpose()?,
        cursor: single(&pairs, "cursor"),
    };
    let after: Option<InvestigationCursor> =
        page.cursor.as_deref().map(decode_cursor).transpose()?;
    let result = list_cleared(
        &state,
        &plane,
        &filter,
        after.as_ref(),
        limit(&page),
        sampled,
        principal.clearance(&state).effective(),
    )
    .await?;
    let items = result
        .items
        .iter()
        .map(to_value)
        .collect::<ApiResult<Vec<_>>>()?;
    Ok(json_response(
        StatusCode::OK,
        &InvestigationPage {
            items,
            next_cursor: result.next.as_ref().map(encode_cursor),
        },
    ))
}

pub(crate) async fn list_cleared(
    state: &AppState,
    plane: &Arc<dyn AnalysisPlane>,
    filter: &InvestigationFilter,
    after: Option<&InvestigationCursor>,
    limit: u32,
    sampled: bool,
    max: sfd_contracts::EffectiveClassification,
) -> ApiResult<sfd_investigation::ops::InvestigationList> {
    match tokio::time::timeout(
        state.config.control_timeout,
        plane.list_investigations_cleared(filter, after, limit, sampled, max),
    )
    .await
    {
        Ok(Err(crate::control::ControlError::NotSupported(_))) => {}
        Ok(r) => return r.map_err(crate::handlers::control_error),
        Err(_) => {
            return Err(ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                ErrorCode::Timeout,
                "the runtime did not answer in time",
            ));
        }
    }
    let mut db = state.store.read().await?;
    let page =
        sfd_state::Investigations::list_cleared(&mut db, state.tenant(), filter, after, limit, max)
            .await?;
    let mut items = Vec::with_capacity(page.items.len());
    for s in page.items {
        let run = sfd_investigation::store::run_of(&s).map_err(ApiError::internal)?;
        if sampled && !run.as_ref().is_some_and(|r| r.sampled_for_review) {
            continue;
        }
        items.push(sfd_investigation::ops::InvestigationSummary {
            investigation_id: s.investigation.investigation_id.clone(),
            status: s.investigation.status,
            waiting_reason: s.investigation.waiting_reason,
            finding_id: run.as_ref().and_then(|r| r.finding_id.clone()),
            phase: run
                .as_ref()
                .map_or_else(|| "unknown".into(), |r| r.phase.name().to_owned()),
            stage: run
                .as_ref()
                .and_then(|r| r.stage.as_ref().map(|s| s.to_string()))
                .unwrap_or_else(|| "triage".into()),
            priority: run
                .as_ref()
                .map_or_else(String::new, |r| r.priority.as_str().to_owned()),
            analysis_state: run
                .as_ref()
                .and_then(|r| r.outcome.as_ref())
                .map(|o| o.analysis_state),
            sampled_for_review: run.as_ref().is_some_and(|r| r.sampled_for_review),
            created_at: s.investigation.created_at,
            updated_at: s.investigation.updated_at,
        });
    }
    Ok(sfd_investigation::ops::InvestigationList {
        items,
        next: page.next,
    })
}

pub(crate) async fn investigation_classification(
    state: &AppState,
    id: &InvestigationId,
) -> ApiResult<Option<Classification>> {
    let mut db = state.store.read().await?;
    let Some(s) = sfd_state::Investigations::get(&mut db, state.tenant(), id).await? else {
        return Ok(None);
    };
    let mut c = s.investigation.classification;
    for f in &s.investigation.result_refs {
        if let Some(f) = sfd_state::Findings::get(&mut db, state.tenant(), f).await?
            && f.classification.effective() > c.effective()
        {
            c = f.classification;
        }
    }
    Ok(Some(c))
}

async fn view(
    state: &AppState,
    plane: &Arc<dyn AnalysisPlane>,
    id: &str,
) -> ApiResult<InvestigationView> {
    let id = inv_id(id)?;
    if investigation_classification(state, &id)
        .await?
        .is_some_and(crate::clearance::hidden)
    {
        return Err(ApiError::not_found("investigation"));
    }
    control(state, plane.get_investigation(&id))
        .await?
        .ok_or_else(|| ApiError::not_found("investigation"))
}

pub async fn get(
    State(state): State<AppState>,
    Extension(principal): Extension<Arc<Principal>>,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    let plane = investigations(&state)?;
    let v = view(&state, &plane, &id).await?;
    let v = sanitize_view(&state, &principal, &v).await?;
    Ok(json_response(StatusCode::OK, &v))
}

pub async fn stages(
    State(state): State<AppState>,
    Extension(principal): Extension<Arc<Principal>>,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    let plane = investigations(&state)?;
    let v = view(&state, &plane, &id).await?;
    let v = sanitize_view(&state, &principal, &v).await?;
    let items = v["stages"].as_array().cloned().unwrap_or_default();
    Ok(json_response(StatusCode::OK, &StageList { items }))
}

fn gate_text(
    obj: &mut Value,
    field: &str,
    classification: Classification,
    clearance: Classification,
) {
    let Some(map) = obj.as_object_mut() else {
        return;
    };
    let class_value = serde_json::to_value(classification).unwrap_or(Value::Null);
    map.insert(format!("{field}_classification"), class_value.clone());
    if classification.effective() <= clearance.effective() {
        map.insert(format!("{field}_withheld"), Value::Null);
    } else {
        map.insert(field.to_owned(), Value::Null);
        map.insert(
            format!("{field}_withheld"),
            serde_json::json!({
                "reason": "above_clearance",
                "message": format!(
                    "model-written text classified {} is above your clearance ({})",
                    classification.as_str(),
                    clearance.as_str()
                ),
                "classification": class_value,
                "clearance": serde_json::to_value(clearance).unwrap_or(Value::Null),
            }),
        );
    }
}

fn gate_contribution(c: &mut Value, clearance: Classification) {
    let Some(map) = c.as_object_mut() else {
        return;
    };
    let lists = ["facts_kept", "facts_demoted", "hypotheses_added"];
    let count = |m: &serde_json::Map<String, Value>, k: &str| {
        m.get(k).and_then(Value::as_array).map_or(0, Vec::len)
    };
    map.insert(
        "counts".into(),
        serde_json::json!({
            "facts_kept": count(map, "facts_kept"),
            "facts_demoted": count(map, "facts_demoted"),
            "hypotheses_added": count(map, "hypotheses_added"),
        }),
    );
    let classification = map
        .get("classification")
        .and_then(Value::as_str)
        .map(Classification::from_label)
        .unwrap_or(Classification::Unknown);
    if classification.effective() > clearance.effective() {
        for k in lists
            .iter()
            .chain(&["recommended_actions_kept", "dropped", "adjustments"])
        {
            map.insert((*k).into(), Value::Array(Vec::new()));
        }
        map.insert("uncertainty".into(), Value::Null);
        map.insert(
            "withheld".into(),
            serde_json::json!({
                "reason": "above_clearance",
                "message": format!(
                    "model-written text classified {} is above your clearance ({})",
                    classification.as_str(),
                    clearance.as_str()
                ),
                "classification": serde_json::to_value(classification).unwrap_or(Value::Null),
                "clearance": serde_json::to_value(clearance).unwrap_or(Value::Null),
            }),
        );
        return;
    }
    map.insert("withheld".into(), Value::Null);
    let bound = |v: &mut Value| {
        if let Some(s) = v.as_str() {
            *v = Value::String(crate::handlers::bound_text(s));
        }
    };
    for k in lists {
        if let Some(a) = map.get_mut(k).and_then(Value::as_array_mut) {
            a.truncate(16);
            for claim in a {
                for f in ["claim", "reason", "status"] {
                    if let Some(x) = claim.get_mut(f) {
                        bound(x);
                    }
                }
            }
        }
    }
    for k in ["recommended_actions_kept", "dropped", "adjustments"] {
        if let Some(a) = map.get_mut(k).and_then(Value::as_array_mut) {
            a.truncate(16);
            a.iter_mut().for_each(bound);
        }
    }
    for k in ["uncertainty", "model", "stage"] {
        if let Some(x) = map.get_mut(k) {
            bound(x);
        }
    }
}

fn classification_in(v: &Value) -> Classification {
    ["classification", "request_classification"]
        .iter()
        .find_map(|k| v.get(*k).and_then(Value::as_str))
        .map(Classification::from_label)
        .unwrap_or(Classification::Unknown)
}

pub(crate) async fn sanitize_view(
    state: &AppState,
    principal: &Principal,
    view: &InvestigationView,
) -> ApiResult<Value> {
    let clearance = principal.clearance(state);
    let mut v = to_value(view)?;
    if let Some(list) = v.get_mut("assessments").and_then(Value::as_array_mut) {
        for a in list {
            let c = classification_in(a);
            gate_text(a, "rationale", c, clearance);
        }
    }
    if let Some(list) = v.get_mut("contributions").and_then(Value::as_array_mut) {
        for c in list {
            gate_contribution(c, clearance);
        }
    }
    if let Some(sw) = v.get_mut("swarm").filter(|s| s.is_object()) {
        if let Some(p) = sw.get_mut("pending").and_then(Value::as_object_mut) {
            p.remove("keys");
        }
        let mut top = Classification::Public;
        if let Some(list) = sw.get_mut("specialists").and_then(Value::as_array_mut) {
            for s in list {
                let Some(r) = s.get_mut("report").filter(|r| r.is_object()) else {
                    continue;
                };
                let c = classification_in(r);
                top = top.join(c);
                if !crate::clearance::visible(c, clearance) {
                    *r = serde_json::json!({
                        "classification": r["classification"],
                        "leaning": r["leaning"],
                        "leaning_applied": r["leaning_applied"],
                        "facts": [],
                        "hypotheses": [],
                        "undetermined": [],
                        "withheld": crate::clearance::notice("specialist report", c, clearance),
                    });
                }
            }
        }
        let withheld = !crate::clearance::visible(top, clearance);
        if withheld && let Some(l) = sw.get_mut("lead_disagreements") {
            *l = serde_json::json!([]);
        }
        sw["lead_disagreements_withheld"] = Value::Bool(withheld);
    }
    let mut db = state.store.read().await?;
    if let Some(list) = v.get_mut("stages").and_then(Value::as_array_mut) {
        for st in list {
            let from_view = st
                .get("request_classification")
                .and_then(Value::as_str)
                .map(Classification::from_label)
                .filter(|c| !c.is_unknown());
            let c = match from_view {
                Some(c) => c,
                None => match st
                    .get("escalation_id")
                    .and_then(Value::as_str)
                    .and_then(|e| EscalationId::new(e).ok())
                {
                    Some(e) => Escalations::get(&mut db, state.tenant(), &e)
                        .await?
                        .map(|s| s.request.classification)
                        .unwrap_or(Classification::Unknown),
                    None => Classification::Unknown,
                },
            };
            gate_text(st, "request_summary", c, clearance);
        }
    }
    Ok(v)
}

pub async fn start(
    State(state): State<AppState>,
    Extension(principal): Extension<Arc<Principal>>,
    idem: Option<Extension<IdempotencyCtx>>,
    ApiJson(req): ApiJson<StartInvestigationRequest>,
) -> ApiResult<Response> {
    let plane = investigations(&state)?;
    let finding_id = req
        .finding_id
        .map(|f| {
            FindingId::new(f)
                .map_err(|_| ApiError::invalid_field("finding_id", "invalid finding id"))
        })
        .transpose()?;
    if finding_id.is_none() && req.entities.is_empty() {
        return Err(ApiError::invalid_field(
            "finding_id",
            "give a finding, or entities and a time range",
        ));
    }
    if req.entities.len() > sfd_investigation::ops::MAX_START_ENTITIES {
        return Err(ApiError::invalid_field("entities", "at most 16 entities"));
    }
    if let Some(r) = &req.time_range
        && r.end - r.start > chrono::Duration::days(sfd_investigation::ops::MAX_START_RANGE_DAYS)
    {
        return Err(ApiError::invalid_field("time_range", "at most 30 days"));
    }
    let pack_id = req
        .pack_id
        .map(|p| PackId::new(p).map_err(|_| ApiError::invalid_field("pack_id", "invalid pack id")))
        .transpose()?;
    let idempotency_key = match &idem {
        Some(i) => format!("api:{}", &i.0.kv_key[..32]),
        None => format!(
            "api:{}",
            hex::encode(&crate::auth::secrets::random_bytes()[..16])
        ),
    };
    let outcome = control(
        &state,
        plane.start_investigation(
            StartRequest {
                finding_id,
                entities: req.entities,
                time_range: req.time_range,
                pack_id,
                deeper: req.deeper,
                idempotency_key,
            },
            &principal.actor(),
        ),
    )
    .await?;
    let body = match outcome {
        StartOutcome::Started { investigation_id } => StartInvestigationResult {
            result: StartResult::Started,
            investigation_id: Some(investigation_id.to_string()),
            reason: None,
        },
        StartOutcome::Existing { investigation_id } => StartInvestigationResult {
            result: StartResult::Existing,
            investigation_id: Some(investigation_id.to_string()),
            reason: None,
        },
        StartOutcome::Refused { reason } => StartInvestigationResult {
            result: StartResult::Refused,
            investigation_id: None,
            reason: Some(sanitize_message(&reason)),
        },
    };
    Ok(json_response(StatusCode::OK, &body))
}

pub async fn cancel(
    State(state): State<AppState>,
    Extension(principal): Extension<Arc<Principal>>,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    let plane = investigations(&state)?;
    let id = inv_id(&id)?;
    let r = control(&state, plane.cancel_investigation(&id, &principal.actor())).await?;
    let result = match r {
        CancelOutcome::Requested => CancelResult::Requested,
        CancelOutcome::AlreadyRequested => CancelResult::AlreadyRequested,
        CancelOutcome::AlreadyFinished => CancelResult::AlreadyFinished,
    };
    Ok(json_response(
        StatusCode::OK,
        &CancelInvestigationResult { result },
    ))
}

pub async fn request_escalation(
    State(state): State<AppState>,
    Extension(principal): Extension<Arc<Principal>>,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    let plane = investigations(&state)?;
    let id = inv_id(&id)?;
    let before = state.now();
    let outcome = control(&state, plane.request_escalation(&id, &principal.actor())).await?;
    let (mut result, target, reason) = match outcome {
        EscalationRequestOutcome::Recorded { investigation_id } => {
            (EscalationGateResult::Recorded, Some(investigation_id), None)
        }
        EscalationRequestOutcome::Started { investigation_id } => {
            (EscalationGateResult::Started, Some(investigation_id), None)
        }
        EscalationRequestOutcome::Refused { reason } => (
            EscalationGateResult::Refused,
            None,
            Some(sanitize_message(&reason)),
        ),
    };
    let mut escalation_id = None;
    let mut codes = Vec::new();
    if let Some(t) = &target
        && let Ok(Some(v)) = plane.get_investigation(t).await
        && let Some(stage) = v
            .stages
            .iter()
            .rev()
            .find(|s| s.origin == "operator" && s.requested_at >= before)
        && let Some(d) = stage.decision
    {
        escalation_id = Some(stage.escalation_id.to_string());
        codes = stage
            .decision_reason_codes
            .iter()
            .map(|c| c.to_string())
            .collect();
        result = match label(&d).as_str() {
            "approved" => EscalationGateResult::Approved,
            "denied" => EscalationGateResult::Denied,
            "queued" => EscalationGateResult::Queued,
            _ => EscalationGateResult::ApprovalRequired,
        };
    }
    let message = match result {
        EscalationGateResult::Recorded => {
            "recorded; the escalation gate decides at the investigation's next step (watch the stage history)"
        }
        EscalationGateResult::Started => {
            "a follow-up investigation was started; the escalation gate decides when it runs"
        }
        EscalationGateResult::Approved => "approved by the escalation gate",
        EscalationGateResult::Denied => "denied by the escalation gate (see reason_codes)",
        EscalationGateResult::Queued => "queued until a budget window or route is available",
        EscalationGateResult::ApprovalRequired => "waiting for an authorised approval",
        EscalationGateResult::Refused => "not accepted (see reason)",
    };
    Ok(json_response(
        StatusCode::OK,
        &EscalationRequestResult {
            result,
            investigation_id: target.map(|t| t.to_string()),
            escalation_id,
            reason_codes: codes,
            reason,
            message: message.into(),
        },
    ))
}

pub async fn decide(
    State(state): State<AppState>,
    Extension(principal): Extension<Arc<Principal>>,
    Path(id): Path<String>,
    ApiJson(req): ApiJson<DecisionRequest>,
) -> ApiResult<Response> {
    let plane = investigations(&state)?;
    let id = EscalationId::new(id).map_err(|_| ApiError::not_found("escalation"))?;
    let parent = {
        let mut db = state.store.read().await?;
        Escalations::get(&mut db, state.tenant(), &id)
            .await?
            .map(|e| e.request.investigation_id.clone())
    };
    if let Some(inv) = parent
        && investigation_classification(&state, &inv)
            .await?
            .is_some_and(crate::clearance::hidden)
    {
        return Err(ApiError::not_found("escalation"));
    }
    if req.reason_codes.len() > 16 {
        return Err(ApiError::invalid_field(
            "reason_codes",
            "at most 16 reason codes",
        ));
    }
    let codes = req
        .reason_codes
        .into_iter()
        .map(|c| {
            ReasonCode::new(c).map_err(|_| {
                ApiError::invalid_field("reason_codes", "reason codes are [a-z][a-z0-9_]*")
            })
        })
        .collect::<ApiResult<Vec<_>>>()?;
    let comment = req
        .comment
        .map(|c| {
            c.chars()
                .filter(|ch| !ch.is_control() || *ch == '\n')
                .take(1000)
                .collect::<String>()
        })
        .filter(|c| !c.trim().is_empty());
    let out = control(
        &state,
        plane.decide_escalation(&id, req.approve, &principal.actor(), codes, comment),
    )
    .await?;
    match out {
        DecisionOutcome::Decided { decision } => {
            let d = label(&decision);
            Ok(json_response(
                StatusCode::OK,
                &DecisionResult {
                    message: if d == "approved" {
                        "approved; policy, egress rules, provider revocations and budgets are \
                         re-checked against the current configuration before dispatch, which \
                         can still deny it"
                            .into()
                    } else {
                        "rejected".into()
                    },
                    decision: d,
                    recheck_at_dispatch: true,
                },
            ))
        }
        DecisionOutcome::NotPending { current } => {
            let mut e = ApiError::conflict(
                ErrorCode::EscalationNotPending,
                "this escalation is no longer awaiting approval",
            );
            e.current_decision = current.map(|c| label(&c));
            Err(e)
        }
    }
}

fn approval_item(s: &StoredEscalation, clearance: Classification) -> ApprovalItem {
    let r = &s.request;
    let class = r.classification;
    let visible = class.effective() <= clearance.effective();
    let d = s.decision.as_ref();
    let route = d.and_then(|d| d.selected_route.as_ref());
    ApprovalItem {
        escalation_id: r.escalation_id.to_string(),
        investigation_id: r.investigation_id.to_string(),
        requested_at: r.created_at,
        from_stage: r.from_stage.to_string(),
        requested_capability: r.requested_capability.to_string(),
        reason_codes: r.reason_codes.iter().map(|c| c.to_string()).collect(),
        reason_summary: visible.then(|| r.reason_summary.clone()),
        reason_summary_classification: class,
        reason_summary_withheld: (!visible).then(|| crate::dto::ExcerptWithheld {
            reason: crate::dto::WithheldReason::AboveClearance,
            message: format!(
                "model-written text classified {} is above your clearance ({})",
                class.as_str(),
                clearance.as_str()
            ),
            classification: class,
            clearance,
        }),
        origin: label(&r.origin.kind),
        pack_id: s.pack_id.as_ref().map(|p| p.to_string()),
        severity_estimate: r
            .severity_estimate
            .and_then(|x| serde_json::to_value(x).ok()),
        classification: (!r.classification.is_unknown())
            .then(|| serde_json::to_value(r.classification).ok())
            .flatten(),
        selected_route: route.and_then(|x| serde_json::to_value(x).ok()),
        reserved_budget: d
            .and_then(|d| d.reserved_budget)
            .and_then(|b| serde_json::to_value(b).ok()),
        decision_reason_codes: d
            .map(|d| d.reason_codes.iter().map(|c| c.to_string()).collect())
            .unwrap_or_default(),
        hosted: route.is_some_and(|r| label(&r.trust_zone) == "external_hosted"),
    }
}

/// `GET /v1/escalations?state=pending`: the approvals queue, oldest first (plain storage).
pub async fn approvals(
    State(state): State<AppState>,
    Extension(principal): Extension<Arc<Principal>>,
    Query(q): Query<ApprovalListParams>,
    Query(p): Query<PageParams>,
) -> ApiResult<Response> {
    investigations(&state)?;
    if q.state.as_deref().is_some_and(|s| s != "pending") {
        return Err(ApiError::invalid_field(
            "state",
            "only state=pending is supported",
        ));
    }
    let filter = ApprovalFilter {
        pack_ids: q
            .pack
            .map(|p| PackId::new(p).map_err(|_| ApiError::invalid_field("pack", "invalid pack id")))
            .transpose()?
            .into_iter()
            .collect(),
        ..ApprovalFilter::default()
    };
    let after: Option<EscalationCursor> = p.cursor.as_deref().map(decode_cursor).transpose()?;
    // Escalations whose request, investigation or any finding it produced is above the caller's
    // clearance are excluded in the store query: never listed, counted or used as a page boundary.
    let page = {
        let mut db = state.store.read().await?;
        Escalations::pending_approvals_cleared(
            &mut db,
            state.tenant(),
            &filter,
            after.as_ref(),
            limit(&p),
            principal.clearance(&state).effective(),
        )
        .await?
    };
    let (found, next) = (page.items, page.next);
    Ok(json_response(
        StatusCode::OK,
        &ApprovalPage {
            items: found
                .iter()
                .map(|s| approval_item(s, principal.clearance(&state)))
                .collect(),
            next_cursor: next.as_ref().map(encode_cursor),
        },
    ))
}

/// The finding's investigations and the explanation of its analysis state.
pub async fn for_finding(
    state: &AppState,
    finding: &sfd_contracts::Finding,
    max: sfd_contracts::EffectiveClassification,
) -> (Vec<Value>, Option<AnalysisExplanation>) {
    let Some(plane) = state.analysis().filter(|p| p.investigations_available()) else {
        return (Vec::new(), None);
    };
    let filter = InvestigationFilter {
        finding_id: Some(finding.finding_id.clone()),
        ..InvestigationFilter::default()
    };
    let Ok(list) = list_cleared(state, &plane, &filter, None, 20, false, max).await else {
        return (Vec::new(), None);
    };
    let items: Vec<Value> = list
        .items
        .iter()
        .filter_map(|i| serde_json::to_value(i).ok())
        .collect();
    let latest = list.items.first().map(|i| i.investigation_id.clone());
    let mut explanation = None;
    let state_label = label(&finding.analysis_state);
    if state_label != "not_requested" {
        let view = match &latest {
            Some(id) => plane.get_investigation(id).await.ok().flatten(),
            None => None,
        };
        let outcome = view.as_ref().and_then(|v| v.outcome.clone());
        let message = explain(
            &state_label,
            outcome.as_ref().map(|o| o.reason.as_str()),
            outcome
                .as_ref()
                .and_then(|o| o.incomplete_reason)
                .map(|r| label(&r))
                .as_deref(),
            view.as_ref()
                .and_then(|v| v.investigation.waiting_reason)
                .map(|w| label(&w))
                .as_deref(),
        );
        explanation = Some(AnalysisExplanation {
            state: finding.analysis_state,
            investigation_id: latest.map(|l| l.to_string()),
            reason: outcome.as_ref().map(|o| o.reason.clone()),
            incomplete_reason: outcome
                .as_ref()
                .and_then(|o| o.incomplete_reason)
                .and_then(|r| serde_json::to_value(r).ok()),
            message,
        });
    }
    (items, explanation)
}

/// Plain words for an analysis state.
pub fn explain(
    state: &str,
    reason: Option<&str>,
    incomplete: Option<&str>,
    waiting: Option<&str>,
) -> String {
    let base = match state {
        "pending" => match waiting {
            Some("approval_required") => {
                "Analysis is waiting for an authorised approval to escalate."
            }
            Some("route_unavailable") => {
                "Analysis is waiting for a model route to become available."
            }
            Some("budget_window") => "Analysis is waiting for the next budget window.",
            Some("rate_limited") => "Analysis is waiting because escalations are rate-limited.",
            _ => "Analysis is queued or running. This finding has not been cleared.",
        },
        "complete" => {
            "Analysis completed. Any conclusion is shown with its evidence; a model never closes a finding."
        }
        "denied" => {
            "Deeper analysis was denied by policy (for example egress or budget rules). The finding stands as detected; it has not been cleared."
        }
        "incomplete" => match incomplete {
            Some("escalation_denied") => {
                "Analysis is incomplete: the escalation was denied. The finding has not been cleared."
            }
            Some("model_abstained") => {
                "Analysis is incomplete: the model abstained. The finding has not been cleared."
            }
            Some("invalid_model_output") => {
                "Analysis is incomplete: the model's output failed validation. The finding has not been cleared."
            }
            Some("evidence_unavailable") => {
                "Analysis is incomplete: required evidence was unavailable. The finding has not been cleared."
            }
            Some("operator_cancelled") => {
                "Analysis was cancelled by an operator. The finding has not been cleared."
            }
            Some("wait_expired") | Some("route_wait_expired") => {
                "Analysis is incomplete: it waited too long for approval or a route. The finding has not been cleared."
            }
            _ => "Analysis is incomplete. The finding has not been cleared.",
        },
        _ => "No model-assisted analysis was requested.",
    };
    match reason {
        Some(r) if !r.is_empty() => format!("{base} (reason: {})", sanitize_message(r)),
        _ => base.to_owned(),
    }
}
