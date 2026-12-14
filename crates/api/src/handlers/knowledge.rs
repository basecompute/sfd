//! `/v1/knowledge` and `/v1/cases`.

use std::sync::Arc;

use axum::Extension;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::Response;
use sfd_state::{
    AuditLog, CaseCursor, Cases, EnvironmentFacts, FactCursor, FactDecision, FactScope, FactStatus,
    IncidentCursor, Incidents, KnowledgeStore, NewAuditRecord, NewEnvironmentFact,
};

use crate::auth::Principal;
use crate::dto::PageParams;
use crate::dto_knowledge::{
    CasePage, EnvironmentFactPage, FactConfirmRequest, FactCreateRequest, FactListParams,
    IncidentDetail, IncidentPage, KnowledgeSource, KnowledgeSourceList,
};
use crate::error::{ApiError, ApiResult, ErrorCode};
use crate::handlers::{ApiJson, decode_cursor, encode_cursor, limit};
use crate::middleware::json_response;
use crate::state::AppState;
use crate::write::WriteScope;

pub async fn sources(State(state): State<AppState>) -> ApiResult<Response> {
    let stored = {
        let mut db = state.store.read().await?;
        KnowledgeStore::sources(&mut db, state.tenant()).await?
    };
    let configured = match state.analysis() {
        Some(a) => crate::handlers::control_infallible(&state, a.knowledge_sources())
            .await?
            .unwrap_or_default(),
        None => Vec::new(),
    };
    let mut items: Vec<KnowledgeSource> = configured
        .iter()
        .map(|c| {
            let st = stored.iter().find(|s| s.source_id == c.id);
            KnowledgeSource {
                source_id: c.id.clone(),
                configured: true,
                enabled: Some(c.enabled),
                mode: Some(c.mode.clone()),
                max_classification: Some(c.max_classification.clone()),
                stale: Some(c.stale),
                kind: c.kind.clone(),
                loaded_at: st.and_then(|s| s.loaded_at),
                records: st.map_or(0, |s| s.records),
                content_hash: st.and_then(|s| s.content_hash.clone()),
                origin: st.and_then(|s| s.origin.clone()),
                last_attempt_at: st.and_then(|s| s.last_attempt_at),
                last_error: st.and_then(|s| s.last_error.clone()),
                reachable: c.reachable,
                breaker: c.breaker.clone(),
                refreshable: c.refreshable,
            }
        })
        .collect();
    for s in stored {
        if configured.iter().any(|c| c.id == s.source_id) {
            continue;
        }
        items.push(KnowledgeSource {
            source_id: s.source_id,
            configured: false,
            enabled: None,
            mode: None,
            max_classification: None,
            stale: None,
            kind: s.kind,
            loaded_at: s.loaded_at,
            records: s.records,
            content_hash: s.content_hash,
            origin: s.origin,
            last_attempt_at: s.last_attempt_at,
            last_error: s.last_error,
            reachable: None,
            breaker: None,
            refreshable: false,
        });
    }
    Ok(json_response(
        StatusCode::OK,
        &KnowledgeSourceList { items },
    ))
}

pub async fn refresh_source(
    State(state): State<AppState>,
    scope: WriteScope,
    Extension(principal): Extension<Arc<Principal>>,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    if id.is_empty() || id.len() > 64 {
        return Err(ApiError::not_found("knowledge source"));
    }
    let plane = state.analysis().ok_or_else(|| {
        ApiError::new(
            StatusCode::NOT_IMPLEMENTED,
            ErrorCode::NotSupported,
            "no knowledge sources are configured",
        )
    })?;
    let result = crate::handlers::control(&state, plane.refresh_knowledge_source(&id)).await;
    let mut tx = scope.tx().await?;
    AuditLog::append(
        &mut tx,
        state.tenant(),
        NewAuditRecord::new(
            principal.actor(),
            "knowledge.source.refresh",
            format!("knowledge/source/{id}"),
            match &result {
                Ok(r) => serde_json::json!({"refreshed": r.refreshed, "outcome": r.outcome,
                    "records": r.records}),
                Err(_) => serde_json::json!({"refreshed": false, "outcome": "failed"}),
            },
        ),
    )
    .await?;
    drop(tx);
    Ok(json_response(StatusCode::OK, &result?))
}

pub async fn create_fact(
    State(state): State<AppState>,
    scope: WriteScope,
    Extension(principal): Extension<Arc<Principal>>,
    ApiJson(req): ApiJson<FactCreateRequest>,
) -> ApiResult<Response> {
    let classification = match req.classification.as_deref() {
        None => sfd_contracts::Classification::Internal,
        Some("public") => sfd_contracts::Classification::Public,
        Some("internal") => sfd_contracts::Classification::Internal,
        Some("confidential") => sfd_contracts::Classification::Confidential,
        Some("restricted") => sfd_contracts::Classification::Restricted,
        Some(_) => {
            return Err(ApiError::invalid_field(
                "classification",
                "classification is public, internal, confidential or restricted",
            ));
        }
    };
    // An operator cannot write a fact they could not read back.
    if crate::clearance::hidden(classification) {
        return Err(ApiError::invalid_field(
            "classification",
            "classification is above your clearance",
        ));
    }
    let scope_of = match req.match_kind.as_deref().unwrap_or("exact") {
        "prefix" => {
            if req.value.chars().count() < sfd_state::MIN_FACT_PREFIX_CHARS {
                return Err(ApiError::invalid_field(
                    "value",
                    format!(
                        "a prefix needs at least {} characters",
                        sfd_state::MIN_FACT_PREFIX_CHARS
                    ),
                ));
            }
            FactScope::prefix(&req.entity_type, &req.value)
        }
        "exact" => match (
            sfd_contracts::EntityType::new(req.entity_type.clone()),
            sfd_contracts::EntityId::new(req.value.clone()),
        ) {
            (Ok(t), Ok(i)) => FactScope::exact(&sfd_contracts::common::EntityRef::new(t, i)),
            _ => {
                return Err(ApiError::invalid_field(
                    "entity_type",
                    "not a valid entity type or id",
                ));
            }
        },
        _ => {
            return Err(ApiError::invalid_field(
                "match_kind",
                "match_kind is exact or prefix",
            ));
        }
    };
    let mut tx = scope.tx().await?;
    if req.expires_at.is_some_and(|e| e <= tx.now()) {
        return Err(ApiError::invalid_field(
            "expires_at",
            "expires_at must be in the future",
        ));
    }
    let new = NewEnvironmentFact {
        status: FactStatus::Confirmed,
        scope: scope_of,
        statement: req.statement,
        author: principal.actor(),
        classification,
        expires_at: req.expires_at,
        provenance: None,
    };
    match EnvironmentFacts::insert(
        &mut tx,
        state.tenant(),
        &new,
        sfd_state::DEFAULT_MAX_ENVIRONMENT_FACTS,
    )
    .await
    {
        Ok(f) => Ok(json_response(StatusCode::CREATED, &f)),
        Err(sfd_state::StateError::InvalidRecord(m)) => {
            Err(ApiError::invalid_field("statement", &m))
        }
        Err(e) => Err(e.into()),
    }
}

pub async fn remove_fact(
    State(state): State<AppState>,
    scope: WriteScope,
    Extension(principal): Extension<Arc<Principal>>,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    let not_found = || ApiError::not_found("fact");
    if id.len() > 64 {
        return Err(not_found());
    }
    let mut tx = scope.tx().await?;
    let visible = EnvironmentFacts::get(&mut *tx, state.tenant(), &id)
        .await?
        .filter(|f| !crate::clearance::hidden(f.classification));
    if visible.is_none() {
        return Err(not_found());
    }
    if !EnvironmentFacts::remove(&mut tx, state.tenant(), &id, &principal.actor()).await? {
        return Err(not_found());
    }
    Ok(axum::response::IntoResponse::into_response(
        StatusCode::NO_CONTENT,
    ))
}

pub async fn incidents(
    State(state): State<AppState>,
    Extension(principal): Extension<Arc<Principal>>,
    Query(p): Query<PageParams>,
) -> ApiResult<Response> {
    let before: Option<IncidentCursor> = p.cursor.as_deref().map(decode_cursor).transpose()?;
    let mut db = state.store.read().await?;
    let found = Incidents::list(
        &mut db,
        state.tenant(),
        Some(principal.clearance(&state).effective()),
        before.as_ref(),
        limit(&p),
    )
    .await?;
    Ok(json_response(
        StatusCode::OK,
        &IncidentPage {
            items: found.items,
            next_cursor: found.next.as_ref().map(encode_cursor),
        },
    ))
}

pub async fn incident(
    State(state): State<AppState>,
    Extension(principal): Extension<Arc<Principal>>,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    if id.len() > 128 {
        return Err(ApiError::not_found("incident"));
    }
    let mut db = state.store.read().await?;
    let mut d = Incidents::get(
        &mut db,
        state.tenant(),
        &id,
        Some(principal.clearance(&state).effective()),
    )
    .await?
    .ok_or_else(|| ApiError::not_found("incident"))?;
    let clearance = principal.clearance(&state);
    for m in &mut d.members {
        if !crate::clearance::visible(m.classification, clearance) {
            m.title.clear();
        }
    }
    Ok(json_response(
        StatusCode::OK,
        &IncidentDetail {
            incident: d.incident,
            members: d.members,
        },
    ))
}

pub async fn facts(
    State(state): State<AppState>,
    Extension(principal): Extension<Arc<Principal>>,
    Query(p): Query<FactListParams>,
) -> ApiResult<Response> {
    let status = match p.status.as_deref() {
        None => None,
        Some(s) => Some(FactStatus::parse(s).ok_or_else(|| {
            ApiError::invalid_field("status", "status is proposed, confirmed or rejected")
        })?),
    };
    let page = PageParams {
        limit: p.limit,
        cursor: p.cursor,
    };
    let before: Option<FactCursor> = page.cursor.as_deref().map(decode_cursor).transpose()?;
    let mut db = state.store.read().await?;
    let found = EnvironmentFacts::list(
        &mut db,
        state.tenant(),
        status,
        Some(principal.clearance(&state).effective()),
        before.as_ref(),
        limit(&page),
    )
    .await?;
    Ok(json_response(
        StatusCode::OK,
        &EnvironmentFactPage {
            items: found.items,
            next_cursor: found.next.as_ref().map(encode_cursor),
        },
    ))
}

async fn decide(
    state: &AppState,
    scope: &WriteScope,
    principal: &Principal,
    id: &str,
    confirm: bool,
    expires_at: Option<chrono::DateTime<chrono::Utc>>,
) -> ApiResult<Response> {
    let not_found = || ApiError::not_found("fact");
    if id.len() > 64 {
        return Err(not_found());
    }
    let mut tx = scope.tx().await?;
    let visible = EnvironmentFacts::get(&mut *tx, state.tenant(), id)
        .await?
        .filter(|f| !crate::clearance::hidden(f.classification));
    if visible.is_none() {
        return Err(not_found());
    }
    if expires_at.is_some_and(|e| e <= tx.now()) {
        return Err(ApiError::invalid_field(
            "expires_at",
            "expires_at must be in the future",
        ));
    }
    match EnvironmentFacts::decide(
        &mut tx,
        state.tenant(),
        id,
        confirm,
        &principal.actor(),
        expires_at,
    )
    .await?
    {
        FactDecision::Decided(f) => Ok(json_response(StatusCode::OK, &f)),
        FactDecision::NotProposed(f) => Err(ApiError::new(
            StatusCode::CONFLICT,
            ErrorCode::Conflict,
            format!(
                "the fact is already {}; only a proposed fact can be confirmed or rejected",
                f.status.as_str()
            ),
        )),
        FactDecision::NotFound => Err(not_found()),
    }
}

pub async fn confirm_fact(
    State(state): State<AppState>,
    scope: WriteScope,
    Extension(principal): Extension<Arc<Principal>>,
    Path(id): Path<String>,
    ApiJson(req): ApiJson<FactConfirmRequest>,
) -> ApiResult<Response> {
    decide(&state, &scope, &principal, &id, true, req.expires_at).await
}

pub async fn reject_fact(
    State(state): State<AppState>,
    scope: WriteScope,
    Extension(principal): Extension<Arc<Principal>>,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    decide(&state, &scope, &principal, &id, false, None).await
}

pub async fn cases(
    State(state): State<AppState>,
    Extension(principal): Extension<Arc<Principal>>,
    Query(p): Query<PageParams>,
) -> ApiResult<Response> {
    let before: Option<CaseCursor> = p.cursor.as_deref().map(decode_cursor).transpose()?;
    let mut db = state.store.read().await?;
    let found = Cases::list(
        &mut db,
        state.tenant(),
        Some(principal.clearance(&state).effective()),
        before.as_ref(),
        limit(&p),
    )
    .await?;
    Ok(json_response(
        StatusCode::OK,
        &CasePage {
            items: found.items,
            next_cursor: found.next.as_ref().map(encode_cursor),
        },
    ))
}

pub async fn case(
    State(state): State<AppState>,
    Extension(principal): Extension<Arc<Principal>>,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    if id.len() > 128 {
        return Err(ApiError::not_found("case"));
    }
    let max = Some(principal.clearance(&state).effective());
    let mut db = state.store.read().await?;
    let mut found = Cases::get(&mut db, state.tenant(), &id, max).await?;
    if found.is_none()
        && let Ok(fid) = sfd_contracts::FindingId::new(id.clone())
    {
        found = Cases::get_by_finding(&mut db, state.tenant(), &fid, max).await?;
    }
    let c = found.ok_or_else(|| ApiError::not_found("case"))?;
    Ok(json_response(StatusCode::OK, &c))
}
