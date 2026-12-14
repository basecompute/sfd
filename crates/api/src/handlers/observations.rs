//! `/v1/observations` (read-only).

use std::sync::Arc;

use axum::Extension;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::Response;
use sfd_contracts::ObservationId;
use sfd_state::{EvidenceStore, Observations};

use crate::auth::Principal;
use crate::dto::{ObservationListParams, ObservationPage, PageParams};
use crate::error::{ApiError, ApiResult};
use crate::handlers::entities::{entity_ref, observation_cursor, observation_next};
use crate::handlers::findings::{finding_id, load};
use crate::handlers::limit;
use crate::middleware::json_response;
use crate::state::AppState;

pub async fn list(
    State(state): State<AppState>,
    Extension(principal): Extension<Arc<Principal>>,
    Query(q): Query<ObservationListParams>,
    Query(p): Query<PageParams>,
) -> ApiResult<Response> {
    let before = observation_cursor(p.cursor.as_deref())?;
    let mut db = state.store.read().await?;
    let page = match (q.entity_type, q.entity_id) {
        (Some(t), Some(i)) => {
            let r = entity_ref(&t, &i)
                .map_err(|_| ApiError::invalid_field("entity_id", "invalid entity"))?;
            // An entity filter never matches observations above the caller's clearance.
            crate::handlers::entities::visible_entity_observations(
                &mut db,
                &state,
                &r,
                before,
                limit(&p),
                principal.clearance(&state),
            )
            .await?
        }
        (None, None) => {
            let to = q.to.unwrap_or_else(|| state.now());
            let from = q.from.unwrap_or(to - chrono::Duration::hours(24));
            if from > to || to - from > chrono::Duration::days(31) {
                return Err(ApiError::invalid_field(
                    "from",
                    "the range must be 0-31 days",
                ));
            }
            Observations::list_cleared(
                &mut db,
                state.tenant(),
                from,
                to,
                before.as_ref(),
                limit(&p),
                principal.clearance(&state).effective(),
            )
            .await?
        }
        _ => {
            return Err(ApiError::invalid_field(
                "entity_id",
                "entity_type and entity_id go together",
            ));
        }
    };
    Ok(json_response(
        StatusCode::OK,
        &ObservationPage {
            items: page.items,
            next_cursor: observation_next(page.next),
        },
    ))
}

pub async fn get(State(state): State<AppState>, Path(id): Path<String>) -> ApiResult<Response> {
    let id = ObservationId::new(id).map_err(|_| ApiError::not_found("observation"))?;
    let mut db = state.store.read().await?;
    let o = Observations::get(&mut db, state.tenant(), &id)
        .await?
        .filter(|o| !crate::clearance::hidden(o.classification))
        .ok_or_else(|| ApiError::not_found("observation"))?;
    Ok(json_response(StatusCode::OK, &o))
}

pub async fn for_finding(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Query(p): Query<PageParams>,
) -> ApiResult<Response> {
    let id = finding_id(&id)?;
    load(&state, &id).await?;
    let after: Option<String> = p
        .cursor
        .as_deref()
        .map(crate::handlers::decode_cursor)
        .transpose()?;
    let mut db = state.store.read().await?;
    let set = EvidenceStore::list_for_finding(&mut db, state.tenant(), &id).await?;
    let mut ids: Vec<ObservationId> = Vec::new();
    for e in &set.records {
        if let sfd_contracts::evidence::EvidenceReference::Observation { observation_id } =
            &e.reference
            && !ids.contains(observation_id)
        {
            ids.push(observation_id.clone());
        }
    }
    let start = match &after {
        Some(a) => ids
            .iter()
            .position(|o| o.as_str() == a)
            .map_or(0, |i| i + 1),
        None => 0,
    };
    let n = limit(&p) as usize;
    let mut items = Vec::new();
    let mut last = None;
    let mut idx = start;
    while idx < ids.len() && items.len() < n {
        if let Some(o) = Observations::get(&mut db, state.tenant(), &ids[idx]).await? {
            items.push(o);
        }
        last = Some(ids[idx].to_string());
        idx += 1;
    }
    let next_cursor = (idx < ids.len())
        .then(|| last.map(|l| crate::handlers::encode_cursor(&l)))
        .flatten();
    Ok(json_response(
        StatusCode::OK,
        &ObservationPage { items, next_cursor },
    ))
}
