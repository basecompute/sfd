//! `/v1/entities`.

use std::sync::Arc;

use axum::Extension;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::Response;
use serde::{Deserialize, Serialize};
use sfd_contracts::{EntityId, EntityRef, EntityType, FindingId};
use sfd_state::{Entities, FindingCursor, ObservationCursor};

use crate::auth::Principal;
use crate::dto::{
    EntityDetail, EntityListParams, EntityPage, EntitySummary, FindingPage,
    IncomingRelationshipView, ObservationPage, PageParams,
};
use crate::error::{ApiError, ApiResult};
use crate::handlers::{decode_cursor, encode_cursor, limit};
use crate::middleware::json_response;
use crate::state::AppState;

#[derive(Serialize, Deserialize)]
pub struct EntityCursor {
    #[serde(rename = "t")]
    pub entity_type: String,
    #[serde(rename = "i")]
    pub id: String,
}

#[derive(Serialize, Deserialize)]
pub struct TimeCursor {
    pub at: chrono::DateTime<chrono::Utc>,
    pub id: String,
}

pub fn entity_ref(t: &str, id: &str) -> ApiResult<EntityRef> {
    Ok(EntityRef {
        entity_type: EntityType::new(t).map_err(|_| ApiError::not_found("entity"))?,
        id: EntityId::new(id).map_err(|_| ApiError::not_found("entity"))?,
    })
}

pub async fn list(
    State(state): State<AppState>,
    Extension(principal): Extension<Arc<Principal>>,
    Query(q): Query<EntityListParams>,
    Query(p): Query<PageParams>,
) -> ApiResult<Response> {
    let entity_type = q
        .entity_type
        .as_deref()
        .map(|t| {
            EntityType::new(t).map_err(|_| ApiError::invalid_field("type", "invalid entity type"))
        })
        .transpose()?;
    let prefix = q.q.unwrap_or_default();
    if prefix.len() > 256 || prefix.chars().any(char::is_control) {
        return Err(ApiError::invalid_field(
            "q",
            "q is at most 256 bytes without control characters",
        ));
    }
    let after = match p.cursor.as_deref() {
        Some(c) => {
            let c: EntityCursor = decode_cursor(c)?;
            Some(
                entity_ref(&c.entity_type, &c.id)
                    .map_err(|_| ApiError::bad_request("invalid cursor"))?,
            )
        }
        None => None,
    };
    // Entities above the caller's clearance are excluded in the store query: they never match the
    // id prefix, count, order or sit in a cursor.
    let mut db = state.store.read().await?;
    let page = Entities::list_cleared(
        &mut db,
        state.tenant(),
        entity_type.as_ref(),
        &prefix,
        after.as_ref(),
        limit(&p),
        principal.clearance(&state).effective(),
    )
    .await?;
    Ok(json_response(
        StatusCode::OK,
        &EntityPage {
            items: page.items.iter().map(EntitySummary::from).collect(),
            next_cursor: page.next.map(|n| {
                encode_cursor(&EntityCursor {
                    entity_type: n.entity_type.to_string(),
                    id: n.id.to_string(),
                })
            }),
        },
    ))
}

pub async fn get(
    State(state): State<AppState>,
    Extension(principal): Extension<Arc<Principal>>,
    Path((t, id)): Path<(String, String)>,
) -> ApiResult<Response> {
    let r = entity_ref(&t, &id)?;
    let mut db = state.store.read().await?;
    let entity = Entities::get(&mut db, state.tenant(), &r)
        .await?
        .filter(|e| !crate::clearance::hidden(e.classification))
        .ok_or_else(|| ApiError::not_found("entity"))?;
    let clearance = principal.clearance(&state);
    let mut incoming_visible = Vec::new();
    for i in Entities::relationships_to(&mut db, state.tenant(), &r)
        .await?
        .into_iter()
        .take(200)
    {
        let from_class = Entities::get(&mut db, state.tenant(), &i.from)
            .await?
            .map_or(sfd_contracts::Classification::Unknown, |e| e.classification);
        if crate::clearance::visible(from_class, clearance) {
            incoming_visible.push(i);
        }
    }
    let findings = visible_entity_findings(&mut db, &state, &r, None, 20, clearance).await?;
    let observations =
        visible_entity_observations(&mut db, &state, &r, None, 20, clearance).await?;
    Ok(json_response(
        StatusCode::OK,
        &EntityDetail {
            entity,
            incoming_relationships: incoming_visible
                .into_iter()
                .map(|i| IncomingRelationshipView {
                    from: i.from,
                    relationship: i.relationship,
                })
                .collect(),
            findings: findings
                .items
                .iter()
                .map(crate::handlers::findings::finding_json)
                .collect(),
            findings_next_cursor: findings.next.map(|n| {
                encode_cursor(&TimeCursor {
                    at: n.at,
                    id: n.finding_id.to_string(),
                })
            }),
            recent_observations: observations.items,
            observations_next_cursor: observations.next.map(|n| {
                encode_cursor(&TimeCursor {
                    at: n.window_start,
                    id: n.observation_id.to_string(),
                })
            }),
        },
    ))
}

async fn visible_entity_findings(
    db: &mut sfd_state::ReadConn,
    state: &AppState,
    r: &EntityRef,
    after: Option<FindingCursor>,
    want: u32,
    clearance: sfd_contracts::Classification,
) -> ApiResult<sfd_state::FindingPage> {
    Ok(Entities::findings_cleared(
        db,
        state.tenant(),
        r,
        after.as_ref(),
        want,
        clearance.effective(),
    )
    .await?)
}

/// As [`visible_entity_findings`], for the entity's observations.
pub(crate) async fn visible_entity_observations(
    db: &mut sfd_state::ReadConn,
    state: &AppState,
    r: &EntityRef,
    before: Option<ObservationCursor>,
    want: u32,
    clearance: sfd_contracts::Classification,
) -> ApiResult<sfd_state::ObservationPage> {
    Ok(Entities::observations_cleared(
        db,
        state.tenant(),
        r,
        before.as_ref(),
        want,
        clearance.effective(),
    )
    .await?)
}

pub async fn findings(
    State(state): State<AppState>,
    Extension(principal): Extension<Arc<Principal>>,
    Path((t, id)): Path<(String, String)>,
    Query(p): Query<PageParams>,
) -> ApiResult<Response> {
    let r = entity_ref(&t, &id)?;
    let after = match p.cursor.as_deref() {
        Some(c) => {
            let c: TimeCursor = decode_cursor(c)?;
            Some(FindingCursor {
                at: c.at,
                finding_id: FindingId::new(c.id)
                    .map_err(|_| ApiError::bad_request("invalid cursor"))?,
            })
        }
        None => None,
    };
    let mut db = state.store.read().await?;
    let page = visible_entity_findings(
        &mut db,
        &state,
        &r,
        after,
        limit(&p),
        principal.clearance(&state),
    )
    .await?;
    Ok(json_response(
        StatusCode::OK,
        &FindingPage {
            items: page
                .items
                .iter()
                .map(crate::handlers::findings::finding_json)
                .collect(),
            next_cursor: page.next.map(|n| {
                encode_cursor(&TimeCursor {
                    at: n.at,
                    id: n.finding_id.to_string(),
                })
            }),
        },
    ))
}

pub fn observation_cursor(c: Option<&str>) -> ApiResult<Option<ObservationCursor>> {
    match c {
        Some(c) => {
            let c: TimeCursor = decode_cursor(c)?;
            Ok(Some(ObservationCursor {
                window_start: c.at,
                observation_id: sfd_contracts::ObservationId::new(c.id)
                    .map_err(|_| ApiError::bad_request("invalid cursor"))?,
            }))
        }
        None => Ok(None),
    }
}

pub fn observation_next(n: Option<ObservationCursor>) -> Option<String> {
    n.map(|n| {
        encode_cursor(&TimeCursor {
            at: n.window_start,
            id: n.observation_id.to_string(),
        })
    })
}

pub async fn observations(
    State(state): State<AppState>,
    Extension(principal): Extension<Arc<Principal>>,
    Path((t, id)): Path<(String, String)>,
    Query(p): Query<PageParams>,
) -> ApiResult<Response> {
    let r = entity_ref(&t, &id)?;
    let before = observation_cursor(p.cursor.as_deref())?;
    let mut db = state.store.read().await?;
    let page = visible_entity_observations(
        &mut db,
        &state,
        &r,
        before,
        limit(&p),
        principal.clearance(&state),
    )
    .await?;
    Ok(json_response(
        StatusCode::OK,
        &ObservationPage {
            items: page.items,
            next_cursor: observation_next(page.next),
        },
    ))
}
