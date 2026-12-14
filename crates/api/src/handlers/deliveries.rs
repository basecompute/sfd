//! `/v1/deliveries`.

use std::sync::Arc;

use axum::Extension;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::Response;
use sfd_contracts::{FindingId, SinkId};
use sfd_findings::{DeliveryAdmin, RetryOutcome};
use sfd_state::{Outbox, OutboxFilter, OutboxState};

use crate::auth::Principal;
use crate::dto::{
    DeliveryListParams, DeliveryPage, DeliveryRetryOutcome, DeliveryRetryResult, DeliveryView,
    PageParams,
};
use crate::error::{ApiError, ApiResult};
use crate::handlers::{decode_cursor, encode_cursor, limit, parse_enum};
use crate::middleware::json_response;
use crate::state::AppState;
use crate::write::WriteScope;

pub(crate) async fn list_visible(
    state: &AppState,
    filter: &OutboxFilter,
    before: Option<u64>,
    want: u32,
    clearance: sfd_contracts::Classification,
) -> ApiResult<(Vec<DeliveryView>, Option<u64>)> {
    let max = clearance.effective();
    let full = max == sfd_contracts::EffectiveClassification::Restricted;
    let mut db = state.store.read().await?;
    let page = Outbox::list_cleared(&mut db, state.tenant(), filter, before, want, max).await?;
    let items = page
        .items
        .into_iter()
        .map(|d| {
            let mut v = DeliveryView::from(d);
            if !full {
                v.seq = None;
            }
            v
        })
        .collect();
    Ok((items, page.next_before))
}

pub async fn list(
    State(state): State<AppState>,
    Extension(principal): Extension<Arc<Principal>>,
    Query(q): Query<DeliveryListParams>,
    Query(p): Query<PageParams>,
) -> ApiResult<Response> {
    let filter = OutboxFilter {
        state: q
            .state
            .as_deref()
            .map(|s| parse_enum::<OutboxState>("state", s))
            .transpose()?,
        sink_id: q
            .output
            .map(|o| {
                SinkId::new(o).map_err(|_| ApiError::invalid_field("output", "invalid output id"))
            })
            .transpose()?,
        finding_id: q
            .finding
            .map(|f| {
                FindingId::new(f)
                    .map_err(|_| ApiError::invalid_field("finding", "invalid finding id"))
            })
            .transpose()?,
    };
    let before: Option<u64> = p.cursor.as_deref().map(decode_cursor).transpose()?;
    let (items, next) = list_visible(
        &state,
        &filter,
        before,
        limit(&p),
        principal.clearance(&state),
    )
    .await?;
    Ok(json_response(
        StatusCode::OK,
        &DeliveryPage {
            items,
            next_cursor: next.map(|b| encode_cursor(&b)),
        },
    ))
}

async fn hidden_delivery(state: &AppState, id: &str) -> ApiResult<bool> {
    let mut db = state.store.read().await?;
    let Some(d) = Outbox::get(&mut db, state.tenant(), id).await? else {
        return Ok(false);
    };
    let c = sfd_state::Findings::get(&mut db, state.tenant(), &d.finding_id)
        .await?
        .map_or(sfd_contracts::Classification::Unknown, |f| f.classification);
    Ok(crate::clearance::hidden(c))
}

fn valid_event_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 256 && !id.chars().any(char::is_control)
}

pub async fn get(
    State(state): State<AppState>,
    Extension(principal): Extension<Arc<Principal>>,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    if !valid_event_id(&id) {
        return Err(ApiError::not_found("delivery"));
    }
    if hidden_delivery(&state, &id).await? {
        return Err(ApiError::not_found("delivery"));
    }
    let mut db = state.store.read().await?;
    let d = Outbox::get(&mut db, state.tenant(), &id)
        .await?
        .ok_or_else(|| ApiError::not_found("delivery"))?;
    let mut v = DeliveryView::from(d);
    if principal.clearance(&state).effective() != sfd_contracts::EffectiveClassification::Restricted
    {
        v.seq = None;
    }
    Ok(json_response(StatusCode::OK, &v))
}

pub async fn retry(
    State(state): State<AppState>,
    scope: WriteScope,
    Extension(principal): Extension<Arc<Principal>>,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    if !valid_event_id(&id) {
        return Err(ApiError::not_found("delivery"));
    }
    if hidden_delivery(&state, &id).await? {
        return Err(ApiError::not_found("delivery"));
    }
    let mut tx = scope.tx().await?;
    let outcome = DeliveryAdmin::retry_dead_in(&mut tx, state.tenant(), &id, &principal.actor())
        .await
        .map_err(ApiError::internal)?;
    drop(tx);
    let result = match outcome {
        RetryOutcome::NotFound => return Err(ApiError::not_found("delivery")),
        RetryOutcome::Requeued => DeliveryRetryResult {
            result: DeliveryRetryOutcome::Requeued,
            delivered_revision: None,
            state: None,
        },
        RetryOutcome::Superseded { delivered_revision } => DeliveryRetryResult {
            result: DeliveryRetryOutcome::Superseded,
            delivered_revision: Some(delivered_revision),
            state: None,
        },
        RetryOutcome::NotDead { state: s } => DeliveryRetryResult {
            result: DeliveryRetryOutcome::NotDead,
            delivered_revision: None,
            state: Some(s),
        },
    };
    Ok(json_response(StatusCode::OK, &result))
}
