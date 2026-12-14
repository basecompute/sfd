//! `/v1/evidence/{id}` and `/v1/findings/{id}/evidence`.

use std::sync::Arc;

use axum::Extension;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::Response;
use sfd_contracts::{Classification, Evidence, EvidenceAvailability, EvidenceId};
use sfd_state::EvidenceStore;

use crate::auth::Principal;
use crate::dto::{EvidenceList, EvidenceView, ExcerptWithheld, WithheldReason};
use crate::error::{ApiError, ApiResult};
use crate::handlers::findings::{finding_id, load};
use crate::middleware::json_response;
use crate::state::AppState;

pub fn view(e: Evidence, clearance: Classification) -> EvidenceView {
    let expired = e.availability == EvidenceAvailability::Expired;
    let (excerpt, withheld) = match e.excerpt {
        Some(x) if e.classification.effective() <= clearance.effective() => {
            (serde_json::to_value(x).ok(), None)
        }
        Some(_) => (
            None,
            Some(ExcerptWithheld {
                reason: WithheldReason::AboveClearance,
                message: format!(
                    "the excerpt is classified {} and your clearance is {}",
                    e.classification.as_str(),
                    clearance.as_str()
                ),
                classification: e.classification,
                clearance,
            }),
        ),
        None if expired => (
            None,
            Some(ExcerptWithheld {
                reason: WithheldReason::Expired,
                message: "the evidence has expired; its reference and content hash remain".into(),
                classification: e.classification,
                clearance,
            }),
        ),
        None => (
            None,
            Some(ExcerptWithheld {
                reason: WithheldReason::NotCaptured,
                message: "no excerpt was captured for this evidence".into(),
                classification: e.classification,
                clearance,
            }),
        ),
    };
    // Routes do not return such records at all; this is the backstop.
    let above = e.classification.effective() > clearance.effective();
    EvidenceView {
        evidence_id: e.evidence_id.to_string(),
        source_id: e.source_id.to_string(),
        reference: if above {
            serde_json::json!({})
        } else {
            serde_json::to_value(&e.reference).unwrap_or_default()
        },
        time_range: e
            .time_range
            .filter(|_| !above)
            .and_then(|t| serde_json::to_value(t).ok()),
        retrieved_at: e.retrieved_at,
        content_hash: e
            .content_hash
            .filter(|_| !above)
            .map(|h| h.as_str().to_owned()),
        classification: e.classification,
        availability: e.availability,
        availability_note: e.availability_note.filter(|_| !above),
        source_expires_at: e.source_expires_at,
        expired,
        excerpt,
        excerpt_withheld: withheld,
    }
}

pub async fn get(
    State(state): State<AppState>,
    Extension(principal): Extension<Arc<Principal>>,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    let id = EvidenceId::new(id).map_err(|_| ApiError::not_found("evidence"))?;
    let mut db = state.store.read().await?;
    let found = EvidenceStore::get(&mut db, state.tenant(), &id).await?;
    if found
        .as_ref()
        .is_some_and(|e| crate::clearance::hidden(e.classification))
    {
        return Err(ApiError::not_found("evidence"));
    }
    let Some(e) = found else {
        return match EvidenceStore::tombstone(&mut db, state.tenant(), &id).await? {
            Some(t) if crate::clearance::hidden(t.classification) => {
                Err(ApiError::not_found("evidence"))
            }
            Some(t) => {
                let mut err = ApiError::new(
                    StatusCode::GONE,
                    crate::error::ErrorCode::EvidenceExpired,
                    "this evidence was deleted by retention",
                );
                err.evidence_expired = Some(t.into());
                Err(err)
            }
            None => Err(ApiError::not_found("evidence")),
        };
    };
    Ok(json_response(
        StatusCode::OK,
        &view(e, principal.clearance(&state)),
    ))
}

pub async fn for_finding(
    State(state): State<AppState>,
    Extension(principal): Extension<Arc<Principal>>,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    let id = finding_id(&id)?;
    load(&state, &id).await?;
    let mut db = state.store.read().await?;
    let set = EvidenceStore::list_for_finding(&mut db, state.tenant(), &id).await?;
    let clearance = principal.clearance(&state);
    Ok(json_response(
        StatusCode::OK,
        &EvidenceList {
            items: set
                .records
                .into_iter()
                .filter(|e| crate::clearance::visible(e.classification, clearance))
                .map(|e| view(e, clearance))
                .collect(),
            missing: set.missing.into_iter().map(|m| m.to_string()).collect(),
            expired: set
                .tombstones
                .into_iter()
                .filter(|t| crate::clearance::visible(t.classification, clearance))
                .map(Into::into)
                .collect(),
        },
    ))
}
