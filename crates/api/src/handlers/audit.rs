//! `/v1/audit` (administrator only).

use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::Response;
use sfd_state::{AuditFilter, AuditLog, ChainStatus};

use crate::dto::{AuditListParams, AuditPage, AuditRecordView, AuditVerification, PageParams};
use crate::error::ApiResult;
use crate::handlers::{decode_cursor, encode_cursor, limit};
use crate::middleware::{check_limit, json_response};
use crate::state::AppState;

pub async fn list(
    State(state): State<AppState>,
    Query(q): Query<AuditListParams>,
    Query(p): Query<PageParams>,
) -> ApiResult<Response> {
    let before: Option<u64> = p.cursor.as_deref().map(decode_cursor).transpose()?;
    let filter = AuditFilter {
        actor: q.actor,
        action_prefix: q.action,
        target: q.target,
        from: q.from,
        to: q.to,
    };
    let mut db = state.store.read().await?;
    let head = AuditLog::head(&mut db, state.tenant())
        .await?
        .map(|h| h.seq)
        .unwrap_or(0);
    let page = AuditLog::list_desc(&mut db, state.tenant(), &filter, before, limit(&p)).await?;
    Ok(json_response(
        StatusCode::OK,
        &AuditPage {
            items: page
                .items
                .into_iter()
                .map(|r| AuditRecordView {
                    seq: r.seq,
                    recorded_at: r.recorded_at,
                    actor: r.actor,
                    action: r.action,
                    target: r.target,
                    detail: r.detail,
                    prev_hash: r.prev_hash,
                    hash: r.hash,
                })
                .collect(),
            next_cursor: page.next_before.map(|b| encode_cursor(&b)),
            head_seq: head,
        },
    ))
}

pub async fn verify(
    State(state): State<AppState>,
    axum::Extension(principal): axum::Extension<std::sync::Arc<crate::auth::Principal>>,
) -> ApiResult<Response> {
    check_limit(&state.limiters.expensive, &principal.key(), &state)?;
    let mut db = state.store.read().await?;
    let status = AuditLog::verify_chain(&mut db, state.tenant()).await?;
    let now = state.now();
    let v = match status {
        ChainStatus::Intact { records, head } => AuditVerification {
            intact: true,
            records: Some(records),
            head_seq: head.as_ref().map(|h| h.seq),
            head_hash: head.map(|h| h.hash),
            broken_at: None,
            reason: None,
            verified_at: now,
        },
        ChainStatus::Broken { seq, reason } => AuditVerification {
            intact: false,
            records: None,
            head_seq: None,
            head_hash: None,
            broken_at: Some(seq),
            reason: Some(
                serde_json::to_value(reason)
                    .ok()
                    .and_then(|v| v.as_str().map(snake))
                    .unwrap_or_default(),
            ),
            verified_at: now,
        },
    };
    Ok(json_response(StatusCode::OK, &v))
}

fn snake(s: &str) -> String {
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if c.is_ascii_uppercase() {
            if i > 0 {
                out.push('_');
            }
            out.push(c.to_ascii_lowercase());
        } else {
            out.push(c);
        }
    }
    out
}
