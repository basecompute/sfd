//! `/v1/tokens` (administrator only).

use std::collections::BTreeSet;
use std::sync::Arc;

use axum::Extension;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use sfd_state::{AuditLog, NewAuditRecord, NewServiceToken, ServiceTokens, TokenScope};

use crate::auth::Principal;
use crate::auth::secrets::{SERVICE_TOKEN_PREFIX, hash_secret, new_secret};
use crate::dto::{
    CreateTokenRequest, CreatedToken, PageParams, ServiceTokenDto, ServiceTokenPage,
    TokenSourcesRequest,
};
use crate::error::{ApiError, ApiResult};
use crate::handlers::{ApiJson, decode_cursor, encode_cursor, limit};
use crate::middleware::json_response;
use crate::state::AppState;
use crate::write::WriteScope;

pub async fn list(
    State(state): State<AppState>,
    Query(p): Query<PageParams>,
) -> ApiResult<Response> {
    let after: Option<String> = p.cursor.as_deref().map(decode_cursor).transpose()?;
    let mut db = state.store.read().await?;
    let page = ServiceTokens::list(&mut db, state.tenant(), after.as_deref(), limit(&p)).await?;
    let now = state.now();
    let mut items = Vec::with_capacity(page.items.len());
    for t in page.items {
        let d = ServiceTokens::details(&mut db, state.tenant(), &t.token_id).await?;
        items.push(ServiceTokenDto::from_token(t, now).with_details(d));
    }
    Ok(json_response(
        StatusCode::OK,
        &ServiceTokenPage {
            items,
            next_cursor: page.next_after.map(|a| encode_cursor(&a)),
        },
    ))
}

pub async fn create(
    State(state): State<AppState>,
    scope: WriteScope,
    Extension(principal): Extension<Arc<Principal>>,
    ApiJson(req): ApiJson<CreateTokenRequest>,
) -> ApiResult<Response> {
    let name = req.name.trim();
    if name.is_empty() || name.len() > 128 || name.chars().any(char::is_control) {
        return Err(ApiError::invalid_field(
            "name",
            "name must be 1-128 characters without control characters",
        ));
    }
    let scopes: BTreeSet<_> = req.scopes.into_iter().collect();
    if scopes.is_empty() {
        return Err(ApiError::invalid_field(
            "scopes",
            "at least one scope is required",
        ));
    }
    let now = state.now();
    let max = state.config.token_max_lifetime;
    if let Some(e) = req.expires_at
        && (e <= now || e > now + max)
    {
        return Err(ApiError::invalid_field(
            "expires_at",
            format!(
                "expires_at must be in the future and at most {} days ahead",
                max.num_days()
            ),
        ));
    }
    if req.never_expires && req.expires_at.is_some() {
        return Err(ApiError::invalid_field(
            "never_expires",
            "never_expires and expires_at exclude each other",
        ));
    }
    // Tokens expire by default (L2); "never" is an explicit, audited administrator choice.
    let expires_at = if req.never_expires {
        None
    } else {
        Some(
            req.expires_at
                .unwrap_or(now + state.config.token_default_lifetime),
        )
    };
    let binding = match (scopes.contains(&TokenScope::Ingest), req.sources) {
        (true, Some(sources)) => {
            check_sources(&sources)?;
            Some(sources)
        }
        (true, None) => {
            return Err(ApiError::invalid_field(
                "sources",
                "an ingest token must be bound to the sources it writes to",
            ));
        }
        (false, Some(_)) => {
            return Err(ApiError::invalid_field(
                "sources",
                "sources apply to tokens with the ingest scope only",
            ));
        }
        (false, None) => None,
    };
    let secret = new_secret(SERVICE_TOKEN_PREFIX);
    let mut tx = scope.tx().await?;
    let new = NewServiceToken {
        name: name.to_owned(),
        token_hash: hash_secret(&secret),
        scopes,
        expires_at,
    };
    let token = match &binding {
        Some(sources) => {
            ServiceTokens::create_bound(&mut tx, state.tenant(), &new, &principal.actor(), sources)
                .await?
        }
        None => ServiceTokens::create(&mut tx, state.tenant(), &new, &principal.actor()).await?,
    };
    if req.never_expires {
        AuditLog::append(
            &mut tx,
            state.tenant(),
            NewAuditRecord::new(
                principal.actor(),
                "token.created_without_expiry",
                format!("token/{}", token.token_id),
                serde_json::json!({"note": "an administrator explicitly created a token that never expires"}),
            ),
        )
        .await?;
    }
    let details = ServiceTokens::details(&mut *tx, state.tenant(), &token.token_id).await?;
    drop(tx);
    Ok(json_response(
        StatusCode::CREATED,
        &CreatedToken {
            token: ServiceTokenDto::from_token(token, now).with_details(details),
            secret,
        },
    ))
}

fn check_sources(sources: &[String]) -> ApiResult<()> {
    if sources.is_empty()
        || sources.len() > 64
        || sources
            .iter()
            .any(|s| sfd_contracts::SourceId::new(s.clone()).is_err())
    {
        return Err(ApiError::invalid_field(
            "sources",
            "1-64 valid source ids the token may write to",
        ));
    }
    Ok(())
}

/// Binds an ingest token (for example a legacy unbound one) to its sources.
pub async fn set_sources(
    State(state): State<AppState>,
    scope: WriteScope,
    Extension(principal): Extension<Arc<Principal>>,
    Path(id): Path<String>,
    ApiJson(req): ApiJson<TokenSourcesRequest>,
) -> ApiResult<Response> {
    check_sources(&req.sources)?;
    let mut tx = scope.tx().await?;
    let Some(token) = ServiceTokens::get(&mut *tx, state.tenant(), &id).await? else {
        return Err(ApiError::not_found("token"));
    };
    if !token.has_scope(TokenScope::Ingest) {
        return Err(ApiError::invalid_field(
            "sources",
            "sources apply to tokens with the ingest scope only",
        ));
    }
    ServiceTokens::set_sources(
        &mut tx,
        state.tenant(),
        &id,
        Some(&req.sources),
        &principal.actor(),
    )
    .await?;
    let details = ServiceTokens::details(&mut *tx, state.tenant(), &id).await?;
    drop(tx);
    Ok(json_response(
        StatusCode::OK,
        &ServiceTokenDto::from_token(token, state.now()).with_details(details),
    ))
}

pub async fn revoke(
    State(state): State<AppState>,
    scope: WriteScope,
    Extension(principal): Extension<Arc<Principal>>,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    let mut tx = scope.tx().await?;
    if ServiceTokens::get(&mut *tx, state.tenant(), &id)
        .await?
        .is_none()
    {
        return Err(ApiError::not_found("token"));
    }
    ServiceTokens::revoke(&mut tx, state.tenant(), &id, &principal.actor()).await?;
    drop(tx);
    Ok(StatusCode::NO_CONTENT.into_response())
}
