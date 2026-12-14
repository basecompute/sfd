//! `/v1/users` (administrator only).

use std::sync::Arc;

use axum::Extension;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use sfd_state::{NewUser, UserChange, Users, validate_username};

use crate::auth::Principal;
use crate::auth::password::check_policy;
use crate::dto::{CreateUserRequest, PageParams, UpdateUserRequest, UserDto, UserPage};
use crate::error::{ApiError, ApiResult};
use crate::handlers::{ApiJson, decode_cursor, encode_cursor, limit};
use crate::middleware::{json_response, require_if_match, with_etag};
use crate::state::AppState;
use crate::write::WriteScope;

pub async fn list(
    State(state): State<AppState>,
    Query(p): Query<PageParams>,
) -> ApiResult<Response> {
    let after: Option<String> = p.cursor.as_deref().map(decode_cursor).transpose()?;
    let mut db = state.store.read().await?;
    let page = Users::list(&mut db, state.tenant(), after.as_deref(), limit(&p)).await?;
    let now = state.now();
    Ok(json_response(
        StatusCode::OK,
        &UserPage {
            items: page
                .items
                .into_iter()
                .map(|u| UserDto::from_user(u, now))
                .collect(),
            next_cursor: page.next_after.map(|a| encode_cursor(&a)),
        },
    ))
}

pub async fn get(State(state): State<AppState>, Path(id): Path<String>) -> ApiResult<Response> {
    let mut db = state.store.read().await?;
    let user = Users::get(&mut db, state.tenant(), &id)
        .await?
        .ok_or_else(|| ApiError::not_found("user"))?;
    let version = user.version;
    Ok(with_etag(
        json_response(StatusCode::OK, &UserDto::from_user(user, state.now())),
        version,
    ))
}

pub async fn create(
    State(state): State<AppState>,
    scope: WriteScope,
    Extension(principal): Extension<Arc<Principal>>,
    ApiJson(req): ApiJson<CreateUserRequest>,
) -> ApiResult<Response> {
    validate_username(&req.username).map_err(|e| ApiError::from(e).field("username"))?;
    check_policy(&req.password, &req.username)?;
    let hash = state.hasher.hash(&req.password).await?;
    let mut tx = scope.tx().await?;
    let user = Users::create(
        &mut tx,
        state.tenant(),
        &NewUser {
            username: req.username,
            password_hash: hash,
            role: req.role,
        },
        &principal.actor(),
    )
    .await?;
    drop(tx);
    let version = user.version;
    Ok(with_etag(
        json_response(StatusCode::CREATED, &UserDto::from_user(user, state.now())),
        version,
    ))
}

pub async fn update(
    State(state): State<AppState>,
    scope: WriteScope,
    Extension(principal): Extension<Arc<Principal>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    ApiJson(req): ApiJson<UpdateUserRequest>,
) -> ApiResult<Response> {
    let expected = require_if_match(&headers)?;
    let password_hash = match &req.password {
        Some(pw) => {
            let username = {
                let mut db = state.store.read().await?;
                Users::get(&mut db, state.tenant(), &id)
                    .await?
                    .ok_or_else(|| ApiError::not_found("user"))?
                    .username
            };
            check_policy(pw, &username)?;
            Some(state.hasher.hash(pw).await?)
        }
        None => None,
    };
    let mut tx = scope.tx().await?;
    let updated = Users::update(
        &mut tx,
        state.tenant(),
        &id,
        expected,
        &UserChange {
            role: req.role,
            disabled: req.disabled,
            password_hash,
        },
        &principal.actor(),
    )
    .await?;
    drop(tx);
    let version = updated.user.version;
    Ok(with_etag(
        json_response(
            StatusCode::OK,
            &UserDto::from_user(updated.user, state.now()),
        ),
        version,
    ))
}

/// `POST /v1/users/{id}/unlock`: clears failed logins and any lockout.
pub async fn unlock(
    State(state): State<AppState>,
    scope: WriteScope,
    Extension(principal): Extension<Arc<Principal>>,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    let mut tx = scope.tx().await?;
    let user = Users::unlock(&mut tx, state.tenant(), &id, &principal.actor()).await?;
    let user_key: String = user
        .username
        .to_ascii_lowercase()
        .chars()
        .take(64)
        .collect();
    crate::handlers::auth::login_locks::unlock_all(&mut tx, &state, &user_key, state.now()).await?;
    drop(tx);
    let version = user.version;
    Ok(with_etag(
        json_response(StatusCode::OK, &UserDto::from_user(user, state.now())),
        version,
    ))
}
