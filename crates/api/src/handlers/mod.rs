//! Route handlers and their shared helpers.

pub mod audit;
pub mod auth;
pub mod config;
pub mod deliveries;
pub mod entities;
pub mod evidence;
pub mod findings;
pub mod health;
pub mod inference;
pub mod investigations;
pub mod knowledge;
pub mod observations;
pub mod overview;
pub mod tokens;
pub mod users;

use axum::body::Bytes;
use axum::extract::{FromRequest, Request};
use axum::http::{StatusCode, header};
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::control::ControlError;
use crate::dto::{DEFAULT_LIMIT, MAX_LIMIT, PageParams};
use crate::error::{ApiError, ErrorCode, sanitize_message};
use crate::state::AppState;

/// Strict JSON body: `Content-Type: application/json`, unknown fields rejected by the types.
pub struct ApiJson<T>(pub T);

impl<T, S> FromRequest<S> for ApiJson<T>
where
    T: DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &S) -> Result<Self, ApiError> {
        let json = req
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(';').next())
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("application/json"));
        if !json {
            return Err(ApiError::from_status(StatusCode::UNSUPPORTED_MEDIA_TYPE));
        }
        let bytes = Bytes::from_request(req, state).await.map_err(|e| {
            let status = e.status();
            ApiError::from_status(if status == StatusCode::PAYLOAD_TOO_LARGE {
                status
            } else {
                StatusCode::BAD_REQUEST
            })
        })?;
        parse_json(&bytes).map(ApiJson)
    }
}

/// Parses a JSON body; `{}` for an empty body.
pub fn parse_json<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, ApiError> {
    let bytes: &[u8] = if bytes.iter().all(u8::is_ascii_whitespace) {
        b"{}"
    } else {
        bytes
    };
    serde_json::from_slice(bytes).map_err(|e| {
        let msg = sanitize_message(&format!("invalid JSON body: {e}"));
        if e.is_data() {
            ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                ErrorCode::ValidationFailed,
                msg,
            )
        } else {
            ApiError::bad_request(msg)
        }
    })
}

/// Optional JSON body (an empty body is the default value).
pub struct OptionalJson<T>(pub T);

impl<T, S> FromRequest<S> for OptionalJson<T>
where
    T: DeserializeOwned + Default,
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &S) -> Result<Self, ApiError> {
        let has_type = req.headers().contains_key(header::CONTENT_TYPE);
        let bytes = Bytes::from_request(req, state)
            .await
            .map_err(|e| ApiError::from_status(e.status()))?;
        if bytes.is_empty() && !has_type {
            return Ok(OptionalJson(T::default()));
        }
        parse_json(&bytes).map(OptionalJson)
    }
}

/// Page size from the query, clamped to 1..=200.
pub fn limit(p: &PageParams) -> u32 {
    p.limit.unwrap_or(DEFAULT_LIMIT).clamp(1, MAX_LIMIT)
}

#[derive(Clone)]
pub struct CursorContext {
    pub key: std::sync::Arc<ring::aead::LessSafeKey>,
    pub binding: String,
}

tokio::task_local! {
    pub static CURSOR_CONTEXT: CursorContext;
}

/// A fresh random cursor key (one per server start).
pub fn new_cursor_key() -> std::sync::Arc<ring::aead::LessSafeKey> {
    let mut k = [0u8; 32];
    getrandom::fill(&mut k).expect("OS randomness");
    std::sync::Arc::new(ring::aead::LessSafeKey::new(
        ring::aead::UnboundKey::new(&ring::aead::CHACHA20_POLY1305, &k).expect("key"),
    ))
}

fn cursor_context() -> CursorContext {
    CURSOR_CONTEXT.try_with(Clone::clone).unwrap_or_else(|_| {
        static FALLBACK: std::sync::OnceLock<std::sync::Arc<ring::aead::LessSafeKey>> =
            std::sync::OnceLock::new();
        CursorContext {
            key: FALLBACK.get_or_init(new_cursor_key).clone(),
            binding: String::new(),
        }
    })
}

pub fn canonical_filters(query: Option<&str>) -> String {
    let mut pairs: Vec<(String, String)> =
        serde_urlencoded::from_str::<Vec<(String, String)>>(query.unwrap_or(""))
            .unwrap_or_default()
            .into_iter()
            .filter(|(k, _): &(String, String)| k != "cursor" && k != "limit")
            .collect();
    pairs.sort();
    serde_urlencoded::to_string(&pairs).unwrap_or_default()
}

pub fn encode_cursor<T: Serialize>(v: &T) -> String {
    let ctx = cursor_context();
    let mut nonce = [0u8; 12];
    getrandom::fill(&mut nonce).expect("OS randomness");
    let mut data = serde_json::to_vec(v).unwrap_or_default();
    ctx.key
        .seal_in_place_append_tag(
            ring::aead::Nonce::assume_unique_for_key(nonce),
            ring::aead::Aad::from(ctx.binding.as_bytes()),
            &mut data,
        )
        .expect("seal");
    let mut out = Vec::with_capacity(12 + data.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&data);
    format!("c1{}", hex::encode(out))
}

pub fn decode_cursor<T: DeserializeOwned>(s: &str) -> Result<T, ApiError> {
    let invalid = || ApiError::bad_request("invalid cursor");
    if s.len() > 4096 {
        return Err(invalid());
    }
    let raw = s
        .strip_prefix("c1")
        .and_then(|h| hex::decode(h).ok())
        .ok_or_else(invalid)?;
    if raw.len() < 12 + 16 {
        return Err(invalid());
    }
    let ctx = cursor_context();
    let (nonce, rest) = raw.split_at(12);
    let mut data = rest.to_vec();
    let nonce: [u8; 12] = nonce.try_into().map_err(|_| invalid())?;
    let plain = ctx
        .key
        .open_in_place(
            ring::aead::Nonce::assume_unique_for_key(nonce),
            ring::aead::Aad::from(ctx.binding.as_bytes()),
            &mut data,
        )
        .map_err(|_| invalid())?;
    serde_json::from_slice(plain).map_err(|_| invalid())
}

/// Multi-valued query parameters: repeated keys and/or comma-separated values.
pub fn query_pairs(raw: Option<&str>) -> Result<Vec<(String, String)>, ApiError> {
    let Some(raw) = raw else {
        return Ok(Vec::new());
    };
    if raw.len() > 8192 {
        return Err(ApiError::bad_request("query string too long"));
    }
    serde_urlencoded::from_str::<Vec<(String, String)>>(raw)
        .map_err(|_| ApiError::bad_request("malformed query string"))
}

pub fn values(pairs: &[(String, String)], key: &str) -> Vec<String> {
    pairs
        .iter()
        .filter(|(k, _)| k == key)
        .flat_map(|(_, v)| v.split(','))
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect()
}

pub fn single(pairs: &[(String, String)], key: &str) -> Option<String> {
    pairs
        .iter()
        .rev()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.clone())
}

/// Parses a snake_case enum value via serde.
pub fn parse_enum<T: DeserializeOwned>(param: &str, v: &str) -> Result<T, ApiError> {
    serde_json::from_value(serde_json::Value::String(v.to_owned()))
        .map_err(|_| ApiError::invalid_field(param, format!("unknown {param} value")))
}

pub fn parse_time(param: &str, v: &str) -> Result<chrono::DateTime<chrono::Utc>, ApiError> {
    chrono::DateTime::parse_from_rfc3339(v)
        .map(|t| t.with_timezone(&chrono::Utc))
        .map_err(|_| ApiError::invalid_field(param, format!("{param} must be an RFC 3339 time")))
}

/// Maps a control-plane error to an API error.
pub fn control_error(e: ControlError) -> ApiError {
    match e {
        ControlError::NotFound { kind, .. } => ApiError::not_found(&sanitize_message(&kind)),
        ControlError::Conflict { current } => {
            let mut err = ApiError::conflict(
                ErrorCode::ConfigConflict,
                "the configuration changed since base_revision",
            );
            err.current_revision = current;
            err
        }
        ControlError::Invalid(report) => {
            let mut err = ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                ErrorCode::ValidationFailed,
                "the configuration change is invalid",
            );
            err.validation = Some(*report);
            err
        }
        ControlError::NotSupported(m) => ApiError::new(
            StatusCode::NOT_IMPLEMENTED,
            ErrorCode::NotSupported,
            sanitize_message(&m),
        ),
        ControlError::Unavailable(m) => ApiError::unavailable(sanitize_message(&m)),
        ControlError::Internal(m) => ApiError::internal(m),
    }
}

/// Runs a control-plane call under the configured timeout.
pub async fn control<T>(
    state: &AppState,
    fut: impl Future<Output = Result<T, ControlError>>,
) -> Result<T, ApiError> {
    match tokio::time::timeout(state.config.control_timeout, fut).await {
        Ok(r) => r.map_err(control_error),
        Err(_) => Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            ErrorCode::Timeout,
            "the runtime did not answer in time",
        )),
    }
}

/// Runs an infallible control-plane call under the timeout.
pub async fn control_infallible<T>(
    state: &AppState,
    fut: impl Future<Output = T>,
) -> Result<T, ApiError> {
    tokio::time::timeout(state.config.control_timeout, fut)
        .await
        .map_err(|_| {
            ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                ErrorCode::Timeout,
                "the runtime did not answer in time",
            )
        })
}

/// Truncates untrusted text from the runtime for display (single line, 1000 chars).
pub fn bound_text(s: &str) -> String {
    let mut out: String = s
        .chars()
        .map(|c| if c.is_control() && c != '\n' { ' ' } else { c })
        .take(1000)
        .collect();
    if s.chars().count() > 1000 {
        out.push('…');
    }
    out
}
