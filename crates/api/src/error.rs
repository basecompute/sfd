//! The uniform error format.

use std::sync::Arc;

use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Serialize;
use utoipa::ToSchema;

use crate::control::ValidationReport;

/// Machine-readable error codes. Additive: clients must treat unknown codes by HTTP status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    /// Malformed request: bad JSON, wrong types, unknown fields, bad parameters.
    BadRequest,
    /// The request was well-formed but its content is invalid (see `fields` / `validation`).
    ValidationFailed,
    /// No valid session or token.
    Unauthenticated,
    /// Authenticated, but the role or token scope does not allow this.
    Forbidden,
    /// A state-changing request without a valid CSRF token, or from another origin.
    CsrfFailed,
    NotFound,
    MethodNotAllowed,
    /// The request conflicts with the current state (see `message`).
    Conflict,
    /// `If-Match` names a revision or version that is no longer current. `current_revision`
    /// (findings) or `current_version` (users) carries the current one.
    RevisionConflict,
    /// The configuration changed since `base_revision`; `current_revision` carries the current one.
    ConfigConflict,
    /// The finding lifecycle does not allow this transition from the current status.
    InvalidTransition,
    /// `If-Match` is required on this write.
    PreconditionRequired,
    PayloadTooLarge,
    UnsupportedMediaType,
    /// Too many requests; see `retry_after_seconds` and the `Retry-After` header.
    RateLimited,
    /// First-run setup has already been completed.
    SetupComplete,
    /// First-run setup needs the one-time setup token supplied by the runtime (on every
    /// listener, loopback included); also returned when the token expired or was used.
    SetupTokenRequired,
    /// The request's `Host` is not one this server answers to (DNS-rebinding defence): 421.
    HostNotAllowed,
    /// The change would leave no enabled administrator.
    LastAdministrator,
    UsernameTaken,
    /// The password does not meet the policy (see `message`).
    WeakPassword,
    /// The `Idempotency-Key` was used before with a different request.
    IdempotencyKeyReused,
    /// A request with this `Idempotency-Key` is still being processed.
    IdempotencyInProgress,
    /// The request with this `Idempotency-Key` was processed, but its response cannot be
    /// replayed (it contained a secret that is shown only once).
    IdempotencyReplayUnavailable,
    /// Too many concurrent live streams for this identity.
    TooManyStreams,
    /// The dead-lettered delivery could not be retried (see `message`).
    DeliveryNotRetryable,
    /// The runtime does not support this operation (or the feature is not available).
    NotSupported,
    /// The escalation is no longer awaiting approval (see `current_decision`).
    EscalationNotPending,
    /// The change widens egress; repeat it with `confirm_egress_widening: true` (see
    /// `egress_widening`).
    EgressConfirmationRequired,
    /// The evidence record was deleted by retention: `evidence_expired` says when and why
    /// (410).
    EvidenceExpired,
    /// A dependency (the runtime, the store) is temporarily unavailable.
    Unavailable,
    /// The request took too long.
    Timeout,
    /// An unexpected internal error. Details are in the server log under `request_id`.
    Internal,
}

/// One invalid input field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct FieldError {
    /// JSON path or parameter name, e.g. `password` or `definition.endpoint`.
    pub path: String,
    pub message: String,
}

/// Body of every error response.
#[derive(Debug, Clone, Serialize, ToSchema)]
#[schema(example = json!({"code": "revision_conflict", "message": "the finding changed since revision 3", "request_id": "req_0193b2a4c1d27e8f9a0b1c2d3e4f5a6b", "current_revision": 5, "changes_since": [{"revision": 4, "change": "updated", "actor": "engine"}, {"revision": 5, "change": "status_changed", "actor": "operator"}]}))]
pub struct ErrorBody {
    pub code: ErrorCode,
    /// Human-readable, safe to display. Never contains internal details or secrets.
    pub message: String,
    /// Correlates with server logs and audit records. Also sent as the `X-Request-Id` header.
    pub request_id: String,
    /// Invalid input fields.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<FieldError>,
    /// Current finding revision (412 `revision_conflict` on findings) or configuration
    /// revision (409 `config_conflict`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_revision: Option<u64>,
    /// Current user version (412 `revision_conflict` on users).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_version: Option<u64>,
    /// On a finding `revision_conflict`: the revisions written since the revision the client
    /// read, so the client can say what changed (for example "updated by the engine").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changes_since: Option<Vec<crate::dto::RevisionChangeSummary>>,
    /// On 409 `escalation_not_pending`: the escalation's current decision, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_decision: Option<String>,
    /// On 409 `egress_confirmation_required`: the egress-widening changes to confirm.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_widening: Option<Vec<crate::analysis::EgressWidening>>,
    /// On 410 `evidence_expired`: the record's tombstone (when, under which policy, why).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_expired: Option<crate::dto::EvidenceTombstoneView>,
    /// Seconds to wait before retrying (429, 503).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_after_seconds: Option<u64>,
    /// Structured validation result (422 `validation_failed` on configuration writes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub validation: Option<ValidationReport>,
}

#[derive(Debug, Clone)]
pub struct ApiError(Box<ApiErrorInner>);

impl std::ops::Deref for ApiError {
    type Target = ApiErrorInner;
    fn deref(&self) -> &ApiErrorInner {
        &self.0
    }
}

impl std::ops::DerefMut for ApiError {
    fn deref_mut(&mut self) -> &mut ApiErrorInner {
        &mut self.0
    }
}

/// The content of an [`ApiError`].
#[derive(Debug, Clone)]
pub struct ApiErrorInner {
    pub status: StatusCode,
    pub code: ErrorCode,
    pub message: String,
    pub fields: Vec<FieldError>,
    pub current_revision: Option<u64>,
    pub current_version: Option<u64>,
    pub changes_since: Option<Vec<crate::dto::RevisionChangeSummary>>,
    pub current_decision: Option<String>,
    pub egress_widening: Option<Vec<crate::analysis::EgressWidening>>,
    pub evidence_expired: Option<crate::dto::EvidenceTombstoneView>,
    pub retry_after_seconds: Option<u64>,
    pub validation: Option<ValidationReport>,
}

impl ApiError {
    pub fn new(status: StatusCode, code: ErrorCode, message: impl Into<String>) -> Self {
        Self(Box::new(ApiErrorInner {
            status,
            code,
            message: message.into(),
            fields: Vec::new(),
            current_revision: None,
            current_version: None,
            changes_since: None,
            retry_after_seconds: None,
            validation: None,
            current_decision: None,
            egress_widening: None,
            evidence_expired: None,
        }))
    }

    pub fn bad_request(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, ErrorCode::BadRequest, message)
    }

    pub fn invalid_field(path: impl Into<String>, message: impl Into<String>) -> Self {
        let message = message.into();
        let mut e = Self::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            ErrorCode::ValidationFailed,
            message.clone(),
        );
        e.fields.push(FieldError {
            path: path.into(),
            message,
        });
        e
    }

    pub fn unauthenticated() -> Self {
        Self::new(
            StatusCode::UNAUTHORIZED,
            ErrorCode::Unauthenticated,
            "authentication required",
        )
    }

    pub fn forbidden() -> Self {
        Self::new(
            StatusCode::FORBIDDEN,
            ErrorCode::Forbidden,
            "not permitted for this role or token scope",
        )
    }

    pub fn csrf() -> Self {
        Self::new(
            StatusCode::FORBIDDEN,
            ErrorCode::CsrfFailed,
            "missing or invalid CSRF token",
        )
    }

    pub fn not_found(what: &str) -> Self {
        Self::new(
            StatusCode::NOT_FOUND,
            ErrorCode::NotFound,
            format!("{what} not found"),
        )
    }

    pub fn conflict(code: ErrorCode, message: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, code, message)
    }

    pub fn precondition_required() -> Self {
        Self::new(
            StatusCode::PRECONDITION_REQUIRED,
            ErrorCode::PreconditionRequired,
            "this write requires an If-Match header with the revision you read",
        )
    }

    pub fn rate_limited(retry_after: u64) -> Self {
        let mut e = Self::new(
            StatusCode::TOO_MANY_REQUESTS,
            ErrorCode::RateLimited,
            "too many requests",
        );
        e.retry_after_seconds = Some(retry_after.max(1));
        e
    }

    pub fn unavailable(message: impl Into<String>) -> Self {
        Self::new(
            StatusCode::SERVICE_UNAVAILABLE,
            ErrorCode::Unavailable,
            message,
        )
    }

    /// An internal failure.
    pub fn internal(cause: impl std::fmt::Display) -> Self {
        tracing::error!(target: "sfd_api", error = %cause, "internal error");
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            ErrorCode::Internal,
            "internal error",
        )
    }

    /// Attaches the message to an input field.
    pub fn field(mut self, path: &str) -> Self {
        let message = self.message.clone();
        self.fields.push(FieldError {
            path: path.into(),
            message,
        });
        self
    }

    pub fn with_current_revision(mut self, revision: u64) -> Self {
        self.current_revision = Some(revision);
        self
    }

    pub fn into_body(self, request_id: String) -> ErrorBody {
        let e = *self.0;
        ErrorBody {
            code: e.code,
            message: e.message,
            request_id,
            fields: e.fields,
            current_revision: e.current_revision,
            current_version: e.current_version,
            changes_since: e.changes_since,
            retry_after_seconds: e.retry_after_seconds,
            validation: e.validation,
            current_decision: e.current_decision,
            egress_widening: e.egress_widening,
            evidence_expired: e.evidence_expired,
        }
    }

    pub fn from_status(status: StatusCode) -> Self {
        let (code, message) = match status {
            StatusCode::NOT_FOUND => (ErrorCode::NotFound, "not found"),
            StatusCode::METHOD_NOT_ALLOWED => (ErrorCode::MethodNotAllowed, "method not allowed"),
            StatusCode::PAYLOAD_TOO_LARGE => (ErrorCode::PayloadTooLarge, "request body too large"),
            StatusCode::UNSUPPORTED_MEDIA_TYPE => (
                ErrorCode::UnsupportedMediaType,
                "expected Content-Type: application/json",
            ),
            StatusCode::UNAUTHORIZED => (ErrorCode::Unauthenticated, "authentication required"),
            StatusCode::FORBIDDEN => (ErrorCode::Forbidden, "forbidden"),
            StatusCode::REQUEST_TIMEOUT | StatusCode::GATEWAY_TIMEOUT => {
                (ErrorCode::Timeout, "request timed out")
            }
            StatusCode::TOO_MANY_REQUESTS => (ErrorCode::RateLimited, "too many requests"),
            StatusCode::SERVICE_UNAVAILABLE => (ErrorCode::Unavailable, "temporarily unavailable"),
            StatusCode::UNPROCESSABLE_ENTITY => (ErrorCode::ValidationFailed, "invalid request"),
            s if s.is_client_error() => (ErrorCode::BadRequest, "bad request"),
            _ => (ErrorCode::Internal, "internal error"),
        };
        Self::new(status, code, message)
    }
}

/// Marker extension: the response body is (or will be rendered as) the uniform error format.
#[derive(Debug, Clone)]
pub(crate) struct PendingError(pub Arc<ApiError>);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let status = self.status;
        let retry = self.retry_after_seconds;
        let mut resp = (
            status,
            [(header::CONTENT_TYPE, "application/json")],
            "{\"code\":\"internal\",\"message\":\"internal error\",\"request_id\":\"\"}",
        )
            .into_response();
        if let Some(r) = retry
            && let Ok(v) = HeaderValue::from_str(&r.to_string())
        {
            resp.headers_mut().insert(header::RETRY_AFTER, v);
        }
        resp.extensions_mut().insert(PendingError(Arc::new(self)));
        resp
    }
}

pub type ApiResult<T> = Result<T, ApiError>;

impl From<sfd_state::StateError> for ApiError {
    fn from(e: sfd_state::StateError) -> Self {
        use sfd_state::StateError as S;
        match e {
            S::NotFound { kind, .. } => ApiError::not_found(kind),
            S::LastAdministrator => ApiError::conflict(
                ErrorCode::LastAdministrator,
                "refused: this would leave no enabled administrator",
            ),
            S::UsernameTaken(_) => {
                ApiError::conflict(ErrorCode::UsernameTaken, "username is already taken")
            }
            S::SetupAlreadyDone => {
                ApiError::conflict(ErrorCode::SetupComplete, "setup is already complete")
            }
            S::UserVersionConflict { actual, .. } => {
                let mut e = ApiError::new(
                    StatusCode::PRECONDITION_FAILED,
                    ErrorCode::RevisionConflict,
                    "the user changed since you read it",
                );
                e.current_version = Some(actual);
                e
            }
            S::RevisionConflict { actual, .. } => {
                let mut e = ApiError::conflict(
                    ErrorCode::ConfigConflict,
                    "the configuration changed since base_revision",
                );
                e.current_revision = actual;
                e
            }
            S::InvalidRecord(msg) => {
                // Storage validation messages describe the caller's input (never internals).
                ApiError::new(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    ErrorCode::ValidationFailed,
                    sanitize_message(&msg),
                )
            }
            other => ApiError::internal(other),
        }
    }
}

/// Bounds a message that may echo user input: one line, no control characters, 300 chars.
pub(crate) fn sanitize_message(msg: &str) -> String {
    let msg = &crate::redact::redact_text_urls(msg);
    let mut out: String = msg
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(300)
        .collect();
    if msg.chars().count() > 300 {
        out.push('…');
    }
    out
}
