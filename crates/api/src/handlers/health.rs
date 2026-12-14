//! `/v1/health`, `/metrics`, `/v1/openapi.json`, and the `/v1/events` placeholder.

use std::sync::Arc;

use axum::Extension;
use axum::extract::State;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use sfd_state::{Role, Users};

use crate::auth::{Identity, Principal};
use crate::dto::HealthResponse;
use crate::error::{ApiError, ApiResult};
use crate::handlers::control_infallible;
use crate::middleware::json_response;
use crate::state::AppState;

/// Unauthenticated: liveness and whether setup is complete.
pub async fn get(
    State(state): State<AppState>,
    identity: Option<Extension<Identity>>,
) -> ApiResult<Response> {
    let setup_complete = {
        let mut db = state.store.read().await?;
        Users::has_users(&mut db, state.tenant()).await?
    };
    let principal = identity.as_ref().and_then(|i| i.0.principal().cloned());
    let may_read = principal.as_ref().is_some_and(|p| match p {
        Principal::User { .. } => true,
        Principal::Token { token, .. } => crate::access::Access::viewer(crate::access::VIEW_READ)
            .allows_scopes(token.scopes.iter()),
    });
    let mut coverage_gaps = None;
    let report = if may_read {
        let mut r = control_infallible(&state, state.control.health()).await?;
        let role = principal.as_ref().map(|p| p.effective_role());
        if role.is_some_and(|r| r.satisfies(Role::Operator)) {
            coverage_gaps = r
                .detail
                .as_ref()
                .and_then(|d| d.get("coverage_gaps"))
                .and_then(|g| {
                    serde_json::from_value::<Vec<crate::dto::CoverageGapView>>(g.clone()).ok()
                })
                .map(|gaps| {
                    gaps.into_iter()
                        .map(|mut g| {
                            g.reason = crate::handlers::bound_text(&g.reason);
                            g
                        })
                        .collect()
                });
        }
        if principal.as_ref().map(|p| p.effective_role()) != Some(Role::Administrator) {
            r.detail = None;
        } else if let Some(d) = &r.detail {
            r.detail = Some(crate::redact::redact(d));
        }
        r.problems = r
            .problems
            .iter()
            .map(|p| crate::handlers::bound_text(&crate::redact::redact_text_urls(p)))
            .collect();
        r.problem_details = bound_problems(&r.problem_details);
        let admin = principal.as_ref().map(|p| p.effective_role()) == Some(Role::Administrator);
        if !admin {
            restrict_worker_text(&mut r.problems, &mut r.problem_details, &mut r.components);
        }
        if admin {
            r.problem_details
                .extend(unbound_ingest_tokens(&state).await?);
        }
        Some(r)
    } else {
        None
    };
    Ok(json_response(
        StatusCode::OK,
        &HealthResponse {
            live: true,
            setup_complete,
            report,
            coverage_gaps,
        },
    ))
}

const PLUGIN_KINDS: &[&str] = &[
    "plugin_worker",
    "worker",
    "plugin",
    "detector",
    "correlator",
    "intel",
    "companion",
];

pub fn restrict_worker_text(
    problems: &mut Vec<String>,
    details: &mut [crate::control::HealthProblem],
    components: &mut [crate::control::ComponentHealth],
) {
    let mut hidden: Vec<String> = Vec::new();
    for c in components.iter_mut() {
        if PLUGIN_KINDS.contains(&c.kind.as_str()) {
            hidden.extend(c.message.take());
            hidden.extend(c.last_error.take());
        }
    }
    for d in details.iter_mut() {
        if d.detail_restricted || d.kind.starts_with("plugin.") {
            let fixed = if d.kind.starts_with("plugin.") {
                "A detector worker is down or failing (details are shown to administrators)."
                    .to_owned()
            } else {
                format!(
                    "{} (details are shown to administrators).",
                    crate::control::HEALTH_PROBLEM_KINDS
                        .iter()
                        .find(|(k, _)| *k == d.kind)
                        .map_or("A component reports a problem.", |(_, text)| *text)
                        .trim_end_matches('.')
                )
            };
            hidden.push(std::mem::replace(&mut d.message, fixed));
            d.detail_restricted = true;
        }
    }
    let leaks = |p: &str| {
        hidden
            .iter()
            .filter(|h| !h.trim().is_empty())
            .any(|h| p.contains(h.as_str()) || h.contains(p))
    };
    let before = problems.len();
    problems.retain(|p| !leaks(p));
    if problems.len() < before {
        problems.push(
            "A detector worker or plugin reports a problem (details are shown to administrators)."
                .into(),
        );
    }
}

pub fn bound_problems(p: &[crate::control::HealthProblem]) -> Vec<crate::control::HealthProblem> {
    p.iter()
        .take(200)
        .map(|p| crate::control::HealthProblem {
            kind: p
                .kind
                .chars()
                .take(64)
                .map(|c| if c.is_control() { '_' } else { c })
                .collect(),
            severity: p.severity,
            subject: p
                .subject
                .as_deref()
                .map(|s| crate::handlers::bound_text(&crate::redact::redact_text_urls(s))),
            message: crate::handlers::bound_text(&crate::redact::redact_text_urls(&p.message)),
            since: p.since,
            detail_restricted: p.detail_restricted,
        })
        .collect()
}

async fn unbound_ingest_tokens(
    state: &AppState,
) -> crate::error::ApiResult<Vec<crate::control::HealthProblem>> {
    let mut db = state.store.read().await?;
    let page = sfd_state::ServiceTokens::list(&mut db, state.tenant(), None, 200).await?;
    let now = state.now();
    let mut out = Vec::new();
    for t in page.items {
        let active = t.revoked_at.is_none() && t.expires_at.is_none_or(|e| e > now);
        if active
            && t.has_scope(sfd_state::TokenScope::Ingest)
            && sfd_state::ServiceTokens::details(&mut db, state.tenant(), &t.token_id)
                .await?
                .is_some_and(|d| d.source_ids.is_none())
        {
            out.push(crate::control::HealthProblem {
                kind: "config.unbound_ingest_token".into(),
                severity: crate::control::ProblemSeverity::Warning,
                subject: Some(t.token_id.clone()),
                message: format!(
                    "ingest token {} is not bound to a source and may write to any push source: revoke it and issue one bound to its sources",
                    crate::handlers::bound_text(&t.name)
                ),
                since: Some(t.created_at),
                detail_restricted: false,
            });
        }
    }
    Ok(out)
}

pub async fn metrics(
    State(state): State<AppState>,
    Extension(_principal): Extension<Arc<Principal>>,
) -> Response {
    let mut families = state.control.metrics();
    families.extend(state.metrics.families());
    (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        crate::metrics::render(&families),
    )
        .into_response()
}

pub async fn openapi(State(state): State<AppState>) -> Response {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/json")],
        state.openapi.clone(),
    )
        .into_response()
}

/// `POST /v1/events` when the runtime has no HTTP source to serve it.
pub async fn ingest_unavailable() -> ApiError {
    ApiError::unavailable("no HTTP ingestion source is configured")
}
