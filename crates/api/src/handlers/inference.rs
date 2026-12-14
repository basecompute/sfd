//! `/v1/inference/*`, through the [`crate::analysis::AnalysisPlane`].

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::Extension;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::Response;
use serde_json::{Value, json};
use sfd_contracts::common::TimeRange;
use sfd_state::{InferenceUsage, UsageAggregation, UsageFilter, UsageGroupBy};

use crate::analysis::{
    AnalysisPlane, InferenceApplyOutcome, InferenceChange, InferenceProposal, simulate,
};
use crate::auth::Principal;
use crate::dto_analysis::*;
use crate::error::{ApiError, ApiResult, ErrorCode, FieldError};
use crate::handlers::config::{author, begin_pending, check_no_plaintext, recover};
use crate::handlers::{ApiJson, OptionalJson, bound_text, control};
use crate::middleware::{RequestCtx, check_limit, json_response};
use crate::redact::redact;
use crate::state::AppState;
use crate::write::IdempotencyCtx;

/// Role names reserved for the roles SFD synthesises for escalation stages.
pub const RESERVED_ROLE_PREFIX: &str = "sfd-esc-";

/// The plane, when the inference gateway exists.
pub fn inference(state: &AppState) -> ApiResult<Arc<dyn AnalysisPlane>> {
    state
        .analysis()
        .filter(|p| p.inference_available())
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::NOT_IMPLEMENTED,
                ErrorCode::NotSupported,
                "inference is not available in this deployment",
            )
        })
}

fn check_id(id: &str) -> ApiResult<()> {
    let ok = !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    if ok {
        Ok(())
    } else {
        Err(ApiError::not_found("inference object"))
    }
}

fn values<T: serde::Serialize>(items: &[T]) -> ApiResult<Vec<Value>> {
    items
        .iter()
        .map(|i| serde_json::to_value(i).map_err(ApiError::internal))
        .collect()
}

pub async fn list_providers(State(state): State<AppState>) -> ApiResult<Response> {
    let plane = inference(&state)?;
    let items = values(&control(&state, plane.providers()).await?)?
        .iter()
        .map(redact)
        .collect();
    Ok(json_response(StatusCode::OK, &ProviderList { items }))
}

pub async fn get_provider(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    let plane = inference(&state)?;
    check_id(&id)?;
    let p = control(&state, plane.providers())
        .await?
        .into_iter()
        .find(|p| p.id == id)
        .ok_or_else(|| ApiError::not_found("provider"))?;
    let p = redact(&serde_json::to_value(&p).map_err(ApiError::internal)?);
    Ok(json_response(StatusCode::OK, &p))
}

pub async fn list_roles(State(state): State<AppState>) -> ApiResult<Response> {
    let plane = inference(&state)?;
    let items = values(&control(&state, plane.roles()).await?)?;
    Ok(json_response(StatusCode::OK, &RoleList { items }))
}

async fn document(state: &AppState, plane: &Arc<dyn AnalysisPlane>) -> ApiResult<Value> {
    Ok(control(state, plane.inference_config()).await?.document)
}

pub async fn list_policies(State(state): State<AppState>) -> ApiResult<Response> {
    let plane = inference(&state)?;
    let doc = redact(&document(&state, &plane).await?);
    let items = doc
        .get("policies")
        .and_then(Value::as_object)
        .map(|m| {
            m.iter()
                .map(|(id, d)| NamedDefinition {
                    id: id.clone(),
                    definition: d.clone(),
                })
                .collect()
        })
        .unwrap_or_default();
    Ok(json_response(
        StatusCode::OK,
        &NamedDefinitionList { items },
    ))
}

pub async fn list_escalation_policies(State(state): State<AppState>) -> ApiResult<Response> {
    let plane = inference(&state)?;
    let doc = redact(&document(&state, &plane).await?);
    let def = doc.get("escalation").cloned().unwrap_or_else(|| json!({}));
    Ok(json_response(
        StatusCode::OK,
        &NamedDefinitionList {
            items: vec![NamedDefinition {
                id: "default".into(),
                definition: def,
            }],
        },
    ))
}

pub async fn config(State(state): State<AppState>) -> ApiResult<Response> {
    let plane = inference(&state)?;
    let mut c = control(&state, plane.inference_config()).await?;
    c.document = redact(&c.document);
    Ok(json_response(StatusCode::OK, &c))
}

struct Write {
    base_revision: Option<u64>,
    change: InferenceChange,
    comment: Option<String>,
    dry_run: bool,
    confirm: bool,
}

async fn write(
    state: &AppState,
    principal: &Principal,
    ctx: Option<&RequestCtx>,
    idem: Option<&IdempotencyCtx>,
    w: Write,
) -> ApiResult<Response> {
    let plane = inference(state)?;
    let payload = match &w.change {
        InferenceChange::PatchProvider { patch, .. } => ("patch", patch),
        InferenceChange::PutProvider { definition, .. }
        | InferenceChange::PutRole { definition, .. }
        | InferenceChange::PutPolicy { definition, .. }
        | InferenceChange::PutEscalationPolicy { definition, .. } => ("definition", definition),
    };
    check_no_plaintext(payload.0, payload.1)?;
    // `sfd-esc-*` role names are reserved for the roles SFD synthesises for escalation stages;
    // user-written documents must not define them.
    if let InferenceChange::PutRole { id, .. } = &w.change
        && id.starts_with(RESERVED_ROLE_PREFIX)
    {
        return Err(ApiError::invalid_field(
            "id",
            format!(
                "role names starting with {RESERVED_ROLE_PREFIX} are reserved for escalation stages"
            ),
        ));
    }
    let author = author(principal, w.comment, ctx)?;
    let current = document(state, &plane).await?;
    let next = simulate(&current, &w.change);
    let widening = crate::widening::analyse(
        state,
        &serde_json::json!({"inference": current}),
        &serde_json::json!({"inference": next}),
    )
    .await?;
    let changes = crate::redact::diff(&redact(&current), &redact(&next), 500);
    let proposal = InferenceProposal {
        base_revision: w.base_revision,
        change: w.change,
    };
    let report = control(state, plane.validate_inference(&proposal)).await?;
    let report_value = redact(&serde_json::to_value(&report).map_err(ApiError::internal)?);
    if w.dry_run {
        return Ok(json_response(
            StatusCode::OK,
            &InferenceWriteResult {
                dry_run: true,
                report: report_value,
                egress_widening: widening,
                changes,
                applied: None,
            },
        ));
    }
    if !report.valid {
        let mut e = ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            ErrorCode::ValidationFailed,
            "the inference change is invalid",
        );
        e.fields = report
            .errors
            .iter()
            .take(50)
            .map(|i| FieldError {
                path: bound_text(&i.path),
                message: bound_text(&i.message),
            })
            .collect();
        return Err(e);
    }
    crate::widening::require(&widening, w.confirm)?;
    begin_pending(state, idem, w.base_revision).await?;
    let applied = match control(state, plane.apply_inference(&proposal, &author)).await {
        Ok(o) => o,
        Err(e) => match recover(state, principal, idem, w.base_revision, &e).await? {
            Some(o) => InferenceApplyOutcome {
                revision: o.revision,
                activation: o.activation,
                message: o.message,
                warnings: Vec::new(),
            },
            None => return Err(e),
        },
    };
    crate::widening::audit(
        state,
        &principal.actor(),
        "inference",
        Some(applied.revision),
        ctx.map(|c| c.request_id.clone()),
        &widening,
    )
    .await;
    Ok(json_response(
        StatusCode::OK,
        &InferenceWriteResult {
            dry_run: false,
            report: report_value,
            egress_widening: widening,
            changes,
            applied: Some(applied),
        },
    ))
}

pub async fn create_provider(
    State(state): State<AppState>,
    Extension(principal): Extension<Arc<Principal>>,
    ctx: Option<Extension<RequestCtx>>,
    idem: Option<Extension<IdempotencyCtx>>,
    ApiJson(req): ApiJson<ProviderCreateRequest>,
) -> ApiResult<Response> {
    check_id(&req.id)
        .map_err(|_| ApiError::invalid_field("id", "1-64 characters of [A-Za-z0-9._-]"))?;
    if control(&state, inference(&state)?.providers())
        .await?
        .iter()
        .any(|p| p.id == req.id)
    {
        return Err(ApiError::conflict(
            ErrorCode::Conflict,
            "a provider with this id exists; use PATCH",
        ));
    }
    write(
        &state,
        &principal,
        ctx.as_ref().map(|c| &c.0),
        idem.as_ref().map(|c| &c.0),
        Write {
            base_revision: req.base_revision,
            change: InferenceChange::PutProvider {
                id: req.id,
                definition: req.definition,
            },
            comment: req.comment,
            dry_run: req.dry_run,
            confirm: req.confirm_egress_widening,
        },
    )
    .await
}

pub async fn patch_provider(
    State(state): State<AppState>,
    Extension(principal): Extension<Arc<Principal>>,
    ctx: Option<Extension<RequestCtx>>,
    idem: Option<Extension<IdempotencyCtx>>,
    Path(id): Path<String>,
    ApiJson(req): ApiJson<ProviderPatchRequest>,
) -> ApiResult<Response> {
    check_id(&id)?;
    if !req.patch.is_object() {
        return Err(ApiError::invalid_field("patch", "patch must be an object"));
    }
    write(
        &state,
        &principal,
        ctx.as_ref().map(|c| &c.0),
        idem.as_ref().map(|c| &c.0),
        Write {
            base_revision: req.base_revision,
            change: InferenceChange::PatchProvider {
                id,
                patch: req.patch,
            },
            comment: req.comment,
            dry_run: req.dry_run,
            confirm: req.confirm_egress_widening,
        },
    )
    .await
}

macro_rules! put_handler {
    ($name:ident, $variant:ident) => {
        pub async fn $name(
            State(state): State<AppState>,
            Extension(principal): Extension<Arc<Principal>>,
            ctx: Option<Extension<RequestCtx>>,
            idem: Option<Extension<IdempotencyCtx>>,
            Path(id): Path<String>,
            ApiJson(req): ApiJson<InferencePutRequest>,
        ) -> ApiResult<Response> {
            check_id(&id)?;
            write(
                &state,
                &principal,
                ctx.as_ref().map(|c| &c.0),
                idem.as_ref().map(|c| &c.0),
                Write {
                    base_revision: req.base_revision,
                    change: InferenceChange::$variant {
                        id,
                        definition: req.definition,
                    },
                    comment: req.comment,
                    dry_run: req.dry_run,
                    confirm: req.confirm_egress_widening,
                },
            )
            .await
        }
    };
}

put_handler!(put_role, PutRole);
put_handler!(put_policy, PutPolicy);
put_handler!(put_escalation_policy, PutEscalationPolicy);

pub async fn validate(
    State(state): State<AppState>,
    Extension(principal): Extension<Arc<Principal>>,
    ctx: Option<Extension<RequestCtx>>,
    ApiJson(p): ApiJson<InferenceProposal>,
) -> ApiResult<Response> {
    write(
        &state,
        &principal,
        ctx.as_ref().map(|c| &c.0),
        None,
        Write {
            base_revision: p.base_revision,
            change: p.change,
            comment: None,
            dry_run: true,
            confirm: false,
        },
    )
    .await
}

fn check(r: &Result<String, String>) -> CheckResult {
    match r {
        Ok(m) => CheckResult {
            ok: true,
            message: bound_text(m),
        },
        Err(m) => CheckResult {
            ok: false,
            message: bound_text(m),
        },
    }
}

pub async fn test_provider(
    State(state): State<AppState>,
    Extension(principal): Extension<Arc<Principal>>,
    Path(id): Path<String>,
    OptionalJson(req): OptionalJson<ProviderTestRequest>,
) -> ApiResult<Response> {
    let plane = inference(&state)?;
    check_id(&id)?;
    check_limit(&state.limiters.expensive, &principal.key(), &state)?;
    if let Some(d) = &req.definition {
        check_no_plaintext("definition", d)?;
    }
    let r = match (&req.definition, req.confirm_send_credential) {
        (Some(d), true) => {
            let endpoint = d
                .get("endpoint")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let origin = crate::redact::redact_url(endpoint)
                .split(['?', '#'])
                .next()
                .unwrap_or_default()
                .to_owned();
            if let Err(e) = crate::audit::append(
                &state,
                &principal.actor(),
                "inference.provider_test_credential_confirmed",
                &format!("inference/providers/{id}"),
                json!({"destination": origin}),
            )
            .await
            {
                tracing::error!(target: "sfd_api", error = %e, "provider test audit failed");
            }
            control(&state, plane.test_provider_with_credential(&id, d)).await?
        }
        (None, true) => {
            return Err(ApiError::invalid_field(
                "confirm_send_credential",
                "applies to a proposed definition only",
            ));
        }
        (d, false) => control(&state, plane.test_provider(&id, d.as_ref())).await?,
    };
    let models: BTreeMap<String, Value> = r
        .models
        .iter()
        .map(|(m, res)| {
            let v = match res {
                Ok(c) => json!({"ok": true, "capabilities": c}),
                Err(e) => json!({"ok": false, "message": bound_text(e)}),
            };
            (m.clone(), v)
        })
        .collect();
    Ok(json_response(
        StatusCode::OK,
        &ProviderTestResult {
            provider: r.provider.clone(),
            egress: check(&r.egress),
            health: check(&r.health),
            models,
            generation: r.generation.as_ref().map(check),
            credential: redact(&serde_json::to_value(&r.credential).map_err(ApiError::internal)?),
        },
    ))
}

pub async fn usage(
    State(state): State<AppState>,
    Query(q): Query<UsageParams>,
) -> ApiResult<Response> {
    let plane = inference(&state)?;
    let now = state.now();
    let to = q.to.unwrap_or(now);
    let from = q.from.unwrap_or(to - chrono::Duration::hours(24));
    if from >= to || to - from > chrono::Duration::days(90) {
        return Err(ApiError::invalid_field(
            "from",
            "the range must be 0-90 days",
        ));
    }
    let span = (to - from).num_seconds().max(1);
    let bucket = match q.bucket_seconds {
        Some(b) if !(60..=86_400).contains(&b) => {
            return Err(ApiError::invalid_field(
                "bucket_seconds",
                "bucket_seconds must be 60-86400",
            ));
        }
        Some(b) => i64::from(b),
        None => (((span + 47) / 48 + 59) / 60 * 60).max(60),
    };
    if (span + bucket - 1) / bucket > sfd_state::MAX_OVERVIEW_BUCKETS {
        return Err(ApiError::invalid_field(
            "bucket_seconds",
            "at most 500 buckets",
        ));
    }
    let group = q.group_by.unwrap_or_default();
    let agg = UsageAggregation {
        range: TimeRange::new(from, to)
            .map_err(|_| ApiError::invalid_field("from", "invalid range"))?,
        bucket: chrono::Duration::seconds(bucket),
        group_by: match group {
            UsageGroup::Provider => UsageGroupBy::Provider,
            UsageGroup::Role => UsageGroupBy::Role,
            UsageGroup::Model => UsageGroupBy::Model,
        },
        filter: UsageFilter {
            provider_id: q
                .provider
                .map(|p| {
                    sfd_contracts::ProviderId::new(p)
                        .map_err(|_| ApiError::invalid_field("provider", "invalid provider id"))
                })
                .transpose()?,
            model: q.model,
            role: q.role,
            scope: None,
            outcome: None,
        },
    };
    let summary = {
        let mut db = state.store.read().await?;
        InferenceUsage::aggregate(&mut db, state.tenant(), &agg).await?
    };
    let budget = if plane.investigations_available() {
        control(
            &state,
            plane.investigation_metrics(TimeRange::new(from, to).expect("checked")),
        )
        .await
        .ok()
        .map(|m| HostedBudget {
            spent_today: m.hosted_spend_today_usd_micros,
            limit_today: m.hosted_limit_today_usd_micros,
            utilisation: m.hosted_budget_utilisation,
        })
    } else {
        None
    };
    Ok(json_response(
        StatusCode::OK,
        &InferenceUsageResponse {
            from,
            to,
            bucket_seconds: u32::try_from(bucket).unwrap_or(u32::MAX),
            group_by: group,
            usage: with_pricing(serde_json::to_value(&summary).map_err(ApiError::internal)?),
            budget,
        },
    ))
}

fn with_pricing(mut usage: Value) -> Value {
    usage["pricing_counted"] = json!(true);
    if let Some(buckets) = usage.get_mut("buckets").and_then(Value::as_array_mut) {
        for b in buckets {
            if let Some(o) = b.as_object_mut() {
                let priced = o.remove("priced_cost").unwrap_or(Value::Null);
                o.insert("estimated_cost".into(), priced);
            }
        }
    }
    usage
}

pub async fn health(State(state): State<AppState>) -> ApiResult<Response> {
    let plane = inference(&state)?;
    let runtime = control(&state, plane.inference_runtime()).await?;
    let providers: serde_json::Map<String, Value> = control(&state, plane.providers())
        .await?
        .into_iter()
        .map(|p| {
            let v = json!({"trust_zone": p.trust_zone, "enabled": p.enabled, "revoked": p.revoked});
            (p.id, v)
        })
        .collect();
    Ok(json_response(
        StatusCode::OK,
        &InferenceHealthResponse {
            runtime,
            providers: Value::Object(providers),
        },
    ))
}
