//! Sources, outputs, packs, monitors and configuration revisions, through the
//! [`crate::ControlPlane`].

use std::sync::Arc;

use axum::Extension;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::Response;
use serde_json::Value;
use sfd_state::ConfigRevisions;

use crate::auth::Principal;
use crate::control::{
    Activation, ApplyOutcome, ChangeAuthor, ConfigChange, ConfigProposal, ConfigTypeKind,
    SourceTestRequest, SyntheticCheckRequest, ValidationReport,
};
use crate::dto::{
    ConfigRevisionDetail, ConfigRevisionPage, ConfigRevisionSummaryView, ConfigTypeList,
    ConfigWriteResult, CreateResourceRequest, CurrentConfig, MonitorList, MonitorValidateRequest,
    OutputList, PackDisplay, PackDisplayList, PackDisplayMeta, PackList, PageParams,
    RollbackRequest, SourceList, UpdatePackRequest, UpdateResourceRequest,
};
use crate::error::ErrorCode;
use crate::error::{ApiError, ApiResult, FieldError};
use crate::handlers::{
    ApiJson, OptionalJson, bound_text, control, control_infallible, decode_cursor, encode_cursor,
    limit,
};
use crate::middleware::{RequestCtx, check_limit, json_response};
use crate::redact::{plaintext_secrets, redact};
use crate::state::AppState;
use crate::write::{IdempotencyCtx, Record, put_record};

fn check_id(id: &str) -> ApiResult<()> {
    if id.is_empty() || id.len() > 128 || id.chars().any(char::is_control) {
        return Err(ApiError::not_found("object"));
    }
    Ok(())
}

pub async fn list_sources(State(state): State<AppState>) -> ApiResult<Response> {
    let mut items = control(&state, state.control.sources()).await?;
    for s in &mut items {
        s.config = redact(&s.config);
        s.last_error = s
            .last_error
            .as_deref()
            .map(|e| bound_text(&crate::redact::redact_text_urls(e)));
    }
    Ok(json_response(StatusCode::OK, &SourceList { items }))
}

pub async fn get_source(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    check_id(&id)?;
    let mut s = control(&state, state.control.sources())
        .await?
        .into_iter()
        .find(|s| s.id == id)
        .ok_or_else(|| ApiError::not_found("source"))?;
    s.config = redact(&s.config);
    s.last_error = s
        .last_error
        .as_deref()
        .map(|e| bound_text(&crate::redact::redact_text_urls(e)));
    Ok(json_response(StatusCode::OK, &s))
}

pub async fn list_outputs(State(state): State<AppState>) -> ApiResult<Response> {
    let mut items = control(&state, state.control.outputs()).await?;
    for o in &mut items {
        o.config = redact(&o.config);
        o.routing = o.routing.as_ref().map(redact);
        o.last_error = o
            .last_error
            .as_deref()
            .map(|e| bound_text(&crate::redact::redact_text_urls(e)));
    }
    Ok(json_response(StatusCode::OK, &OutputList { items }))
}

pub async fn get_output(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    check_id(&id)?;
    let mut o = control(&state, state.control.outputs())
        .await?
        .into_iter()
        .find(|o| o.id == id)
        .ok_or_else(|| ApiError::not_found("output"))?;
    o.config = redact(&o.config);
    o.routing = o.routing.as_ref().map(redact);
    o.last_error = o
        .last_error
        .as_deref()
        .map(|e| bound_text(&crate::redact::redact_text_urls(e)));
    Ok(json_response(StatusCode::OK, &o))
}

pub async fn list_packs(State(state): State<AppState>) -> ApiResult<Response> {
    let mut items = control(&state, state.control.packs()).await?;
    for p in &mut items {
        p.config = p.config.as_ref().map(redact);
        p.display = typed_display(p.display.as_ref());
    }
    Ok(json_response(StatusCode::OK, &PackList { items }))
}

pub async fn get_pack(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    check_id(&id)?;
    let mut p = control(&state, state.control.packs())
        .await?
        .into_iter()
        .find(|p| p.id == id)
        .ok_or_else(|| ApiError::not_found("pack"))?;
    p.config = p.config.as_ref().map(redact);
    p.display = typed_display(p.display.as_ref());
    Ok(json_response(StatusCode::OK, &p))
}

fn typed_display(v: Option<&Value>) -> Option<Value> {
    v.and_then(PackDisplayMeta::from_value)
        .and_then(|d| serde_json::to_value(d).ok())
}

pub async fn list_monitors(State(state): State<AppState>) -> ApiResult<Response> {
    let mut items = control(&state, state.control.monitors()).await?;
    for m in &mut items {
        m.definition = redact(&m.definition);
    }
    Ok(json_response(StatusCode::OK, &MonitorList { items }))
}

pub async fn get_monitor(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    check_id(&id)?;
    let mut m = control(&state, state.control.monitors())
        .await?
        .into_iter()
        .find(|m| m.id == id)
        .ok_or_else(|| ApiError::not_found("monitor"))?;
    m.definition = redact(&m.definition);
    Ok(json_response(StatusCode::OK, &m))
}

pub(crate) fn author(
    principal: &Principal,
    comment: Option<String>,
    ctx: Option<&RequestCtx>,
) -> ApiResult<ChangeAuthor> {
    let comment = comment.unwrap_or_default();
    if comment.chars().count() > 500 {
        return Err(ApiError::invalid_field(
            "comment",
            "comment is at most 500 characters",
        ));
    }
    Ok(ChangeAuthor {
        actor: principal.actor(),
        display_name: principal.display_name(),
        comment: comment.chars().filter(|c| !c.is_control()).collect(),
        request_id: ctx.map(|c| c.request_id.clone()).unwrap_or_default(),
    })
}

/// Refuses plaintext values under secret-like keys (credentials must be `secret://` refs).
pub(crate) fn check_no_plaintext(field: &str, v: &Value) -> ApiResult<()> {
    if !v.is_object() {
        return Err(ApiError::invalid_field(
            field,
            format!("{field} must be a JSON object"),
        ));
    }
    let paths = plaintext_secrets(v);
    if paths.is_empty() {
        return Ok(());
    }
    let mut e = ApiError::invalid_field(
        field,
        "credentials must be secret references (secret://...), never plaintext values",
    );
    e.fields = paths
        .into_iter()
        .take(20)
        .map(|p| FieldError {
            path: format!("{field}{p}"),
            message: "use a secret:// reference".into(),
        })
        .collect();
    Err(e)
}

#[allow(clippy::too_many_arguments)]
async fn write(
    state: &AppState,
    principal: &Principal,
    ctx: Option<&RequestCtx>,
    idem: Option<&IdempotencyCtx>,
    base_revision: Option<u64>,
    changes: Vec<ConfigChange>,
    comment: Option<String>,
    dry_run: bool,
    confirm: bool,
) -> ApiResult<Response> {
    if changes.is_empty() {
        return Err(ApiError::invalid_field("changes", "nothing to change"));
    }
    let author = author(principal, comment, ctx)?;
    let proposal = ConfigProposal {
        base_revision,
        changes,
    };
    // A stale or future base never reaches `apply`: it is either the retry of a write this caller
    // already committed (answered from that revision) or 409.
    let report = match control(state, state.control.validate(&proposal)).await {
        Ok(r) => Some(r),
        Err(e) if !dry_run && e.code == ErrorCode::ConfigConflict => {
            return match recover(state, principal, idem, base_revision, &e).await? {
                Some(outcome) => {
                    let mut result = ConfigWriteResult {
                        dry_run: false,
                        report: outcome.report.clone(),
                        outputs: Vec::new(),
                        egress_widening: Vec::new(),
                        applied: Some(outcome),
                        recovered: true,
                    };
                    crate::redact::redact_report(&mut result.report);
                    if let Some(a) = result.applied.as_mut() {
                        crate::redact::redact_report(&mut a.report);
                    }
                    Ok(json_response(StatusCode::OK, &result))
                }
                None => Err(e),
            };
        }
        Err(e) => return Err(e),
    };
    if let Some(r) = &report
        && r.changes
            .iter()
            .any(|c| crate::redact::in_file_only_section(&c.path))
    {
        let before = crate::widening::base_document(state, base_revision).await?;
        let after = crate::widening::apply_diff(&before, &r.changes);
        let changed = crate::redact::file_only_changes(&before, &after);
        if !changed.is_empty() {
            return Err(crate::redact::file_only_refusal(&changed));
        }
    }
    let egress_widening = match &report {
        Some(r) => {
            let before = crate::widening::base_document(state, base_revision).await?;
            let after = crate::widening::apply_diff(&before, &r.changes);
            crate::widening::analyse(state, &before, &after).await?
        }
        None => Vec::new(),
    };
    let result = if dry_run {
        let report = report.expect("dry runs return on error");
        let touches_outputs = proposal.changes.iter().any(|c| {
            matches!(
                c,
                ConfigChange::CreateOutput { .. }
                    | ConfigChange::ReplaceOutput { .. }
                    | ConfigChange::SetOutputEnabled { .. }
            )
        });
        let outputs = if report.valid && touches_outputs {
            match control(state, state.control.describe_proposed_outputs(&proposal)).await {
                Ok(o) => o,
                Err(e) => {
                    tracing::warn!(target: "sfd_api", error = ?e, "describing proposed outputs failed");
                    Vec::new()
                }
            }
        } else {
            Vec::new()
        };
        ConfigWriteResult {
            dry_run: true,
            report,
            outputs,
            egress_widening,
            applied: None,
            recovered: false,
        }
    } else {
        crate::widening::require(&egress_widening, confirm)?;
        begin_pending(state, idem, base_revision).await?;
        match control(state, state.control.apply(&proposal, &author)).await {
            Ok(outcome) => ConfigWriteResult {
                dry_run: false,
                report: outcome.report.clone(),
                outputs: Vec::new(),
                egress_widening: egress_widening.clone(),
                applied: Some(outcome),
                recovered: false,
            },
            Err(e) => match recover(state, principal, idem, base_revision, &e).await? {
                Some(outcome) => ConfigWriteResult {
                    dry_run: false,
                    report: outcome.report.clone(),
                    outputs: Vec::new(),
                    egress_widening: egress_widening.clone(),
                    applied: Some(outcome),
                    recovered: true,
                },
                None => return Err(e),
            },
        }
    };
    let mut result = result;
    crate::redact::redact_report(&mut result.report);
    if let Some(a) = result.applied.as_mut() {
        crate::redact::redact_report(&mut a.report);
    }
    if let (Some(a), false) = (&result.applied, result.recovered) {
        crate::widening::audit(
            state,
            &principal.actor(),
            "config",
            Some(a.revision),
            ctx.map(|c| c.request_id.clone()),
            &result.egress_widening,
        )
        .await;
    }
    Ok(json_response(StatusCode::OK, &result))
}

#[derive(Clone, Copy)]
enum Kind {
    Source,
    Output,
    Monitor,
}

fn create_change(kind: Kind, definition: Value) -> ConfigChange {
    match kind {
        Kind::Source => ConfigChange::CreateSource { definition },
        Kind::Output => ConfigChange::CreateOutput { definition },
        Kind::Monitor => ConfigChange::CreateMonitor { definition },
    }
}

fn update_changes(kind: Kind, id: &str, req: &UpdateResourceRequest) -> Vec<ConfigChange> {
    let id = id.to_owned();
    let mut out = Vec::new();
    if let Some(d) = &req.definition {
        out.push(match kind {
            Kind::Source => ConfigChange::ReplaceSource {
                id: id.clone(),
                definition: d.clone(),
            },
            Kind::Output => ConfigChange::ReplaceOutput {
                id: id.clone(),
                definition: d.clone(),
            },
            Kind::Monitor => ConfigChange::ReplaceMonitor {
                id: id.clone(),
                definition: d.clone(),
            },
        });
    }
    if let Some(enabled) = req.enabled {
        out.push(match kind {
            Kind::Source => ConfigChange::SetSourceEnabled { id, enabled },
            Kind::Output => ConfigChange::SetOutputEnabled { id, enabled },
            Kind::Monitor => ConfigChange::SetMonitorEnabled { id, enabled },
        });
    }
    out
}

async fn create(
    state: AppState,
    principal: Arc<Principal>,
    ctx: Option<RequestCtx>,
    idem: Option<IdempotencyCtx>,
    kind: Kind,
    req: CreateResourceRequest,
) -> ApiResult<Response> {
    check_no_plaintext("definition", &req.definition)?;
    write(
        &state,
        &principal,
        ctx.as_ref(),
        idem.as_ref(),
        req.base_revision,
        vec![create_change(kind, req.definition)],
        req.comment,
        req.dry_run,
        req.confirm_egress_widening,
    )
    .await
}

async fn update(
    state: AppState,
    principal: Arc<Principal>,
    ctx: Option<RequestCtx>,
    idem: Option<IdempotencyCtx>,
    kind: Kind,
    id: String,
    req: UpdateResourceRequest,
) -> ApiResult<Response> {
    check_id(&id)?;
    if let Some(d) = &req.definition {
        check_no_plaintext("definition", d)?;
    }
    let changes = update_changes(kind, &id, &req);
    write(
        &state,
        &principal,
        ctx.as_ref(),
        idem.as_ref(),
        req.base_revision,
        changes,
        req.comment,
        req.dry_run,
        req.confirm_egress_widening,
    )
    .await
}

macro_rules! create_handler {
    ($name:ident, $kind:expr) => {
        pub async fn $name(
            State(state): State<AppState>,
            Extension(principal): Extension<Arc<Principal>>,
            ctx: Option<Extension<RequestCtx>>,
            idem: Option<Extension<IdempotencyCtx>>,
            ApiJson(req): ApiJson<CreateResourceRequest>,
        ) -> ApiResult<Response> {
            create(
                state,
                principal,
                ctx.map(|c| c.0),
                idem.map(|c| c.0),
                $kind,
                req,
            )
            .await
        }
    };
}

macro_rules! update_handler {
    ($name:ident, $kind:expr) => {
        pub async fn $name(
            State(state): State<AppState>,
            Extension(principal): Extension<Arc<Principal>>,
            ctx: Option<Extension<RequestCtx>>,
            idem: Option<Extension<IdempotencyCtx>>,
            Path(id): Path<String>,
            ApiJson(req): ApiJson<UpdateResourceRequest>,
        ) -> ApiResult<Response> {
            update(
                state,
                principal,
                ctx.map(|c| c.0),
                idem.map(|c| c.0),
                $kind,
                id,
                req,
            )
            .await
        }
    };
}

create_handler!(create_source, Kind::Source);
create_handler!(create_output, Kind::Output);
create_handler!(create_monitor, Kind::Monitor);
update_handler!(update_source, Kind::Source);
update_handler!(update_output, Kind::Output);
update_handler!(update_monitor, Kind::Monitor);

pub async fn update_pack(
    State(state): State<AppState>,
    Extension(principal): Extension<Arc<Principal>>,
    ctx: Option<Extension<RequestCtx>>,
    idem: Option<Extension<IdempotencyCtx>>,
    Path(id): Path<String>,
    ApiJson(req): ApiJson<UpdatePackRequest>,
) -> ApiResult<Response> {
    check_id(&id)?;
    if let Some(c) = &req.config {
        check_no_plaintext("config", c)?;
    }
    if req.enabled.is_none() && req.config.is_none() {
        return Err(ApiError::invalid_field("enabled", "nothing to change"));
    }
    let change = ConfigChange::SetPack {
        id,
        enabled: req.enabled,
        config: req.config,
    };
    write(
        &state,
        &principal,
        ctx.as_ref().map(|c| &c.0),
        idem.as_ref().map(|c| &c.0),
        req.base_revision,
        vec![change],
        req.comment,
        req.dry_run,
        req.confirm_egress_widening,
    )
    .await
}

pub async fn validate(
    State(state): State<AppState>,
    ApiJson(proposal): ApiJson<ConfigProposal>,
) -> ApiResult<Response> {
    if proposal.changes.is_empty() || proposal.changes.len() > 50 {
        return Err(ApiError::invalid_field("changes", "1-50 changes"));
    }
    for (i, c) in proposal.changes.iter().enumerate() {
        let v = serde_json::to_value(c).map_err(ApiError::internal)?;
        let paths = plaintext_secrets(&v);
        if !paths.is_empty() {
            return Err(ApiError::invalid_field(
                format!("changes/{i}"),
                "credentials must be secret references (secret://...), never plaintext values",
            ));
        }
    }
    let report = control(&state, state.control.validate(&proposal)).await?;
    let mut report = report;
    crate::redact::redact_report(&mut report);
    Ok(json_response(StatusCode::OK, &report))
}

pub async fn test_source(
    State(state): State<AppState>,
    Extension(principal): Extension<Arc<Principal>>,
    Path(id): Path<String>,
    OptionalJson(req): OptionalJson<SourceTestRequest>,
) -> ApiResult<Response> {
    check_id(&id)?;
    check_limit(&state.limiters.expensive, &principal.key(), &state)?;
    let req = SourceTestRequest {
        max_events: req.max_events.clamp(1, 50),
        timeout_seconds: req.timeout_seconds.clamp(1, 30),
    };
    let mut r = control(
        &state,
        state.control.test_source(&id, &req, &principal.actor()),
    )
    .await?;
    r.sample.truncate(50);
    r.message = bound_text(&r.message);
    Ok(json_response(StatusCode::OK, &r))
}

pub async fn test_output(
    State(state): State<AppState>,
    Extension(principal): Extension<Arc<Principal>>,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    check_id(&id)?;
    check_limit(&state.limiters.expensive, &principal.key(), &state)?;
    let mut r = control(&state, state.control.test_output(&id, &principal.actor())).await?;
    r.message = r.message.as_deref().map(bound_text);
    Ok(json_response(StatusCode::OK, &r))
}

pub async fn validate_monitor(
    State(state): State<AppState>,
    Path(id): Path<String>,
    OptionalJson(req): OptionalJson<MonitorValidateRequest>,
) -> ApiResult<Response> {
    check_id(&id)?;
    if let Some(d) = &req.definition {
        check_no_plaintext("definition", d)?;
    }
    let r = control(
        &state,
        state.control.validate_monitor(&id, req.definition.as_ref()),
    )
    .await?;
    Ok(json_response(StatusCode::OK, &r))
}

pub async fn current(State(state): State<AppState>) -> ApiResult<Response> {
    let cur = {
        let mut db = state.store.read().await?;
        ConfigRevisions::current(&mut db, state.tenant()).await?
    };
    let egress = match control(&state, state.control.egress_policy()).await {
        Ok(mut p) => {
            p.allow = p.allow.iter().map(redact).collect();
            Some(p)
        }
        Err(_) => None,
    };
    let body = match cur {
        Some(r) => CurrentConfig {
            document: redact(&crate::redact::without_file_only(&r.document)),
            revision: Some(ConfigRevisionSummaryView::from(r.summary)),
            egress,
            file_only_sections: vec!["secrets".into()],
            file_only_settings: file_only_settings(),
        },
        None => CurrentConfig {
            revision: None,
            document: Value::Object(Default::default()),
            egress,
            file_only_sections: vec!["secrets".into()],
            file_only_settings: file_only_settings(),
        },
    };
    Ok(json_response(StatusCode::OK, &body))
}

fn file_only_settings() -> Vec<String> {
    crate::redact::FILE_ONLY_SETTINGS
        .iter()
        .map(|s| (*s).to_owned())
        .collect()
}

pub async fn list_revisions(
    State(state): State<AppState>,
    Query(p): Query<PageParams>,
) -> ApiResult<Response> {
    let before: Option<u64> = p.cursor.as_deref().map(decode_cursor).transpose()?;
    let mut db = state.store.read().await?;
    let page = ConfigRevisions::list(&mut db, state.tenant(), before, limit(&p)).await?;
    Ok(json_response(
        StatusCode::OK,
        &ConfigRevisionPage {
            items: page
                .items
                .into_iter()
                .map(ConfigRevisionSummaryView::from)
                .collect(),
            next_cursor: page.next_before.map(|b| encode_cursor(&b)),
        },
    ))
}

pub async fn get_revision(
    State(state): State<AppState>,
    Path(rev): Path<String>,
) -> ApiResult<Response> {
    let rev: u64 = rev.parse().map_err(|_| ApiError::not_found("revision"))?;
    let mut db = state.store.read().await?;
    let r = ConfigRevisions::get(&mut db, state.tenant(), rev)
        .await?
        .ok_or_else(|| ApiError::not_found("revision"))?;
    let doc = redact(&crate::redact::without_file_only(&r.document));
    let base = r.summary.based_on;
    let before = match base {
        Some(b) => ConfigRevisions::get(&mut db, state.tenant(), b)
            .await?
            .map(|p| redact(&crate::redact::without_file_only(&p.document)))
            .unwrap_or(Value::Null),
        None => Value::Object(Default::default()),
    };
    let diff = crate::redact::diff(&before, &doc, 500);
    Ok(json_response(
        StatusCode::OK,
        &ConfigRevisionDetail {
            summary: ConfigRevisionSummaryView::from(r.summary),
            document: doc,
            diff_base: base,
            diff,
        },
    ))
}

pub async fn rollback(
    State(state): State<AppState>,
    Extension(principal): Extension<Arc<Principal>>,
    ctx: Option<Extension<RequestCtx>>,
    idem: Option<Extension<IdempotencyCtx>>,
    Path(rev): Path<String>,
    ApiJson(req): ApiJson<RollbackRequest>,
) -> ApiResult<Response> {
    let rev: u64 = rev.parse().map_err(|_| ApiError::not_found("revision"))?;
    let author = author(&principal, req.comment, ctx.as_ref().map(|c| &c.0))?;
    let idem = idem.map(|c| c.0);
    let widening = rollback_widening(&state, rev, req.base_revision).await?;
    crate::widening::require(&widening, req.confirm_egress_widening)?;
    begin_pending(&state, idem.as_ref(), Some(req.base_revision)).await?;
    let outcome = match control(
        &state,
        state.control.rollback(rev, req.base_revision, &author),
    )
    .await
    {
        Ok(o) => o,
        Err(e) => recover(
            &state,
            &principal,
            idem.as_ref(),
            Some(req.base_revision),
            &e,
        )
        .await?
        .ok_or(e)?,
    };
    crate::widening::audit(
        &state,
        &principal.actor(),
        "rollback",
        Some(outcome.revision),
        ctx.as_ref().map(|c| c.0.request_id.clone()),
        &widening,
    )
    .await;
    let mut outcome = outcome;
    crate::redact::redact_report(&mut outcome.report);
    Ok(json_response(StatusCode::OK, &outcome))
}

async fn rollback_widening(
    state: &AppState,
    rev: u64,
    base: u64,
) -> ApiResult<Vec<crate::analysis::EgressWidening>> {
    let target = {
        let mut db = state.store.read().await?;
        ConfigRevisions::get(&mut db, state.tenant(), rev)
            .await?
            .ok_or_else(|| ApiError::not_found("revision"))?
            .document
    };
    // Against the revision the rollback replaces (its base, which must be current).
    let current = crate::widening::base_document(state, Some(base)).await?;
    // File-only settings: a rollback must not restore different ones (the runtime refuses it with
    // 422 too).
    let changed = crate::redact::file_only_changes(&current, &target);
    if !changed.is_empty() {
        return Err(crate::redact::file_only_refusal(&changed));
    }
    crate::widening::analyse(state, &current, &target).await
}

pub async fn validate_rollback(
    State(state): State<AppState>,
    Path(rev): Path<String>,
    ApiJson(req): ApiJson<RollbackRequest>,
) -> ApiResult<Response> {
    let rev: u64 = rev.parse().map_err(|_| ApiError::not_found("revision"))?;
    let report = control(
        &state,
        state.control.validate_rollback(rev, req.base_revision),
    )
    .await?;
    let egress_widening = rollback_widening(&state, rev, req.base_revision).await?;
    let mut report = report;
    crate::redact::redact_report(&mut report);
    Ok(json_response(
        StatusCode::OK,
        &crate::dto::RollbackValidation {
            report,
            egress_widening,
        },
    ))
}

pub(crate) async fn begin_pending(
    state: &AppState,
    idem: Option<&IdempotencyCtx>,
    base: Option<u64>,
) -> ApiResult<()> {
    let Some(i) = idem else { return Ok(()) };
    if i.pending.is_some() {
        return Ok(());
    }
    let mut tx = state.store.begin_write_as(i.owner).await?;
    let rec = Record {
        request_hash: i.request_hash.clone(),
        status: None,
        body: None,
        etag: None,
        created_at: tx.now(),
        base_revision: base,
    };
    put_record(&mut tx, state, &i.kv_key, &rec).await?;
    tx.commit().await?;
    Ok(())
}

pub(crate) async fn recover(
    state: &AppState,
    principal: &Principal,
    idem: Option<&IdempotencyCtx>,
    base: Option<u64>,
    err: &ApiError,
) -> ApiResult<Option<ApplyOutcome>> {
    let (Some(pending), ErrorCode::ConfigConflict) =
        (idem.and_then(|i| i.pending.as_ref()), err.code)
    else {
        return Ok(None);
    };
    let next = base.map_or(1, |b| b + 1);
    let mut db = state.store.read().await?;
    let Some(rev) = ConfigRevisions::get(&mut db, state.tenant(), next).await? else {
        return Ok(None);
    };
    if rev.summary.based_on != base
        || rev.summary.author != principal.actor()
        || rev.summary.created_at < pending.created_at
    {
        return Ok(None);
    }
    let before = match base {
        Some(b) => ConfigRevisions::get(&mut db, state.tenant(), b)
            .await?
            .map(|r| redact(&r.document))
            .unwrap_or(Value::Null),
        None => Value::Object(Default::default()),
    };
    drop(db);
    let active = control_infallible(state, state.control.health())
        .await?
        .config_revision;
    let live = active.is_some_and(|a| a >= rev.summary.revision);
    let report = ValidationReport {
        valid: true,
        base_revision: base,
        issues: Vec::new(),
        changes: crate::redact::diff(&before, &redact(&rev.document), 500),
        coverage_impact: Default::default(),
        restart_required: !live,
    };
    Ok(Some(ApplyOutcome {
        revision: rev.summary.revision,
        activation: if live {
            Activation::Live
        } else {
            Activation::RestartRequired
        },
        message: Some(
            "recovered: an earlier attempt of this request (same Idempotency-Key) committed \
             this revision"
                .into(),
        ),
        report,
    }))
}

pub async fn pack_display(State(state): State<AppState>) -> ApiResult<Response> {
    let packs = control(&state, state.control.packs()).await?;
    Ok(json_response(
        StatusCode::OK,
        &PackDisplayList {
            items: packs
                .into_iter()
                .map(|p| PackDisplay {
                    id: p.id,
                    version: p.version,
                    enabled: p.enabled,
                    display: p.display.as_ref().and_then(PackDisplayMeta::from_value),
                })
                .collect(),
        },
    ))
}

async fn types(state: &AppState, kind: ConfigTypeKind) -> ApiResult<Response> {
    let items = control(state, state.control.config_types(kind)).await?;
    Ok(json_response(StatusCode::OK, &ConfigTypeList { items }))
}

pub async fn source_types(State(state): State<AppState>) -> ApiResult<Response> {
    types(&state, ConfigTypeKind::Source).await
}

pub async fn output_types(State(state): State<AppState>) -> ApiResult<Response> {
    types(&state, ConfigTypeKind::Output).await
}

pub async fn egress_rule_types(State(state): State<AppState>) -> ApiResult<Response> {
    types(&state, ConfigTypeKind::EgressRule).await
}

pub async fn synthetic_check(
    State(state): State<AppState>,
    Extension(principal): Extension<Arc<Principal>>,
    OptionalJson(req): OptionalJson<SyntheticCheckRequest>,
) -> ApiResult<Response> {
    check_limit(&state.limiters.expensive, &principal.key(), &state)?;
    if let Some(s) = &req.source_id {
        check_id(s)?;
    }
    let mut r = control(
        &state,
        state.control.run_synthetic_check(&req, &principal.actor()),
    )
    .await?;
    r.message = r.message.as_deref().map(bound_text);
    Ok(json_response(StatusCode::OK, &r))
}
