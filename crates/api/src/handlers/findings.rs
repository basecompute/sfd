//! `/v1/findings` and sub-resources.

use std::sync::Arc;

use axum::Extension;
use axum::extract::{Path, Query, RawQuery, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use serde::{Deserialize, Serialize};
use sfd_contracts::finding::{AttributedRevision, FindingPriority, RevisionActor, RevisionChange};
use sfd_contracts::{
    AnalysisState, ConfidenceLevel, EntityId, EntityRef, EntityType, Finding, FindingId,
    FindingStatus, FindingType, PackId, Severity,
};
use sfd_findings::{FindingOps, LifecycleError, OperatorAction};
use sfd_state::{
    DispositionFilter, Entities, FindingFeedback, FindingFilter, FindingListCursor,
    FindingQueryExtras, FindingSort, Findings, NewFeedback, OutboxFilter,
};

use crate::auth::Principal;
use crate::dto::{
    DeliveryPage, EntitySummary, FeedbackList, FeedbackRequest, FindingAction, FindingDetail,
    FindingOrigin, FindingPage, FindingPatch, FindingRevisionPage, FindingSortParam, PageParams,
    RationaleChange, RelatedEntities, RelatedEntity, RevisionChangeSummary,
};
use crate::error::{ApiError, ApiResult, ErrorCode, sanitize_message};
use crate::handlers::{
    ApiJson, control, decode_cursor, encode_cursor, limit, parse_enum, parse_time, query_pairs,
    single, values,
};
use crate::middleware::{json_response, require_if_match, with_etag};
use crate::state::AppState;
use crate::write::WriteScope;

/// A finding id from the path; malformed ids cannot exist, so they are 404.
pub fn finding_id(id: &str) -> ApiResult<FindingId> {
    FindingId::new(id).map_err(|_| ApiError::not_found("finding"))
}

/// The finding, or 404: also when it is above the caller's clearance.
pub async fn load(state: &AppState, id: &FindingId) -> ApiResult<Finding> {
    let mut db = state.store.read().await?;
    Findings::get(&mut db, state.tenant(), id)
        .await?
        .filter(|f| !crate::clearance::hidden(f.classification))
        .ok_or_else(|| ApiError::not_found("finding"))
}

#[derive(Serialize, Deserialize)]
struct ListCursor {
    sort: FindingSortParam,
    at: chrono::DateTime<chrono::Utc>,
    id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    severity: Option<Severity>,
}

fn parse_list<T>(
    pairs: &[(String, String)],
    key: &str,
    f: impl Fn(&str) -> ApiResult<T>,
) -> ApiResult<Vec<T>> {
    let v = values(pairs, key);
    if v.len() > 50 {
        return Err(ApiError::invalid_field(key, "at most 50 values"));
    }
    v.iter().map(|s| f(s)).collect()
}

fn id_param<T>(
    key: &'static str,
    f: fn(String) -> Result<T, sfd_contracts::InvalidId>,
) -> impl Fn(&str) -> ApiResult<T> {
    move |s| f(s.to_owned()).map_err(|_| ApiError::invalid_field(key, format!("invalid {key}")))
}

pub async fn list(
    State(state): State<AppState>,
    Extension(principal): Extension<Arc<Principal>>,
    RawQuery(raw): RawQuery,
) -> ApiResult<Response> {
    let pairs = query_pairs(raw.as_deref())?;
    let filter = FindingFilter {
        statuses: parse_list(&pairs, "status", |s| {
            parse_enum::<FindingStatus>("status", s)
        })?,
        severities: parse_list(&pairs, "severity", |s| {
            parse_enum::<Severity>("severity", s)
        })?,
        pack_ids: parse_list(&pairs, "pack", id_param("pack", PackId::new))?,
        finding_types: parse_list(&pairs, "type", id_param("type", FindingType::new))?,
        analysis_states: parse_list(&pairs, "analysis_state", |s| {
            parse_enum::<AnalysisState>("analysis_state", s)
        })?,
        entity: match (single(&pairs, "entity_type"), single(&pairs, "entity_id")) {
            (Some(t), Some(i)) => Some(EntityRef {
                entity_type: EntityType::new(t)
                    .map_err(|_| ApiError::invalid_field("entity_type", "invalid entity_type"))?,
                id: EntityId::new(i)
                    .map_err(|_| ApiError::invalid_field("entity_id", "invalid entity_id"))?,
            }),
            (None, None) => None,
            _ => {
                return Err(ApiError::invalid_field(
                    "entity_id",
                    "entity_type and entity_id go together",
                ));
            }
        },
        from: single(&pairs, "from")
            .map(|v| parse_time("from", &v))
            .transpose()?,
        to: single(&pairs, "to")
            .map(|v| parse_time("to", &v))
            .transpose()?,
        text: match single(&pairs, "q") {
            Some(q) if q.chars().count() > 200 => {
                return Err(ApiError::invalid_field("q", "q is at most 200 characters"));
            }
            Some(q) if q.trim().is_empty() => None,
            other => other,
        },
    };
    let sort = match single(&pairs, "sort") {
        Some(s) => parse_enum::<FindingSortParam>("sort", &s)?,
        None => FindingSortParam::default(),
    };
    let page = PageParams {
        limit: single(&pairs, "limit")
            .map(|l| {
                l.parse()
                    .map_err(|_| ApiError::invalid_field("limit", "limit must be a number"))
            })
            .transpose()?,
        cursor: single(&pairs, "cursor"),
    };
    let confidence = parse_list(&pairs, "confidence", |s| {
        parse_enum::<ConfidenceLevel>("confidence", s)
    })?;
    let include_synthetic = match single(&pairs, "include_synthetic").as_deref() {
        None | Some("false") => false,
        Some("true") => true,
        Some(_) => {
            return Err(ApiError::invalid_field(
                "include_synthetic",
                "include_synthetic is true or false",
            ));
        }
    };
    let after = match &page.cursor {
        Some(c) => {
            let c: ListCursor = decode_cursor(c)?;
            if c.sort != sort {
                return Err(ApiError::bad_request(
                    "the cursor belongs to another sort order",
                ));
            }
            if sort == FindingSortParam::SeverityDesc && c.severity.is_none() {
                return Err(ApiError::bad_request("invalid cursor"));
            }
            Some(FindingListCursor {
                at: c.at,
                finding_id: FindingId::new(&c.id)
                    .map_err(|_| ApiError::bad_request("invalid cursor"))?,
                severity: c.severity,
            })
        }
        None => None,
    };
    let store_sort = match sort {
        FindingSortParam::CreatedDesc => FindingSort::CreatedDesc,
        FindingSortParam::UpdatedDesc => FindingSort::UpdatedDesc,
        FindingSortParam::SeverityDesc => FindingSort::SeverityDesc,
    };
    // Synthetic test findings are left out unless asked for (or their pack is filtered on).
    let synthetic_pack =
        PackId::new(sfd_findings::SYNTHETIC_PACK_ID).map_err(ApiError::internal)?;
    let extras = FindingQueryExtras {
        exclude_pack_ids: if include_synthetic || filter.pack_ids.contains(&synthetic_pack) {
            Vec::new()
        } else {
            vec![synthetic_pack]
        },
        confidence_levels: confidence,
        dispositions: parse_list(&pairs, "disposition", |s| {
            parse_enum::<DispositionFilter>("disposition", s)
        })?,
        priorities: parse_list(&pairs, "priority", |s| {
            parse_enum::<FindingPriority>("priority", s)
        })?,
    };
    let mut db = state.store.read().await?;
    let result = Findings::list_cleared(
        &mut db,
        state.tenant(),
        &filter,
        &extras,
        store_sort,
        after.as_ref(),
        limit(&page),
        principal.clearance(&state).effective(),
    )
    .await?;
    let mut incidents: std::collections::BTreeMap<String, String> = Default::default();
    for f in &result.items {
        if let Some(i) = sfd_state::Incidents::of_finding(
            &mut db,
            state.tenant(),
            &f.finding_id,
            Some(principal.clearance(&state).effective()),
        )
        .await?
        {
            incidents.insert(f.finding_id.to_string(), i);
        }
    }
    drop(db);
    let ids: Vec<String> = result
        .items
        .iter()
        .map(|f| f.finding_id.to_string())
        .collect();
    let pending = control(&state, state.control.pending_external_assertions(&ids))
        .await
        .unwrap_or_default();
    let items = result
        .items
        .iter()
        .map(|f| {
            let mut v = finding_json(f);
            if let Some(n) = pending.get(f.finding_id.as_str()).filter(|n| **n > 0) {
                v["external_assertions_pending"] = serde_json::json!(n);
            }
            if let Some(i) = incidents.get(f.finding_id.as_str()) {
                v["incident_id"] = serde_json::json!(i);
            }
            v
        })
        .collect();
    Ok(json_response(
        StatusCode::OK,
        &FindingPage {
            items,
            next_cursor: result.next.map(|n| {
                encode_cursor(&ListCursor {
                    sort,
                    at: n.at,
                    id: n.finding_id.to_string(),
                    severity: n.severity,
                })
            }),
        },
    ))
}

/// A finding as list and detail responses carry it: the contract record plus `synthetic`.
pub fn finding_json(f: &Finding) -> serde_json::Value {
    let mut v = serde_json::to_value(f).unwrap_or_default();
    if let Some(m) = v.as_object_mut() {
        m.insert(
            "synthetic".into(),
            serde_json::Value::Bool(sfd_findings::is_synthetic(f)),
        );
    }
    v
}

pub async fn get(
    State(state): State<AppState>,
    Extension(principal): Extension<Arc<Principal>>,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    let id = finding_id(&id)?;
    let mut db = state.store.read().await?;
    let finding = Findings::get(&mut db, state.tenant(), &id)
        .await?
        .filter(|f| !crate::clearance::hidden(f.classification))
        .ok_or_else(|| ApiError::not_found("finding"))?;
    let notes = sfd_findings::finding_notes(&mut db, state.tenant(), &id)
        .await
        .map_err(ApiError::internal)?;
    let origin = origin(&mut db, &state, &finding).await?;
    let incident_id = sfd_state::Incidents::of_finding(
        &mut db,
        state.tenant(),
        &id,
        Some(principal.clearance(&state).effective()),
    )
    .await?;
    drop(db);
    let (investigations, analysis_explanation) = crate::handlers::investigations::for_finding(
        &state,
        &finding,
        principal.clearance(&state).effective(),
    )
    .await;
    let rev = finding.revision;
    let synthetic = sfd_findings::is_synthetic(&finding);
    let visible = crate::clearance::visible(finding.classification, principal.clearance(&state));
    let external_assertions = control(
        &state,
        state
            .control
            .external_assertions(finding.finding_id.as_str()),
    )
    .await?
    .into_iter()
    .map(|mut a| {
        a.reason = a.reason.as_deref().map(crate::handlers::bound_text);
        a
    })
    .collect();
    let mut body = serde_json::to_value(FindingDetail {
        synthetic,
        finding,
        notes,
        origin,
        investigations,
        external_assertions,
        analysis_explanation,
        incident_id,
    })
    .map_err(ApiError::internal)?;
    if !visible {
        crate::clearance::blank_key(&mut body["origin"], "reason");
        crate::clearance::blank_key(&mut body["external_assertions"], "reason");
    }
    Ok(with_etag(json_response(StatusCode::OK, &body), rev))
}

async fn origin(
    db: &mut sfd_state::ReadConn,
    state: &AppState,
    finding: &Finding,
) -> ApiResult<FindingOrigin> {
    let id = &finding.finding_id;
    let history = Findings::history_attributed(db, state.tenant(), id).await?;
    let first = Findings::get_revision(db, state.tenant(), id, 1).await?;
    let ledger = sfd_findings::read_ledger(db, state.tenant(), id)
        .await
        .map_err(ApiError::internal)?;
    let actor =
        |r: &AttributedRevision| r.actor.as_ref().and_then(|a| serde_json::to_value(a).ok());
    let val = |v: &dyn erased::Ser| v.to_value();
    let mut severity_changes = Vec::new();
    let mut confidence_changes = Vec::new();
    for r in &history {
        let rev = r.revision.revision;
        let at = r.revision.revised_at;
        match &r.revision.change {
            RevisionChange::SeverityChanged { from, to } => {
                severity_changes.push(RationaleChange {
                    revision: rev,
                    revised_at: at,
                    from: val(from),
                    to: val(to),
                    reason: None,
                    actor: actor(r),
                })
            }
            RevisionChange::Updated {
                severity,
                confidence,
                ..
            } => {
                if let Some(c) = severity {
                    severity_changes.push(RationaleChange {
                        revision: rev,
                        revised_at: at,
                        from: val(&c.from),
                        to: val(&c.to),
                        reason: Some(c.reason.clone()),
                        actor: actor(r),
                    });
                }
                if let Some(c) = confidence {
                    confidence_changes.push(RationaleChange {
                        revision: rev,
                        revised_at: at,
                        from: val(&c.from),
                        to: val(&c.to),
                        reason: Some(c.reason.clone()),
                        actor: actor(r),
                    });
                }
            }
            _ => {}
        }
    }
    let created_by = history.first().and_then(actor);
    let mut limitations = vec![
        "The rule or stage that set the initial severity and confidence is recorded only as \
         the actor of revision 1; the reasoning behind initial values is not stored."
            .to_owned(),
    ];
    if created_by.is_none() {
        limitations.push("Revision 1 was stored without an actor.".into());
    }
    if first.is_none() {
        limitations.push("No snapshot of revision 1 is stored.".into());
    }
    if ledger.as_ref().is_some_and(|l| !l.rule.is_empty()) {
        limitations.push(
            "last_rule is the rule that last updated the finding, which may differ from the \
             rule that created it."
                .into(),
        );
    }
    Ok(FindingOrigin {
        created_at: finding.created_at,
        created_by,
        initial_severity: first.as_ref().map(|f| f.severity),
        initial_confidence: first
            .as_ref()
            .and_then(|f| serde_json::to_value(f.confidence).ok()),
        last_rule: ledger.map(|l| l.rule).filter(|r| !r.is_empty()),
        severity_changes,
        confidence_changes,
        limitations,
    })
}

mod erased {
    pub trait Ser {
        fn to_value(&self) -> serde_json::Value;
    }
    impl<T: serde::Serialize> Ser for T {
        fn to_value(&self) -> serde_json::Value {
            serde_json::to_value(self).unwrap_or_default()
        }
    }
}

fn action(a: FindingAction) -> Result<OperatorAction, sfd_findings::DispositionAction> {
    Ok(match a {
        FindingAction::Acknowledge => OperatorAction::Acknowledge,
        FindingAction::Investigate => OperatorAction::Investigate,
        FindingAction::Resolve => OperatorAction::Resolve,
        FindingAction::Suppress => OperatorAction::Suppress,
        FindingAction::MarkFalsePositive => OperatorAction::MarkFalsePositive,
        FindingAction::Reopen => OperatorAction::Reopen,
        FindingAction::ConfirmDisposition => {
            return Err(sfd_findings::DispositionAction::Confirm);
        }
        FindingAction::ClearDisposition => return Err(sfd_findings::DispositionAction::Clear),
    })
}

fn kind_of<T: Serialize>(v: &T) -> Option<String> {
    serde_json::to_value(v)
        .ok()
        .and_then(|v| v.get("kind").and_then(|k| k.as_str()).map(str::to_owned))
}

/// The revisions after `since`, summarised for a conflict response.
pub async fn changes_since(
    state: &AppState,
    id: &FindingId,
    since: u32,
) -> ApiResult<Vec<RevisionChangeSummary>> {
    let mut db = state.store.read().await?;
    let history = Findings::history_attributed(&mut db, state.tenant(), id).await?;
    let mut out = Vec::new();
    for r in history
        .iter()
        .filter(|r| r.revision.revision > since)
        .take(50)
    {
        let fields = match &r.revision.change {
            RevisionChange::Updated { fields, .. } => fields
                .iter()
                .filter_map(|f| {
                    serde_json::to_value(f)
                        .ok()
                        .and_then(|v| v.as_str().map(str::to_owned))
                })
                .collect(),
            _ => Vec::new(),
        };
        let n = r.revision.revision;
        let evidence_added = if n > 1 {
            let now = Findings::get_revision(&mut db, state.tenant(), id, n).await?;
            let before = Findings::get_revision(&mut db, state.tenant(), id, n - 1).await?;
            match (now, before) {
                (Some(a), Some(b)) => Some(
                    a.evidence_refs
                        .iter()
                        .filter(|e| !b.evidence_refs.contains(e))
                        .count() as u32,
                ),
                _ => None,
            }
        } else {
            None
        };
        out.push(RevisionChangeSummary {
            revision: n,
            revised_at: r.revision.revised_at,
            change: kind_of(&r.revision.change).unwrap_or_default(),
            actor: r.actor.as_ref().and_then(kind_of),
            fields,
            evidence_added,
        });
    }
    Ok(out)
}

pub async fn patch(
    State(state): State<AppState>,
    scope: WriteScope,
    Extension(principal): Extension<Arc<Principal>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    ApiJson(req): ApiJson<FindingPatch>,
) -> ApiResult<Response> {
    let id = finding_id(&id)?;
    let expected = require_if_match(&headers)?;
    let expected =
        u32::try_from(expected).map_err(|_| ApiError::bad_request("If-Match out of range"))?;
    {
        let mut db = state.store.read().await?;
        if Findings::get(&mut db, state.tenant(), &id)
            .await?
            .is_some_and(|f| crate::clearance::hidden(f.classification))
        {
            return Err(ApiError::not_found("finding"));
        }
    }
    let ops = FindingOps::new(state.store.clone(), state.control.routing());
    let actor = RevisionActor::Operator {
        id: principal.actor(),
    };
    let mut tx = scope.tx().await?;
    let result = match action(req.action) {
        Ok(lifecycle) => {
            ops.apply_in(&mut tx, state.tenant(), &id, expected, lifecycle, actor)
                .await
        }
        // The disposition: confirmed or cleared by this operator, never a status change.
        Err(disposition) => {
            ops.disposition_in(
                &mut tx,
                state.tenant(),
                &id,
                expected,
                disposition,
                &principal.actor(),
            )
            .await
        }
    };
    drop(tx);
    match result {
        Ok(finding) => {
            let rev = finding.revision;
            Ok(with_etag(json_response(StatusCode::OK, &finding), rev))
        }
        Err(LifecycleError::NotFound(_)) => Err(ApiError::not_found("finding")),
        Err(LifecycleError::RevisionConflict { actual, .. }) => {
            let mut e = ApiError::new(
                StatusCode::PRECONDITION_FAILED,
                ErrorCode::RevisionConflict,
                format!("the finding changed since revision {expected}"),
            );
            e.current_revision = Some(u64::from(actual));
            e.changes_since = Some(changes_since(&state, &id, expected).await?);
            Err(e)
        }
        Err(LifecycleError::Transition(t)) => Err(ApiError::conflict(
            ErrorCode::InvalidTransition,
            format!(
                "cannot {} a finding that is {}",
                action_verb(req.action),
                t.from
            ),
        )),
        Err(LifecycleError::Conflict(m)) => Err(ApiError::conflict(
            ErrorCode::Conflict,
            sanitize_message(&m),
        )),
        Err(LifecycleError::Invalid(m)) => Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            ErrorCode::ValidationFailed,
            sanitize_message(&m),
        )),
        Err(LifecycleError::Internal(e)) => Err(ApiError::internal(e)),
    }
}

fn action_verb(a: FindingAction) -> &'static str {
    match a {
        FindingAction::Acknowledge => "acknowledge",
        FindingAction::Investigate => "mark investigating",
        FindingAction::Resolve => "resolve",
        FindingAction::Suppress => "suppress",
        FindingAction::MarkFalsePositive => "mark false positive",
        FindingAction::Reopen => "reopen",
        FindingAction::ConfirmDisposition => "confirm the disposition of",
        FindingAction::ClearDisposition => "clear the disposition of",
    }
}

pub async fn revisions(
    State(state): State<AppState>,
    Extension(principal): Extension<Arc<Principal>>,
    Path(id): Path<String>,
    Query(p): Query<PageParams>,
) -> ApiResult<Response> {
    let id = finding_id(&id)?;
    let after: u32 = p
        .cursor
        .as_deref()
        .map(decode_cursor)
        .transpose()?
        .unwrap_or(0);
    let mut db = state.store.read().await?;
    let Some(current) = Findings::get(&mut db, state.tenant(), &id)
        .await?
        .filter(|f| !crate::clearance::hidden(f.classification))
    else {
        return Err(ApiError::not_found("finding"));
    };
    let visible = crate::clearance::visible(current.classification, principal.clearance(&state));
    let history = Findings::history_attributed(&mut db, state.tenant(), &id).await?;
    let n = limit(&p) as usize;
    let mut items: Vec<AttributedRevision> = history
        .into_iter()
        .filter(|r| r.revision.revision > after)
        .take(n + 1)
        .collect();
    let next = if items.len() > n {
        items.truncate(n);
        items.last().map(|r| encode_cursor(&r.revision.revision))
    } else {
        None
    };
    let mut body = serde_json::to_value(FindingRevisionPage {
        items,
        next_cursor: next,
    })
    .map_err(ApiError::internal)?;
    if !visible {
        crate::clearance::blank_key(&mut body, "reason");
    }
    Ok(json_response(StatusCode::OK, &body))
}

pub async fn revision(
    State(state): State<AppState>,
    Path((id, revision)): Path<(String, String)>,
) -> ApiResult<Response> {
    let id = finding_id(&id)?;
    let revision: u32 = revision
        .parse()
        .map_err(|_| ApiError::not_found("revision"))?;
    let mut db = state.store.read().await?;
    let snapshot = Findings::get_revision(&mut db, state.tenant(), &id, revision).await?;
    let current = Findings::get(&mut db, state.tenant(), &id).await?;
    let mut f = snapshot.ok_or_else(|| ApiError::not_found("revision snapshot"))?;
    if let Some(current) = current
        && current.classification.effective() > f.classification.effective()
    {
        f.classification = current.classification;
    }
    if crate::clearance::hidden(f.classification) {
        return Err(ApiError::not_found("revision snapshot"));
    }
    Ok(with_etag(json_response(StatusCode::OK, &f), revision))
}

pub async fn create_feedback(
    State(state): State<AppState>,
    scope: WriteScope,
    Extension(principal): Extension<Arc<Principal>>,
    Path(id): Path<String>,
    ApiJson(req): ApiJson<FeedbackRequest>,
) -> ApiResult<Response> {
    let id = finding_id(&id)?;
    let finding = load(&state, &id).await?;
    let revision = req.revision.unwrap_or(finding.revision);
    if revision == 0 || revision > finding.revision {
        return Err(ApiError::invalid_field(
            "revision",
            "not a revision of this finding",
        ));
    }
    if let Some(n) = &req.note
        && n.len() > sfd_state::MAX_FEEDBACK_NOTE_BYTES
    {
        return Err(ApiError::invalid_field(
            "note",
            "note is at most 4000 bytes",
        ));
    }
    let note = req
        .note
        .map(|n| {
            n.chars()
                .filter(|c| !c.is_control() || matches!(c, '\n' | '\t'))
                .collect::<String>()
        })
        .filter(|n| !n.trim().is_empty());
    let mut tx = scope.tx().await?;
    let fb = FindingFeedback::record(
        &mut tx,
        state.tenant(),
        &NewFeedback {
            finding_id: id,
            revision,
            verdict: req.verdict,
            note,
            actor: principal.actor(),
            detector_ids: Vec::new(),
        },
    )
    .await?;
    drop(tx);
    Ok(json_response(StatusCode::CREATED, &fb))
}

pub async fn list_feedback(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    let id = finding_id(&id)?;
    load(&state, &id).await?;
    let mut db = state.store.read().await?;
    let items = FindingFeedback::list_for_finding(&mut db, state.tenant(), &id).await?;
    Ok(json_response(StatusCode::OK, &FeedbackList { items }))
}

pub async fn deliveries(
    State(state): State<AppState>,
    Extension(principal): Extension<Arc<Principal>>,
    Path(id): Path<String>,
    Query(p): Query<PageParams>,
) -> ApiResult<Response> {
    let id = finding_id(&id)?;
    load(&state, &id).await?;
    let before: Option<u64> = p.cursor.as_deref().map(decode_cursor).transpose()?;
    let (items, next) = crate::handlers::deliveries::list_visible(
        &state,
        &OutboxFilter {
            finding_id: Some(id),
            ..OutboxFilter::default()
        },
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

pub async fn entities(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    let id = finding_id(&id)?;
    let finding = load(&state, &id).await?;
    let mut db = state.store.read().await?;
    let mut items = Vec::new();
    for r in finding.entities.iter().take(200) {
        let profile = Entities::get(&mut db, state.tenant(), r).await?;
        items.push(RelatedEntity {
            entity_ref: r.clone(),
            profile: profile.as_ref().map(EntitySummary::from),
        });
    }
    Ok(json_response(StatusCode::OK, &RelatedEntities { items }))
}
