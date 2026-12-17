use serde_json::json;
use sfd_contracts::finding::{
    AttributedRevision, FindingField, FindingUpdate, RevisionActor, RevisionChange,
};
use sfd_contracts::{AnalysisState, Finding, FindingId, Severity, TenantId};
use sfd_plugins::FindingEventType;
use sfd_state::{AuditLog, Db, Findings, NewAuditRecord, WriteTx};

use crate::error::{FindingsError, LifecycleError};
use crate::record::{Delivery, Write, write_finding};
use crate::routing::RoutingPolicy;

/// Prefix of the `LifecycleError::Invalid` message for a refused severity decrease.
pub const SEVERITY_FLOOR_ERROR: &str = "severity floor";

/// The explicit, audited permission to set a severity below the rule severity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeverityFloorOverride {
    /// Why; must not be empty.
    pub reason: String,
}

/// Options of [`apply_update_in_with`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UpdateOptions {
    pub severity_floor_override: Option<SeverityFloorOverride>,
    pub set_disposition: Option<sfd_contracts::finding::Disposition>,
}

/// Content fields whose change makes a revision material (see the module docs).
pub const MATERIAL_FIELDS: &[FindingField] = &[
    FindingField::Title,
    FindingField::Summary,
    FindingField::Severity,
    FindingField::Confidence,
    FindingField::Hypotheses,
    FindingField::Facts,
    FindingField::RecommendedActions,
    FindingField::Entities,
    FindingField::InvestigationId,
    FindingField::Disposition,
    FindingField::Priority,
];

/// Whether a revision is material for delivery (see the module docs).
pub fn is_material(change: &RevisionChange) -> bool {
    match change {
        RevisionChange::Updated { fields, .. } => {
            fields.iter().any(|f| MATERIAL_FIELDS.contains(f))
        }
        RevisionChange::AnalysisStateChanged { .. }
        | RevisionChange::SeverityChanged { .. }
        | RevisionChange::StatusChanged { .. }
        | RevisionChange::Recurrence { .. }
        | RevisionChange::Created => true,
        RevisionChange::ContentUpdated => false,
    }
}

pub async fn rule_severity<D: Db>(
    db: &mut D,
    tenant: &TenantId,
    id: &FindingId,
) -> Result<Option<Severity>, FindingsError> {
    let history = Findings::history_attributed(db, tenant, id).await?;
    let engine = |r: &AttributedRevision| matches!(r.actor, Some(RevisionActor::Engine { .. }));
    let mut floor = None;
    if history.first().is_some_and(engine)
        && let Some(first) = Findings::get_revision(db, tenant, id, 1).await?
    {
        floor = Some(first.severity);
    }
    for r in history.iter().skip(1).filter(|r| engine(r)) {
        match &r.revision.change {
            RevisionChange::Updated {
                severity: Some(c), ..
            } => floor = Some(c.to),
            RevisionChange::SeverityChanged { to, .. } => floor = Some(*to),
            _ => {}
        }
    }
    Ok(floor)
}

#[allow(clippy::too_many_arguments)]
pub async fn apply_update_in(
    tx: &mut WriteTx,
    tenant: &TenantId,
    routing: &RoutingPolicy,
    id: &FindingId,
    expected_revision: Option<u32>,
    update: FindingUpdate,
    analysis: Option<AnalysisState>,
    actor: RevisionActor,
) -> Result<Finding, LifecycleError> {
    apply_update_in_with(
        tx,
        tenant,
        routing,
        id,
        expected_revision,
        update,
        analysis,
        actor,
        UpdateOptions::default(),
    )
    .await
}

/// [`apply_update_in`] with options (the severity-floor override).
#[allow(clippy::too_many_arguments)]
pub async fn apply_update_in_with(
    tx: &mut WriteTx,
    tenant: &TenantId,
    routing: &RoutingPolicy,
    id: &FindingId,
    expected_revision: Option<u32>,
    update: FindingUpdate,
    analysis: Option<AnalysisState>,
    actor: RevisionActor,
    options: UpdateOptions,
) -> Result<Finding, LifecycleError> {
    let update = neutralise_update(update);
    update
        .validate()
        .map_err(|e| LifecycleError::Invalid(e.to_string()))?;
    let mut finding = Findings::get(tx, tenant, id)
        .await?
        .ok_or_else(|| LifecycleError::NotFound(id.to_string()))?;
    if let Some(expected) = expected_revision
        && expected != finding.revision
    {
        return Err(LifecycleError::RevisionConflict {
            finding_id: id.to_string(),
            expected,
            actual: finding.revision,
        });
    }

    let mut overridden = None;
    if let Some(s) = &update.severity
        && s.to < finding.severity
        && let Some(floor) = rule_severity(tx, tenant, id)
            .await
            .map_err(LifecycleError::Internal)?
        && s.to < floor
    {
        match &options.severity_floor_override {
            Some(o) if !o.reason.trim().is_empty() => overridden = Some((floor, o.reason.clone())),
            Some(_) => {
                return Err(LifecycleError::Invalid(format!(
                    "{SEVERITY_FLOOR_ERROR}: an override needs a reason"
                )));
            }
            None => {
                return Err(LifecycleError::Invalid(format!(
                    "{SEVERITY_FLOOR_ERROR}: {} is below the rule severity {} of finding {id}",
                    s.to.as_str(),
                    floor.as_str()
                )));
            }
        }
    }

    if let Some(d) = &options.set_disposition {
        let mut after = finding.clone();
        if let Some(s) = &update.severity {
            after.severity = s.to;
        }
        let raised = d.kind == sfd_contracts::finding::DispositionKind::LowPriority
            && after.severity > finding.severity;
        let why = match raised {
            true => Some("severity_raised"),
            false => crate::disposition::guard_for(tx, tenant, &after, d.kind)
                .await
                .map_err(LifecycleError::Internal)?,
        };
        if let Some(why) = why {
            return Err(LifecycleError::Invalid(format!(
                "{}: {why}",
                crate::disposition::DISPOSITION_REFUSED_ERROR
            )));
        }
    }
    crate::pending::flush_pending(tx, tenant, routing, &mut finding)
        .await
        .map_err(LifecycleError::Internal)?;
    let expected = finding.revision;
    let now = tx.now();
    let mut revisions = Vec::new();
    if let Some(r) = finding.apply_update_by(update, now, actor.clone())? {
        revisions.push(r);
    }
    if let Some(detail) = crate::disposition::low_priority_outgrown(&finding)
        && let Some(r) = finding.clear_disposition(
            sfd_contracts::finding::DispositionClearReason::SeverityRaised,
            Some(detail),
            actor.clone(),
            now,
        )
    {
        revisions.push(r.by(actor.clone()));
    }
    if let Some(a) = analysis
        && let Some(r) = finding.set_analysis_state_by(a, now, actor.clone())
    {
        revisions.push(r);
    }
    let mut disposition_set = false;
    if let Some(d) = options.set_disposition.clone()
        && let Some(r) = finding.set_disposition(d, now)
    {
        revisions.push(r.by(actor.clone()));
        disposition_set = true;
    }
    if revisions.is_empty() {
        return Ok(finding);
    }
    let material = revisions.iter().any(|r| is_material(&r.revision.change));
    let label = actor_label(&actor);
    write_finding(
        tx,
        tenant,
        &finding,
        Write::Update {
            expected_revision: expected,
            revisions: &revisions,
        },
        Delivery {
            event: (material && !finding.status.is_closed()).then_some(FindingEventType::Updated),
            exclude: None,
        },
        routing,
        &label,
    )
    .await
    .map_err(|e| match e {
        FindingsError::State(s) => LifecycleError::from(s),
        FindingsError::Contract(c) => LifecycleError::from(c),
        other => LifecycleError::Internal(other),
    })?;
    if disposition_set {
        crate::disposition::audit_disposition(tx, tenant, &finding, &label, "set")
            .await
            .map_err(LifecycleError::Internal)?;
    }
    if let Some((floor, reason)) = overridden {
        AuditLog::append(
            tx,
            tenant,
            NewAuditRecord::new(
                &label,
                "finding.severity_floor_override",
                format!("finding/{id}"),
                json!({
                    "revision": finding.revision,
                    "rule_severity": floor.as_str(),
                    "severity": finding.severity.as_str(),
                    "reason": reason,
                }),
            ),
        )
        .await?;
    }
    Ok(finding)
}

/// Longest stored title (characters, before a truncation marker).
pub const MAX_TITLE_CHARS: usize = 200;
/// Longest stored summary.
pub const MAX_SUMMARY_CHARS: usize = 2000;
/// Longest stored fact or hypothesis claim, recommended action, or change reason.
pub const MAX_CLAIM_CHARS: usize = 500;

pub fn neutralise_update(mut u: FindingUpdate) -> FindingUpdate {
    use crate::template::{bound_multiline, bound_text};
    u.title = u.title.map(|t| bound_text(&t, MAX_TITLE_CHARS));
    u.summary = u.summary.map(|t| bound_multiline(&t, MAX_SUMMARY_CHARS));
    for f in &mut u.add_facts {
        f.claim = bound_text(&f.claim, MAX_CLAIM_CHARS);
    }
    for h in &mut u.add_hypotheses {
        h.claim = bound_text(&h.claim, MAX_CLAIM_CHARS);
    }
    if let Some(actions) = &mut u.recommended_actions {
        for a in actions.iter_mut() {
            *a = bound_text(a, MAX_CLAIM_CHARS);
        }
        actions.retain(|a| !a.is_empty());
    }
    if let Some(s) = &mut u.severity {
        s.reason = bound_text(&s.reason, MAX_CLAIM_CHARS);
    }
    if let Some(c) = &mut u.confidence {
        c.reason = bound_text(&c.reason, MAX_CLAIM_CHARS);
    }
    u
}

fn actor_label(actor: &RevisionActor) -> String {
    match actor {
        RevisionActor::Engine { component } => {
            format!("engine:{}", component.as_deref().unwrap_or("sfd"))
        }
        RevisionActor::Operator { id } => format!("operator:{id}"),
        RevisionActor::SinkReconciliation { sink_id } => format!("sink:{sink_id}"),
        RevisionActor::ModelStage { stage, .. } => format!("model_stage:{stage}"),
    }
}
