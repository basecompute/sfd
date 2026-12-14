//! Operator lifecycle operations and external reconciliation.

use serde::{Deserialize, Serialize};
use serde_json::json;
use sfd_contracts::finding::{RevisionActor, RevisionChange};
use sfd_contracts::{AnalysisState, Finding, FindingId, FindingStatus, Severity, SinkId, TenantId};
use sfd_plugins::FindingEventType;
use sfd_state::{AuditLog, Findings, NewAuditRecord, Store, WriteTx};

use crate::error::{FindingsError, LifecycleError};
use crate::record::{Delivery, Write, write_finding};
use crate::routing::RoutingPolicy;

const TX_OWNER: &str = "findings.lifecycle";

/// An operator lifecycle action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperatorAction {
    Acknowledge,
    Investigate,
    Resolve,
    Suppress,
    MarkFalsePositive,
    Reopen,
}

impl OperatorAction {
    pub fn target(self) -> FindingStatus {
        match self {
            Self::Acknowledge => FindingStatus::Acknowledged,
            Self::Investigate => FindingStatus::Investigating,
            Self::Resolve => FindingStatus::Resolved,
            Self::Suppress => FindingStatus::Suppressed,
            Self::MarkFalsePositive => FindingStatus::FalsePositive,
            Self::Reopen => FindingStatus::Open,
        }
    }
}

/// What an external platform reported about an incident it holds for us.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExternalAction {
    Acknowledged,
    Resolved,
}

/// Which finding an external report is about.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExternalSubject {
    Finding(FindingId),
    ExternalId(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalReport {
    pub sink_id: SinkId,
    pub subject: ExternalSubject,
    pub action: ExternalAction,
    pub observed_revision: Option<u32>,
    #[serde(default)]
    pub channel: String,
    #[serde(skip)]
    pub origin: Option<VerifiedOrigin>,
}

/// Proof that an external status report was authenticated for one output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedOrigin {
    output: SinkId,
    method: String,
}

impl VerifiedOrigin {
    pub fn authenticated_for(output: SinkId, method: impl Into<String>) -> Self {
        Self {
            output,
            method: method.into(),
        }
    }

    pub fn output(&self) -> &SinkId {
        &self.output
    }

    pub fn method(&self) -> &str {
        &self.method
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReconcileOutcome {
    Applied(Box<Finding>),
    AlreadyInState(Box<Finding>),
    Stale { current_revision: u32 },
    RequiresOperator { current_revision: u32 },
    Unauthenticated,
}

pub const UNAUTHENTICATED_ERROR: &str = "unauthenticated external status";

pub const OPERATOR_REQUIRED_ERROR: &str = "operator required";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LifecycleActor {
    Operator {
        id: String,
    },
    ExternalAssertion {
        origin: VerifiedOrigin,
        channel: String,
    },
}

impl LifecycleActor {
    /// The revision actor stored with the change.
    pub fn revision_actor(&self) -> RevisionActor {
        match self {
            Self::Operator { id } => RevisionActor::Operator { id: id.clone() },
            Self::ExternalAssertion { origin, .. } => RevisionActor::SinkReconciliation {
                sink_id: origin.output.clone(),
            },
        }
    }
}

pub async fn requires_operator_to_close<D: sfd_state::Db>(
    db: &mut D,
    tenant: &TenantId,
    finding: &Finding,
) -> Result<bool, FindingsError> {
    if finding.severity >= Severity::High {
        return Ok(true);
    }
    Ok(crate::pending::read_ledger(db, tenant, &finding.finding_id)
        .await?
        .is_some_and(|l| l.mandatory_observations > 0))
}

/// Lifecycle operations for the API.
#[derive(Debug, Clone)]
pub struct FindingOps {
    store: Store,
    routing: RoutingPolicy,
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

impl FindingOps {
    pub fn new(store: Store, routing: RoutingPolicy) -> Self {
        Self { store, routing }
    }

    pub(crate) fn store(&self) -> &Store {
        &self.store
    }

    pub(crate) fn routing(&self) -> &RoutingPolicy {
        &self.routing
    }

    pub async fn acknowledge(
        &self,
        tenant: &TenantId,
        id: &FindingId,
        expected_revision: u32,
        actor: RevisionActor,
    ) -> Result<Finding, LifecycleError> {
        self.apply(
            tenant,
            id,
            expected_revision,
            OperatorAction::Acknowledge,
            actor,
        )
        .await
    }

    pub async fn mark_investigating(
        &self,
        tenant: &TenantId,
        id: &FindingId,
        expected_revision: u32,
        actor: RevisionActor,
    ) -> Result<Finding, LifecycleError> {
        self.apply(
            tenant,
            id,
            expected_revision,
            OperatorAction::Investigate,
            actor,
        )
        .await
    }

    pub async fn resolve(
        &self,
        tenant: &TenantId,
        id: &FindingId,
        expected_revision: u32,
        actor: RevisionActor,
    ) -> Result<Finding, LifecycleError> {
        self.apply(
            tenant,
            id,
            expected_revision,
            OperatorAction::Resolve,
            actor,
        )
        .await
    }

    pub async fn suppress(
        &self,
        tenant: &TenantId,
        id: &FindingId,
        expected_revision: u32,
        actor: RevisionActor,
    ) -> Result<Finding, LifecycleError> {
        self.apply(
            tenant,
            id,
            expected_revision,
            OperatorAction::Suppress,
            actor,
        )
        .await
    }

    pub async fn mark_false_positive(
        &self,
        tenant: &TenantId,
        id: &FindingId,
        expected_revision: u32,
        actor: RevisionActor,
    ) -> Result<Finding, LifecycleError> {
        self.apply(
            tenant,
            id,
            expected_revision,
            OperatorAction::MarkFalsePositive,
            actor,
        )
        .await
    }

    pub async fn reopen(
        &self,
        tenant: &TenantId,
        id: &FindingId,
        expected_revision: u32,
        actor: RevisionActor,
    ) -> Result<Finding, LifecycleError> {
        self.apply(tenant, id, expected_revision, OperatorAction::Reopen, actor)
            .await
    }

    pub async fn apply(
        &self,
        tenant: &TenantId,
        id: &FindingId,
        expected_revision: u32,
        action: OperatorAction,
        actor: RevisionActor,
    ) -> Result<Finding, LifecycleError> {
        let mut tx = self.store.begin_write_as(TX_OWNER).await?;
        let finding = self
            .apply_in(&mut tx, tenant, id, expected_revision, action, actor)
            .await?;
        tx.commit().await?;
        Ok(finding)
    }

    /// [`FindingOps::apply_in`] with a typed [`LifecycleActor`].
    pub async fn apply_as_in(
        &self,
        tx: &mut WriteTx,
        tenant: &TenantId,
        id: &FindingId,
        expected_revision: u32,
        action: OperatorAction,
        actor: LifecycleActor,
    ) -> Result<Finding, LifecycleError> {
        let origin = match &actor {
            LifecycleActor::ExternalAssertion { origin, .. } => Some(origin),
            LifecycleActor::Operator { .. } => None,
        };
        let loaded = load(tx, tenant, id, Some(expected_revision)).await?;
        let finding = transition_in(
            tx,
            tenant,
            &self.routing,
            loaded,
            action.target(),
            actor.revision_actor(),
            origin.map(|o| &o.output),
            origin,
        )
        .await?;
        if let LifecycleActor::ExternalAssertion { origin, channel } = &actor {
            audit_assertion(
                tx,
                tenant,
                id,
                origin,
                channel,
                &json!(action),
                finding.revision,
            )
            .await?;
        }
        Ok(finding)
    }

    pub async fn apply_in(
        &self,
        tx: &mut WriteTx,
        tenant: &TenantId,
        id: &FindingId,
        expected_revision: u32,
        action: OperatorAction,
        actor: RevisionActor,
    ) -> Result<Finding, LifecycleError> {
        let finding = load(tx, tenant, id, Some(expected_revision)).await?;
        transition_in(
            tx,
            tenant,
            &self.routing,
            finding,
            action.target(),
            actor,
            None,
            None,
        )
        .await
    }

    pub async fn resolve_due_synthetic(
        &self,
        tenant: &TenantId,
        deadline: chrono::Duration,
        limit: u32,
    ) -> Result<Vec<FindingId>, LifecycleError> {
        let mut tx = self.store.begin_write_as(TX_OWNER).await?;
        let ids = crate::synthetic::resolve_due_synthetic_in(
            &mut tx,
            tenant,
            &self.routing,
            deadline,
            limit,
        )
        .await?;
        tx.commit().await?;
        Ok(ids)
    }

    /// The single place where `analysis_state` changes after creation.
    pub async fn set_analysis_state(
        &self,
        tenant: &TenantId,
        id: &FindingId,
        expected_revision: Option<u32>,
        to: AnalysisState,
        actor: RevisionActor,
    ) -> Result<Finding, LifecycleError> {
        let mut tx = self.store.begin_write_as(TX_OWNER).await?;
        let finding = set_analysis_state_in(
            &mut tx,
            tenant,
            &self.routing,
            id,
            expected_revision,
            to,
            actor,
        )
        .await?;
        tx.commit().await?;
        Ok(finding)
    }

    pub async fn reconcile_external(
        &self,
        tenant: &TenantId,
        report: &ExternalReport,
    ) -> Result<ReconcileOutcome, LifecycleError> {
        let mut tx = self.store.begin_write_as(TX_OWNER).await?;
        let outcome = self.reconcile_external_in(&mut tx, tenant, report).await?;
        tx.commit().await?;
        Ok(outcome)
    }

    pub async fn reconcile_external_in(
        &self,
        tx: &mut WriteTx,
        tenant: &TenantId,
        report: &ExternalReport,
    ) -> Result<ReconcileOutcome, LifecycleError> {
        // Unauthenticated (or authenticated for another output): never changes status.
        let origin = match &report.origin {
            Some(o) if o.output == report.sink_id => o.clone(),
            other => {
                let target = match &report.subject {
                    ExternalSubject::Finding(id) => format!("finding/{id}"),
                    ExternalSubject::ExternalId(ext) => format!(
                        "external/{}/{}",
                        report.sink_id,
                        crate::template::bound_text(ext, 128)
                    ),
                };
                AuditLog::append(
                    tx,
                    tenant,
                    NewAuditRecord::new(
                        format!("sink:{}", report.sink_id),
                        "finding.external_status_unauthenticated",
                        target,
                        json!({
                            "channel": crate::template::bound_text(&report.channel, 64),
                            "action": report.action,
                            "reason": if other.is_some() {
                                "authenticated for a different output"
                            } else {
                                "no proof of authentication"
                            },
                        }),
                    ),
                )
                .await?;
                return Ok(ReconcileOutcome::Unauthenticated);
            }
        };
        let id = match &report.subject {
            ExternalSubject::Finding(id) => id.clone(),
            ExternalSubject::ExternalId(ext) => {
                Findings::find_by_external_ref(tx, tenant, &report.sink_id, ext)
                    .await?
                    .ok_or_else(|| {
                        LifecycleError::NotFound(format!("{}/{}", report.sink_id, ext))
                    })?
            }
        };
        let finding = load(tx, tenant, &id, None).await?;
        let current = finding.revision;
        let already = match report.action {
            ExternalAction::Acknowledged => matches!(
                finding.status,
                FindingStatus::Acknowledged | FindingStatus::Investigating
            ),
            ExternalAction::Resolved => finding.status.is_closed(),
        };
        if let Some(seen) = report.observed_revision
            && seen < current
        {
            let history = Findings::history_attributed(tx, tenant, &id).await?;
            let lifecycle_moved = history.iter().any(|r| {
                r.revision.revision > seen
                    && matches!(
                        r.revision.change,
                        RevisionChange::StatusChanged { .. } | RevisionChange::Recurrence { .. }
                    )
            });
            if lifecycle_moved && !already {
                return Ok(ReconcileOutcome::Stale {
                    current_revision: current,
                });
            }
        }
        if already {
            return Ok(ReconcileOutcome::AlreadyInState(Box::new(finding)));
        }
        if report.action == ExternalAction::Acknowledged && finding.status.is_closed() {
            return Ok(ReconcileOutcome::Stale {
                current_revision: current,
            });
        }
        if report.action == ExternalAction::Resolved
            && requires_operator_to_close(tx, tenant, &finding)
                .await
                .map_err(lifecycle_from)?
        {
            AuditLog::append(
                tx,
                tenant,
                NewAuditRecord::new(
                    format!("sink:{}", report.sink_id),
                    "finding.external_status_refused",
                    format!("finding/{id}"),
                    json!({
                        "action": "resolved",
                        "revision": current,
                        "severity": finding.severity.as_str(),
                        "channel": crate::template::bound_text(&report.channel, 64),
                        "authenticated_by": crate::template::bound_text(origin.method(), 64),
                        "reason": "protected finding: an operator must resolve it",
                    }),
                ),
            )
            .await?;
            return Ok(ReconcileOutcome::RequiresOperator {
                current_revision: current,
            });
        }
        let target = match report.action {
            ExternalAction::Acknowledged => FindingStatus::Acknowledged,
            ExternalAction::Resolved => FindingStatus::Resolved,
        };
        let actor = LifecycleActor::ExternalAssertion {
            origin: origin.clone(),
            channel: report.channel.clone(),
        };
        let finding = transition_in(
            tx,
            tenant,
            &self.routing,
            finding,
            target,
            actor.revision_actor(),
            Some(&report.sink_id),
            Some(&origin),
        )
        .await?;
        audit_assertion(
            tx,
            tenant,
            &id,
            &origin,
            &report.channel,
            &json!(report.action),
            finding.revision,
        )
        .await?;
        Ok(ReconcileOutcome::Applied(Box::new(finding)))
    }
}

async fn audit_assertion(
    tx: &mut WriteTx,
    tenant: &TenantId,
    id: &FindingId,
    origin: &VerifiedOrigin,
    channel: &str,
    action: &serde_json::Value,
    revision: u32,
) -> Result<(), LifecycleError> {
    AuditLog::append(
        tx,
        tenant,
        NewAuditRecord::new(
            format!("sink:{}", origin.output),
            "finding.external_assertion",
            format!("finding/{id}"),
            json!({
                "channel": crate::template::bound_text(channel, 64),
                "authenticated_by": crate::template::bound_text(&origin.method, 64),
                "action": action,
                "revision": revision,
            }),
        ),
    )
    .await?;
    Ok(())
}

async fn load(
    tx: &mut WriteTx,
    tenant: &TenantId,
    id: &FindingId,
    expected: Option<u32>,
) -> Result<Finding, LifecycleError> {
    let finding = Findings::get(tx, tenant, id)
        .await?
        .ok_or_else(|| LifecycleError::NotFound(id.to_string()))?;
    if let Some(expected) = expected
        && expected != finding.revision
    {
        return Err(LifecycleError::RevisionConflict {
            finding_id: id.to_string(),
            expected,
            actual: finding.revision,
        });
    }
    Ok(finding)
}

/// Transition + store + route inside `tx`.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn transition_in(
    tx: &mut WriteTx,
    tenant: &TenantId,
    routing: &RoutingPolicy,
    mut finding: Finding,
    to: FindingStatus,
    actor: RevisionActor,
    exclude: Option<&SinkId>,
    origin: Option<&VerifiedOrigin>,
) -> Result<Finding, LifecycleError> {
    if let RevisionActor::SinkReconciliation { sink_id } = &actor
        && origin.is_none_or(|o| &o.output != sink_id)
    {
        return Err(LifecycleError::Invalid(format!(
            "{UNAUTHENTICATED_ERROR}: an external status for output {sink_id} needs a VerifiedOrigin"
        )));
    }
    if to.is_closed()
        && !matches!(actor, RevisionActor::Operator { .. })
        && requires_operator_to_close(tx, tenant, &finding)
            .await
            .map_err(lifecycle_from)?
    {
        return Err(LifecycleError::Invalid(format!(
            "{OPERATOR_REQUIRED_ERROR}: finding {} is protected (severity {} or a mandatory rule); \
             only an authenticated operator may move it to {}",
            finding.finding_id,
            finding.severity.as_str(),
            to.as_str()
        )));
    }
    crate::pending::flush_pending(tx, tenant, routing, &mut finding)
        .await
        .map_err(lifecycle_from)?;
    let expected = finding.revision;
    let label = actor_label(&actor);
    let now = tx.now();
    let rev = finding.transition_by(to, now, actor)?;
    let event = if to.is_closed() {
        FindingEventType::Resolved
    } else {
        FindingEventType::Updated
    };
    write_finding(
        tx,
        tenant,
        &finding,
        Write::Update {
            expected_revision: expected,
            revisions: std::slice::from_ref(&rev),
        },
        Delivery {
            event: Some(event),
            exclude,
        },
        routing,
        &label,
    )
    .await
    .map_err(lifecycle_from)?;
    Ok(finding)
}

/// [`FindingOps::set_analysis_state`] inside a caller's transaction.
pub async fn set_analysis_state_in(
    tx: &mut WriteTx,
    tenant: &TenantId,
    routing: &RoutingPolicy,
    id: &FindingId,
    expected_revision: Option<u32>,
    to: AnalysisState,
    actor: RevisionActor,
) -> Result<Finding, LifecycleError> {
    let mut finding = load(tx, tenant, id, expected_revision).await?;
    crate::pending::flush_pending(tx, tenant, routing, &mut finding)
        .await
        .map_err(lifecycle_from)?;
    let expected = finding.revision;
    let label = actor_label(&actor);
    let now = tx.now();
    let Some(rev) = finding.set_analysis_state_by(to, now, actor) else {
        return Ok(finding);
    };
    write_finding(
        tx,
        tenant,
        &finding,
        Write::Update {
            expected_revision: expected,
            revisions: std::slice::from_ref(&rev),
        },
        Delivery {
            event: Some(FindingEventType::Updated),
            exclude: None,
        },
        routing,
        &label,
    )
    .await
    .map_err(lifecycle_from)?;
    Ok(finding)
}

fn lifecycle_from(e: FindingsError) -> LifecycleError {
    match e {
        FindingsError::State(s) => LifecycleError::from(s),
        FindingsError::Contract(c) => LifecycleError::from(c),
        other => LifecycleError::Internal(other),
    }
}
