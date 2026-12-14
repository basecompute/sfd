use serde::{Deserialize, Serialize};
use serde_json::json;
use sfd_contracts::finding::{AttributedRevision, RevisionActor, RevisionChange};
use sfd_contracts::{Finding, FindingId, IdempotencyKey, SinkId, TenantId};
use sfd_plugins::FindingEventType;
use sfd_state::{AuditLog, Findings, NewAuditRecord, NewDelivery, Outbox, WriteTx};
use sha2::{Digest, Sha256};

use crate::error::FindingsError;
use crate::routing::{RoutingPolicy, event_name};

/// Version of [`OutboxPayload`].
pub const PAYLOAD_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboxPayload {
    pub v: u32,
    pub event_type: FindingEventType,
    pub finding: Finding,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<RevisionActor>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub incident_id: Option<String>,
}

pub fn delivery_event_id(
    tenant: &TenantId,
    sink: &SinkId,
    finding: &FindingId,
    revision: u32,
    event: FindingEventType,
) -> String {
    let mut h = Sha256::new();
    let mut field = |b: &[u8]| {
        h.update((b.len() as u64).to_be_bytes());
        h.update(b);
    };
    field(b"sfd.finding_event.v1");
    field(tenant.as_str().as_bytes());
    field(sink.as_str().as_bytes());
    field(finding.as_str().as_bytes());
    field(&revision.to_be_bytes());
    field(event_name(event).as_bytes());
    let hex = hex::encode(h.finalize());
    format!("fev_{}", &hex[..32])
}

/// Idempotency key of one delivery: `sfd:<finding>:r<revision>:<event>:<sink>`.
pub fn delivery_idempotency_key(
    sink: &SinkId,
    finding: &FindingId,
    revision: u32,
    event: FindingEventType,
) -> Result<IdempotencyKey, FindingsError> {
    Ok(IdempotencyKey::new(format!(
        "sfd:{finding}:r{revision}:{}:{sink}",
        event_name(event)
    ))?)
}

/// What a write is.
pub(crate) enum Write<'a> {
    Create,
    Update {
        expected_revision: u32,
        revisions: &'a [AttributedRevision],
    },
}

/// Whether and how a written revision is delivered.
pub(crate) struct Delivery<'a> {
    /// The revision's own event; `None` means do not deliver.
    pub event: Option<FindingEventType>,
    /// Never deliver to this sink (the one that reported the change).
    pub exclude: Option<&'a SinkId>,
}

/// Outcome of [`write_finding`].
#[derive(Debug, Clone, Default)]
pub(crate) struct Written {
    pub enqueued: Vec<(SinkId, FindingEventType)>,
}

async fn link_incident(
    tx: &mut WriteTx,
    tenant: &TenantId,
    finding: &Finding,
    routing: &RoutingPolicy,
    audit_actor: &str,
) -> Result<Option<String>, FindingsError> {
    let link = sfd_state::Incidents::on_finding_write(tx, tenant, finding).await?;
    let Some(incident_id) = link.incident_id.clone() else {
        return Ok(None);
    };
    if link.joined {
        AuditLog::append(
            tx,
            tenant,
            NewAuditRecord::new(
                audit_actor,
                "incident.link",
                format!("incident/{incident_id}"),
                json!({"finding_id": finding.finding_id, "created": link.created}),
            ),
        )
        .await?;
    }
    let now = tx.now();
    for other in &link.benign_on_shared_entity {
        let Some(mut f) = Findings::get(tx, tenant, other).await? else {
            continue;
        };
        let expected = f.revision;
        let actor = RevisionActor::Engine {
            component: Some(audit_actor.to_owned()),
        };
        let detail = format!(
            "finding {} on the same entity joined incident {incident_id}",
            finding.finding_id
        );
        let Some(rev) = f.clear_disposition(
            sfd_contracts::finding::DispositionClearReason::ConcurrentFinding,
            Some(detail),
            actor.clone(),
            now,
        ) else {
            continue;
        };
        let revisions = [rev.by(actor)];
        let event = (!f.status.is_closed()).then_some(FindingEventType::Updated);
        Box::pin(write_finding(
            tx,
            tenant,
            &f,
            Write::Update {
                expected_revision: expected,
                revisions: &revisions,
            },
            Delivery {
                event,
                exclude: None,
            },
            routing,
            audit_actor,
        ))
        .await?;
        crate::disposition::audit_disposition(tx, tenant, &f, audit_actor, "cleared").await?;
    }
    Ok(Some(incident_id))
}

pub(crate) async fn write_finding(
    tx: &mut WriteTx,
    tenant: &TenantId,
    finding: &Finding,
    write: Write<'_>,
    delivery: Delivery<'_>,
    routing: &RoutingPolicy,
    audit_actor: &str,
) -> Result<Written, FindingsError> {
    let actor = match &write {
        Write::Create => Some(RevisionActor::Engine {
            component: Some(audit_actor.to_owned()),
        }),
        Write::Update { revisions, .. } => revisions.last().and_then(|r| r.actor.clone()),
    };
    let (action, changes) = match &write {
        Write::Create => {
            Findings::create_by(tx, tenant, finding, actor.clone()).await?;
            ("finding.create", vec![json!({"kind": "created"})])
        }
        Write::Update {
            expected_revision,
            revisions,
        } => {
            Findings::update_attributed(tx, tenant, *expected_revision, finding, revisions).await?;
            let changes = revisions
                .iter()
                .map(|r| {
                    json!({
                        "revision": r.revision.revision,
                        "change": change_summary(&r.revision.change),
                        "actor": r.actor,
                    })
                })
                .collect();
            ("finding.revise", changes)
        }
    };
    AuditLog::append(
        tx,
        tenant,
        NewAuditRecord::new(
            audit_actor,
            action,
            format!("finding/{}", finding.finding_id),
            json!({
                "revision": finding.revision,
                "status": finding.status.as_str(),
                "severity": finding.severity.as_str(),
                "changes": changes,
            }),
        ),
    )
    .await?;
    let incident_id = link_incident(tx, tenant, finding, routing, audit_actor).await?;

    let mut written = Written::default();
    let Some(event) = delivery.event else {
        return Ok(written);
    };
    let mut sent = std::collections::BTreeSet::new();
    for sink in routing.sinks() {
        if Outbox::has_delivery(tx, tenant, sink, &finding.finding_id).await? {
            sent.insert(sink.clone());
        }
    }
    let disposition_changed = match &write {
        Write::Create => false,
        Write::Update { revisions, .. } => revisions.iter().any(|r| {
            matches!(&r.revision.change, RevisionChange::Updated { fields, .. }
                if fields.contains(&sfd_contracts::finding::FindingField::Disposition))
        }),
    };
    let plan = routing.plan_revision(
        finding,
        event,
        |s| sent.contains(s),
        delivery.exclude,
        disposition_changed,
    );
    let mut snapshot = finding.clone();
    snapshot.external_refs.clear();
    for p in plan {
        let payload = OutboxPayload {
            v: PAYLOAD_VERSION,
            event_type: p.event_type,
            finding: snapshot.clone(),
            actor: actor.clone(),
            incident_id: incident_id.clone(),
        };
        let nd = NewDelivery {
            sink_id: p.sink.clone(),
            finding_id: finding.finding_id.clone(),
            revision: finding.revision,
            event_type: event_name(p.event_type).to_owned(),
            event_id: delivery_event_id(
                tenant,
                &p.sink,
                &finding.finding_id,
                finding.revision,
                p.event_type,
            ),
            idempotency_key: delivery_idempotency_key(
                &p.sink,
                &finding.finding_id,
                finding.revision,
                p.event_type,
            )?,
            payload: serde_json::to_value(&payload)
                .map_err(|e| FindingsError::Invalid(format!("payload: {e}")))?,
        };
        if Outbox::enqueue(tx, tenant, &nd).await? {
            written.enqueued.push((p.sink, p.event_type));
        }
    }
    Ok(written)
}

fn change_summary(c: &RevisionChange) -> serde_json::Value {
    match c {
        RevisionChange::Updated { fields, .. } => json!({"kind": "updated", "fields": fields}),
        other => serde_json::to_value(other).unwrap_or(serde_json::Value::Null),
    }
}
