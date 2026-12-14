//! Manual delivery operations for the API (`POST /v1/deliveries/{id}/retry`, `POST
//! /v1/outputs/{id}/test`).

use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sfd_contracts::finding::FindingStatus;
use sfd_contracts::{
    AnalysisState, Confidence, ConfidenceLevel, DedupeKey, Finding, FindingId, FindingType,
    IdempotencyKey, PackId, SchemaVersion, Severity, TenantId,
};
use sfd_plugins::{
    DeliveryReceipt, DeliveryRequest, FindingEventType, OriginMarker, Sink, SinkError,
};
use sfd_state::{
    AuditLog, NewAuditRecord, Outbox, OutboxState, RetryOutcome as StoreRetry, Store, WriteTx,
};

use crate::error::FindingsError;
use crate::template::bound_text;
use crate::worker::{MAX_ERROR_CHARS, Timer};

const TX_OWNER: &str = "findings.lifecycle";

/// Result of [`DeliveryAdmin::retry_dead`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum RetryOutcome {
    Requeued,
    NotFound,
    NotDead { state: OutboxState },
    Superseded { delivered_revision: u32 },
}

/// Manual operations on the outbox.
#[derive(Debug, Clone)]
pub struct DeliveryAdmin {
    store: Store,
}

impl DeliveryAdmin {
    pub fn new(store: Store) -> Self {
        Self { store }
    }

    pub async fn retry_dead(
        &self,
        tenant: &TenantId,
        event_id: &str,
        actor: &str,
    ) -> Result<RetryOutcome, FindingsError> {
        let mut tx = self.store.begin_write_as(TX_OWNER).await?;
        let outcome = Self::retry_dead_in(&mut tx, tenant, event_id, actor).await?;
        if outcome == RetryOutcome::Requeued {
            tx.commit().await?;
        }
        Ok(outcome)
    }

    pub async fn retry_dead_in(
        tx: &mut WriteTx,
        tenant: &TenantId,
        event_id: &str,
        actor: &str,
    ) -> Result<RetryOutcome, FindingsError> {
        let Some(d) = Outbox::get(tx, tenant, event_id).await? else {
            return Ok(RetryOutcome::NotFound);
        };
        let outcome = match Outbox::retry_dead_checked(tx, tenant, event_id).await? {
            StoreRetry::Retried => RetryOutcome::Requeued,
            StoreRetry::NotDead { state } => return Ok(RetryOutcome::NotDead { state }),
            StoreRetry::Superseded { delivered_revision } => {
                return Ok(RetryOutcome::Superseded { delivered_revision });
            }
        };
        AuditLog::append(
            tx,
            tenant,
            NewAuditRecord::new(
                actor,
                "delivery.retry",
                format!("delivery/{event_id}"),
                json!({"sink_id": d.sink_id, "finding_id": d.finding_id, "revision": d.revision}),
            ),
        )
        .await?;
        Ok(outcome)
    }

    /// Dead-letters every queued (pending or leased) delivery of a sink removed from configuration.
    pub async fn dead_letter_sink(
        &self,
        tenant: &TenantId,
        sink: &sfd_contracts::SinkId,
        reason: &str,
        actor: &str,
    ) -> Result<u64, FindingsError> {
        let reason = bound_text(reason, MAX_ERROR_CHARS);
        let mut total = 0u64;
        loop {
            let mut tx = self.store.begin_write_as(TX_OWNER).await?;
            let n = Outbox::dead_letter_sink(&mut tx, tenant, sink, &reason, 1000).await?;
            total += n;
            if n < 1000 {
                if total > 0 {
                    AuditLog::append(
                        &mut tx,
                        tenant,
                        NewAuditRecord::new(
                            actor,
                            "delivery.dead_letter_sink",
                            format!("output/{sink}"),
                            json!({"count": total, "reason": reason}),
                        ),
                    )
                    .await?;
                }
                tx.commit().await?;
                break;
            }
            tx.commit().await?;
        }
        Ok(total)
    }
}

/// Outcome of a synthetic test delivery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum TestDeliveryOutcome {
    Delivered { receipt: DeliveryReceipt },
    Failed { retryable: bool, message: String },
    TimedOut,
}

pub fn synthetic_test_finding(
    tenant: &TenantId,
    sink: &sfd_contracts::SinkId,
    at: DateTime<Utc>,
) -> Result<Finding, FindingsError> {
    let stamp = at.to_rfc3339_opts(chrono::SecondsFormat::Nanos, true);
    let dedupe = DedupeKey::new(format!("sfd:synthetic-test:{sink}"))?;
    let id = FindingId::derive(tenant, &dedupe, &stamp)?;
    Ok(Finding {
        schema_version: SchemaVersion::CURRENT,
        finding_id: id,
        revision: 1,
        tenant_id: tenant.clone(),
        pack_id: PackId::new(crate::synthetic::SYNTHETIC_PACK_ID)?,
        finding_type: FindingType::new(crate::synthetic::SYNTHETIC_FINDING_TYPE)?,
        title: "SFD synthetic test delivery (not a real finding)".into(),
        summary: "This is a synthetic test message sent to check the output configuration. \
                  It does not describe any observed activity and requires no action."
            .into(),
        severity: Severity::Info,
        confidence: Confidence::uncalibrated(ConfidenceLevel::Low),
        status: FindingStatus::Open,
        entities: Vec::new(),
        first_observed_at: at,
        last_observed_at: at,
        facts: Vec::new(),
        hypotheses: Vec::new(),
        recommended_actions: Vec::new(),
        evidence_refs: Vec::new(),
        investigation_id: None,
        analysis_state: AnalysisState::NotRequested,
        dedupe_key: dedupe,
        external_refs: Vec::new(),
        classification: sfd_contracts::Classification::Public,
        created_at: at,
        updated_at: None,
        closed_at: None,
        disposition: None,
        priority: Default::default(),
    })
}

pub async fn send_test_delivery(
    store: &Store,
    tenant: &TenantId,
    sink: &dyn Sink,
    deployment_id: &str,
    timer: &dyn Timer,
    timeout: Duration,
    actor: &str,
) -> Result<TestDeliveryOutcome, FindingsError> {
    let clock = store.clock().clone();
    let now = clock.now();
    let finding = synthetic_test_finding(tenant, sink.id(), now)?;
    let event_id = format!(
        "fev_test_{}",
        &finding.finding_id.body()[..24.min(finding.finding_id.body().len())]
    );
    let request = DeliveryRequest {
        incident_id: None,
        tenant: tenant.clone(),
        sink_id: sink.id().clone(),
        event_id: event_id.clone(),
        event_type: FindingEventType::Created,
        origin: OriginMarker {
            deployment_id: deployment_id.to_owned(),
            finding_id: finding.finding_id.clone(),
            revision: 1,
        },
        idempotency_key: IdempotencyKey::new(format!(
            "sfd:test:{}:{}",
            sink.id(),
            finding.finding_id
        ))?,
        finding,
        external_id: None,
        attempt: 1,
        now,
        synthetic_test: true,
    };
    let result = tokio::select! {
        biased;
        r = sink.deliver(&request) => Some(r),
        _ = timer.sleep(timeout) => None,
    };
    let outcome = match result {
        Some(Ok(receipt)) => TestDeliveryOutcome::Delivered { receipt },
        Some(Err(SinkError::Retryable { message, .. })) => TestDeliveryOutcome::Failed {
            retryable: true,
            message: bound_text(&message, MAX_ERROR_CHARS),
        },
        Some(Err(SinkError::Permanent(message))) => TestDeliveryOutcome::Failed {
            retryable: false,
            message: bound_text(&message, MAX_ERROR_CHARS),
        },
        None => TestDeliveryOutcome::TimedOut,
    };
    let mut tx = store.begin_write_as(TX_OWNER).await?;
    AuditLog::append(
        &mut tx,
        tenant,
        NewAuditRecord::new(
            actor,
            "output.test",
            format!("output/{}", sink.id()),
            json!({"event_id": event_id, "outcome": serde_json::to_value(&outcome).unwrap_or_default()}),
        ),
    )
    .await?;
    tx.commit().await?;
    Ok(outcome)
}
