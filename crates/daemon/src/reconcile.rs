//! Alert-loop prevention: what happens when one of this deployment's own findings comes
//! back through a source.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::{Value, json};
use sfd_contracts::{FindingId, SinkId, TenantId};
use sfd_findings::{ExternalAction, ExternalReport, ExternalSubject, FindingOps, RoutingPolicy};
use sfd_ingest::{
    ExternalRefLookup, ReconcileError, ReconciliationSink, ReturnedFinding,
    loop_guard::{ExternalRefMatch, ReturnedShape},
};
use sfd_state::{
    AuditLog, Findings, KvExpect, KvState, NewAuditRecord, Outbox, OutboxFilter, OutboxState,
    StateError, Store, WriteTx,
};

/// KvState namespace of reconciliation idempotency markers.
pub const RECONCILE_NAMESPACE: &str = "sfd.reconcile/v1";

/// The external-status field a destination may set on a returned record.
pub const EXTERNAL_STATUS_FIELD: &str = "sfdexternalstatus";
pub const STATUS_SIGNATURE_FIELD: &str = "sfdstatussig";
pub const STATUS_NONCE_FIELD: &str = "sfdstatusnonce";
pub const STATUS_TIME_FIELD: &str = "sfdstatustime";
/// How far a signed status's timestamp may be from the clock.
pub const STATUS_FRESHNESS: std::time::Duration = std::time::Duration::from_secs(300);
/// KvState namespace of accepted status nonces (replay protection).
pub const NONCE_NAMESPACE: &str = "sfd.reconcile.nonce/v1";
/// How long an echo's idempotency marker (`RECONCILE_NAMESPACE`) is kept.
pub const ECHO_MARKER_TTL: std::time::Duration = std::time::Duration::from_secs(7 * 86_400);
pub const NONCE_TTL: std::time::Duration = std::time::Duration::from_secs(86_400);
pub const REFUSED_ECHO_WINDOW: std::time::Duration = std::time::Duration::from_secs(15 * 60);

/// What a status signature covers.
pub fn status_signing_body(finding_id: &str, revision: u64, status: &str) -> Vec<u8> {
    format!("sfd-external-status.v1\n{finding_id}\n{revision}\n{status}").into_bytes()
}
/// The same, as an OTLP log attribute.
pub const EXTERNAL_STATUS_ATTRIBUTE: &str = "sfd.external.status";

/// Reconciliation counters (health).
#[derive(Debug, Default)]
pub struct ReconcileCounters {
    pub verified: AtomicU64,
    pub unverified: AtomicU64,
    pub duplicates: AtomicU64,
    pub applied: AtomicU64,
    pub stale: AtomicU64,
    pub errors: AtomicU64,
    pub status_refused: AtomicU64,
    pub held_for_confirmation: AtomicU64,
    pub replays: AtomicU64,
    pub unauthenticated: AtomicU64,
    pub refused_aggregated: AtomicU64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct ReconcileCountersSnapshot {
    pub verified: u64,
    pub unverified: u64,
    pub duplicates: u64,
    pub applied: u64,
    pub stale: u64,
    pub errors: u64,
    pub status_refused: u64,
    pub held_for_confirmation: u64,
    pub replays: u64,
    pub unauthenticated: u64,
    pub refused_aggregated: u64,
}

impl ReconcileCounters {
    pub fn snapshot(&self) -> ReconcileCountersSnapshot {
        let g = |a: &AtomicU64| a.load(Ordering::Relaxed);
        ReconcileCountersSnapshot {
            verified: g(&self.verified),
            unverified: g(&self.unverified),
            duplicates: g(&self.duplicates),
            applied: g(&self.applied),
            stale: g(&self.stale),
            errors: g(&self.errors),
            status_refused: g(&self.status_refused),
            held_for_confirmation: g(&self.held_for_confirmation),
            replays: g(&self.replays),
            unauthenticated: g(&self.unauthenticated),
            refused_aggregated: g(&self.refused_aggregated),
        }
    }
}

fn retryable(e: impl std::fmt::Display) -> ReconcileError {
    ReconcileError::Retryable(e.to_string())
}

/// The [`ReconciliationSink`] of every source of a runtime.
pub struct Reconciler {
    store: Store,
    tenant: TenantId,
    routing: RoutingPolicy,
    pub counters: Arc<ReconcileCounters>,
    accepting: std::collections::BTreeSet<String>,
    auth: Option<StatusAuth>,
    refused_pending: std::sync::Mutex<std::collections::HashMap<String, u64>>,
}

/// What verifies a signed external status.
pub struct StatusAuth {
    pub secrets: Arc<dyn sfd_connectors::SecretResolver>,
    pub clock: sfd_contracts::SharedClock,
    pub signing: std::collections::BTreeMap<String, Vec<sfd_connectors::SecretRef>>,
}

impl Reconciler {
    pub fn new(
        store: Store,
        tenant: TenantId,
        routing: RoutingPolicy,
        counters: Arc<ReconcileCounters>,
    ) -> Self {
        Self {
            store,
            tenant,
            routing,
            counters,
            accepting: Default::default(),
            auth: None,
            refused_pending: Default::default(),
        }
    }

    /// How signed external statuses are verified (without it, none is accepted).
    pub fn with_status_auth(mut self, auth: StatusAuth) -> Self {
        self.auth = Some(auth);
        self
    }

    async fn verify_status(
        &self,
        r: &ReturnedFinding,
        sink: &str,
        revision: u64,
        status: &str,
    ) -> Result<String, Refusal> {
        let auth = self.auth.as_ref().ok_or(Refusal::Unsigned)?;
        let field = |k: &str| -> Option<String> {
            let v = match r.shape {
                ReturnedShape::OtlpLog => r
                    .record
                    .pointer("/attributes")
                    .and_then(|a| a.get(k))
                    .or_else(|| r.record.get(k)),
                _ => r.record.get(k),
            }?;
            match v {
                Value::String(s) => Some(s.clone()),
                Value::Number(n) => Some(n.to_string()),
                _ => None,
            }
        };
        let (Some(sig), Some(nonce), Some(ts)) = (
            field(STATUS_SIGNATURE_FIELD),
            field(STATUS_NONCE_FIELD),
            field(STATUS_TIME_FIELD),
        ) else {
            return Err(Refusal::Unsigned);
        };
        if nonce.len() < 16
            || nonce.len() > 128
            || !nonce
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(Refusal::BadSignature);
        }
        let mut keys = Vec::new();
        for reference in auth.signing.get(sink).into_iter().flatten() {
            let use_ = sfd_connectors::secret::SecretUse::new("output", sink, None);
            if let Ok(v) = auth.secrets.resolve_for(reference, &use_).await {
                keys.push(v.expose().to_vec());
            }
        }
        if keys.is_empty() {
            return Err(Refusal::Unsigned);
        }
        let refs: Vec<&[u8]> = keys.iter().map(Vec::as_slice).collect();
        let body = status_signing_body(r.finding_id.as_str(), revision, status);
        sfd_connectors::signing::verify(
            &refs,
            &nonce,
            &ts,
            &sig,
            &body,
            auth.clock.now(),
            STATUS_FRESHNESS,
        )
        .map_err(|_| Refusal::BadSignature)?;
        Ok(nonce)
    }

    /// The sources that accept an external status (default: none).
    pub fn accepting_status_from(mut self, sources: impl IntoIterator<Item = String>) -> Self {
        self.accepting = sources.into_iter().collect();
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Refusal {
    SourceNotAccepted,
    NoRevision,
    NeedsOperator,
    Unsigned,
    BadSignature,
    Replay,
}

impl Refusal {
    fn as_str(self) -> &'static str {
        match self {
            Refusal::SourceNotAccepted => "source_does_not_accept_external_status",
            Refusal::NoRevision => "no_revision_named",
            Refusal::NeedsOperator => "needs_operator_confirmation",
            Refusal::Unsigned => "no_status_signature_from_the_delivering_output",
            Refusal::BadSignature => "status_signature_invalid_or_stale",
            Refusal::Replay => "status_signature_replayed",
        }
    }
}

fn external_status(r: &ReturnedFinding) -> Option<ExternalAction> {
    let v = match r.shape {
        ReturnedShape::OtlpLog => r
            .record
            .pointer("/attributes")
            .and_then(|a| a.get(EXTERNAL_STATUS_ATTRIBUTE))
            .or_else(|| r.record.get(EXTERNAL_STATUS_ATTRIBUTE)),
        _ => r.record.get(EXTERNAL_STATUS_FIELD),
    }?;
    match v.as_str()? {
        "acknowledged" => Some(ExternalAction::Acknowledged),
        "resolved" => Some(ExternalAction::Resolved),
        _ => None,
    }
}

const MAX_PENDING_REFUSALS: usize = 10_000;
const PRUNE_BATCH: u32 = 32;

fn status_name(a: ExternalAction) -> &'static str {
    match a {
        ExternalAction::Acknowledged => "acknowledged",
        ExternalAction::Resolved => "resolved",
    }
}

fn after(now: DateTime<Utc>, d: std::time::Duration) -> DateTime<Utc> {
    chrono::Duration::from_std(d)
        .ok()
        .and_then(|d| now.checked_add_signed(d))
        .unwrap_or(DateTime::<Utc>::MAX_UTC)
}

fn before(now: DateTime<Utc>, d: std::time::Duration) -> DateTime<Utc> {
    chrono::Duration::from_std(d)
        .ok()
        .and_then(|d| now.checked_sub_signed(d))
        .unwrap_or(DateTime::<Utc>::MIN_UTC)
}

async fn prune_markers(tx: &mut WriteTx, tenant: &TenantId) -> Result<(), ReconcileError> {
    for ns in [RECONCILE_NAMESPACE, NONCE_NAMESPACE] {
        KvState::prune_expired(tx, tenant, ns, PRUNE_BATCH)
            .await
            .map_err(retryable)?;
    }
    let now = tx.now();
    for (ns, ttl) in [
        (RECONCILE_NAMESPACE, ECHO_MARKER_TTL),
        (NONCE_NAMESPACE, NONCE_TTL),
    ] {
        KvState::prune_namespace_older_than(tx, tenant, ns, before(now, ttl), PRUNE_BATCH)
            .await
            .map_err(retryable)?;
    }
    Ok(())
}

impl Reconciler {
    fn aggregate(&self, key: &str) {
        self.counters
            .refused_aggregated
            .fetch_add(1, Ordering::Relaxed);
        let mut m = self
            .refused_pending
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if m.len() >= MAX_PENDING_REFUSALS && !m.contains_key(key) {
            m.clear();
        }
        *m.entry(key.to_owned()).or_default() += 1;
    }

    fn pending_refusals(&self, key: &str) -> u64 {
        let m = self
            .refused_pending
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        m.get(key).copied().unwrap_or(0)
    }

    fn settle_refusals(&self, key: &str, recorded: u64) {
        let mut m = self
            .refused_pending
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if let Some(n) = m.get_mut(key) {
            *n = n.saturating_sub(recorded);
            if *n == 0 {
                m.remove(key);
            }
        }
    }

    async fn refused(
        &self,
        returned: &ReturnedFinding,
        revision: u64,
        sink: &SinkId,
        action: Option<ExternalAction>,
        refusal: Refusal,
    ) -> Result<(), ReconcileError> {
        let c = &self.counters;
        match refusal {
            Refusal::Replay => c.replays.fetch_add(1, Ordering::Relaxed),
            _ => c.status_refused.fetch_add(1, Ordering::Relaxed),
        };
        let key = format!(
            "{}/{}/{}/~refused",
            returned.finding_id, revision, returned.source_id
        );
        let live = {
            let mut conn = self.store.read().await.map_err(retryable)?;
            KvState::get(&mut conn, &self.tenant, RECONCILE_NAMESPACE, &key)
                .await
                .map_err(retryable)?
                .is_some()
        };
        if live {
            self.aggregate(&key);
            return Ok(());
        }
        let mut tx = self
            .store
            .begin_write_as("daemon.reconcile")
            .await
            .map_err(retryable)?;
        let now = tx.now();
        match KvState::put_with_expiry(
            &mut tx,
            &self.tenant,
            RECONCILE_NAMESPACE,
            &key,
            b"1",
            KvExpect::Absent,
            after(now, REFUSED_ECHO_WINDOW),
        )
        .await
        {
            Ok(_) => {}
            Err(StateError::KvVersionConflict { .. }) => {
                drop(tx);
                self.aggregate(&key);
                return Ok(());
            }
            Err(e) => return Err(retryable(e)),
        }
        let since_last = self.pending_refusals(&key);
        AuditLog::append(
            &mut tx,
            &self.tenant,
            NewAuditRecord::new(
                format!("source:{}", returned.source_id),
                "finding.echo",
                format!("finding/{}", returned.finding_id),
                json!({
                    "revision": revision,
                    "sink_id": sink,
                    "shape": returned.shape,
                    "arrival": returned.arrival,
                    "suppressed": returned.suppressed,
                    "external_status": action.map(status_name),
                    "channel": format!("source:{}", returned.source_id),
                    "external_status_applied": false,
                    "external_status_refused": refusal.as_str(),
                    "refused_since_last_record": since_last,
                    "refusal_window_seconds": REFUSED_ECHO_WINDOW.as_secs(),
                }),
            ),
        )
        .await
        .map_err(retryable)?;
        prune_markers(&mut tx, &self.tenant).await?;
        tx.commit().await.map_err(retryable)?;
        self.settle_refusals(&key, since_last);
        c.verified.fetch_add(1, Ordering::Relaxed);
        if refusal == Refusal::Replay {
            tracing::warn!(source_id = %returned.source_id, finding_id = %returned.finding_id,
                refused_since_last_record = since_last,
                "a replayed external-status signature was refused (further refusals for this finding revision and source are counted, and recorded at most once per 15 minutes)");
        } else {
            tracing::warn!(source_id = %returned.source_id, finding_id = %returned.finding_id,
                reason = refusal.as_str(), refused_since_last_record = since_last,
                "external status in a returned finding not applied (further refusals for this finding revision and source are counted, and recorded at most once per 15 minutes)");
        }
        Ok(())
    }
}

#[async_trait]
impl ReconciliationSink for Reconciler {
    async fn reconcile(&self, returned: ReturnedFinding) -> Result<(), ReconcileError> {
        let c = &self.counters;
        if returned.tenant_id != self.tenant {
            c.unverified.fetch_add(1, Ordering::Relaxed);
            return Ok(());
        }
        // Verify against our own delivery records, on a read connection: a claim that matches
        // nothing never takes the write lock and writes nothing.
        let delivery = {
            let mut conn = self.store.read().await.map_err(retryable)?;
            let filter = OutboxFilter {
                state: Some(OutboxState::Delivered),
                sink_id: None,
                finding_id: Some(returned.finding_id.clone()),
            };
            Outbox::list(&mut conn, &self.tenant, &filter, None, 500)
                .await
                .map_err(retryable)?
                .items
                .into_iter()
                .find(|d| match returned.revision {
                    Some(r) => u64::from(d.revision) == r,
                    None => true,
                })
        };
        let Some(delivery) = delivery else {
            c.unverified.fetch_add(1, Ordering::Relaxed);
            tracing::warn!(source_id = %returned.source_id, finding_id = %returned.finding_id,
                revision = ?returned.revision, shape = ?returned.shape,
                "returned finding does not match any delivery of this deployment; ignored");
            return Ok(());
        };
        let revision = u64::from(delivery.revision);
        let sink: SinkId = delivery.sink_id.clone();
        let action = external_status(&returned);
        let nonce = match action {
            None => None,
            Some(_) if !self.accepting.contains(returned.source_id.as_str()) => {
                return self
                    .refused(
                        &returned,
                        revision,
                        &sink,
                        action,
                        Refusal::SourceNotAccepted,
                    )
                    .await;
            }
            Some(_) if returned.revision.is_none() => {
                return self
                    .refused(&returned, revision, &sink, action, Refusal::NoRevision)
                    .await;
            }
            Some(a) => match self
                .verify_status(&returned, sink.as_str(), revision, status_name(a))
                .await
            {
                Ok(nonce) => Some(nonce),
                Err(r) => return self.refused(&returned, revision, &sink, action, r).await,
            },
        };
        // Idempotency on (finding, revision, source), and the VERIFIED nonce of a signed status (so
        // a refused echo can never use up the slot of the genuine signed one).
        let key = format!(
            "{}/{}/{}/{}",
            returned.finding_id,
            revision,
            returned.source_id,
            nonce.as_deref().unwrap_or("-")
        );
        let mut tx = self
            .store
            .begin_write_as("daemon.reconcile")
            .await
            .map_err(retryable)?;
        let now = tx.now();
        match KvState::put_with_expiry(
            &mut tx,
            &self.tenant,
            RECONCILE_NAMESPACE,
            &key,
            b"1",
            KvExpect::Absent,
            after(now, ECHO_MARKER_TTL),
        )
        .await
        {
            Ok(_) => {}
            Err(StateError::KvVersionConflict { .. }) => {
                c.duplicates.fetch_add(1, Ordering::Relaxed);
                return Ok(());
            }
            Err(e) => return Err(retryable(e)),
        }
        if let Some(nonce) = &nonce {
            match KvState::put_with_expiry(
                &mut tx,
                &self.tenant,
                NONCE_NAMESPACE,
                &format!("{sink}/{nonce}"),
                b"1",
                KvExpect::Absent,
                after(now, NONCE_TTL),
            )
            .await
            {
                Ok(_) => {}
                Err(StateError::KvVersionConflict { .. }) => {
                    drop(tx);
                    return self
                        .refused(&returned, revision, &sink, action, Refusal::Replay)
                        .await;
                }
                Err(e) => return Err(retryable(e)),
            }
        }
        c.verified.fetch_add(1, Ordering::Relaxed);
        // Never `resolved` for a high/critical or mandatory finding: held for an operator.
        let held = if action == Some(ExternalAction::Resolved) {
            let f = Findings::get(&mut tx, &self.tenant, &returned.finding_id)
                .await
                .map_err(retryable)?;
            let severe = f.as_ref().is_some_and(|f| {
                matches!(
                    f.severity,
                    sfd_contracts::Severity::High | sfd_contracts::Severity::Critical
                )
            });
            let mandatory =
                sfd_findings::finding_notes(&mut tx, &self.tenant, &returned.finding_id)
                    .await
                    .map_err(retryable)?
                    .mandatory_observations
                    > 0;
            severe || mandatory
        } else {
            false
        };
        let refusal = held.then_some(Refusal::NeedsOperator);
        AuditLog::append(
            &mut tx,
            &self.tenant,
            NewAuditRecord::new(
                format!("source:{}", returned.source_id),
                "finding.echo",
                format!("finding/{}", returned.finding_id),
                json!({
                    "revision": revision,
                    "sink_id": sink,
                    "shape": returned.shape,
                    "arrival": returned.arrival,
                    "suppressed": returned.suppressed,
                    "external_status": action.map(status_name),
                    "channel": format!("source:{}", returned.source_id),
                    "external_status_applied": action.is_some() && refusal.is_none(),
                    "external_status_refused": refusal.map(Refusal::as_str),
                }),
            ),
        )
        .await
        .map_err(retryable)?;
        if held {
            c.held_for_confirmation.fetch_add(1, Ordering::Relaxed);
            AuditLog::append(
                &mut tx,
                &self.tenant,
                NewAuditRecord::new(
                    format!("source:{}", returned.source_id),
                    "finding.external_assertion",
                    format!("finding/{}", returned.finding_id),
                    json!({
                        "revision": revision,
                        "sink_id": sink,
                        "asserted_status": "resolved",
                        "needs_operator_confirmation": true,
                        "reason": "a high/critical or mandatory finding is never resolved automatically by an external status",
                    }),
                ),
            )
            .await
            .map_err(retryable)?;
            tracing::warn!(source_id = %returned.source_id, finding_id = %returned.finding_id,
                "external status `resolved` for a high/critical or mandatory finding recorded for an operator to confirm; not applied");
        }
        if let Some(action) = action.filter(|_| !held) {
            let ops = FindingOps::new(self.store.clone(), self.routing.clone());
            // An unsigned or refused echo never builds a report.
            let report = ExternalReport {
                origin: Some(sfd_findings::VerifiedOrigin::authenticated_for(
                    sink.clone(),
                    "hmac-sha256+nonce",
                )),
                sink_id: sink,
                subject: ExternalSubject::Finding(returned.finding_id.clone()),
                action,
                observed_revision: u32::try_from(revision).ok(),
                channel: format!("source:{}", returned.source_id),
            };
            match ops
                .reconcile_external_in(&mut tx, &self.tenant, &report)
                .await
            {
                Ok(sfd_findings::ReconcileOutcome::Applied(_)) => {
                    c.applied.fetch_add(1, Ordering::Relaxed);
                }
                Ok(sfd_findings::ReconcileOutcome::Stale { .. }) => {
                    c.stale.fetch_add(1, Ordering::Relaxed);
                }
                // The lifecycle guard (findings crate) refused closing a protected finding: the
                // backstop behind this reconciler's own checks.
                Ok(sfd_findings::ReconcileOutcome::RequiresOperator { .. }) => {
                    c.held_for_confirmation.fetch_add(1, Ordering::Relaxed);
                }
                Ok(sfd_findings::ReconcileOutcome::Unauthenticated) => {
                    c.unauthenticated.fetch_add(1, Ordering::Relaxed);
                    tracing::warn!(source_id = %returned.source_id, finding_id = %returned.finding_id,
                        "the findings lifecycle refused an external status as unauthenticated");
                }
                Ok(_) => {}
                Err(e) => {
                    c.errors.fetch_add(1, Ordering::Relaxed);
                    return Err(ReconcileError::Permanent(e.to_string()));
                }
            }
        }
        prune_markers(&mut tx, &self.tenant).await?;
        tx.commit().await.map_err(retryable)?;
        Ok(())
    }
}

/// [`ExternalRefLookup`] over `Findings::find_by_external_ref`, across the configured sinks.
pub struct ExternalRefs {
    store: Store,
    sinks: Vec<SinkId>,
}

impl ExternalRefs {
    pub fn new(store: Store, sinks: Vec<SinkId>) -> Self {
        Self { store, sinks }
    }
}

#[async_trait]
impl ExternalRefLookup for ExternalRefs {
    async fn find_by_external_ref(
        &self,
        tenant: &TenantId,
        external_ref: &str,
    ) -> Result<Option<ExternalRefMatch>, ReconcileError> {
        let mut conn = self.store.read().await.map_err(retryable)?;
        for sink in &self.sinks {
            if let Some(id) = Findings::find_by_external_ref(&mut conn, tenant, sink, external_ref)
                .await
                .map_err(retryable)?
            {
                return Ok(Some(ExternalRefMatch {
                    finding_id: id,
                    revision: None,
                }));
            }
        }
        Ok(None)
    }
}

#[allow(dead_code)]
fn finding_of(v: &Value) -> Option<FindingId> {
    v.pointer("/data/origin/finding_id")
        .and_then(Value::as_str)
        .and_then(|s| FindingId::new(s.to_owned()).ok())
}

#[cfg(test)]
mod tests {
    use super::*;
    use sfd_connectors::SecretRef;
    use sfd_connectors::secret::InMemorySecretResolver;
    use sfd_contracts::{Clock, IdempotencyKey, ManualClock, SharedClock, SourceId};
    use sfd_ingest::loop_guard::Arrival;
    use sfd_state::{AuditFilter, DeliverySuccess, NewDelivery};

    const SECRET: &[u8] = b"reconcile-unit-test-signing-secret-0123";

    struct Fixture {
        clock: ManualClock,
        store: Store,
        tenant: TenantId,
        finding: FindingId,
        reconciler: Reconciler,
    }

    async fn fixture() -> Fixture {
        let clock = ManualClock::new(chrono::Utc::now());
        let shared: SharedClock = Arc::new(clock.clone());
        let store = Store::open_temporary(shared.clone()).await.unwrap();
        let tenant = TenantId::new("acme".to_owned()).unwrap();
        let finding = FindingId::new("fnd_echoed".to_owned()).unwrap();
        let sink = SinkId::new("webhook").unwrap();
        let mut tx = store.begin_write().await.unwrap();
        Outbox::enqueue(
            &mut tx,
            &tenant,
            &NewDelivery {
                sink_id: sink.clone(),
                finding_id: finding.clone(),
                revision: 1,
                event_type: "finding.created".into(),
                event_id: "webhook:echoed:1".into(),
                idempotency_key: IdempotencyKey::new("webhook:echoed:1".to_owned()).unwrap(),
                payload: json!({"revision": 1}),
            },
        )
        .await
        .unwrap();
        let claimed = Outbox::claim(
            &mut tx,
            &tenant,
            "w",
            None,
            chrono::Duration::minutes(5),
            10,
        )
        .await
        .unwrap();
        Outbox::record_success(
            &mut tx,
            &tenant,
            &claimed[0].event_id,
            claimed[0].lease.as_ref().unwrap(),
            &DeliverySuccess::default(),
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
        let secrets = InMemorySecretResolver::new();
        let reference = SecretRef::parse("secret://webhook-signing").unwrap();
        secrets.insert(&reference, SECRET.to_vec());
        let reconciler = Reconciler::new(
            store.clone(),
            tenant.clone(),
            RoutingPolicy::new(Vec::new()).unwrap(),
            Arc::new(ReconcileCounters::default()),
        )
        .accepting_status_from(["returns".to_owned()])
        .with_status_auth(StatusAuth {
            secrets: Arc::new(secrets),
            clock: shared,
            signing: [("webhook".to_owned(), vec![reference])].into(),
        });
        Fixture {
            clock,
            store,
            tenant,
            finding,
            reconciler,
        }
    }

    fn echo(f: &Fixture, source: &str, record: Value) -> ReturnedFinding {
        ReturnedFinding {
            tenant_id: f.tenant.clone(),
            source_id: SourceId::new(source).unwrap(),
            arrival: Arrival::JsonlFile,
            shape: ReturnedShape::CloudEvent,
            deployment_id: "dep".into(),
            finding_id: f.finding.clone(),
            revision: Some(1),
            external_ref: None,
            suppressed: true,
            received_at: f.clock.now(),
            record,
        }
    }

    async fn live_markers(f: &Fixture, namespace: &str) -> Vec<sfd_state::KvEntry> {
        let mut conn = f.store.read().await.unwrap();
        KvState::scan(&mut conn, &f.tenant, namespace, "", None, 1000)
            .await
            .unwrap()
            .entries
    }

    async fn echo_records(f: &Fixture) -> Vec<sfd_state::AuditRecord> {
        let mut conn = f.store.read().await.unwrap();
        let filter = AuditFilter {
            action_prefix: Some("finding.echo".into()),
            ..AuditFilter::default()
        };
        AuditLog::list_desc(&mut conn, &f.tenant, &filter, None, 1000)
            .await
            .unwrap()
            .items
    }

    #[tokio::test]
    async fn forged_echoes_with_fresh_nonces_leave_bounded_rows_and_records() {
        let f = fixture().await;
        const N: usize = 40;
        for i in 0..N {
            let nonce = format!("forged-nonce-{i:08}-abcdef");
            let forged = json!({
                "sfdexternalstatus": "acknowledged",
                "sfdstatussig": "v1,AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                "sfdstatusnonce": nonce,
                "sfdstatustime": f.clock.now().timestamp().to_string(),
            });
            f.reconciler
                .reconcile(echo(&f, "returns", forged.clone()))
                .await
                .unwrap();
            f.reconciler
                .reconcile(echo(&f, "telemetry", forged))
                .await
                .unwrap();
            f.reconciler
                .reconcile(echo(&f, "returns", json!({"sfdstatusnonce": nonce})))
                .await
                .unwrap();
        }
        let c = f.reconciler.counters.snapshot();
        assert_eq!(c.status_refused, 2 * N as u64, "{c:?}");
        assert_eq!(c.applied, 0, "{c:?}");
        let markers = live_markers(&f, RECONCILE_NAMESPACE).await;
        assert!(
            markers.len() <= 3,
            "one marker per (finding, revision, source) and kind: {:?}",
            markers.iter().map(|m| &m.key).collect::<Vec<_>>()
        );
        assert!(live_markers(&f, NONCE_NAMESPACE).await.is_empty());
        let records = echo_records(&f).await;
        assert!(records.len() <= 3, "{}", records.len());
        let mut conn = f.store.read().await.unwrap();
        for m in &markers {
            assert!(
                KvState::expires_at(&mut conn, &f.tenant, RECONCILE_NAMESPACE, &m.key)
                    .await
                    .unwrap()
                    .is_some(),
                "{} never expires",
                m.key
            );
        }
        drop(conn);
        f.clock
            .advance_by(chrono::Duration::from_std(REFUSED_ECHO_WINDOW).unwrap());
        f.clock.advance_by(chrono::Duration::seconds(1));
        let late = json!({"sfdexternalstatus": "acknowledged"});
        f.reconciler
            .reconcile(echo(&f, "returns", late))
            .await
            .unwrap();
        let after = echo_records(&f).await;
        assert_eq!(after.len(), records.len() + 1);
        assert_eq!(
            after[0].detail["refused_since_last_record"],
            json!(N - 1),
            "{}",
            after[0].detail
        );
        assert_eq!(
            after[0].detail["external_status_refused"],
            json!("no_status_signature_from_the_delivering_output")
        );
    }
}
