//! The first-run synthetic end-to-end check.

use std::sync::Arc;

use async_trait::async_trait;
use serde_json::json;
use sfd_contracts::{Event, FindingId, Observation, SinkId, TenantId};
use sfd_core::{ClassifiedEvent, EventProcessor, ProcessContext, ProcessorError};
use sfd_findings::{FindingEngine, FindingPolicy, PolicySet, RoutingPolicy, SinkRoute};
use sfd_state::{Observations, WriteTx};

/// The synthetic event's kind (the same name as the finding type).
pub const KIND: &str = sfd_findings::SYNTHETIC_FINDING_TYPE;
pub const PACK: &str = sfd_findings::SYNTHETIC_PACK_ID;
pub const FINDING_TYPE: &str = sfd_findings::SYNTHETIC_FINDING_TYPE;
pub const DETECTOR: &str = "sfd-synthetic-check";
pub const ACTOR: &str = sfd_findings::SYNTHETIC_CHECK_ACTOR;
pub const TITLE: &str = "[SYNTHETIC TEST] SFD end-to-end check";

pub fn dedupe_key(run_id: &str) -> String {
    format!("sfd:synthetic-check:{run_id}")
}

pub fn is_synthetic(e: &Event) -> bool {
    e.kind.as_str() == KIND
}

fn run_of(e: &Event) -> Option<String> {
    e.attributes
        .get("sfd_synthetic_run")
        .and_then(|v| v.as_str())
        .map(str::to_owned)
}

/// The synthetic event of run `run_id`.
pub fn event(
    tenant: &TenantId,
    source_id: &str,
    run_id: &str,
    event_time: chrono::DateTime<chrono::Utc>,
    ingest_time: chrono::DateTime<chrono::Utc>,
) -> Result<Event, String> {
    let source = sfd_contracts::SourceId::new(source_id.to_owned()).map_err(|e| e.to_string())?;
    let native = format!("sfd-synthetic-check:{run_id}");
    let event_id = sfd_contracts::EventId::derive(
        tenant,
        &source,
        sfd_contracts::EventIdBasis::NativeRecordId(&native),
    )
    .map_err(|e| e.to_string())?;
    let e: Event = serde_json::from_value(json!({
        "schema_version": sfd_contracts::SchemaVersion::CURRENT,
        "event_id": event_id,
        "tenant_id": tenant,
        "source_id": source,
        "kind": KIND,
        "event_time": event_time,
        "ingest_time": ingest_time,
        "entities": [{"type": "service", "id": "sfd-synthetic-check"}],
        "attributes": {"sfd_synthetic": true, "sfd_synthetic_run": run_id},
        "classification": "public",
    }))
    .map_err(|e| format!("synthetic event: {e}"))?;
    Ok(e)
}

/// The observation the built-in rule records for run `run_id`.
pub fn observation(tenant: &TenantId, e: &Event, run_id: &str) -> Result<Observation, String> {
    let detector =
        sfd_contracts::DetectorId::new(DETECTOR.to_owned()).map_err(|e| e.to_string())?;
    let dedupe = sfd_contracts::DedupeKey::new(dedupe_key(run_id)).map_err(|e| e.to_string())?;
    let window: sfd_contracts::TimeRange =
        serde_json::from_value(json!({"start": e.event_time, "end": e.event_time}))
            .map_err(|e| format!("synthetic window: {e}"))?;
    let id = sfd_contracts::ObservationId::derive(tenant, &detector, "1", &dedupe, &window)
        .map_err(|e| e.to_string())?;
    let o: Observation = serde_json::from_value(json!({
        "schema_version": sfd_contracts::SchemaVersion::CURRENT,
        "observation_id": id,
        "tenant_id": tenant,
        "detector_id": detector,
        "detector_version": "1",
        "window": window,
        "entities": e.entities,
        "signal_type": KIND,
        "score": 1.0,
        "evidence_refs": [],
        "dedupe_key": dedupe,
        "created_at": e.event_time,
        "severity": "info",
        "pack_id": PACK,
        "classification": "public",
        "attributes": {"sfd_synthetic": true, "sfd_synthetic_run": run_id},
    }))
    .map_err(|e| format!("synthetic observation: {e}"))?;
    Ok(o)
}

/// The finding id run `run_id` produces.
pub fn finding_id(tenant: &TenantId, o: &Observation) -> Result<FindingId, String> {
    FindingId::derive(tenant, &o.dedupe_key, o.observation_id.as_str()).map_err(|e| e.to_string())
}

/// The built-in policy (outside every pack).
pub fn policy() -> FindingPolicy {
    serde_json::from_value(json!({
        "pack_id": PACK,
        "rules": [{
            "id": "synthetic-check",
            "match": {"signal_types": [KIND], "detector_ids": [DETECTOR]},
            "finding": {
                "type": FINDING_TYPE,
                "title": TITLE,
                "summary": "A synthetic event fed by the setup check reached detection, the \
                            finding engine and the outputs. It resolves itself; no action is needed.",
                "severity": {"fixed": "info"},
                "confidence": "high",
                "known_condition": true,
            },
        }],
        "default": "record_only",
    }))
    .expect("built-in synthetic policy")
}

/// Every output, without filters: the check exercises all of them.
pub fn routing(sinks: &[SinkId]) -> RoutingPolicy {
    let routes: Vec<SinkRoute> = sinks
        .iter()
        .filter_map(|s| serde_json::from_value(json!({"sink": s, "min_severity": "info"})).ok())
        .collect();
    RoutingPolicy::new(routes).unwrap_or_default()
}

/// Runs `P` on the transaction's events minus the synthetic ones.
pub struct SkipSynthetic<P: ?Sized>(pub Arc<P>, pub String);

#[async_trait]
impl<P: EventProcessor + ?Sized> EventProcessor for SkipSynthetic<P> {
    fn name(&self) -> &str {
        &self.1
    }

    async fn process(
        &self,
        ctx: &ProcessContext<'_>,
        tx: &mut WriteTx,
    ) -> Result<(), ProcessorError> {
        if !ctx.events.iter().any(|e| is_synthetic(&e.event)) {
            return self.0.process(ctx, tx).await;
        }
        let kept: Vec<ClassifiedEvent> = ctx
            .events
            .iter()
            .filter(|e| !is_synthetic(&e.event))
            .cloned()
            .collect();
        let inner = ProcessContext::new(ctx.tenant, ctx.consumer, &kept, ctx.gaps, ctx.clock)
            .with_low_watermark(ctx.low_watermark)
            .with_idle_check_at(ctx.idle_check_at);
        self.0.process(&inner, tx).await
    }
}

/// The built-in rule: synthetic events become `sfd-test` findings.
pub struct SyntheticRule {
    engine: FindingEngine,
}

impl SyntheticRule {
    pub fn new(sinks: &[SinkId]) -> Self {
        let policies = PolicySet::synthetic_check(
            sfd_findings::SyntheticCheckCapability::built_in_setup_check(),
            policy(),
        )
        .expect("built-in synthetic policy");
        Self {
            engine: FindingEngine::new(policies, routing(sinks)),
        }
    }
}

#[async_trait]
impl EventProcessor for SyntheticRule {
    fn name(&self) -> &str {
        "synthetic-check"
    }

    async fn process(
        &self,
        ctx: &ProcessContext<'_>,
        tx: &mut WriteTx,
    ) -> Result<(), ProcessorError> {
        for e in ctx
            .events
            .iter()
            .map(|c| &c.event)
            .filter(|e| is_synthetic(e))
        {
            let Some(run) = run_of(e) else { continue };
            let o = observation(ctx.tenant, e, &run).map_err(ProcessorError::Failed)?;
            Observations::insert(tx, ctx.tenant, &o).await?;
            self.engine
                .process(tx, ctx.tenant, ctx.clock, &[o])
                .await
                .map_err(|e| ProcessorError::Failed(format!("synthetic finding: {e}")))?;
            tracing::info!(run_id = %run, "synthetic check: finding created");
        }
        Ok(())
    }
}

/// How long a synthetic-check finding may stay open whatever its deliveries.
pub const DEADLINE: chrono::Duration = sfd_findings::SYNTHETIC_DEADLINE;

pub async fn sweep(
    store: &sfd_state::Store,
    tenant: &TenantId,
    sinks: &[SinkId],
) -> Result<usize, String> {
    let ops = sfd_findings::FindingOps::new(store.clone(), routing(sinks));
    let ids = ops
        .resolve_due_synthetic(tenant, DEADLINE, 100)
        .await
        .map_err(|e| e.to_string())?;
    for id in &ids {
        tracing::info!(finding_id = %id, "synthetic check finding resolved");
    }
    Ok(ids.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builders() {
        let t = TenantId::new("t1").unwrap();
        let now = chrono::Utc::now();
        let e = event(&t, "events", "run1", now, now).unwrap();
        assert!(is_synthetic(&e));
        let o = observation(&t, &e, "run1").unwrap();
        assert_eq!(o.dedupe_key.as_str(), "sfd:synthetic-check:run1");
        finding_id(&t, &o).unwrap();
        let _ = policy();
        let _ = SyntheticRule::new(&[SinkId::new("webhook").unwrap()]);
    }
}
