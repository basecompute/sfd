//! Fixtures shared by the record repository tests.
#![allow(dead_code)]

use std::sync::Arc;

use chrono::{DateTime, Duration, TimeZone, Utc};
use serde_json::json;
use sfd_contracts::common::{EntityRef, TimeRange};
use sfd_contracts::evidence::{EvidenceReference, Excerpt};
use sfd_contracts::{
    AnalysisState, Classification, Confidence, ConfidenceLevel, ContentHash, DedupeKey, DetectorId,
    Entity, EntityId, EntityType, EventId, Evidence, EvidenceAvailability, EvidenceId, Finding,
    FindingId, FindingStatus, FindingType, ManualClock, Observation, ObservationId, PackId,
    SchemaVersion, Severity, SharedClock, SignalType, SourceId, TenantId,
};
use sfd_state::Store;

pub fn t0() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 1, 12, 0, 0).unwrap()
}

pub fn at(minutes: i64) -> DateTime<Utc> {
    t0() + Duration::minutes(minutes)
}

pub async fn store() -> (ManualClock, Store) {
    let manual = ManualClock::new(t0());
    let clock: SharedClock = Arc::new(manual.clone());
    (manual, Store::open_temporary(clock).await.unwrap())
}

pub fn tenant(name: &str) -> TenantId {
    TenantId::new(name).unwrap()
}

pub fn entity(ty: &str, id: &str) -> EntityRef {
    EntityRef::new(EntityType::new(ty).unwrap(), EntityId::new(id).unwrap())
}

pub fn observation(
    t: &TenantId,
    id: &str,
    start: i64,
    end: i64,
    signal: &str,
    entities: &[EntityRef],
) -> Observation {
    Observation {
        schema_version: SchemaVersion::CURRENT,
        observation_id: ObservationId::new(format!("obs_{id}")).unwrap(),
        tenant_id: t.clone(),
        detector_id: DetectorId::new("det-a").unwrap(),
        detector_version: "1.0.0".into(),
        window: TimeRange::new(at(start), at(end)).unwrap(),
        entities: entities.to_vec(),
        signal_type: SignalType::new(signal).unwrap(),
        score: 0.75,
        score_calibrated: false,
        evidence_refs: vec![],
        dedupe_key: DedupeKey::new(format!("k:{id}")).unwrap(),
        created_at: at(end),
        observation_refs: vec![],
        join_confidence: None,
        expected_value: Some(json!({"bytes": 100.0})),
        observed_value: Some(json!({"bytes": 2500, "ratio": 2.5, "baseline_ratio": 1.0})),
        threshold: None,
        severity: Some(Severity::Medium),
        pack_id: Some(PackId::new("net").unwrap()),
        classification: Classification::Internal,
        attributes: serde_json::Map::new(),
    }
}

pub fn evidence(
    t: &TenantId,
    id: &str,
    retrieved_min: i64,
    excerpt: Option<serde_json::Value>,
) -> Evidence {
    let content = json!({"event": id, "bytes": 2500});
    Evidence {
        schema_version: SchemaVersion::CURRENT,
        evidence_id: EvidenceId::new(format!("ev_{id}")).unwrap(),
        tenant_id: t.clone(),
        source_id: SourceId::new("zeek-office").unwrap(),
        reference: EvidenceReference::Event {
            event_id: EventId::new(format!("evt_{id}")).unwrap(),
        },
        time_range: Some(TimeRange::new(at(0), at(5)).unwrap()),
        retrieved_at: at(retrieved_min),
        content_hash: Some(ContentHash::of_json(&content)),
        classification: Classification::Confidential,
        excerpt: excerpt.map(|content| Excerpt {
            content,
            truncated: false,
        }),
        availability: EvidenceAvailability::Available,
        availability_note: None,
        source_expires_at: None,
    }
}

pub fn entity_profile(t: &TenantId, ty: &str, id: &str, first: i64, last: i64) -> Entity {
    Entity {
        schema_version: SchemaVersion::CURRENT,
        tenant_id: t.clone(),
        entity_type: EntityType::new(ty).unwrap(),
        id: EntityId::new(id).unwrap(),
        aliases: vec![],
        attributes: serde_json::Map::new(),
        relationships: vec![],
        provenance: vec![],
        observation_refs: vec![],
        baselines: vec![],
        classification: Classification::Internal,
        first_seen: at(first),
        last_seen: at(last),
    }
}

pub fn finding(t: &TenantId, id: &str, dedupe: &str, created_min: i64) -> Finding {
    Finding {
        schema_version: SchemaVersion::CURRENT,
        finding_id: FindingId::new(format!("fnd_{id}")).unwrap(),
        revision: 1,
        tenant_id: t.clone(),
        pack_id: PackId::new("network-security").unwrap(),
        finding_type: FindingType::new("security.suspected_data_exfiltration").unwrap(),
        title: format!("Unusual outbound transfer {id}"),
        summary: "Outbound volume materially exceeds the host's baseline.".into(),
        severity: Severity::High,
        confidence: Confidence::uncalibrated(ConfidenceLevel::Medium),
        status: FindingStatus::Open,
        entities: vec![entity("host", "host_042")],
        first_observed_at: at(created_min - 10),
        last_observed_at: at(created_min),
        facts: vec![],
        hypotheses: vec![],
        recommended_actions: vec!["Review destination ownership.".into()],
        evidence_refs: vec![],
        investigation_id: None,
        analysis_state: AnalysisState::Pending,
        dedupe_key: DedupeKey::new(dedupe).unwrap(),
        external_refs: vec![],
        classification: Classification::Unknown,
        created_at: at(created_min),
        updated_at: None,
        closed_at: None,
        disposition: None,
        priority: Default::default(),
    }
}
