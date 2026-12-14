//! Round-trips and forward-compatibility of the host records not covered by spec examples.

use chrono::{DateTime, TimeZone, Utc};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::json;
use sfd_contracts::escalation::{
    DataPolicyOutcome, DataPolicyResult, EscalationDecisionKind, EscalationStatus, SelectedRoute,
};
use sfd_contracts::evidence::{EvidenceReference, Excerpt};
use sfd_contracts::*;
use std::fmt::Debug;

fn t0() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 12, 6, 0, 0).unwrap()
}

fn round_trip<T: Serialize + DeserializeOwned + PartialEq + Debug>(v: &T) {
    let back: T = serde_json::from_value(serde_json::to_value(v).unwrap()).unwrap();
    assert_eq!(&back, v);
}

fn event_json() -> serde_json::Value {
    let text = std::fs::read_to_string(format!(
        "{}/tests/fixtures/event.json",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap();
    serde_json::from_str(&text).unwrap()
}

#[test]
fn telemetry_types_tolerate_unknown_fields_and_labels() {
    let mut v = event_json();
    v["future_field"] = json!({"anything": [1, 2]});
    v["classification"] = json!("top-secret");
    let e: Event = serde_json::from_value(v).unwrap();
    assert_eq!(e.classification, Classification::Unknown);
    assert_eq!(
        e.classification.effective(),
        EffectiveClassification::Restricted
    );
    assert!(
        serde_json::to_value(&e)
            .unwrap()
            .get("classification")
            .is_none()
    );

    let mut v = event_json();
    v.as_object_mut().unwrap().remove("classification");
    let e: Event = serde_json::from_value(v).unwrap();
    assert!(e.classification.is_unknown());

    let mut v = event_json();
    v["schema_version"] = json!("1.4");
    let e: Event = serde_json::from_value(v).unwrap();
    e.validate().unwrap();
    let mut v = event_json();
    v["schema_version"] = json!("2.0");
    let e: Event = serde_json::from_value(v).unwrap();
    assert!(e.validate().is_err());
}

#[test]
fn correction_events_reference_the_original() {
    let original: Event = serde_json::from_value(event_json()).unwrap();
    let mut correction = original.clone();
    correction.event_id = EventId::new("evt_002").unwrap();
    correction.corrects = Some(original.event_id.clone());
    correction.validate().unwrap();
    assert!(correction.is_correction());
    assert_eq!(
        serde_json::to_value(&correction).unwrap()["corrects"],
        "evt_001"
    );
    round_trip(&correction);
    correction.corrects = Some(correction.event_id.clone());
    assert!(correction.validate().is_err());
}

#[test]
fn observation_round_trips_and_validates() {
    let obs: Observation = serde_json::from_value(json!({
        "schema_version": "1.0",
        "observation_id": "obs_002",
        "tenant_id": "tenant_a",
        "detector_id": "outbound-volume-anomaly",
        "detector_version": "0.1.0",
        "window": {"start": "2026-12-12T06:00:00Z", "end": "2026-12-12T06:15:00Z"},
        "entities": [{"type": "host", "id": "host_042"}],
        "signal_type": "network.outbound_volume",
        "score": 4.2,
        "evidence_refs": ["ev_001"],
        "dedupe_key": "network-security:host_042:outbound-volume",
        "created_at": "2026-12-12T06:15:01Z",
        "observation_refs": ["obs_000", "obs_001"],
        "join_confidence": 0.8,
        "expected_value": 1048576,
        "observed_value": 10485760,
        "threshold": {"zscore": 3.0},
        "classification": "internal"
    }))
    .unwrap();
    obs.validate().unwrap();
    assert!(obs.is_composite());
    round_trip(&obs);

    let mut bad = obs.clone();
    bad.observation_refs.clear();
    assert!(bad.validate().is_err(), "join confidence without inputs");
    let mut bad = obs;
    bad.score = f64::NAN;
    assert!(bad.validate().is_err());
}

#[test]
fn evidence_reports_expiry_instead_of_empty() {
    let ev = Evidence {
        schema_version: SchemaVersion::CURRENT,
        evidence_id: EvidenceId::new("ev_001").unwrap(),
        tenant_id: TenantId::new("tenant_a").unwrap(),
        source_id: SourceId::new("zeek-office").unwrap(),
        reference: EvidenceReference::Event {
            event_id: EventId::new("evt_001").unwrap(),
        },
        time_range: Some(TimeRange::new(t0(), t0()).unwrap()),
        retrieved_at: t0(),
        content_hash: Some(ContentHash::of_json(&json!({"bytes_sent": 10485760}))),
        classification: Classification::Internal,
        excerpt: None,
        availability: EvidenceAvailability::Available,
        availability_note: None,
        source_expires_at: Some(t0() + chrono::Duration::days(7)),
    };
    ev.validate().unwrap();
    round_trip(&ev);
    assert_eq!(ev.availability_at(t0()), EvidenceAvailability::Available);
    assert_eq!(
        ev.availability_at(t0() + chrono::Duration::days(7)),
        EvidenceAvailability::Expired
    );
    let mut snap = ev.clone();
    snap.excerpt = Some(Excerpt {
        content: json!({"bytes_sent": 10485760}),
        truncated: false,
    });
    assert_eq!(
        snap.availability_at(t0() + chrono::Duration::days(30)),
        EvidenceAvailability::Available,
        "a stored snapshot outlives the source"
    );
    let v = serde_json::to_value(&ev).unwrap();
    assert_eq!(v["reference"]["kind"], "event");
    assert_eq!(v["availability"], "available");
}

#[test]
fn entity_round_trips() {
    let e: Entity = serde_json::from_value(json!({
        "schema_version": "1.0",
        "tenant_id": "tenant_a",
        "type": "host",
        "id": "host_042",
        "aliases": [{"type": "hostname", "value": "build-07", "source_id": "zeek-office",
                     "first_seen": "2026-12-01T00:00:00Z", "last_seen": "2026-12-12T06:00:00Z"}],
        "attributes": {"os": "linux"},
        "relationships": [{"kind": "possibly_same_as", "target": {"type": "host", "id": "host_043"},
                           "confidence": 0.6, "first_seen": "2026-12-10T00:00:00Z",
                           "last_seen": "2026-12-12T00:00:00Z"}],
        "baselines": [{"name": "outbound_bytes_hourly", "state_version": 7, "coverage": "warming_up"}],
        "first_seen": "2026-12-01T00:00:00Z",
        "last_seen": "2026-12-12T06:00:00Z"
    }))
    .unwrap();
    e.validate().unwrap();
    assert_eq!(e.entity_ref().id.as_str(), "host_042");
    round_trip(&e);
}

#[test]
fn escalation_decision_rules() {
    let d = EscalationDecision {
        schema_version: SchemaVersion::CURRENT,
        escalation_id: EscalationId::new("esc_001").unwrap(),
        tenant_id: TenantId::new("tenant_a").unwrap(),
        decision: EscalationDecisionKind::Approved,
        policy_id: PolicyId::new("default").unwrap(),
        policy_revision: ConfigRevision::new("rev-1").unwrap(),
        selected_route: Some(SelectedRoute {
            provider_id: ProviderId::new("local").unwrap(),
            model: "reasoning-model".into(),
            trust_zone: TrustZone::Local,
            stage: Some(StageId::new("deep-local").unwrap()),
        }),
        reason_codes: vec![ReasonCode::new("pre_authorised").unwrap()],
        reserved_budget: None,
        data_policy_result: DataPolicyResult {
            outcome: DataPolicyOutcome::Allowed,
            classification: Classification::Internal,
            redaction_profile: None,
        },
        decided_at: t0(),
        status: EscalationStatus::Pending,
        attempt_refs: vec![],
        idempotency_key: IdempotencyKey::new("escalation:tenant_a:inv_001:classifier:esc_001")
            .unwrap(),
    };
    d.validate().unwrap();
    round_trip(&d);
    assert_eq!(serde_json::to_value(&d).unwrap()["decision"], "approved");

    let mut bad = d.clone();
    bad.data_policy_result.outcome = DataPolicyOutcome::Blocked;
    assert!(bad.validate().is_err());
    let mut bad = d.clone();
    bad.selected_route = None;
    assert!(bad.validate().is_err());
    let mut bad = d;
    bad.decision = EscalationDecisionKind::Denied;
    bad.status = EscalationStatus::Dispatched;
    assert!(bad.validate().is_err());
}
