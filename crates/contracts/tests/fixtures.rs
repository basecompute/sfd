//! The JSON examples of spec 6.1, 6.4 and 9.5 (copied verbatim into `tests/fixtures/`) must
//! deserialise, validate and round-trip both structurally and semantically.

use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use sfd_contracts::{
    AnalysisState, Classification, ConfidenceLevel, Event, Finding, FindingStatus, Severity,
    TriageAction, TriageDecision, Uncertainty,
};
use std::fmt::Debug;

fn fixture(name: &str) -> String {
    let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {path}: {e}"))
}

fn round_trip<T: DeserializeOwned + Serialize + PartialEq + Debug>(name: &str) -> T {
    let text = fixture(name);
    let original: Value = serde_json::from_str(&text).unwrap();
    let parsed: T = serde_json::from_str(&text).unwrap_or_else(|e| panic!("{name}: {e}"));
    let reserialised = serde_json::to_value(&parsed).unwrap();
    assert_eq!(
        reserialised, original,
        "{name}: serialised form differs from the spec example"
    );
    let reparsed: T = serde_json::from_value(reserialised).unwrap();
    assert_eq!(reparsed, parsed);
    parsed
}

#[test]
fn event_example_round_trips() {
    let e: Event = round_trip("event.json");
    e.validate().unwrap();
    assert_eq!(e.event_id.as_str(), "evt_001");
    assert_eq!(e.source_id.as_str(), "zeek-office");
    assert_eq!(e.kind.as_str(), "network.flow");
    assert_eq!(e.entities.len(), 2);
    assert_eq!(e.entities[0].entity_type.as_str(), "host");
    assert_eq!(e.attributes["bytes_sent"], 10_485_760);
    assert_eq!(e.payload_ref.as_ref().unwrap().id, "flow_123");
    assert_eq!(e.classification, Classification::Internal);
    assert!(!e.is_correction());
}

#[test]
fn finding_example_round_trips() {
    let f: Finding = round_trip("finding.json");
    f.validate().unwrap();
    assert_eq!(f.finding_id.as_str(), "fnd_001");
    assert_eq!(f.revision, 1);
    assert_eq!(
        f.finding_type.as_str(),
        "security.suspected_data_exfiltration"
    );
    assert_eq!(f.severity, Severity::High);
    assert_eq!(f.confidence.level, ConfidenceLevel::Medium);
    assert!(!f.confidence.calibrated);
    assert_eq!(f.status, FindingStatus::Open);
    assert_eq!(f.analysis_state, AnalysisState::Pending);
    assert!(!f.analysis_state.may_present_as_cleared());
    assert_eq!(f.investigation_id.as_ref().unwrap().as_str(), "inv_001");
    assert_eq!(f.facts[0].evidence_refs[0].as_str(), "ev_001");
    assert!(f.external_refs.is_empty());
    assert_eq!(f.classification, Classification::Unknown);
}

#[test]
fn triage_example_round_trips_and_validates() {
    let d: TriageDecision = round_trip("triage_decision.json");
    assert_eq!(d.decision, TriageAction::RequestEscalation);
    assert_eq!(d.severity_estimate, Some(Severity::High));
    assert_eq!(d.uncertainty, Uncertainty::High);
    assert_eq!(
        d.requested_capability.as_ref().unwrap().as_str(),
        "deep_investigation"
    );
    assert_eq!(d.evidence_refs[0].as_str(), "ev-101");
    assert!(d.evidence_refs[0].as_evidence_id().is_none());
    TriageDecision::parse(&fixture("triage_decision.json")).unwrap();
}
