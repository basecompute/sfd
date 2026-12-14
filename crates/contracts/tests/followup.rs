//! Finding content updates and attribution, deterministic host ids, `TimeRange` semantics and
//! canonical equality.

use chrono::{DateTime, Duration, TimeZone, Utc};
use serde_json::json;
use sfd_contracts::canonical::{canonical_eq, canonical_eq_as_json, canonical_json, canonicalise};
use sfd_contracts::evidence::EvidenceReference;
use sfd_contracts::finding::{
    AttributedRevision, ConfidenceUpdate, Fact, FindingField, FindingRevision, FindingUpdate,
    Hypothesis, HypothesisStatus, RevisionActor, RevisionChange, SeverityUpdate,
};
use sfd_contracts::investigation::Trigger;
use sfd_contracts::*;

fn t0() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 12, 6, 0, 0).unwrap()
}

fn finding() -> Finding {
    let text = std::fs::read_to_string(format!(
        "{}/tests/fixtures/finding.json",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap();
    serde_json::from_str(&text).unwrap()
}

fn ev(s: &str) -> EvidenceId {
    EvidenceId::new(s).unwrap()
}

fn host(id: &str) -> EntityRef {
    EntityRef::new(EntityType::new("host").unwrap(), EntityId::new(id).unwrap())
}

#[test]
fn empty_and_noop_updates_do_not_bump() {
    let mut f = finding();
    let before = f.clone();
    assert_eq!(
        f.apply_update(FindingUpdate::default(), t0()).unwrap(),
        None
    );
    let same = FindingUpdate {
        title: Some(f.title.clone()),
        severity: Some(SeverityUpdate {
            to: f.severity,
            reason: "unchanged".into(),
            evidence_refs: vec![],
        }),
        add_entities: f.entities.clone(),
        add_evidence_refs: f.evidence_refs.clone(),
        add_facts: f.facts.clone(),
        add_hypotheses: f.hypotheses.clone(),
        last_observed_at: Some(f.last_observed_at - Duration::minutes(1)),
        first_observed_at: Some(f.first_observed_at + Duration::minutes(1)),
        classification: Some(Classification::Unknown),
        ..Default::default()
    };
    assert_eq!(f.apply_update(same, t0()).unwrap(), None);
    assert_eq!(f, before);
}

#[test]
fn repeated_observation_update_is_idempotent() {
    let mut f = finding();
    let later = f.last_observed_at + Duration::minutes(30);
    let update = FindingUpdate {
        last_observed_at: Some(later),
        add_entities: vec![host("host_042"), host("host_043")],
        add_facts: vec![Fact {
            claim: "A second burst followed.".into(),
            evidence_refs: vec![ev("ev_002"), ev("ev_002")],
        }],
        ..Default::default()
    };
    let rev = f.apply_update(update.clone(), later).unwrap().unwrap();
    assert_eq!(rev.revision, 2);
    assert_eq!(
        rev.change,
        RevisionChange::Updated {
            fields: vec![
                FindingField::Entities,
                FindingField::LastObservedAt,
                FindingField::Facts,
                FindingField::EvidenceRefs,
            ],
            severity: None,
            confidence: None,
        }
    );
    assert_eq!(f.last_observed_at, later);
    assert_eq!(f.entities.len(), 2);
    assert_eq!(f.facts[1].evidence_refs, vec![ev("ev_002")], "deduplicated");
    assert!(
        f.evidence_refs.contains(&ev("ev_002")),
        "cited refs are added"
    );
    assert_eq!(f.updated_at, Some(later));
    f.validate().unwrap();

    let snapshot = f.clone();
    assert_eq!(
        f.apply_update(update, later + Duration::hours(1)).unwrap(),
        None
    );
    assert_eq!(f, snapshot, "re-applying a batch changes nothing");
}

#[test]
fn observation_times_only_widen() {
    let mut f = finding();
    let (first, last) = (f.first_observed_at, f.last_observed_at);
    let rev = f
        .apply_update(
            FindingUpdate {
                first_observed_at: Some(first - Duration::hours(1)),
                last_observed_at: Some(last - Duration::minutes(1)),
                ..Default::default()
            },
            t0(),
        )
        .unwrap()
        .unwrap();
    assert_eq!(f.first_observed_at, first - Duration::hours(1));
    assert_eq!(f.last_observed_at, last, "never moves backwards");
    assert!(
        matches!(rev.change, RevisionChange::Updated { ref fields, .. }
        if fields == &vec![FindingField::FirstObservedAt])
    );
}

#[test]
fn severity_and_confidence_changes_carry_reasons() {
    let mut f = finding();
    // The fixture's classification is unknown (= restricted): it cannot be lowered.
    let unchanged = f
        .apply_update(
            FindingUpdate {
                classification: Some(Classification::Confidential),
                ..Default::default()
            },
            t0(),
        )
        .unwrap();
    assert_eq!(unchanged, None);
    assert_eq!(f.classification, Classification::Unknown);
    f.classification = Classification::Internal;
    let rev = f
        .apply_update(
            FindingUpdate {
                severity: Some(SeverityUpdate {
                    to: Severity::Critical,
                    reason: "Destination confirmed as unapproved external storage.".into(),
                    evidence_refs: vec![ev("ev_009")],
                }),
                confidence: Some(ConfidenceUpdate {
                    to: Confidence::uncalibrated(ConfidenceLevel::High),
                    reason: "Corroborated by proxy logs.".into(),
                    evidence_refs: vec![],
                }),
                summary: Some("Confirmed transfer to unapproved storage.".into()),
                recommended_actions: Some(vec!["Isolate host.".into(), "Isolate host.".into()]),
                add_hypotheses: vec![Hypothesis {
                    claim: "Possible unauthorised data transfer".into(),
                    status: HypothesisStatus::Supported,
                    evidence_refs: vec![ev("ev_009")],
                }],
                investigation_id: Some(InvestigationId::new("inv_002").unwrap()),
                classification: Some(Classification::Confidential),
                ..Default::default()
            },
            t0() + Duration::hours(1),
        )
        .unwrap()
        .unwrap();
    let RevisionChange::Updated {
        fields,
        severity,
        confidence,
    } = &rev.change
    else {
        panic!("unexpected change {:?}", rev.change);
    };
    assert_eq!(
        fields,
        &vec![
            FindingField::Summary,
            FindingField::Severity,
            FindingField::Confidence,
            FindingField::Hypotheses,
            FindingField::RecommendedActions,
            FindingField::EvidenceRefs,
            FindingField::InvestigationId,
            FindingField::Classification,
        ]
    );
    let s = severity.as_ref().unwrap();
    assert_eq!((s.from, s.to), (Severity::High, Severity::Critical));
    assert_eq!(
        confidence.as_ref().unwrap().from.level,
        ConfidenceLevel::Medium
    );
    assert_eq!(f.hypotheses.len(), 1, "upserted by claim");
    assert_eq!(f.hypotheses[0].status, HypothesisStatus::Supported);
    assert_eq!(f.recommended_actions, vec!["Isolate host.".to_string()]);
    assert_eq!(f.classification, Classification::Confidential);
    f.validate().unwrap();

    let back: FindingRevision =
        serde_json::from_value(serde_json::to_value(&rev).unwrap()).unwrap();
    assert_eq!(back, rev);
    assert_eq!(
        serde_json::to_value(&rev).unwrap()["change"]["kind"],
        "updated"
    );
}

#[test]
fn invalid_updates_are_rejected_atomically() {
    let mut f = finding();
    let before = f.clone();
    let bad = [
        FindingUpdate {
            title: Some("  ".into()),
            ..Default::default()
        },
        FindingUpdate {
            severity: Some(SeverityUpdate {
                to: Severity::Critical,
                reason: "".into(),
                evidence_refs: vec![],
            }),
            ..Default::default()
        },
        FindingUpdate {
            add_entities: vec![host("host_099")],
            add_facts: vec![Fact {
                claim: "Uncited.".into(),
                evidence_refs: vec![],
            }],
            ..Default::default()
        },
    ];
    for u in bad {
        assert!(f.apply_update(u, t0()).is_err());
        assert_eq!(f, before);
    }
}

#[test]
fn attribution_is_additive_and_compatible() {
    let mut f = finding();
    let rev = f
        .transition_by(
            FindingStatus::Acknowledged,
            t0(),
            RevisionActor::Operator { id: "alice".into() },
        )
        .unwrap();
    assert_eq!(rev.revision.revision, 2);
    let v = serde_json::to_value(&rev).unwrap();
    assert_eq!(v["actor"], json!({"kind": "operator", "id": "alice"}));
    assert_eq!(v["change"]["kind"], "status_changed");
    assert_eq!(v["revision"], 2, "flattened: same shape as FindingRevision");

    let plain: FindingRevision = serde_json::from_value(v.clone()).unwrap();
    assert_eq!(plain, rev.revision);
    let old_json = serde_json::to_value(&plain).unwrap();
    assert!(old_json.get("actor").is_none());
    let attributed: AttributedRevision = serde_json::from_value(old_json).unwrap();
    assert_eq!(attributed, AttributedRevision::from(plain));
    assert_eq!(
        serde_json::from_value::<AttributedRevision>(v).unwrap(),
        rev
    );

    let (_, r) = f.apply_recurrence_by(
        t0(),
        &finding::RecurrencePolicy::default(),
        RevisionActor::engine(),
    );
    assert_eq!(
        serde_json::to_value(r.unwrap()).unwrap()["actor"],
        json!({"kind": "engine"})
    );
    let r = f
        .set_analysis_state_by(
            AnalysisState::Complete,
            t0(),
            RevisionActor::ModelStage {
                stage: StageId::new("deep-local").unwrap(),
                model: None,
            },
        )
        .unwrap();
    assert_eq!(r.revision.revision, 4);
    let r = f
        .apply_update_by(
            FindingUpdate {
                title: Some("Renamed".into()),
                ..Default::default()
            },
            t0(),
            RevisionActor::SinkReconciliation {
                sink_id: SinkId::new("local-workflow").unwrap(),
            },
        )
        .unwrap()
        .unwrap();
    assert_eq!(r.revision.revision, 5);
}

fn tenant() -> TenantId {
    TenantId::new("tenant_a").unwrap()
}
fn dedupe() -> DedupeKey {
    DedupeKey::new("network-security:host_042:outbound-volume").unwrap()
}

#[test]
fn derived_ids_are_deterministic_and_distinct() {
    let a = FindingId::derive(&tenant(), &dedupe(), "obs_001").unwrap();
    assert_eq!(
        a,
        FindingId::derive(&tenant(), &dedupe(), "obs_001").unwrap()
    );
    assert_ne!(
        a,
        FindingId::derive(&tenant(), &dedupe(), "obs_002").unwrap()
    );
    assert!(FindingId::derive(&tenant(), &dedupe(), "").is_err());
    FindingId::new(a.as_str()).unwrap();

    let w = TimeRange::new(t0(), t0() + Duration::minutes(15)).unwrap();
    let det = DetectorId::new("outbound-volume-anomaly").unwrap();
    let o = ObservationId::derive(&tenant(), &det, "0.1.0", &dedupe(), &w).unwrap();
    assert_ne!(
        o,
        ObservationId::derive(&tenant(), &det, "0.1.1", &dedupe(), &w).unwrap()
    );
    let w2 = TimeRange::new(t0() + Duration::minutes(15), t0() + Duration::minutes(30)).unwrap();
    assert_ne!(
        o,
        ObservationId::derive(&tenant(), &det, "0.1.0", &dedupe(), &w2).unwrap()
    );
    assert!(ObservationId::derive(&tenant(), &det, "", &dedupe(), &w).is_err());

    let src = SourceId::new("zeek-office").unwrap();
    let r = EvidenceReference::Event {
        event_id: EventId::new("evt_001").unwrap(),
    };
    let h = ContentHash::sha256(b"abc");
    let e1 = EvidenceId::derive(&tenant(), &src, &r, None, Some(&h));
    assert_ne!(e1, EvidenceId::derive(&tenant(), &src, &r, None, None));
    assert_ne!(
        e1,
        EvidenceId::derive(&tenant(), &src, &r, Some(&w), Some(&h))
    );

    let trig = Trigger::Observation {
        observation_id: ObservationId::new("obs_001").unwrap(),
    };
    let i = InvestigationId::derive(&tenant(), &trig, "1").unwrap();
    assert_ne!(i, InvestigationId::derive(&tenant(), &trig, "2").unwrap());
    assert!(InvestigationId::derive(&tenant(), &trig, "").is_err());
}

#[test]
fn derived_id_golden_vectors_are_stable() {
    let w = TimeRange::new(t0(), t0() + Duration::minutes(15)).unwrap();
    let det = DetectorId::new("outbound-volume-anomaly").unwrap();
    let src = SourceId::new("zeek-office").unwrap();
    assert_eq!(
        FindingId::derive(&tenant(), &dedupe(), "obs_001")
            .unwrap()
            .as_str(),
        "fnd_5ceefed6f938f3549f480f90d7dafb5c"
    );
    assert_eq!(
        ObservationId::derive(&tenant(), &det, "0.1.0", &dedupe(), &w)
            .unwrap()
            .as_str(),
        "obs_359f9f455f61af42569c67cca3530f40"
    );
    let instant = TimeRange::new(t0(), t0()).unwrap();
    assert_eq!(
        EvidenceId::derive(
            &tenant(),
            &src,
            &EvidenceReference::Event {
                event_id: EventId::new("evt_001").unwrap()
            },
            Some(&instant),
            Some(&ContentHash::sha256(b"abc")),
        )
        .as_str(),
        "ev_6310d250cbc08c4507ad719390e7f2dc"
    );
    assert_eq!(
        EvidenceId::derive(
            &tenant(),
            &src,
            &EvidenceReference::Query {
                capability: CapabilityName::new("dns_history").unwrap(),
                query: "host=host_042".into(),
            },
            None,
            None,
        )
        .as_str(),
        "ev_2592d660f42255f079caffcc969176df"
    );
    assert_eq!(
        InvestigationId::derive(
            &tenant(),
            &Trigger::Observation {
                observation_id: ObservationId::new("obs_001").unwrap()
            },
            "1"
        )
        .unwrap()
        .as_str(),
        "inv_7a284126e59fa852d9f46bdf13456e93"
    );
}

#[test]
fn record_derived_id_helpers_match_derive() {
    let obs: Observation = serde_json::from_value(json!({
        "schema_version": "1.0", "observation_id": "obs_x", "tenant_id": "tenant_a",
        "detector_id": "outbound-volume-anomaly", "detector_version": "0.1.0",
        "window": {"start": "2026-12-12T06:00:00Z", "end": "2026-12-12T06:15:00Z"},
        "entities": [], "signal_type": "network.outbound_volume", "score": 1.0,
        "evidence_refs": [], "dedupe_key": "network-security:host_042:outbound-volume",
        "created_at": "2026-12-12T06:15:00Z"
    }))
    .unwrap();
    assert_eq!(
        obs.derived_id().unwrap().as_str(),
        "obs_359f9f455f61af42569c67cca3530f40"
    );
}

#[test]
fn time_range_is_half_open() {
    let t = |m| t0() + Duration::minutes(m);
    let a = TimeRange::new(t(0), t(5)).unwrap();
    assert!(a.contains(t(0)));
    assert!(a.contains(t(4)));
    assert!(!a.contains(t(5)), "end is excluded");
    assert!(!a.contains(t(-1)));

    let instant = TimeRange::new(t(5), t(5)).unwrap();
    assert!(instant.is_instant());
    assert!(instant.contains(t(5)));
    assert!(!instant.contains(t(6)));

    let b = TimeRange::new(t(5), t(10)).unwrap();
    let c = TimeRange::new(t(3), t(4)).unwrap();
    let d = TimeRange::new(t(4), t(6)).unwrap();
    let cases = [
        (a, b, false),
        (a, c, true),
        (a, d, true),
        (a, instant, false),
        (b, instant, true),
        (instant, instant, true),
        (c, TimeRange::new(t(4), t(4)).unwrap(), false),
        (a, TimeRange::new(t(0), t(0)).unwrap(), true),
    ];
    for (x, y, expected) in cases {
        assert_eq!(x.overlaps(&y), expected, "{x:?} vs {y:?}");
        assert_eq!(y.overlaps(&x), expected, "symmetric");
    }
}

#[test]
fn canonical_equality_survives_storage_round_trip() {
    let original = json!({"expected": 2.0, "nested": [1.0, -0.0, 0.5, 1e300], "n": 3});
    let stored = canonical_json(&original);
    let read_back: serde_json::Value = serde_json::from_str(&stored).unwrap();
    assert_ne!(read_back, original, "plain equality fails");
    assert!(canonical_eq(&read_back, &original));
    assert_eq!(canonicalise(original.clone()), read_back);
    assert_eq!(canonicalise(read_back.clone()), read_back);
    assert_eq!(canonical_json(&canonicalise(original.clone())), stored);
    assert!(!canonical_eq(&json!({"a": 2.5}), &json!({"a": 2})));

    let mut obs_a: Observation = serde_json::from_value(json!({
        "schema_version": "1.0", "observation_id": "obs_x", "tenant_id": "tenant_a",
        "detector_id": "d", "detector_version": "1",
        "window": {"start": "2026-12-12T06:00:00Z", "end": "2026-12-12T06:15:00Z"},
        "entities": [], "signal_type": "s", "score": 2.0,
        "evidence_refs": [], "dedupe_key": "k", "created_at": "2026-12-12T06:15:00Z",
        "expected_value": 2.0
    }))
    .unwrap();
    let obs_b: Observation =
        serde_json::from_str(&canonical_json(&serde_json::to_value(&obs_a).unwrap())).unwrap();
    assert_ne!(obs_a, obs_b);
    assert!(canonical_eq_as_json(&obs_a, &obs_b));
    obs_a.score = 2.5;
    assert!(!canonical_eq_as_json(&obs_a, &obs_b));
}

#[test]
fn composite_observation_ids() {
    let w = TimeRange::new(t0(), t0() + Duration::minutes(15)).unwrap();
    let det = DetectorId::new("exfil-correlator").unwrap();
    let o = |s: &str| ObservationId::new(s).unwrap();
    let derive = |refs: &[ObservationId]| {
        ObservationId::derive_composite(&tenant(), &det, "0.1.0", &dedupe(), &w, refs)
    };

    let golden = derive(&[o("obs_002"), o("obs_001"), o("obs_002")]).unwrap();
    assert_eq!(golden.as_str(), "obs_969c27acf70bb0022fa2005bd764908e");

    // Order and duplicates do not matter; the set does.
    assert_eq!(golden, derive(&[o("obs_001"), o("obs_002")]).unwrap());
    let explained = derive(&[o("obs_001"), o("obs_002"), o("obs_003")]).unwrap();
    assert_ne!(
        golden, explained,
        "same key and window, different input set"
    );
    assert_ne!(
        golden,
        ObservationId::derive(&tenant(), &det, "0.1.0", &dedupe(), &w).unwrap(),
        "distinct from the non-composite id"
    );
    assert!(derive(&[]).is_err());
    assert!(
        ObservationId::derive_composite(&tenant(), &det, "", &dedupe(), &w, &[o("obs_001")])
            .is_err()
    );

    let obs: Observation = serde_json::from_value(json!({
        "schema_version": "1.0", "observation_id": "obs_x", "tenant_id": "tenant_a",
        "detector_id": "exfil-correlator", "detector_version": "0.1.0",
        "window": {"start": "2026-12-12T06:00:00Z", "end": "2026-12-12T06:15:00Z"},
        "entities": [], "signal_type": "s", "score": 1.0, "evidence_refs": [],
        "dedupe_key": "network-security:host_042:outbound-volume",
        "created_at": "2026-12-12T06:15:00Z",
        "observation_refs": ["obs_002", "obs_001"]
    }))
    .unwrap();
    assert_eq!(obs.derived_id().unwrap(), golden);
}
