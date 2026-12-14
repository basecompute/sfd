//! Deserialisation must not produce a value that the type's constructor would reject.

use serde_json::json;
use sfd_contracts::*;

#[test]
fn tenant_id_round_trips_as_plain_string() {
    let t = TenantId::new("tenant_a").unwrap();
    let v = serde_json::to_value(&t).unwrap();
    assert_eq!(v, json!("tenant_a"));
    let back: TenantId = serde_json::from_value(v).unwrap();
    assert_eq!(back, t);
    for ok in ["a", "acme", "tenant_a", "0", &"x".repeat(64)] {
        let parsed: TenantId = serde_json::from_value(json!(ok)).unwrap();
        assert_eq!(parsed, TenantId::new(ok).unwrap());
    }
}

#[test]
fn tenant_id_rejects_invalid_shapes_on_deserialise() {
    let too_long = "x".repeat(65);
    for bad in [
        "Tenant A/../x",
        "",
        "Tenant",
        "tenant a",
        "tenant.a",
        "tenant/a",
        "tenant*",
        "tenant>",
        "ténant",
        "tenant\n",
        too_long.as_str(),
    ] {
        assert!(TenantId::new(bad).is_err(), "constructor accepts {bad:?}");
        let err = serde_json::from_value::<TenantId>(json!(bad))
            .expect_err(&format!("deserialise accepted {bad:?}"));
        assert!(err.to_string().contains("invalid tenant id"), "{err}");
    }
    for bad in [
        json!(null),
        json!(7),
        json!(["tenant_a"]),
        json!({"0": "tenant_a"}),
    ] {
        assert!(serde_json::from_value::<TenantId>(bad).is_err());
    }
    let mut event: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(format!(
            "{}/tests/fixtures/event.json",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap(),
    )
    .unwrap();
    event["tenant_id"] = json!("Tenant A/../x");
    assert!(serde_json::from_value::<Event>(event).is_err());
}

#[test]
fn spec_fixtures_still_parse() {
    let read = |name: &str| {
        std::fs::read_to_string(format!(
            "{}/tests/fixtures/{name}",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap()
    };
    let e: Event = serde_json::from_str(&read("event.json")).unwrap();
    assert_eq!(e.tenant_id.as_str(), "tenant_a");
    let f: Finding = serde_json::from_str(&read("finding.json")).unwrap();
    assert_eq!(f.tenant_id.as_str(), "tenant_a");
    TriageDecision::parse(&read("triage_decision.json")).unwrap();
}

#[test]
fn time_range_rejects_end_before_start_on_deserialise() {
    let ok: TimeRange = serde_json::from_value(
        json!({"start": "2026-12-12T06:00:00Z", "end": "2026-12-12T06:15:00Z"}),
    )
    .unwrap();
    assert_eq!(
        serde_json::to_value(ok).unwrap()["end"],
        "2026-12-12T06:15:00Z"
    );
    let instant: TimeRange = serde_json::from_value(
        json!({"start": "2026-12-12T06:00:00Z", "end": "2026-12-12T06:00:00Z"}),
    )
    .unwrap();
    assert!(instant.is_instant());

    let inverted = json!({"start": "2026-12-12T06:15:00Z", "end": "2026-12-12T06:00:00Z"});
    assert!(serde_json::from_value::<TimeRange>(inverted.clone()).is_err());
    let extra = json!({"start": "2026-12-12T06:00:00Z", "end": "2026-12-12T06:15:00Z", "tz": "x"});
    assert!(serde_json::from_value::<TimeRange>(extra).is_ok());

    let obs = json!({
        "schema_version": "1.0", "observation_id": "obs_x", "tenant_id": "tenant_a",
        "detector_id": "d", "detector_version": "1", "window": inverted,
        "entities": [], "signal_type": "s", "score": 1.0, "evidence_refs": [],
        "dedupe_key": "k", "created_at": "2026-12-12T06:15:00Z"
    });
    assert!(serde_json::from_value::<Observation>(obs).is_err());
}

#[test]
fn other_validated_types_reject_invalid_input() {
    assert!(serde_json::from_value::<ContentHash>(json!("sha256:xyz")).is_err());
    assert!(serde_json::from_value::<SchemaVersion>(json!("1")).is_err());
    assert!(serde_json::from_value::<EventId>(json!("evt-1")).is_err());
    assert!(serde_json::from_value::<SourceId>(json!("Zeek Office")).is_err());
    assert!(serde_json::from_value::<ReasonCode>(json!("Bad Code")).is_err());
    // Scores: JSON cannot carry NaN or infinity, and serde_json rejects out-of-range numbers, so a
    // deserialised f64 is always finite.
    assert!(serde_json::from_str::<f64>("1e400").is_err());
    assert!(serde_json::from_str::<f64>("NaN").is_err());
    let c: Confidence =
        serde_json::from_value(json!({"level": "low", "calibrated": true})).unwrap();
    assert!(c.calibrated);
    assert!(serde_json::from_value::<Confidence>(json!({"level": "certain"})).is_err());
}
