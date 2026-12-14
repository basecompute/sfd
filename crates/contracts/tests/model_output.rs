use chrono::{TimeZone, Utc};
use serde_json::json;
use sfd_contracts::escalation::{EscalationContext, EscalationOriginKind};
use sfd_contracts::schema::{escalation_request_schema, triage_decision_schema};
use sfd_contracts::*;

fn fixture() -> serde_json::Value {
    let text = std::fs::read_to_string(format!(
        "{}/tests/fixtures/triage_decision.json",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap();
    serde_json::from_str(&text).unwrap()
}

fn parse(v: &serde_json::Value) -> Result<TriageDecision, ModelOutputError> {
    TriageDecision::parse(&v.to_string())
}

#[test]
fn triage_is_strict_about_unknown_fields_and_values() {
    let mut v = fixture();
    v["endpoint"] = json!("https://evil.example");
    assert!(
        matches!(parse(&v), Err(ModelOutputError::Schema(_))),
        "unknown field"
    );

    let mut v = fixture();
    v["decision"] = json!("ignore");
    assert!(parse(&v).is_err(), "unknown decision");

    let mut v = fixture();
    v["severity_estimate"] = json!("warning");
    assert!(parse(&v).is_err(), "not an SFD severity");

    let mut v = fixture();
    v.as_object_mut().unwrap().remove("uncertainty");
    assert!(
        parse(&v).is_err(),
        "uncertainty is required (may be \"unknown\")"
    );

    let mut v = fixture();
    v["uncertainty"] = json!("unknown");
    assert!(parse(&v).is_ok());
}

#[test]
fn triage_per_decision_rules() {
    let mut v = fixture();
    v.as_object_mut().unwrap().remove("requested_capability");
    assert!(matches!(parse(&v), Err(ModelOutputError::Contract(_))));

    let mut v = fixture();
    v["reason_codes"] = json!([]);
    assert!(parse(&v).is_err());

    let mut v = fixture();
    v["decision"] = json!("dismiss");
    assert!(parse(&v).is_err());
    v.as_object_mut().unwrap().remove("requested_capability");
    assert!(parse(&v).is_ok(), "dismiss with rationale and refs");

    v["decision"] = json!("gather_evidence");
    assert!(parse(&v).is_err());
    v["evidence_requests"] =
        json!([{"capability": "dns_history", "reason": "Check destination resolution history."}]);
    assert!(parse(&v).is_ok());

    let finding = json!({
        "title": "Unusual outbound data transfer",
        "summary": "Outbound volume materially exceeds the host's baseline.",
        "facts": [{"claim": "Volume exceeded baseline.", "evidence_refs": ["ev-101"]}],
        "hypotheses": [{"claim": "Possible exfiltration", "status": "unconfirmed"}],
        "recommended_actions": ["Review destination ownership."]
    });
    let mut v = fixture();
    v["decision"] = json!("emit_finding");
    v.as_object_mut().unwrap().remove("requested_capability");
    assert!(parse(&v).is_err(), "no finding");
    v["finding"] = finding.clone();
    let d = parse(&v).unwrap();
    assert_eq!(d.cited_refs().count(), 4);
    v.as_object_mut().unwrap().remove("severity_estimate");
    assert!(parse(&v).is_err(), "no severity");

    // A fact must cite evidence.
    let mut v2 = v.clone();
    v2["severity_estimate"] = json!("medium");
    v2["finding"]["facts"][0]["evidence_refs"] = json!([]);
    assert!(parse(&v2).is_err());

    let abstain = json!({"decision": "abstain", "uncertainty": "unknown",
                         "reason_summary": "Evidence is contradictory.", "evidence_refs": []});
    assert!(parse(&abstain).is_ok());

    let mut v = abstain.clone();
    v["reason_summary"] = json!("  ");
    assert!(parse(&v).is_err());
    let mut v = abstain;
    v["evidence_refs"] = json!((0..33).map(|i| format!("ev-{i}")).collect::<Vec<_>>());
    assert!(parse(&v).is_err());
}

#[test]
fn escalation_request_built_from_model_output() {
    let d = TriageDecision::parse(&fixture().to_string()).unwrap();
    let model = d.escalation_request().unwrap();
    let ctx = EscalationContext {
        escalation_id: EscalationId::new("esc_001").unwrap(),
        tenant_id: TenantId::new("tenant_a").unwrap(),
        investigation_id: InvestigationId::new("inv_001").unwrap(),
        observation_refs: vec![ObservationId::new("obs_001").unwrap()],
        from_stage: StageId::new("classifier").unwrap(),
        created_at: Utc.with_ymd_and_hms(2026, 12, 12, 6, 16, 0).unwrap(),
        config_revision: ConfigRevision::new("rev-1").unwrap(),
        model_route: Some("local/small-model".into()),
        classification: Classification::Internal,
    };
    let resolve = |c: &CitedRef| {
        c.as_str()
            .strip_prefix("ev-")
            .map(|n| EvidenceId::new(format!("ev_{n}")).unwrap())
    };
    let req = EscalationRequest::from_model(ctx.clone(), model.clone(), resolve).unwrap();
    req.validate().unwrap();
    assert_eq!(req.evidence_refs[0].as_str(), "ev_101");
    assert_eq!(req.origin.kind, EscalationOriginKind::Model);
    assert_eq!(
        req.idempotency_key().as_str(),
        "escalation:tenant_a:inv_001:classifier:esc_001"
    );
    let back: EscalationRequest =
        serde_json::from_value(serde_json::to_value(&req).unwrap()).unwrap();
    assert_eq!(back, req);

    // A citation the host cannot resolve is rejected.
    assert!(EscalationRequest::from_model(ctx, model, |_| None).is_err());

    let mut v = fixture();
    v["decision"] = json!("abstain");
    v.as_object_mut().unwrap().remove("requested_capability");
    assert!(
        TriageDecision::parse(&v.to_string())
            .unwrap()
            .escalation_request()
            .is_none()
    );
}

#[test]
fn model_escalation_request_is_strict() {
    let ok = json!({
        "requested_capability": "deep_investigation",
        "reason_codes": ["novelty"],
        "reason_summary": "Novel pattern.",
        "uncertainty": "high"
    });
    ModelEscalationRequest::parse(&ok.to_string()).unwrap();
    let mut bad = ok.clone();
    bad["budget"] = json!(1000);
    assert!(ModelEscalationRequest::parse(&bad.to_string()).is_err());
    let mut bad = ok;
    bad["reason_codes"] = json!([]);
    assert!(ModelEscalationRequest::parse(&bad.to_string()).is_err());
}

#[test]
fn schemas_describe_the_model_output_types() {
    let s = triage_decision_schema();
    assert_eq!(s["type"], "object");
    assert_eq!(s["additionalProperties"], false);
    let required: Vec<&str> = s["required"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(required.contains(&"decision"));
    assert!(required.contains(&"uncertainty"));
    assert!(required.contains(&"reason_summary"));
    let text = s.to_string();
    for value in [
        "dismiss",
        "emit_finding",
        "gather_evidence",
        "request_escalation",
        "abstain",
    ] {
        assert!(text.contains(value), "{value} missing from schema");
    }
    assert!(text.contains("^[a-z][a-z0-9_]{0,63}$"), "token pattern");

    let e = escalation_request_schema();
    assert_eq!(e["additionalProperties"], false);
    let props = e["properties"].as_object().unwrap();
    for host_only in [
        "escalation_id",
        "tenant_id",
        "investigation_id",
        "created_at",
    ] {
        assert!(
            !props.contains_key(host_only),
            "{host_only} must not be model-settable"
        );
    }
    assert!(props.contains_key("requested_capability"));
}
