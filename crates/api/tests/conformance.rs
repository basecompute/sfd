//! Real responses validate against the schemas the OpenAPI document declares for them, so the typed
//! client generated from `openapi.json` matches what the server sends.

mod common;

use common::*;
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use sfd_state::{Entities, EvidenceStore, FindingFeedback, NewFeedback, Verdict};

fn validator(doc: &Value, schema_ref: &Value) -> jsonschema::Validator {
    let root = json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$ref": schema_ref["$ref"],
        "components": doc["components"],
    });
    jsonschema::validator_for(&root).expect("schema compiles")
}

fn check(doc: &Value, method: &str, template: &str, status: u16, body: &Value) {
    let op = &doc["paths"][template][method];
    let resp = &op["responses"][status.to_string()];
    let content = resp["content"]["application/json"]["schema"].clone();
    assert!(
        content.is_object(),
        "{method} {template} {status} has no JSON schema"
    );
    let v = validator(doc, &content);
    let errors: Vec<String> = v
        .iter_errors(body)
        .map(|e| format!("{} at {}", e, e.instance_path()))
        .collect();
    assert!(
        errors.is_empty(),
        "{method} {template} {status}: {errors:#?}\n{body:#}"
    );
}

#[tokio::test]
async fn responses_match_documented_schemas() {
    let doc = sfd_api::openapi::document();
    let finding = validator(&doc, &json!({"$ref": "#/components/schemas/Finding"}));
    assert!(!finding.is_valid(&json!({})));
    assert!(!finding.is_valid(&json!({"severity": "catastrophic"})));
    assert!(finding.is_valid(&serde_json::to_value(common::finding("fnd_x", "k")).unwrap()));
    let s = server().await;
    let admin = s.setup().await;
    let auth = Auth::Session(admin.clone());
    s.seed_finding("fnd_c", "k:c").await;
    let ev: sfd_contracts::Evidence = serde_json::from_value(json!({
        "schema_version": "1.0", "evidence_id": "ev_001", "tenant_id": "tenant_a", "source_id": "zeek",
        "reference": {"kind": "event", "event_id": "evt_abc"}, "retrieved_at": "2026-12-12T05:00:00Z",
        "time_range": {"start": "2026-12-12T04:00:00Z", "end": "2026-12-12T05:00:00Z"},
        "classification": "internal", "availability": "available",
        "excerpt": {"content": {"bytes": 1}}
    })).unwrap();
    let entity: sfd_contracts::Entity = serde_json::from_value(json!({
        "schema_version": "1.0", "tenant_id": "tenant_a", "type": "host", "id": "host_042",
        "first_seen": "2026-12-12T05:00:00Z", "last_seen": "2026-12-12T05:10:00Z",
        "aliases": [{"type": "ip", "value": "10.0.0.1", "source_id": "zeek", "first_seen": "2026-12-12T05:00:00Z", "last_seen": "2026-12-12T05:00:00Z"}],
        "relationships": [{"kind": "owns", "target": {"type": "account", "id": "a1"}, "confidence": 0.5, "first_seen": "2026-12-12T05:00:00Z", "last_seen": "2026-12-12T05:00:00Z"}],
        "baselines": [{"name": "bytes_out", "state_version": 3, "coverage": "warming_up"}]
    })).unwrap();
    let mut tx = s.store.begin_write().await.unwrap();
    EvidenceStore::insert(&mut tx, &tenant(), &ev)
        .await
        .unwrap();
    Entities::upsert(&mut tx, &tenant(), &entity).await.unwrap();
    FindingFeedback::record(
        &mut tx,
        &tenant(),
        &NewFeedback {
            finding_id: sfd_contracts::FindingId::new("fnd_c").unwrap(),
            revision: 1,
            verdict: Verdict::TruePositive,
            note: Some("n".into()),
            actor: format!("user:{}", admin.user_id),
            detector_ids: vec![],
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let r = s
        .patch(
            "/v1/findings/fnd_c",
            &auth,
            json!({"action": "acknowledge"}),
            "\"1\"",
        )
        .await;
    check(&doc, "patch", "/v1/findings/{id}", 200, &r.json());
    let r = s
        .patch(
            "/v1/findings/fnd_c",
            &auth,
            json!({"action": "acknowledge"}),
            "\"1\"",
        )
        .await;
    check(&doc, "patch", "/v1/findings/{id}", 412, &r.json());
    s.post(
        "/v1/sources",
        &auth,
        json!({"base_revision": null, "definition": {"id": "zeek", "type": "jsonl"}}),
    )
    .await;
    s.post(
        "/v1/outputs",
        &auth,
        json!({"base_revision": 1, "definition": {"id": "hook", "token": "secret://x"}}),
    )
    .await;
    let token = s
        .post(
            "/v1/tokens",
            &auth,
            json!({"name": "t", "scopes": ["read_all"]}),
        )
        .await;
    check(&doc, "post", "/v1/tokens", 201, &token.json());
    let session = s.get("/v1/auth/session", &auth).await;
    check(&doc, "get", "/v1/auth/session", 200, &session.json());

    for (template, path) in [
        ("/v1/setup", "/v1/setup".to_owned()),
        ("/v1/capabilities", "/v1/capabilities".into()),
        ("/v1/users", "/v1/users".into()),
        ("/v1/users/{id}", format!("/v1/users/{}", admin.user_id)),
        ("/v1/tokens", "/v1/tokens".into()),
        ("/v1/findings", "/v1/findings".into()),
        ("/v1/findings/{id}", "/v1/findings/fnd_c".into()),
        (
            "/v1/findings/{id}/revisions",
            "/v1/findings/fnd_c/revisions".into(),
        ),
        (
            "/v1/findings/{id}/revisions/{revision}",
            "/v1/findings/fnd_c/revisions/1".into(),
        ),
        (
            "/v1/findings/{id}/feedback",
            "/v1/findings/fnd_c/feedback".into(),
        ),
        (
            "/v1/findings/{id}/deliveries",
            "/v1/findings/fnd_c/deliveries".into(),
        ),
        (
            "/v1/findings/{id}/entities",
            "/v1/findings/fnd_c/entities".into(),
        ),
        (
            "/v1/findings/{id}/evidence",
            "/v1/findings/fnd_c/evidence".into(),
        ),
        (
            "/v1/findings/{id}/observations",
            "/v1/findings/fnd_c/observations".into(),
        ),
        ("/v1/evidence/{id}", "/v1/evidence/ev_001".into()),
        ("/v1/entities", "/v1/entities".into()),
        (
            "/v1/entities/{type}/{id}",
            "/v1/entities/host/host_042".into(),
        ),
        (
            "/v1/entities/{type}/{id}/findings",
            "/v1/entities/host/host_042/findings".into(),
        ),
        (
            "/v1/entities/{type}/{id}/observations",
            "/v1/entities/host/host_042/observations".into(),
        ),
        ("/v1/observations", "/v1/observations".into()),
        ("/v1/overview", "/v1/overview".into()),
        ("/v1/coverage", "/v1/coverage".into()),
        ("/v1/health", "/v1/health".into()),
        ("/v1/sources", "/v1/sources".into()),
        ("/v1/sources/{id}", "/v1/sources/zeek".into()),
        ("/v1/outputs", "/v1/outputs".into()),
        ("/v1/outputs/{id}", "/v1/outputs/hook".into()),
        ("/v1/packs", "/v1/packs".into()),
        ("/v1/packs/{id}", "/v1/packs/network-security".into()),
        ("/v1/monitors", "/v1/monitors".into()),
        ("/v1/monitors/{id}", "/v1/monitors/outbound-volume".into()),
        ("/v1/deliveries", "/v1/deliveries".into()),
        ("/v1/config", "/v1/config".into()),
        ("/v1/config/revisions", "/v1/config/revisions".into()),
        (
            "/v1/config/revisions/{revision}",
            "/v1/config/revisions/2".into(),
        ),
        ("/v1/audit", "/v1/audit".into()),
        ("/v1/audit/verify", "/v1/audit/verify".into()),
    ] {
        let r = s.get(&path, &auth).await;
        assert_eq!(r.status, StatusCode::OK, "{path}: {}", r.text);
        check(&doc, "get", template, 200, &r.json());
    }
    let r = s
        .send(Method::POST, "/v1/sources/zeek/test", &auth, None, &[])
        .await;
    check(&doc, "post", "/v1/sources/{id}/test", 200, &r.json());
    let r = s
        .send(Method::POST, "/v1/outputs/hook/test", &auth, None, &[])
        .await;
    check(&doc, "post", "/v1/outputs/{id}/test", 200, &r.json());
    let r = s
        .send(
            Method::POST,
            "/v1/monitors/outbound-volume/validate",
            &auth,
            None,
            &[],
        )
        .await;
    check(&doc, "post", "/v1/monitors/{id}/validate", 200, &r.json());
    let r = s
        .post(
            "/v1/sources",
            &auth,
            json!({"base_revision": 2, "definition": {"id": "x", "invalid": true}}),
        )
        .await;
    check(&doc, "post", "/v1/sources", 422, &r.json());
    let r = s.get("/v1/findings/fnd_nope", &auth).await;
    check(&doc, "get", "/v1/findings/{id}", 404, &r.json());
}
