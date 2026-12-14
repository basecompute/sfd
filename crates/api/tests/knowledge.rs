//! `/v1/knowledge` and `/v1/cases`: reads, clearance, and the fact confirm/reject writes.

mod common;

use common::*;
use reqwest::StatusCode;
use serde_json::json;
use sfd_contracts::Classification;
use sfd_state::{
    AuditLog, EnvironmentFacts, FactProvenance, FactScope, FactStatus, FindingFeedback,
    KnowledgeStore, NewEnvironmentFact, NewFeedback, NewKnowledgeRecord, Verdict,
};

async fn seed_case(s: &TestServer, id: &str, class: Classification) {
    let mut f = finding(id, &format!("k:{id}"));
    f.classification = class;
    let mut tx = s.store.begin_write().await.unwrap();
    sfd_state::Findings::create(&mut tx, &tenant(), &f)
        .await
        .unwrap();
    FindingFeedback::record(
        &mut tx,
        &tenant(),
        &NewFeedback {
            finding_id: f.finding_id.clone(),
            revision: 1,
            verdict: Verdict::BenignTruePositive,
            note: None,
            actor: "user:seed".into(),
            detector_ids: vec![],
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
}

async fn seed_fact(
    s: &TestServer,
    text: &str,
    status: FactStatus,
    class: Classification,
) -> String {
    let host = sfd_contracts::EntityRef {
        entity_type: sfd_contracts::EntityType::new("host").unwrap(),
        id: sfd_contracts::EntityId::new("backup-01").unwrap(),
    };
    let mut tx = s.store.begin_write().await.unwrap();
    let f = EnvironmentFacts::insert(
        &mut tx,
        &tenant(),
        &NewEnvironmentFact {
            status,
            scope: FactScope::exact(&host),
            statement: text.into(),
            author: "model-stage".into(),
            classification: class,
            expires_at: None,
            provenance: Some(FactProvenance {
                investigation_id: "inv_1".into(),
                stage: "triage".into(),
                model: Some("local/small".into()),
                finding_id: None,
            }),
        },
        100,
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    f.fact_id
}

fn body(r: &Resp) -> serde_json::Value {
    let mut v = r.json();
    v.as_object_mut().unwrap().remove("request_id");
    v
}

#[tokio::test]
async fn cases_and_facts_are_listed_within_clearance_and_missing_above_it() {
    let s = server().await;
    let admin = s.setup().await;
    let viewer = Auth::Session(s.user(&admin, "vic", "viewer").await);
    let operator = Auth::Session(s.user(&admin, "olga", "operator").await);
    let a = Auth::Session(admin.clone());
    seed_case(&s, "fnd_case_internal", Classification::Internal).await;
    seed_case(&s, "fnd_case_restricted", Classification::Restricted).await;
    let open_fact = seed_fact(
        &s,
        "Backup host.",
        FactStatus::Proposed,
        Classification::Internal,
    )
    .await;
    let secret_fact = seed_fact(
        &s,
        "Holds payroll.",
        FactStatus::Proposed,
        Classification::Restricted,
    )
    .await;
    KnowledgeStore::load(
        &s.store,
        &tenant(),
        "kev",
        "cisa_kev",
        "import",
        Some("sha256:x"),
        &[NewKnowledgeRecord {
            kind: "kev".into(),
            key: "CVE-2024-3400".into(),
            lookup_keys: vec![],
            data: json!({}),
            classification: Classification::Public,
        }],
        10,
    )
    .await
    .unwrap();

    for (who, n) in [(&viewer, 1), (&a, 2)] {
        let r = s.get("/v1/cases", who).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text);
        assert_eq!(r.json()["items"].as_array().unwrap().len(), n);
        let r = s.get("/v1/knowledge/facts?status=proposed", who).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text);
        assert_eq!(r.json()["items"].as_array().unwrap().len(), n);
    }
    let r = s.get("/v1/cases", &viewer).await;
    let case = &r.json()["items"][0];
    assert_eq!(case["finding_id"], "fnd_case_internal");
    assert_eq!(case["verdict"], "benign");
    assert!(!r.text.contains("fnd_case_restricted"));
    let r = s.get("/v1/knowledge/facts", &viewer).await;
    assert!(!r.text.contains("payroll"));
    assert_eq!(
        r.json()["items"][0]["provenance"]["investigation_id"],
        "inv_1"
    );
    assert_eq!(
        s.get("/v1/knowledge/facts?status=nope", &a).await.status,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    let r = s.get("/v1/cases?limit=1", &a).await;
    let next = r.json()["next_cursor"].as_str().unwrap().to_owned();
    let r2 = s.get(&format!("/v1/cases?limit=1&cursor={next}"), &a).await;
    assert_eq!(r2.json()["items"].as_array().unwrap().len(), 1);
    assert_ne!(
        r.json()["items"][0]["case_id"],
        r2.json()["items"][0]["case_id"]
    );

    let hidden = s.get("/v1/cases/case_case_restricted", &viewer).await;
    let missing = s.get("/v1/cases/case_does_not_exist", &viewer).await;
    assert_eq!(hidden.status, StatusCode::NOT_FOUND);
    assert_eq!(body(&hidden), body(&missing));
    assert_eq!(
        s.get("/v1/cases/case_case_restricted", &a).await.status,
        StatusCode::OK
    );
    assert_eq!(
        s.get("/v1/cases/fnd_case_internal", &viewer).await.status,
        StatusCode::OK
    );
    assert_eq!(
        body(&s.get("/v1/cases/fnd_case_restricted", &viewer).await),
        body(&missing)
    );

    let r = s.get("/v1/knowledge/sources", &viewer).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.json()["items"][0]["source_id"], "kev");
    assert_eq!(r.json()["items"][0]["records"], 1);

    let r = s
        .post(
            &format!("/v1/knowledge/facts/{open_fact}/confirm"),
            &viewer,
            json!({}),
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let hidden = s
        .post(
            &format!("/v1/knowledge/facts/{secret_fact}/confirm"),
            &operator,
            json!({}),
        )
        .await;
    let missing = s
        .post(
            "/v1/knowledge/facts/fct_missing/confirm",
            &operator,
            json!({}),
        )
        .await;
    assert_eq!(hidden.status, StatusCode::NOT_FOUND);
    assert_eq!(body(&hidden), body(&missing));
    let r = s
        .post(
            &format!("/v1/knowledge/facts/{open_fact}/confirm"),
            &operator,
            json!({}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.json()["status"], "confirmed");
    assert!(
        r.json()["decided_by"]
            .as_str()
            .unwrap()
            .starts_with("user:")
    );
    let again = s
        .post(
            &format!("/v1/knowledge/facts/{open_fact}/reject"),
            &operator,
            json!({}),
        )
        .await;
    assert_eq!(again.status, StatusCode::CONFLICT, "{}", again.text);
    let r = s
        .post(
            &format!("/v1/knowledge/facts/{secret_fact}/reject"),
            &a,
            json!({}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.json()["status"], "rejected");
    let r = s
        .post(
            &format!("/v1/knowledge/facts/{open_fact}/confirm"),
            &operator,
            json!({"expires_at": "2020-01-01T00:00:00Z"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY);

    let mut db = s.store.read().await.unwrap();
    let host = sfd_contracts::EntityRef {
        entity_type: sfd_contracts::EntityType::new("host").unwrap(),
        id: sfd_contracts::EntityId::new("backup-01").unwrap(),
    };
    let facts = EnvironmentFacts::for_entity(
        &mut db,
        &tenant(),
        &host,
        t0() + chrono::Duration::hours(1),
        None,
        8,
    )
    .await
    .unwrap();
    assert_eq!(facts.len(), 1);
    assert_eq!(facts[0].statement, "Backup host.");
    let audit = AuditLog::list(&mut db, &tenant(), 0, 1000).await.unwrap();
    assert!(
        audit
            .iter()
            .any(|x| x.action == "knowledge.fact.confirmed" && x.actor.starts_with("user:"))
    );
    assert!(audit.iter().any(|x| x.action == "knowledge.fact.rejected"));
}
