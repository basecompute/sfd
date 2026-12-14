//! `/v1/incidents`, the incident id on finding views, and the knowledge management writes.

mod common;

use common::*;
use reqwest::{Method, StatusCode};
use serde_json::json;
use sfd_contracts::Classification;
use sfd_state::{AuditLog, Incidents};

async fn seed(s: &TestServer, ids: &[(&str, Classification)]) -> String {
    let mut incident = None;
    for (i, (id, class)) in ids.iter().enumerate() {
        let mut f = finding(id, &format!("k:{id}"));
        f.classification = *class;
        f.first_observed_at = t0() + chrono::Duration::minutes(i as i64 * 5);
        f.last_observed_at = f.first_observed_at + chrono::Duration::minutes(2);
        let mut tx = s.store.begin_write().await.unwrap();
        sfd_state::Findings::create(&mut tx, &tenant(), &f)
            .await
            .unwrap();
        let out = Incidents::on_finding_write(&mut tx, &tenant(), &f)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        incident = out.incident_id.or(incident);
    }
    incident.expect("the findings share an entity")
}

fn body(r: &Resp) -> serde_json::Value {
    let mut v = r.json();
    v.as_object_mut().unwrap().remove("request_id");
    v
}

#[tokio::test]
async fn incidents_are_listed_within_clearance_and_missing_above_it() {
    let s = server().await;
    let admin = s.setup().await;
    let viewer = Auth::Session(s.user(&admin, "vic", "viewer").await);
    let a = Auth::Session(admin.clone());
    let id = seed(
        &s,
        &[
            ("fnd_inc_a", Classification::Internal),
            ("fnd_inc_b", Classification::Internal),
        ],
    )
    .await;

    for who in [&viewer, &a] {
        let r = s.get("/v1/incidents", who).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text);
        assert_eq!(r.json()["items"].as_array().unwrap().len(), 1);
        assert_eq!(r.json()["items"][0]["incident_id"], id);
        assert_eq!(r.json()["items"][0]["member_count"], 2);
        let d = s.get(&format!("/v1/incidents/{id}"), who).await;
        assert_eq!(d.status, StatusCode::OK, "{}", d.text);
        let members = d.json()["members"].as_array().unwrap().clone();
        assert_eq!(members.len(), 2);
        assert_eq!(members[0]["reason"]["kind"], "origin");
        assert_eq!(members[0]["title"], "Unusual outbound data transfer");
        assert_eq!(members[1]["reason"]["kind"], "shared_entity");
        let f = s.get("/v1/findings/fnd_inc_b", who).await;
        assert_eq!(f.json()["incident_id"], id, "{}", f.text);
        let list = s.get("/v1/findings", who).await;
        assert!(
            list.json()["items"]
                .as_array()
                .unwrap()
                .iter()
                .all(|x| x["incident_id"] == id),
            "{}",
            list.text
        );
    }
    assert_eq!(
        s.get("/v1/incidents", &Auth::None).await.status,
        StatusCode::UNAUTHORIZED
    );

    seed(&s, &[("fnd_inc_c", Classification::Restricted)]).await;
    let r = s.get("/v1/incidents", &viewer).await;
    assert!(
        r.json()["items"].as_array().unwrap().is_empty(),
        "{}",
        r.text
    );
    let hidden = s.get(&format!("/v1/incidents/{id}"), &viewer).await;
    let missing = s.get("/v1/incidents/inc_does_not_exist", &viewer).await;
    assert_eq!(hidden.status, StatusCode::NOT_FOUND);
    assert_eq!(body(&hidden), body(&missing));
    let f = s.get("/v1/findings/fnd_inc_b", &viewer).await;
    assert!(f.json()["incident_id"].is_null(), "{}", f.text);
    let d = s.get(&format!("/v1/incidents/{id}"), &a).await;
    assert_eq!(d.json()["incident"]["classification"], "restricted");
    assert_eq!(d.json()["members"].as_array().unwrap().len(), 3);
}

#[tokio::test]
async fn an_operator_manages_environment_facts_and_refreshes_through_the_api() {
    let s = server().await;
    let admin = s.setup().await;
    let viewer = Auth::Session(s.user(&admin, "vic", "viewer").await);
    let operator = Auth::Session(s.user(&admin, "olga", "operator").await);
    let a = Auth::Session(admin.clone());
    let new = json!({"entity_type": "host", "value": "backup-01",
        "statement": "Nightly offsite backup server."});

    let r = s.post("/v1/knowledge/facts", &viewer, new.clone()).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = s.post("/v1/knowledge/facts", &operator, new.clone()).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    let fact = r.json();
    assert_eq!(fact["status"], "confirmed");
    assert_eq!(fact["classification"], "internal");
    assert_eq!(fact["scope"]["match_kind"], "exact");
    assert!(fact["author"].as_str().unwrap().starts_with("user:"));
    let id = fact["fact_id"].as_str().unwrap().to_owned();
    for (key, value, field) in [
        ("classification", json!("secret"), "classification"),
        ("classification", json!("restricted"), "classification"),
        ("match_kind", json!("glob"), "match_kind"),
        ("expires_at", json!("2020-01-01T00:00:00Z"), "expires_at"),
        ("entity_type", json!("Not A Type"), "entity_type"),
        ("statement", json!(""), "statement"),
    ] {
        let mut bad = new.clone();
        bad[key] = value;
        let r = s.post("/v1/knowledge/facts", &operator, bad).await;
        assert_eq!(
            r.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{key}: {}",
            r.text
        );
        assert!(r.text.contains(field), "{key}: {}", r.text);
    }
    let mut short = new.clone();
    short["match_kind"] = json!("prefix");
    short["value"] = json!("pa");
    let r = s.post("/v1/knowledge/facts", &operator, short).await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.text);
    assert_eq!(r.json()["fields"][0]["path"], "value", "{}", r.text);
    // An administrator may write a restricted one; the operator cannot see or remove it.
    let mut secret = new.clone();
    secret["classification"] = json!("restricted");
    secret["match_kind"] = json!("prefix");
    secret["value"] = json!("pay");
    let r = s.post("/v1/knowledge/facts", &a, secret).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    let secret_id = r.json()["fact_id"].as_str().unwrap().to_owned();
    let listed = s.get("/v1/knowledge/facts", &operator).await;
    assert_eq!(listed.json()["items"].as_array().unwrap().len(), 1);

    let del = |path: String, who: Auth| {
        let s = &s;
        async move { s.send(Method::DELETE, &path, &who, None, &[]).await }
    };
    assert_eq!(
        del(format!("/v1/knowledge/facts/{id}"), viewer.clone())
            .await
            .status,
        StatusCode::FORBIDDEN
    );
    let hidden = del(format!("/v1/knowledge/facts/{secret_id}"), operator.clone()).await;
    let missing = del("/v1/knowledge/facts/fct_missing".into(), operator.clone()).await;
    assert_eq!(hidden.status, StatusCode::NOT_FOUND);
    assert_eq!(body(&hidden), body(&missing));
    let r = del(format!("/v1/knowledge/facts/{id}"), operator.clone()).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.text);
    let again = del(format!("/v1/knowledge/facts/{id}"), operator.clone()).await;
    assert_eq!(again.status, StatusCode::NOT_FOUND);

    let r = s
        .post("/v1/knowledge/sources/kev/refresh", &viewer, json!({}))
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = s
        .post("/v1/knowledge/sources/kev/refresh", &operator, json!({}))
        .await;
    assert_eq!(r.status, StatusCode::NOT_IMPLEMENTED, "{}", r.text);

    let mut db = s.store.read().await.unwrap();
    let audit = AuditLog::list(&mut db, &tenant(), 0, 500).await.unwrap();
    let of = |action: &str| -> Vec<&sfd_state::AuditRecord> {
        audit.iter().filter(|x| x.action == action).collect()
    };
    assert_eq!(of("knowledge.fact.confirmed").len(), 2);
    assert_eq!(of("knowledge.fact.removed").len(), 1);
    assert!(
        of("knowledge.fact.removed")[0].actor.starts_with("user:"),
        "{:?}",
        of("knowledge.fact.removed")[0]
    );
}

#[tokio::test]
async fn knowledge_sources_report_reachability_breaker_and_whether_they_can_be_refreshed() {
    let s = server().await;
    let admin = s.setup().await;
    let viewer = Auth::Session(s.user(&admin, "vic", "viewer").await);
    let source = |id: &str, breaker: Option<&str>, reachable: Option<bool>, refreshable: bool| {
        sfd_api::analysis::KnowledgeSourceSettings {
            id: id.into(),
            kind: "http_lookup".into(),
            enabled: true,
            mode: "live".into(),
            max_classification: "internal".into(),
            stale: false,
            breaker: breaker.map(str::to_owned),
            reachable,
            refreshable,
        }
    };
    s.analysis.set_knowledge_sources(vec![
        source("rep", Some("open"), Some(false), false),
        source("kev", None, Some(true), true),
        source("facts", None, None, false),
    ]);
    let mut tx = s.store.begin_write().await.unwrap();
    sfd_state::KnowledgeStore::note_failure(&mut tx, &tenant(), "old", "cve", "gone")
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let r = s.get("/v1/knowledge/sources", &viewer).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let items = r.json()["items"].as_array().unwrap().clone();
    let of = |id: &str| {
        items
            .iter()
            .find(|i| i["source_id"] == id)
            .unwrap_or_else(|| panic!("{id}: {items:?}"))
            .clone()
    };
    assert_eq!(of("rep")["breaker"], "open");
    assert_eq!(of("rep")["reachable"], false);
    assert_eq!(of("rep")["refreshable"], false);
    assert!(of("kev")["breaker"].is_null());
    assert_eq!(of("kev")["reachable"], true);
    assert_eq!(of("kev")["refreshable"], true);
    assert!(of("facts")["reachable"].is_null());
    let orphan = of("old");
    assert_eq!(orphan["configured"], false);
    assert!(orphan["reachable"].is_null() && orphan["breaker"].is_null());
    assert_eq!(orphan["refreshable"], false);
}
