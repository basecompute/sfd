//! Sources, outputs, packs, monitors and configuration revisions through the fake control plane;
//! audit listing and verification.

mod common;

use common::*;
use reqwest::{Method, StatusCode};
use serde_json::json;

#[tokio::test]
async fn validate_apply_rollback_with_optimistic_concurrency() {
    let s = server().await;
    let admin = s.setup().await;
    let auth = Auth::Session(admin.clone());

    let cur = s.get("/v1/config", &auth).await.json();
    assert!(cur["revision"].is_null());

    let def = json!({"id": "zeek", "type": "jsonl", "path": "/var/log/zeek/conn.log"});
    let r = s
        .post(
            "/v1/sources",
            &auth,
            json!({"base_revision": null, "definition": def, "dry_run": true}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.json()["dry_run"], true);
    assert_eq!(r.json()["report"]["valid"], true);
    assert!(
        s.get("/v1/sources", &auth).await.json()["items"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    let r = s
        .post(
            "/v1/sources",
            &auth,
            json!({"base_revision": null, "definition": def, "comment": "add zeek"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.json()["applied"]["revision"], 1);
    assert_eq!(r.json()["applied"]["activation"], "live");
    let src = s.get("/v1/sources/zeek", &auth).await.json();
    assert_eq!(src["type"], "jsonl");

    let r = s
        .send(
            Method::PATCH,
            "/v1/sources/zeek",
            &auth,
            Some(json!({"base_revision": null, "enabled": false})),
            &[],
        )
        .await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    assert_eq!(r.json()["code"], "config_conflict");
    assert_eq!(r.json()["current_revision"], 1);

    let r = s
        .send(
            Method::PATCH,
            "/v1/sources/zeek",
            &auth,
            Some(json!({"base_revision": 1, "enabled": false})),
            &[],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.json()["applied"]["revision"], 2);
    assert_eq!(
        s.get("/v1/sources/zeek", &auth).await.json()["enabled"],
        false
    );

    let r = s
        .send(
            Method::PATCH,
            "/v1/sources/zeek",
            &auth,
            Some(json!({"base_revision": 2, "definition": {"id": "zeek", "invalid": true}})),
            &[],
        )
        .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(r.json()["validation"]["valid"], false);
    assert!(
        r.json()["validation"]["issues"][0]["path"]
            .as_str()
            .unwrap()
            .contains("invalid")
    );

    let r = s
        .post(
            "/v1/outputs",
            &auth,
            json!({"base_revision": 2, "definition": {"id": "hook", "signing_key": "hunter2"}}),
        )
        .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(!r.text.contains("hunter2"));
    let r = s
        .post("/v1/outputs", &auth, json!({"base_revision": 2, "definition": {"id": "hook", "type": "slack", "signing_key": "secret://vault/hook"}}))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let out = s.get("/v1/outputs/hook", &auth).await.json();
    assert_eq!(out["description"]["kind"], "slack");
    assert_eq!(out["config"]["signing_key"], "secret://vault/hook");

    let revs = s.get("/v1/config/revisions", &auth).await.json();
    assert_eq!(revs["items"][0]["revision"], 3);
    assert_eq!(revs["items"][2]["comment"], "add zeek");
    let detail = s.get("/v1/config/revisions/2", &auth).await.json();
    assert_eq!(detail["diff_base"], 1);
    assert!(
        detail["diff"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["path"] == "/sources/0/enabled")
    );

    let r = s
        .post(
            "/v1/config/revisions/1/rollback",
            &auth,
            json!({"base_revision": 2, "comment": "undo"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CONFLICT, "stale base");
    let r = s
        .post(
            "/v1/config/revisions/1/rollback",
            &auth,
            json!({"base_revision": 3, "comment": "undo"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.json()["revision"], 4);
    assert_eq!(
        s.get("/v1/sources/zeek", &auth).await.json()["enabled"],
        true
    );
    let r = s
        .post(
            "/v1/config/revisions/99/rollback",
            &auth,
            json!({"base_revision": 4}),
        )
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);

    let r = s
        .send(Method::POST, "/v1/sources/zeek/test", &auth, None, &[])
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.json()["sample"][0]["attributes"]["user"], "<redacted>");
    let r = s
        .send(Method::POST, "/v1/sources/nope/test", &auth, None, &[])
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    let r = s
        .send(Method::POST, "/v1/outputs/hook/test", &auth, None, &[])
        .await;
    assert_eq!(
        r.status,
        StatusCode::NOT_FOUND,
        "hook is gone after the rollback"
    );
    let r = s
        .send(
            Method::PATCH,
            "/v1/packs/network-security",
            &auth,
            Some(json!({"base_revision": 4, "enabled": false})),
            &[],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(
        s.get("/v1/packs/network-security", &auth).await.json()["enabled"],
        false
    );
    let r = s
        .send(
            Method::POST,
            "/v1/monitors/outbound-volume/validate",
            &auth,
            None,
            &[],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.json()["valid"], true);
    let r = s
        .post(
            "/v1/monitors",
            &auth,
            json!({"base_revision": 5, "definition": {"id": "m1", "name": "Manual"}}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let r = s
        .send(
            Method::PATCH,
            "/v1/monitors/m1",
            &auth,
            Some(json!({"base_revision": 6, "enabled": false})),
            &[],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(
        s.get("/v1/monitors/m1", &auth).await.json()["state"],
        "paused"
    );
    let r = s
        .post("/v1/config/validate", &auth, json!({"base_revision": 7, "changes": [{"op": "set_source_enabled", "id": "zeek", "enabled": false}]}))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);

    let audit = s.get("/v1/audit?action=config.", &auth).await.json();
    let actions: Vec<_> = audit["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["action"].as_str().unwrap().to_owned())
        .collect();
    assert!(actions.contains(&"config.commit".to_owned()));
    assert!(actions.contains(&"config.rollback".to_owned()));
    let audit = s
        .get(
            &format!("/v1/audit?actor=user:{}&limit=5", admin.user_id),
            &auth,
        )
        .await
        .json();
    assert_eq!(audit["items"].as_array().unwrap().len(), 5);
    assert!(audit["next_cursor"].is_string());
    let seqs: Vec<u64> = audit["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["seq"].as_u64().unwrap())
        .collect();
    assert!(seqs.windows(2).all(|w| w[0] > w[1]), "newest first");
    let v = s.get("/v1/audit/verify", &auth).await.json();
    assert_eq!(v["intact"], true);
    assert!(v["records"].as_u64().unwrap() > 5);
}

#[tokio::test]
async fn health_variants_and_metrics() {
    let s = server().await;
    let r = s.get("/v1/health", &Auth::None).await.json();
    assert_eq!(r["live"], true);
    assert_eq!(r["setup_complete"], false);
    assert!(r["report"].is_null());
    let admin = s.setup().await;
    let viewer = s.user(&admin, "vic", "viewer").await;
    let r = s.get("/v1/health", &Auth::Session(viewer)).await.json();
    assert_eq!(r["report"]["status"], "healthy");
    assert!(
        r["report"].get("detail").is_none(),
        "detail is for administrators"
    );
    let r = s
        .get("/v1/health", &Auth::Session(admin.clone()))
        .await
        .json();
    assert_eq!(r["report"]["detail"]["webhook_secret"], "<redacted>");
    let ingest = s.token(&admin, &["ingest"]).await;
    let r = s
        .get("/v1/health", &Auth::Bearer(ingest.clone()))
        .await
        .json();
    assert!(r["report"].is_null(), "an ingest token reads nothing");

    assert_eq!(
        s.get("/metrics", &Auth::None).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        s.get("/metrics", &Auth::Bearer(ingest)).await.status,
        StatusCode::FORBIDDEN
    );
    let tok = s.token(&admin, &["read_all"]).await;
    let r = s.get("/metrics", &Auth::Bearer(tok)).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.header("content-type").unwrap().starts_with("text/plain"));
    assert!(r.text.contains("# TYPE sfd_api_requests_total counter"));
    assert!(r.text.contains("sfd_pipeline_events_processed_total"));
    let cov = s
        .get("/v1/coverage", &Auth::Session(admin.clone()))
        .await
        .json();
    assert_eq!(cov["coverage"]["plugins"][0]["status"], "blind");
    let ov = s
        .get("/v1/overview?pack=network-security", &Auth::Session(admin))
        .await
        .json();
    assert_eq!(ov["coverage_gaps"][0]["status"], "blind");
    assert_eq!(ov["runtime"]["status"], "healthy");
}
