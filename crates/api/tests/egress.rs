//! The egress policy through the configuration write path, and structured health problems.

mod common;

use common::*;
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use sfd_api::control::{HealthProblem, ProblemSeverity};
use sfd_state::{AuditFilter, AuditLog};

async fn put(s: &TestServer, auth: &Auth, body: Value, extra: &[(&str, &str)]) -> Resp {
    s.send(Method::PUT, "/v1/egress", auth, Some(body), extra)
        .await
}

fn kinds(v: &Value) -> Vec<String> {
    v["egress_widening"]
        .as_array()
        .unwrap()
        .iter()
        .map(|w| w["kind"].as_str().unwrap().to_owned())
        .collect()
}

#[tokio::test]
async fn egress_reads_are_for_administrators() {
    let s = server().await;
    let admin = s.setup().await;
    let auth = Auth::Session(admin.clone());
    let p = s.get("/v1/egress", &auth).await;
    assert_eq!(p.status, StatusCode::OK, "{}", p.text);
    assert_eq!(p.json()["network_mode"], "local-only");
    assert_eq!(p.json()["allow"], json!([]));
    let cfg = s.get("/v1/config", &auth).await.json();
    assert_eq!(cfg["egress"]["network_mode"], "local-only");
    for role in ["viewer", "operator"] {
        let u = Auth::Session(s.user(&admin, &format!("{role}1"), role).await);
        assert_eq!(s.get("/v1/egress", &u).await.status, StatusCode::FORBIDDEN);
        let r = put(
            &s,
            &u,
            json!({"base_revision": null, "network_mode": "local-only", "allow": [], "dry_run": true}),
            &[],
        )
        .await;
        assert_eq!(r.status, StatusCode::FORBIDDEN);
    }
}

#[tokio::test]
async fn widening_needs_confirmation_and_is_audited() {
    let s = server().await;
    let admin = s.setup().await;
    let auth = Auth::Session(admin.clone());
    let rule = json!({"host": "hooks.example.org", "class": "public", "ports": [443]});
    let body = json!({"base_revision": null, "network_mode": "local-only", "allow": [rule]});
    let mut dry = body.clone();
    dry["dry_run"] = json!(true);
    let r = put(&s, &auth, dry, &[]).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(kinds(&r.json()), ["rule_added"]);
    assert_eq!(r.json()["changes"][0]["path"], "/allow/0");
    assert!(r.json()["applied"].is_null());
    assert_eq!(s.get("/v1/egress", &auth).await.json()["allow"], json!([]));
    let r = put(&s, &auth, body.clone(), &[]).await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.text);
    assert_eq!(r.json()["code"], "egress_confirmation_required");
    assert_eq!(r.json()["egress_widening"][0]["kind"], "rule_added");
    let mut ok = body.clone();
    ok["confirm_egress_widening"] = json!(true);
    let r = put(&s, &auth, ok.clone(), &[("idempotency-key", "egress-1")]).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.json()["applied"]["revision"], 1);
    let again = put(&s, &auth, ok, &[("idempotency-key", "egress-1")]).await;
    assert_eq!(again.status, StatusCode::OK);
    assert_eq!(again.json()["applied"]["revision"], 1);
    assert_eq!(again.header("idempotent-replayed").as_deref(), Some("true"));
    let p = s.get("/v1/egress", &auth).await.json();
    assert_eq!(p["revision"], 1);
    assert_eq!(p["allow"][0]["host"], "hooks.example.org");
    let mut db = s.store.read().await.unwrap();
    let audit = AuditLog::list_desc(
        &mut db,
        &tenant(),
        &AuditFilter {
            action_prefix: Some("config.egress_widened".into()),
            ..AuditFilter::default()
        },
        None,
        10,
    )
    .await
    .unwrap();
    drop(db);
    assert_eq!(audit.items.len(), 1);
    assert_eq!(audit.items[0].detail["revision"], 1);
    assert_eq!(audit.items[0].detail["widening"][0]["kind"], "rule_added");
    assert_eq!(
        audit.items[0].detail["widening"][0]["id"],
        "hooks.example.org"
    );
    let cases = [
        (
            "external",
            json!({"host": "hooks.example.org", "class": "public", "ports": [443]}),
            "network_mode_external",
        ),
        (
            "local-only",
            json!({"host": "hooks.example.org", "class": "public", "ports": [443, 8443]}),
            "port_added",
        ),
        (
            "local-only",
            json!({"host": "hooks.example.org", "class": "public", "ports": [443], "transports": ["http", "nats"]}),
            "transport_added",
        ),
        (
            "local-only",
            json!({"host": "hooks.example.org", "class": "private", "ports": [443]}),
            "class_changed",
        ),
        (
            "local-only",
            json!({"host": "hooks.example.org", "class": "public", "ports": [443], "allow_plaintext": true}),
            "plaintext_enabled",
        ),
    ];
    for (mode, rule, kind) in cases {
        let b = json!({"base_revision": 1, "network_mode": mode, "allow": [rule]});
        let mut d = b.clone();
        d["dry_run"] = json!(true);
        let r = put(&s, &auth, d, &[]).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text);
        assert!(
            kinds(&r.json()).contains(&kind.to_owned()),
            "{kind}: {}",
            r.text
        );
        assert_eq!(
            put(&s, &auth, b, &[]).await.status,
            StatusCode::CONFLICT,
            "{kind}"
        );
    }
}

#[tokio::test]
async fn cidr_widening_and_invalid_rules() {
    let s = server().await;
    let admin = s.setup().await;
    let auth = Auth::Session(admin.clone());
    let r = put(
        &s,
        &auth,
        json!({"base_revision": null, "network_mode": "local-only", "confirm_egress_widening": true,
               "allow": [{"cidr": "10.20.0.0/16", "class": "private", "ports": [9093], "transports": ["kafka"]}]}),
        &[],
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let r = put(
        &s,
        &auth,
        json!({"base_revision": 1, "network_mode": "local-only", "dry_run": true,
               "allow": [{"cidr": "10.0.0.0/8", "class": "private", "ports": [9093], "transports": ["kafka"]}]}),
        &[],
    )
    .await;
    assert_eq!(kinds(&r.json()), ["cidr_widened"]);
    let r = put(
        &s,
        &auth,
        json!({"base_revision": 1, "network_mode": "local-only", "confirm_egress_widening": true,
               "allow": [{"host": "nats.internal", "class": "private", "transports": ["nats"]}]}),
        &[],
    )
    .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.text);
    assert_eq!(r.json()["fields"][0]["path"], "egress.allow[0].ports");
    let r = put(
        &s,
        &auth,
        json!({"base_revision": 1, "network_mode": "open", "allow": []}),
        &[],
    )
    .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY);
    let r = put(
        &s,
        &auth,
        json!({"base_revision": null, "network_mode": "local-only", "allow": []}),
        &[],
    )
    .await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    assert_eq!(r.json()["code"], "config_conflict");
}

#[tokio::test]
async fn narrowing_is_not_widening_but_lists_what_it_breaks() {
    let s = server().await;
    let admin = s.setup().await;
    let auth = Auth::Session(admin.clone());
    let rules = json!([
        {"host": "soc.example.org", "class": "public", "ports": [8443]},
        {"host": "hooks.example.org", "class": "public", "ports": [443]}
    ]);
    let r = put(
        &s,
        &auth,
        json!({"base_revision": null, "network_mode": "external", "allow": rules,
               "confirm_egress_widening": true}),
        &[],
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let r = s
        .post(
            "/v1/outputs",
            &auth,
            json!({"base_revision": 1, "definition": {"id": "soc", "type": "webhook",
                   "url": "https://soc.example.org:8443/hook"}}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let narrow = json!({"base_revision": 2, "network_mode": "local-only",
                        "allow": [{"host": "hooks.example.org", "class": "public", "ports": [443]}]});
    let mut dry = narrow.clone();
    dry["dry_run"] = json!(true);
    let r = put(&s, &auth, dry, &[]).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let body = r.json();
    assert_eq!(body["egress_widening"], json!([]), "{body}");
    let blocked = &body["no_longer_allowed"][0];
    assert_eq!(blocked["component"], "output");
    assert_eq!(blocked["id"], "soc");
    assert_eq!(blocked["destination"], "https://soc.example.org:8443");
    assert!(
        body["changes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["path"] == "/network_mode")
    );
    let r = put(&s, &auth, narrow, &[]).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.json()["applied"]["revision"], 3);
    assert_eq!(r.json()["no_longer_allowed"][0]["id"], "soc");
    let h = s.get("/v1/health", &auth).await.json();
    let p = &h["report"]["problem_details"];
    assert!(
        p.as_array()
            .unwrap()
            .iter()
            .any(|p| p["kind"] == "output.not_approved" && p["subject"] == "soc"),
        "{h}"
    );
    assert_eq!(h["report"]["status"], "degraded");
}

#[tokio::test]
async fn health_problems_are_structured_and_unknown_kinds_pass_through() {
    let s = server().await;
    let admin = s.setup().await;
    let auth = Auth::Session(admin.clone());
    let mut h = s.fake.health_report();
    h.problems = vec!["WAL is 3 GiB".into(), "something new".into()];
    h.problem_details = vec![
        HealthProblem {
            kind: "store.wal_size".into(),
            severity: ProblemSeverity::Warning,
            subject: None,
            message: "WAL is 3 GiB".into(),
            since: Some(t0()),
            detail_restricted: false,
        },
        HealthProblem {
            kind: "future.kind".into(),
            severity: ProblemSeverity::Critical,
            subject: Some("zeek-office".into()),
            message: "something new".into(),
            since: None,
            detail_restricted: false,
        },
    ];
    s.fake.set_health(h);
    let r = s.get("/v1/health", &auth).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let d = &r.json()["report"]["problem_details"];
    assert_eq!(d[0]["kind"], "store.wal_size");
    assert_eq!(d[0]["severity"], "warning");
    assert_eq!(d[1]["kind"], "future.kind");
    assert_eq!(d[1]["subject"], "zeek-office");
    assert_eq!(r.json()["report"]["problems"][0], "WAL is 3 GiB");
    let o = s.get("/v1/overview", &auth).await.json();
    assert_eq!(o["runtime"]["problem_details"][1]["kind"], "future.kind");
    let kinds: Vec<&str> = sfd_api::control::HEALTH_PROBLEM_KINDS
        .iter()
        .map(|(k, _)| *k)
        .collect();
    assert!(kinds.contains(&"store.writer_held") && kinds.contains(&"other"));
}
