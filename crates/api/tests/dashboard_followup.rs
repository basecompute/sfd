//! Dashboard follow-up: dry-run contents, usage cost aggregation, external links, type schemas
//! passed through untouched and typed pack display metadata.

mod common;

use common::*;
use reqwest::{Method, StatusCode};
use serde_json::json;
use sfd_api::control::{ExternalLink, LinkPurpose};

#[tokio::test]
async fn output_dry_runs_describe_the_would_be_output() {
    let s = server().await;
    let admin = s.setup().await;
    let auth = Auth::Session(admin.clone());
    let def = json!({"id": "soc", "type": "webhook", "url": "https://soc.example.org:8443/hooks/sfd?x=1",
                     "signing_key": "secret://webhook-signing", "max_classification": "confidential"});
    let r = s
        .post(
            "/v1/outputs",
            &auth,
            json!({"base_revision": null, "definition": def, "dry_run": true}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let body = r.json();
    assert_eq!(body["dry_run"], true);
    let out = &body["outputs"][0];
    assert_eq!(out["id"], "soc");
    let d = &out["description"];
    assert_eq!(
        d["destination"], "https://soc.example.org:8443",
        "no path or query"
    );
    assert_eq!(d["leaves_trust_boundary"], true);
    assert_eq!(d["address_class"], "public");
    assert_eq!(d["max_classification"], "confidential");
    assert_eq!(d["signed"], true);
    assert!(
        !d.to_string().contains("hooks/sfd"),
        "the description has no path: {d}"
    );
    assert!(
        s.get("/v1/outputs", &auth).await.json()["items"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    let src = json!({"id": "zeek", "type": "jsonl", "path": "/var/log/zeek/conn.log"});
    let r = s
        .post(
            "/v1/sources",
            &auth,
            json!({"base_revision": null, "definition": src, "dry_run": true}),
        )
        .await;
    assert_eq!(r.json()["outputs"], json!([]));
    let r = s
        .post(
            "/v1/outputs",
            &auth,
            json!({"base_revision": null, "definition": def}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.json()["outputs"], json!([]));
    let local = json!({"id": "local", "type": "webhook", "url": "http://127.0.0.1:9000/x"});
    s.post(
        "/v1/outputs",
        &auth,
        json!({"base_revision": 1, "definition": local}),
    )
    .await;
    let r = s
        .send(
            Method::PATCH,
            "/v1/outputs/local",
            &auth,
            Some(json!({"base_revision": 2, "enabled": false, "dry_run": true})),
            &[],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let d = &r.json()["outputs"][0]["description"];
    assert_eq!(d["destination"], "http://127.0.0.1:9000");
    assert_eq!(d["address_class"], "loopback");
    assert_eq!(d["leaves_trust_boundary"], false);
    assert_eq!(d["signed"], false);
}

#[tokio::test]
async fn inference_writes_carry_a_redacted_diff() {
    let s = server().await;
    let admin = s.setup().await;
    let auth = Auth::Session(admin.clone());
    let r = s
        .send(
            Method::PATCH,
            "/v1/inference/providers/hosted",
            &auth,
            Some(json!({"base_revision": null, "dry_run": true,
                        "patch": {"enabled": true, "credential_ref": "secret://vault/inference/hosted2"}})),
            &[],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let changes = r.json()["changes"].as_array().unwrap().clone();
    let at = |p: &str| {
        changes
            .iter()
            .find(|c| c["path"] == p)
            .unwrap_or_else(|| panic!("{p}: {changes:?}"))
            .clone()
    };
    let enabled = at("/providers/hosted/enabled");
    assert_eq!(enabled["op"], "changed");
    assert_eq!(enabled["before"], false);
    assert_eq!(enabled["after"], true);
    let cred = at("/providers/hosted/credential_ref");
    assert_eq!(cred["before"], "secret://vault/inference/hosted");
    assert_eq!(cred["after"], "secret://vault/inference/hosted2");
    assert_eq!(changes.len(), 2, "{changes:?}");
    // Plaintext credentials never get as far as a diff.
    let r = s
        .send(
            Method::PATCH,
            "/v1/inference/providers/hosted",
            &auth,
            Some(json!({"base_revision": null, "dry_run": true,
                        "patch": {"api_key": "sk-live-hunter2"}})),
            &[],
        )
        .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.text);
    assert!(!r.text.contains("hunter2"));
}

#[tokio::test]
async fn usage_buckets_sum_the_recorded_costs() {
    let s = server().await;
    let admin = s.setup().await;
    let auth = Auth::Session(admin.clone());
    let now = s.store.clock().now();
    let mut tx = s.store.begin_write().await.unwrap();
    for (i, (provider, cost)) in [
        ("dc", Some(4950u64)),
        ("dc", Some(1050)),
        ("dc", None),
        ("dc", Some(0)),
        ("local", None),
        ("local", None),
    ]
    .into_iter()
    .enumerate()
    {
        let row: sfd_state::UsageRow = serde_json::from_value(json!({
            "attempt_id": format!("att_cost{i:04}"),
            "at": now - chrono::Duration::seconds(30 + i as i64),
            "provider_id": provider, "model": "large", "trust_zone": "private_datacentre",
            "role": "investigator", "call_kind": "generate", "pack_id": null,
            "priority": "routine", "outcome": "succeeded", "error_kind": null,
            "input_tokens": 1000, "output_tokens": 100, "estimated_cost": cost,
            "latency_ms": 500, "queue_ms": 5, "config_revision": "1", "scope": null,
            "record": {}
        }))
        .unwrap();
        sfd_state::InferenceUsage::insert(&mut tx, &tenant(), &row)
            .await
            .unwrap();
    }
    tx.commit().await.unwrap();
    let r = s.get("/v1/inference/usage?group_by=provider", &auth).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let body = r.json();
    assert_eq!(body["usage"]["pricing_counted"], true, "{body}");
    let buckets = body["usage"]["buckets"].as_array().unwrap();
    let of = |k: &str| buckets.iter().find(|b| b["key"] == k).unwrap().clone();
    let dc = of("dc");
    assert_eq!(dc["estimated_cost"], 4950 + 1050, "{body}");
    assert_eq!(dc["unpriced_calls"], 1);
    assert_eq!(dc["priced_calls"], 3, "one priced at zero counts as priced");
    assert!(dc.get("priced_cost").is_none(), "{dc}");
    // Nothing priced: null, never a made-up 0.
    let local = of("local");
    assert!(local["estimated_cost"].is_null(), "{body}");
    assert_eq!(local["unpriced_calls"], 2);
    assert_eq!(local["priced_calls"], 0);
}

#[tokio::test]
async fn external_links_are_validated_and_default_to_none() {
    let s = server().await;
    let admin = s.setup().await;
    let viewer = Auth::Session(s.user(&admin, "vic", "viewer").await);
    let r = s.get("/v1/links", &viewer).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.json()["items"], json!([]));
    let names: Vec<String> = r.json()["placeholders"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["name"].as_str().unwrap().to_owned())
        .collect();
    for n in ["entity_id", "source_id", "from", "to"] {
        assert!(names.iter().any(|x| x == n), "{n}");
    }
    let link = |purpose, url: &str| ExternalLink {
        purpose,
        label: "Open".into(),
        url_template: url.into(),
    };
    s.fake.set_external_links(vec![
        link(
            LinkPurpose::Logs,
            "https://logs.example.org/q?host={entity_id}&from={from}&to={to}",
        ),
        link(
            LinkPurpose::Traces,
            "http://127.0.0.1:16686/search?service={source_id}",
        ),
        link(
            LinkPurpose::Metrics,
            "http://metrics.example.org/{entity_id}",
        ),
        link(
            LinkPurpose::Metrics,
            "https://u:p@metrics.example.org/{entity_id}",
        ),
        link(LinkPurpose::Metrics, "https://{entity_id}.example.org/"),
        link(LinkPurpose::Logs, "javascript:alert(1)"),
        link(LinkPurpose::Logs, "https://logs.example.org/?q={secret}"),
    ]);
    let r = s.get("/v1/links", &viewer).await.json();
    let items = r["items"].as_array().unwrap();
    assert_eq!(items.len(), 2, "{r}");
    assert_eq!(items[0]["purpose"], "logs");
    assert_eq!(items[1]["purpose"], "traces");
    let ingest = Auth::Bearer(s.token(&admin, &["ingest"]).await);
    assert_eq!(
        s.get("/v1/links", &ingest).await.status,
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn type_schemas_pass_through_and_pack_display_is_typed() {
    let s = server().await;
    let admin = s.setup().await;
    let auth = Auth::Session(admin.clone());
    let t = s.get("/v1/outputs/types", &auth).await.json();
    let key = &t["items"][0]["schema"]["properties"]["signing_key"];
    assert_eq!(key["x-sfd-secret-ref"], true, "{t}");
    assert_eq!(key["type"], "string");
    assert_eq!(key["pattern"], "^secret://");
    let viewer = Auth::Session(s.user(&admin, "vic", "viewer").await);
    let d = s.get("/v1/packs/display", &viewer).await.json();
    let display = &d["items"][0]["display"];
    assert_eq!(display["label"], "Network security");
    assert_eq!(display["entity_types"]["destination"], "Destination");
    assert_eq!(display["filterable_fields"][0], "attributes.proto");
    assert_eq!(display["summary_metrics"][0]["id"], "exfil");
    assert_eq!(display["charts"][0]["type"], "time_series");
    assert_eq!(display["charts"][1]["type"], "entity_graph");
    let doc = sfd_api::openapi::document();
    let chart = &doc["components"]["schemas"]["PackChartType"]["enum"];
    assert_eq!(
        chart,
        &json!([
            "time_series",
            "counter",
            "table",
            "timeline",
            "entity_graph",
            "histogram",
            "bar"
        ])
    );
    let packs = s.get("/v1/packs", &auth).await.json();
    assert_eq!(
        packs["items"][0]["display"]["charts"][0]["type"],
        "time_series"
    );
}

#[tokio::test]
async fn the_egress_allow_rule_schema_is_served_untouched() {
    let s = server().await;
    let admin = s.setup().await;
    let r = s
        .get("/v1/egress/types", &Auth::Session(admin.clone()))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let item = &r.json()["items"][0];
    assert_eq!(item["type"], "allow_rule");
    assert!(item["schema"]["properties"]["transports"].is_object());
    assert_eq!(item["schema"]["then"]["required"][1], "ports");
    let viewer = Auth::Session(s.user(&admin, "vic", "viewer").await);
    assert_eq!(
        s.get("/v1/egress/types", &viewer).await.status,
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn api_write_transactions_are_labelled_by_area() {
    let s = server().await;
    let admin = s.setup().await;
    let auth = Auth::Session(admin.clone());
    s.post(
        "/v1/sources",
        &auth,
        json!({"base_revision": null, "definition": {"id": "zeek", "type": "jsonl", "path": "/x"}}),
    )
    .await;
    s.post(
        "/v1/tokens",
        &auth,
        json!({"name": "t", "scopes": ["read_all"]}),
    )
    .await;
    let owners: Vec<String> = s
        .store
        .telemetry()
        .writers
        .iter()
        .map(|w| w.owner.to_string())
        .collect();
    for o in ["api.auth", "api.config", "api.tokens", "fake.control"] {
        assert!(owners.iter().any(|x| x == o), "{o} in {owners:?}");
    }
    assert!(!owners.iter().any(|x| x == "unlabelled"), "{owners:?}");
}

#[tokio::test]
async fn stage_contributions_are_typed_bounded_and_clearance_gated() {
    let s = server().await;
    let admin = s.setup().await;
    let viewer = Auth::Session(s.user(&admin, "vic", "viewer").await);
    s.seed_finding("fnd_contrib_1", "k:contrib").await;
    let id = s
        .analysis
        .seed(
            Some("fnd_contrib_1"),
            sfd_contracts::InvestigationStatus::Completed,
            "complete",
            None,
        )
        .await
        .unwrap();
    let contribution = |class: &str| -> sfd_investigation::model::Contribution {
        serde_json::from_value(json!({
            "at": "2026-12-13T09:00:00Z", "stage": "triage", "call": 1, "model": "dc/large",
            "classification": class, "model_written": true,
            "facts_kept": [{"claim": "host_42 sent 4 GB\u{7}", "evidence_refs": ["ev_001"]}],
            "facts_demoted": [],
            "hypotheses_added": [{"claim": "backup", "status": "unconfirmed"}],
            "severity_proposed": "high", "severity_applied": "medium",
            "uncertainty": "no DNS evidence", "summary_applied": false,
            "recommended_actions_kept": ["ask storage"], "dropped": [],
            "adjustments": ["severity `critical` lowered to `high` by policy\u{7}"]
        }))
        .unwrap()
    };
    s.analysis.add_contribution(&id, contribution("internal"));
    s.analysis.add_contribution(&id, contribution("restricted"));
    let path = format!("/v1/investigations/{id}");
    let a = s.get(&path, &Auth::Session(admin.clone())).await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.text);
    let c = &a.json()["contributions"];
    assert_eq!(
        c[0]["facts_kept"][0]["claim"], "host_42 sent 4 GB ",
        "bounded text"
    );
    assert_eq!(c[0]["severity_applied"], "medium");
    assert_eq!(c[0]["counts"]["hypotheses_added"], 1);
    assert!(
        c[1]["withheld"].is_null(),
        "administrators see restricted text"
    );
    let v = s.get(&path, &viewer).await.json();
    let c = &v["contributions"];
    assert_eq!(c[0]["uncertainty"], "no DNS evidence");
    assert_eq!(
        c[0]["adjustments"][0], "severity `critical` lowered to `high` by policy ",
        "bounded and neutralised"
    );
    assert_eq!(c[1]["facts_kept"], json!([]));
    assert!(c[1]["uncertainty"].is_null());
    assert_eq!(c[1]["withheld"]["reason"], "above_clearance");
    assert_eq!(c[1]["counts"]["facts_kept"], 1);
    assert_eq!(c[1]["severity_proposed"], "high");
    assert_eq!(c[1]["recommended_actions_kept"], json!([]));
    assert_eq!(
        c[1]["adjustments"],
        json!([]),
        "withheld with the other texts"
    );
}

#[tokio::test]
async fn idle_sources_are_visible_in_the_source_list_and_overview() {
    let s = server().await;
    let admin = s.setup().await;
    let since = t0() - chrono::Duration::minutes(30);
    s.fake.add_source_view(sfd_api::control::SourceView {
        id: "quiet".into(),
        source_type: "syslog".into(),
        mode: sfd_api::control::SourceMode::Live,
        enabled: true,
        state: sfd_api::control::ComponentState::Running,
        last_event_at: Some(since),
        events_per_second: Some(0.0),
        lag_seconds: None,
        events_accepted: 10,
        records_rejected: 0,
        restarts: 0,
        failing: false,
        last_error: None,
        kinds: vec!["log.syslog".into()],
        classification: "internal".into(),
        idle: true,
        idle_since: Some(since),
        config: json!({"id": "quiet", "type": "syslog"}),
    });
    let list = s
        .get("/v1/sources", &Auth::Session(admin.clone()))
        .await
        .json();
    let q = list["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["id"] == "quiet")
        .unwrap()
        .clone();
    assert_eq!(q["idle"], true);
    assert!(q["idle_since"].is_string());
    let viewer = Auth::Session(s.user(&admin, "vic", "viewer").await);
    let o = s.get("/v1/overview", &viewer).await.json();
    let q = o["sources"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["id"] == "quiet")
        .unwrap()
        .clone();
    assert_eq!(q["idle"], true, "viewers see idle sources in the overview");
    assert!(q["idle_since"].is_string());
}

#[tokio::test]
async fn external_assertions_are_listed_and_flagged() {
    let s = server().await;
    let admin = s.setup().await;
    let auth = Auth::Session(admin.clone());
    s.seed_finding("fnd_ext", "k:ext").await;
    s.fake.add_external_assertion(
        "fnd_ext",
        sfd_api::control::ExternalAssertion {
            at: t0(),
            channel: "returned_event".into(),
            output: "hook".into(),
            asserted_status: "resolved".into(),
            revision: 1,
            applied: false,
            reason: Some("protected finding: needs operator confirmation".into()),
        },
    );
    let d = s.get("/v1/findings/fnd_ext", &auth).await.json();
    assert_eq!(d["external_assertions"][0]["asserted_status"], "resolved");
    assert_eq!(d["external_assertions"][0]["applied"], false);
    let list = s.get("/v1/findings", &auth).await.json();
    let f = list["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["finding_id"] == "fnd_ext")
        .unwrap()
        .clone();
    assert_eq!(f["external_assertions_pending"], 1);
}
