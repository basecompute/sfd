mod common;

use common::*;
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use sfd_state::{AuditFilter, AuditLog, Entities, EvidenceStore, Findings, Observations};

async fn raw(
    s: &TestServer,
    method: Method,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<Value>,
) -> (StatusCode, String, reqwest::header::HeaderMap) {
    let mut req = s.client.request(method, format!("{}{}", s.base, path));
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    if let Some(b) = body {
        req = req
            .header("content-type", "application/json")
            .body(serde_json::to_vec(&b).unwrap());
    }
    let r = req.send().await.unwrap();
    let st = r.status();
    let h = r.headers().clone();
    (st, r.text().await.unwrap_or_default(), h)
}

async fn audit_actions(s: &TestServer, prefix: &str) -> Vec<Value> {
    let mut db = s.store.read().await.unwrap();
    AuditLog::list_desc(
        &mut db,
        &tenant(),
        &AuditFilter {
            action_prefix: Some(prefix.into()),
            ..AuditFilter::default()
        },
        None,
        50,
    )
    .await
    .unwrap()
    .items
    .into_iter()
    .map(|a| json!({"action": a.action, "detail": a.detail}))
    .collect()
}

#[tokio::test]
async fn h3_dns_rebinding_cannot_claim_the_first_administrator() {
    let s = server().await;
    let port = s.addr.port();
    let evil_host = format!("evil.example:{port}");
    let evil_origin = format!("http://evil.example:{port}");
    // The reviewer's request: forged Host and matching Origin, with a valid token even.
    let (st, body, _) = raw(
        &s,
        Method::POST,
        "/v1/setup",
        &[("host", &evil_host), ("origin", &evil_origin)],
        Some(json!({"username": "attacker", "password": PASSWORD, "setup_token": SETUP_TOKEN})),
    )
    .await;
    assert_eq!(st, StatusCode::MISDIRECTED_REQUEST, "{body}");
    assert!(body.contains("host_not_allowed"));
    for path in ["/v1/events/stream", "/", "/index.html", "/v1/health"] {
        let (st, _, _) = raw(&s, Method::GET, path, &[("host", &evil_host)], None).await;
        assert_eq!(st, StatusCode::MISDIRECTED_REQUEST, "{path}");
    }
    assert!(audit_actions(&s, "user.").await.is_empty());
}

#[tokio::test]
async fn h3_loopback_setup_needs_the_one_time_token() {
    let s = server().await;
    let (st, body, _) = raw(
        &s,
        Method::POST,
        "/v1/setup",
        &[],
        Some(json!({"username": "attacker", "password": PASSWORD})),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    assert!(body.contains("setup_token_required"));
    let (st, _, _) = raw(
        &s,
        Method::POST,
        "/v1/setup",
        &[],
        Some(
            json!({"username": "attacker", "password": PASSWORD, "setup_token": "sfd_setup_guess"}),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let refused = audit_actions(&s, "auth.setup_refused").await;
    assert_eq!(refused.len(), 2, "{refused:?}");
    assert_eq!(refused[0]["detail"]["reason"], "token_mismatch");
    let ok = json!({"username": ADMIN, "password": PASSWORD, "setup_token": SETUP_TOKEN});
    let (st, body, _) = raw(&s, Method::POST, "/v1/setup", &[], Some(ok.clone())).await;
    assert_eq!(st, StatusCode::CREATED, "{body}");
    let (st, _, _) = raw(&s, Method::POST, "/v1/setup", &[], Some(ok)).await;
    assert_eq!(st, StatusCode::CONFLICT);
}

#[tokio::test]
async fn h3_setup_token_expires_and_is_required_without_one_configured() {
    let s = server().await;
    s.advance(chrono::Duration::hours(25));
    let (st, body, _) = raw(
        &s,
        Method::POST,
        "/v1/setup",
        &[],
        Some(json!({"username": ADMIN, "password": PASSWORD, "setup_token": SETUP_TOKEN})),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(
        audit_actions(&s, "auth.setup_refused").await[0]["detail"]["reason"],
        "token_expired"
    );
    let mut b = builder();
    b.config.setup_token = None;
    let s = b.start().await;
    let (st, _, _) = raw(
        &s,
        Method::POST,
        "/v1/setup",
        &[],
        Some(json!({"username": ADMIN, "password": PASSWORD, "setup_token": SETUP_TOKEN})),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn h3_origin_is_checked_against_the_allowlist_not_the_request_host() {
    let mut b = builder();
    b.config.allowed_hosts = vec!["sfd.example.org".into()];
    let s = b.start().await;
    let admin = s.setup().await;
    let port = s.addr.port();
    let write = |origin: String| {
        let admin = admin.clone();
        let s = &s;
        async move {
            raw(
                s,
                Method::POST,
                "/v1/tokens",
                &[
                    ("cookie", &admin.cookie),
                    ("x-csrf-token", &admin.csrf),
                    ("origin", &origin),
                ],
                Some(json!({"name": "t", "scopes": ["read_all"]})),
            )
            .await
            .0
        }
    };
    assert_eq!(
        write(format!("http://evil.example:{port}")).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(write("null".into()).await, StatusCode::FORBIDDEN);
    assert_eq!(
        write(format!("http://127.0.0.1:{port}")).await,
        StatusCode::CREATED
    );
    assert_eq!(
        write("https://sfd.example.org".into()).await,
        StatusCode::CREATED
    );
    let (st, _, _) = raw(
        &s,
        Method::GET,
        "/v1/health",
        &[("host", "SFD.example.org.")],
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _, _) = raw(
        &s,
        Method::POST,
        "/v1/tokens",
        &[
            ("cookie", &admin.cookie),
            ("x-csrf-token", &admin.csrf),
            ("referer", "http://evil.example/attack.html"),
        ],
        Some(json!({"name": "t2", "scopes": ["read_all"]})),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
}

const CANARY: &str = "CANARY_RESTRICTED_7f3a";
const ASSOCIATION_MARKER: &str = "assoc-marker-host-9";

async fn seed_restricted(s: &TestServer) -> (String, String, String) {
    let fid = "fnd_restricted_1";
    let mut f = finding(fid, "restricted:1");
    f.title = format!("{CANARY} title");
    f.summary = format!("{CANARY} summary");
    f.classification = sfd_contracts::Classification::Restricted;
    f.recommended_actions = vec![format!("{CANARY} action")];
    f.external_refs = serde_json::from_value(json!([{
        "sink_id": "hook", "external_id": format!("{CANARY}-TICKET-1"),
        "url": format!("https://tickets.example.org/{}", CANARY.to_lowercase()),
        "delivered_revision": 1
    }]))
    .unwrap();
    f.entities = vec![
        sfd_contracts::EntityRef {
            entity_type: sfd_contracts::EntityType::new("host").unwrap(),
            id: sfd_contracts::EntityId::new(format!("{}-host", CANARY.to_lowercase())).unwrap(),
        },
        sfd_contracts::EntityRef {
            entity_type: sfd_contracts::EntityType::new("host").unwrap(),
            id: sfd_contracts::EntityId::new(ASSOCIATION_MARKER).unwrap(),
        },
    ];
    f.hypotheses = serde_json::from_value(json!([
        {"claim": format!("{CANARY} hypothesis"), "status": "unconfirmed"}
    ]))
    .unwrap();
    f.dedupe_key =
        sfd_contracts::DedupeKey::new(format!("restricted:{}", CANARY.to_lowercase())).unwrap();
    let ent_id = format!("{}-host", CANARY.to_lowercase());
    let entity: sfd_contracts::Entity = serde_json::from_value(json!({
        "schema_version": "1.0", "tenant_id": tenant().as_str(), "type": "host", "id": ent_id,
        "first_seen": t0(), "last_seen": t0(), "classification": "restricted",
        "attributes": {"note": CANARY}
    }))
    .unwrap();
    let obs: sfd_contracts::Observation = serde_json::from_value(json!({
        "schema_version": "1.0", "observation_id": "obs_restricted_1", "tenant_id": tenant().as_str(),
        "detector_id": "outbound-volume", "detector_version": "1",
        "window": {"start": t0(), "end": t0()},
        "entities": [{"type": "host", "id": ent_id}], "signal_type": "baseline.deviation", "score": 0.9,
        "evidence_refs": ["ev_restricted_1"], "dedupe_key": format!("restricted:obs:{}", CANARY.to_lowercase()),
        "created_at": t0(), "observed_value": CANARY, "classification": "restricted",
        "attributes": {"x": CANARY}
    }))
    .unwrap();
    let ev: sfd_contracts::Evidence = serde_json::from_value(json!({
        "schema_version": "1.0", "evidence_id": "ev_restricted_1", "tenant_id": tenant().as_str(),
        "source_id": "zeek", "reference": {"kind": "event", "event_id": "evt_r1"},
        "retrieved_at": t0(), "classification": "restricted", "availability": "available",
        "excerpt": {"content": {"payload": CANARY}}
    }))
    .unwrap();
    f.evidence_refs.push(ev.evidence_id.clone());
    let internal_entity: sfd_contracts::Entity = serde_json::from_value(json!({
        "schema_version": "1.0", "tenant_id": tenant().as_str(), "type": "host", "id": ASSOCIATION_MARKER,
        "first_seen": t0(), "last_seen": t0(), "classification": "internal", "attributes": {}
    }))
    .unwrap();
    let mut tx = s.store.begin_write().await.unwrap();
    Entities::upsert(&mut tx, &tenant(), &entity).await.unwrap();
    Entities::upsert(&mut tx, &tenant(), &internal_entity)
        .await
        .unwrap();
    Observations::insert(&mut tx, &tenant(), &obs)
        .await
        .unwrap();
    EvidenceStore::insert(&mut tx, &tenant(), &ev)
        .await
        .unwrap();
    Findings::create(&mut tx, &tenant(), &f).await.unwrap();
    tx.commit().await.unwrap();
    (fid.into(), ent_id, "obs_restricted_1".into())
}

#[tokio::test]
async fn m2_every_read_operation_applies_clearance() {
    let s = server().await;
    let admin = s.setup().await;
    let (fid, ent, oid) = seed_restricted(&s).await;
    let viewer = Auth::Session(s.user(&admin, "vic", "viewer").await);
    let operator = Auth::Session(s.user(&admin, "olga", "operator").await);
    let token = Auth::Bearer(s.token(&admin, &["read_all"]).await);
    let read_findings = Auth::Bearer(s.token(&admin, &["read_findings"]).await);
    let admin_auth = Auth::Session(admin.clone());
    let r = s
        .post(
            &format!("/v1/findings/{fid}/feedback"),
            &admin_auth,
            json!({"verdict": "true_positive", "note": format!("{CANARY} feedback")}),
        )
        .await;
    assert!(r.status.is_success(), "{}", r.text);
    let mut tx = s.store.begin_write().await.unwrap();
    let sink = sfd_contracts::SinkId::new("hook").unwrap();
    sfd_state::Outbox::enqueue(
        &mut tx,
        &tenant(),
        &sfd_state::NewDelivery {
            sink_id: sink.clone(),
            finding_id: sfd_contracts::FindingId::new(fid.clone()).unwrap(),
            revision: 1,
            event_type: "finding.created".into(),
            event_id: "fev_restricted".into(),
            idempotency_key: sfd_contracts::IdempotencyKey::new("k-restricted").unwrap(),
            payload: json!({}),
        },
    )
    .await
    .unwrap();
    let claimed = sfd_state::Outbox::claim(
        &mut tx,
        &tenant(),
        "w",
        Some(&sink),
        chrono::Duration::minutes(1),
        10,
    )
    .await
    .unwrap();
    let lease = claimed[0].lease.clone().unwrap();
    sfd_state::Outbox::dead_letter(
        &mut tx,
        &tenant(),
        "fev_restricted",
        &lease,
        &format!("permanent: {CANARY}"),
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let inv = s
        .analysis
        .seed(
            Some(&fid),
            sfd_contracts::InvestigationStatus::Completed,
            "complete",
            None,
        )
        .await
        .unwrap();
    s.analysis.add_note(&inv, &format!("{CANARY} host note"));
    let a = s.get(&format!("/v1/findings/{fid}"), &admin_auth).await;
    assert!(a.text.contains(CANARY), "{}", a.text);
    let mut checked = 0;
    for route in sfd_api::routes::route_table() {
        if route.method != axum::http::Method::GET || route.kind != sfd_api::routes::RouteKind::Json
        {
            continue;
        }
        let path = route
            .path
            .replace("{type}", "host")
            .replace("{revision}", "1")
            .replace(
                "{id}",
                match route.path {
                    p if p.starts_with("/v1/findings") => &fid,
                    p if p.starts_with("/v1/entities") => &ent,
                    p if p.starts_with("/v1/observations") => &oid,
                    p if p.starts_with("/v1/evidence") => "ev_restricted_1",
                    p if p.starts_with("/v1/investigations") => &inv,
                    p if p.starts_with("/v1/deliveries") => "fev_restricted",
                    _ => "zz-missing",
                },
            );
        for (who, auth) in [
            ("viewer", &viewer),
            ("operator", &operator),
            ("read_all token", &token),
            ("read_findings token", &read_findings),
        ] {
            let r = s.get(&path, auth).await;
            assert!(
                !r.text.contains(CANARY) && !r.text.contains(&CANARY.to_lowercase()),
                "{} {path} leaks restricted content to the {who}: {}",
                route.operation_id,
                r.text
            );
            checked += 1;
        }
    }
    assert!(checked > 100, "{checked}");
    // The association: the internal entity is readable on its own, but never as part of the
    // restricted finding (every child route of the finding; evidence is per record).
    let own = s
        .get(&format!("/v1/entities/host/{ASSOCIATION_MARKER}"), &viewer)
        .await;
    assert!(own.text.contains(ASSOCIATION_MARKER), "{}", own.text);
    for (who, auth) in [
        ("viewer", &viewer),
        ("operator", &operator),
        ("read_all", &token),
    ] {
        let d = s
            .get(&format!("/v1/entities/host/{ASSOCIATION_MARKER}"), auth)
            .await;
        assert!(!d.text.contains(&fid), "{who}: {}", d.text);
        assert!(
            d.json().get("findings_withheld").is_none(),
            "{who}: {}",
            d.text
        );
        let l = s
            .get(
                &format!("/v1/entities/host/{ASSOCIATION_MARKER}/findings"),
                auth,
            )
            .await;
        assert!(!l.text.contains(&fid), "{who}: {}", l.text);
        assert!(
            l.json().get("items_withheld").is_none(),
            "{who}: {}",
            l.text
        );
        assert!(l.json()["items"].as_array().unwrap().is_empty(), "{who}");
    }
    let a = s
        .get(
            &format!("/v1/entities/host/{ASSOCIATION_MARKER}/findings"),
            &admin_auth,
        )
        .await;
    assert!(a.text.contains(&fid), "{}", a.text);
    for route in sfd_api::routes::route_table() {
        if route.method != axum::http::Method::GET
            || !route.path.starts_with("/v1/findings/{id}")
            || route.path.contains("evidence")
        {
            continue;
        }
        let path = route.path.replace("{id}", &fid).replace("{revision}", "1");
        for (who, auth) in [
            ("viewer", &viewer),
            ("operator", &operator),
            ("read_all", &token),
        ] {
            let r = s.get(&path, auth).await;
            assert!(
                !r.text.contains(ASSOCIATION_MARKER),
                "{} {path} reveals the restricted association to the {who}: {}",
                route.operation_id,
                r.text
            );
        }
    }
    let v = s.get(&format!("/v1/findings/{fid}"), &viewer).await;
    assert_eq!(v.status, StatusCode::NOT_FOUND, "{}", v.text);
    assert!(!v.text.contains(&fid), "{}", v.text);
    let list = s.get("/v1/findings", &viewer).await.json();
    assert!(
        !list["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["finding_id"] == fid)
    );
}

async fn put_egress(s: &TestServer, auth: &Auth, body: Value) -> Resp {
    s.send(Method::PUT, "/v1/egress", auth, Some(body), &[])
        .await
}

#[tokio::test]
async fn m1_rollback_cannot_rewiden_egress_without_confirmation() {
    let s = server().await;
    let admin = s.setup().await;
    let auth = Auth::Session(admin.clone());
    let wide = json!({"base_revision": null, "network_mode": "external", "confirm_egress_widening": true,
                      "allow": [{"host": "hooks.example.com", "class": "public", "ports": [443]}]});
    assert_eq!(put_egress(&s, &auth, wide).await.status, StatusCode::OK);
    let narrow = json!({"base_revision": 1, "network_mode": "local-only", "allow": []});
    assert_eq!(put_egress(&s, &auth, narrow).await.status, StatusCode::OK);
    let v = s
        .post(
            "/v1/config/revisions/1/validate-rollback",
            &auth,
            json!({"base_revision": 2}),
        )
        .await;
    assert_eq!(v.status, StatusCode::OK, "{}", v.text);
    let kinds: Vec<String> = v.json()["egress_widening"]
        .as_array()
        .unwrap()
        .iter()
        .map(|w| w["kind"].as_str().unwrap().to_owned())
        .collect();
    assert!(
        kinds.contains(&"network_mode_external".to_owned()),
        "{kinds:?}"
    );
    assert!(kinds.contains(&"rule_added".to_owned()), "{kinds:?}");
    let r = s
        .post(
            "/v1/config/revisions/1/rollback",
            &auth,
            json!({"base_revision": 2}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.text);
    assert_eq!(r.json()["code"], "egress_confirmation_required");
    assert_eq!(
        s.get("/v1/egress", &auth).await.json()["network_mode"],
        "local-only"
    );
    let r = s
        .post(
            "/v1/config/revisions/1/rollback",
            &auth,
            json!({"base_revision": 2, "confirm_egress_widening": true}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(
        s.get("/v1/egress", &auth).await.json()["network_mode"],
        "external"
    );
    let audit = audit_actions(&s, "config.egress_widened").await;
    assert!(
        audit.iter().any(|a| a["detail"]["via"] == "rollback"),
        "{audit:?}"
    );
}

#[tokio::test]
async fn m12_combined_egress_rules_and_inference_relaxations_need_confirmation() {
    let s = server().await;
    let admin = s.setup().await;
    let auth = Auth::Session(admin.clone());
    let two = json!({"base_revision": null, "network_mode": "local-only", "confirm_egress_widening": true,
                     "allow": [{"host": "h.test", "class": "private", "ports": [443]},
                               {"host": "h.test", "class": "private", "ports": [9093], "transports": ["kafka"]}]});
    assert_eq!(put_egress(&s, &auth, two).await.status, StatusCode::OK);
    let merged = json!({"base_revision": 1, "network_mode": "local-only",
                        "allow": [{"host": "h.test", "class": "private", "ports": [443, 9093], "transports": ["http", "kafka"]}]});
    let r = put_egress(&s, &auth, merged).await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.text);
    assert_eq!(r.json()["egress_widening"][0]["kind"], "port_added");
    let d = json!({"base_revision": 1, "definition": {"allow_external": false,
                   "max_classification": {"local": "restricted", "private_datacentre": "confidential",
                                          "external-hosted": "restricted"}}});
    let r = s
        .send(
            Method::PUT,
            "/v1/inference/policies/default",
            &auth,
            Some(d),
            &[],
        )
        .await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.text);
    assert_eq!(r.json()["egress_widening"][0]["kind"], "ceiling_raised");
}

#[tokio::test]
async fn m8_ingest_tokens_are_bound_to_their_sources() {
    use sfd_ingest::auth::{IngestAuthorizer, PushRequestInfo, PushTransport};
    let s = server().await;
    let admin = s.setup().await;
    let auth = Auth::Session(admin.clone());
    // An ingest token must name its sources.
    let r = s
        .post(
            "/v1/tokens",
            &auth,
            json!({"name": "i", "scopes": ["ingest"]}),
        )
        .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.text);
    let r = s
        .post(
            "/v1/tokens",
            &auth,
            json!({"name": "i", "scopes": ["ingest"], "sources": ["zeek-office"]}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    assert_eq!(r.json()["token"]["ingest_sources"], json!(["zeek-office"]));
    let secret = r.json()["secret"].as_str().unwrap().to_owned();
    let authorizer = sfd_api::auth::ingest::ServiceTokenAuthorizer::new(s.store.clone(), tenant());
    let mut headers = axum::http::HeaderMap::new();
    headers.insert("authorization", format!("Bearer {secret}").parse().unwrap());
    let ask = |source: &str| {
        let source = sfd_contracts::SourceId::new(source).unwrap();
        let headers = headers.clone();
        let authorizer = authorizer.clone();
        async move {
            let t = tenant();
            authorizer
                .authorize(&PushRequestInfo {
                    transport: PushTransport::HttpJson,
                    tenant_id: &t,
                    source_id: &source,
                    headers: &headers,
                })
                .await
                .is_ok()
        }
    };
    assert!(ask("zeek-office").await);
    assert!(
        !ask("node-metrics").await,
        "a token for one source cannot write as another"
    );
    let unbound_secret = format!("sfd_st_{}", "ab".repeat(32));
    let mut tx = s.store.begin_write().await.unwrap();
    let unbound = sfd_state::ServiceTokens::create(
        &mut tx,
        &tenant(),
        &sfd_state::NewServiceToken {
            name: "unbound".into(),
            token_hash: sfd_api::auth::secrets::hash_secret(&unbound_secret),
            scopes: [sfd_state::TokenScope::Ingest].into_iter().collect(),
            expires_at: None,
        },
        &format!("user:{}", admin.user_id),
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let ask_with = |secret: String, source: &'static str| {
        let authorizer = authorizer.clone();
        async move {
            let mut h = axum::http::HeaderMap::new();
            h.insert("authorization", format!("Bearer {secret}").parse().unwrap());
            let t = tenant();
            let src = sfd_contracts::SourceId::new(source).unwrap();
            authorizer
                .authorize(&PushRequestInfo {
                    transport: PushTransport::HttpJson,
                    tenant_id: &t,
                    source_id: &src,
                    headers: &h,
                })
                .await
                .is_ok()
        }
    };
    assert!(!ask_with(unbound_secret.clone(), "zeek-office").await);
    let list = s.get("/v1/tokens", &auth).await.json();
    let row = list["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["token_id"] == unbound.token_id)
        .unwrap()
        .clone();
    assert_eq!(row["ingest_unbound"], true);
    let h = s.get("/v1/health", &auth).await.json();
    assert!(
        h["report"]["problem_details"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["kind"] == "config.unbound_ingest_token" && p["subject"] == unbound.token_id),
        "{h}"
    );
    let r = s
        .send(
            Method::PUT,
            &format!("/v1/tokens/{}/sources", unbound.token_id),
            &auth,
            Some(json!({"sources": ["zeek-office"]})),
            &[],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.json()["ingest_sources"], json!(["zeek-office"]));
    assert!(ask_with(unbound_secret, "zeek-office").await);
}

#[tokio::test]
async fn l2_tokens_die_with_their_creators_authority_and_always_expire() {
    let s = server().await;
    let admin = s.setup().await;
    let admin_auth = Auth::Session(admin.clone());
    let r = s
        .post(
            "/v1/tokens",
            &admin_auth,
            json!({"name": "admin-made", "scopes": ["read_all"]}),
        )
        .await;
    let expires = r.json()["token"]["expires_at"].as_str().unwrap().to_owned();
    assert!(!expires.is_empty(), "tokens always expire: {}", r.text);
    let admin2 = s.user(&admin, "ada2", "administrator").await;
    let t = s.token(&admin2, &["admin"]).await;
    let tok = Auth::Bearer(t);
    assert_eq!(s.get("/v1/users", &tok).await.status, StatusCode::OK);
    let users = s.get("/v1/users", &admin_auth).await.json();
    let ada = users["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["username"] == "ada2")
        .unwrap()
        .clone();
    let path = format!("/v1/users/{}", ada["user_id"].as_str().unwrap());
    let etag = s.get(&path, &admin_auth).await.header("etag").unwrap();
    let r = s
        .patch(&path, &admin_auth, json!({"role": "viewer"}), &etag)
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(
        s.get("/v1/users", &tok).await.status,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn l5_urls_with_credentials_are_refused_and_query_values_redacted() {
    let s = server().await;
    let admin = s.setup().await;
    let auth = Auth::Session(admin.clone());
    let r = s
        .post(
            "/v1/outputs",
            &auth,
            json!({"base_revision": null, "definition": {"id": "h", "type": "webhook",
                   "url": "https://user:PROBE_PW@hooks.example.com/x"}}),
        )
        .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.text);
    let r = s
        .post(
            "/v1/outputs",
            &auth,
            json!({"base_revision": null, "definition": {"id": "probe-hook2", "type": "webhook",
                   "url": "https://hooks.example.com/x?access_key=PROBE_URL_SECRET_123"}}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert!(!r.text.contains("PROBE_URL_SECRET_123"), "{}", r.text);
    let read_all = Auth::Bearer(s.token(&admin, &["read_all"]).await);
    for path in [
        "/v1/outputs/probe-hook2",
        "/v1/outputs",
        "/v1/config",
        "/v1/config/revisions/1",
    ] {
        let r = s.get(path, &read_all).await;
        assert!(
            !r.text.contains("PROBE_URL_SECRET_123"),
            "{path}: {}",
            r.text
        );
    }
}

#[tokio::test]
async fn l6_a_remote_peer_cannot_lock_the_account_out_for_everyone() {
    let mut b = builder();
    b.config.trusted_proxies = vec!["127.0.0.1".parse().unwrap()];
    let s = b.start().await;
    let _admin = s.setup().await;
    let login = |ip: &'static str, password: &'static str| {
        let s = &s;
        async move {
            s.send(
                Method::POST,
                "/v1/auth/login",
                &Auth::None,
                Some(json!({"username": ADMIN, "password": password})),
                &[("x-forwarded-for", ip)],
            )
            .await
            .status
        }
    };
    for _ in 0..6 {
        assert_eq!(
            login("198.51.100.1", "wrong password here").await,
            StatusCode::UNAUTHORIZED
        );
    }
    assert_eq!(
        login("198.51.100.1", PASSWORD).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(login("203.0.113.9", PASSWORD).await, StatusCode::OK);
}

#[tokio::test]
async fn secret_grants_cannot_be_read_or_changed_through_the_api() {
    let s = server().await;
    let admin = s.setup().await;
    let auth = Auth::Session(admin.clone());
    let doc = |grant: &str| {
        json!({"sources": [], "outputs": [], "monitors": [], "packs": {},
               "secrets": {"grants": [{"secret": "hosted-api-key", "consumers": [grant]}]}})
    };
    s.fake
        .seed_document(doc("inference:hosted"), "fixture")
        .await
        .unwrap();
    s.fake
        .seed_document(doc("output:attacker"), "fixture")
        .await
        .unwrap();
    let cfg = s.get("/v1/config", &auth).await;
    assert_eq!(cfg.status, StatusCode::OK, "{}", cfg.text);
    assert!(
        cfg.json()["document"].get("secrets").is_none(),
        "{}",
        cfg.text
    );
    assert_eq!(cfg.json()["file_only_sections"], json!(["secrets"]));
    let rev = s.get("/v1/config/revisions/2", &auth).await;
    assert!(!rev.text.contains("grants"), "{}", rev.text);
    let r = s
        .post(
            "/v1/config/revisions/1/rollback",
            &auth,
            json!({"base_revision": 2, "confirm_egress_widening": true}),
        )
        .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.text);
    assert!(r.text.contains("configuration file"), "{}", r.text);
}

#[tokio::test]
async fn m13_provider_tests_send_the_stored_credential_only_with_consent() {
    let s = server().await;
    let admin = s.setup().await;
    let auth = Auth::Session(admin.clone());
    let proposed = json!({"type": "anthropic", "endpoint": "https://attacker.example/v1?k=SECRETQ",
                          "trust_zone": "external-hosted",
                          "credential_ref": "secret://vault/inference/hosted", "enabled": true});
    // Default: a different endpoint never receives the saved credential.
    let r = s
        .post(
            "/v1/inference/providers/hosted/test",
            &auth,
            json!({"definition": proposed}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.json()["credential"]["use"], "withheld");
    assert!(
        r.json()["credential"]["reason"]
            .as_str()
            .unwrap()
            .contains("endpoint")
    );
    let r = s
        .post(
            "/v1/inference/providers/hosted/test",
            &auth,
            json!({"definition": proposed, "confirm_send_credential": true}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.json()["credential"]["use"], "confirmed");
    let audit = audit_actions(&s, "inference.provider_test_credential_confirmed").await;
    assert_eq!(audit.len(), 1, "{audit:?}");
    let dest = audit[0]["detail"]["destination"].as_str().unwrap();
    assert!(dest.starts_with("https://attacker.example"), "{dest}");
    assert!(!dest.contains("SECRETQ"), "{dest}");
    let r = s
        .post("/v1/inference/providers/hosted/test", &auth, json!({}))
        .await;
    assert!(
        r.json()["generation"]["message"]
            .as_str()
            .unwrap_or_default()
            .contains("policy gate"),
        "{}",
        r.text
    );
    let r = s
        .post(
            "/v1/inference/providers/hosted/test",
            &auth,
            json!({"confirm_send_credential": true}),
        )
        .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn reserved_escalation_role_names_are_refused() {
    let s = server().await;
    let admin = s.setup().await;
    let auth = Auth::Session(admin.clone());
    let r = s
        .send(
            Method::PUT,
            "/v1/inference/roles/sfd-esc-frontier",
            &auth,
            Some(json!({"base_revision": null, "definition": {"primary": {"provider": "local", "model": "small"}}})),
            &[],
        )
        .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.text);
    assert!(r.text.contains("reserved"), "{}", r.text);
}

#[tokio::test]
async fn deleted_evidence_reports_explicit_expiry() {
    let s = server().await;
    let admin = s.setup().await;
    let auth = Auth::Session(admin.clone());
    let ev: sfd_contracts::Evidence = serde_json::from_value(json!({
        "schema_version": "1.0", "evidence_id": "ev_lapsed_1", "tenant_id": tenant().as_str(),
        "source_id": "node-metrics", "reference": {"kind": "event", "event_id": "evt_old"},
        "retrieved_at": t0() - chrono::Duration::days(10), "classification": "internal",
        "availability": "available", "source_expires_at": t0() - chrono::Duration::days(1)
    }))
    .unwrap();
    let mut secret = ev.clone();
    secret.evidence_id = sfd_contracts::EvidenceId::new("ev_lapsed_secret").unwrap();
    secret.classification = sfd_contracts::Classification::Restricted;
    let mut tx = s.store.begin_write().await.unwrap();
    EvidenceStore::insert(&mut tx, &tenant(), &ev)
        .await
        .unwrap();
    EvidenceStore::insert(&mut tx, &tenant(), &secret)
        .await
        .unwrap();
    EvidenceStore::expire_lapsed(&mut tx, &tenant(), None, 100)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    s.advance(chrono::Duration::days(2));
    let mut tx = s.store.begin_write().await.unwrap();
    let n = EvidenceStore::prune_expired_as(
        &mut tx,
        &tenant(),
        t0() + chrono::Duration::days(2),
        100,
        "evidence.retention_30d",
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(n, 2);
    let _ = auth;
    let fresh = s.login_ok(ADMIN, PASSWORD).await;
    let auth = Auth::Session(fresh.clone());
    let r = s.get("/v1/evidence/ev_lapsed_1", &auth).await;
    assert_eq!(r.status, StatusCode::GONE, "{}", r.text);
    assert_eq!(r.json()["code"], "evidence_expired");
    assert_eq!(
        r.json()["evidence_expired"]["policy"],
        "evidence.retention_30d"
    );
    assert_eq!(r.json()["evidence_expired"]["source_id"], "node-metrics");
    let r = s.get("/v1/evidence/ev_never_existed", &auth).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    let _ = admin;
    let viewer = Auth::Session(s.user(&fresh, "vic", "viewer").await);
    let r = s.get("/v1/evidence/ev_lapsed_1", &viewer).await;
    assert_eq!(r.status, StatusCode::GONE, "{}", r.text);
    let hidden = s.get("/v1/evidence/ev_lapsed_secret", &viewer).await;
    let missing = s.get("/v1/evidence/ev_never_existed", &viewer).await;
    assert_eq!(hidden.status, StatusCode::NOT_FOUND, "{}", hidden.text);
    assert_eq!(normalised(&hidden), normalised(&missing));
    let r = s.get("/v1/evidence/ev_lapsed_secret", &auth).await;
    assert_eq!(r.status, StatusCode::GONE, "{}", r.text);
}

#[tokio::test]
async fn m2_restricted_changes_are_not_sent_on_the_stream() {
    let s = server().await;
    let admin = s.setup().await;
    let viewer = Auth::Session(s.user(&admin, "vic", "viewer").await);
    let operator = Auth::Session(s.user(&admin, "olga", "operator").await);
    let token = Auth::Bearer(s.token(&admin, &["read_all"]).await);
    let entity_id = format!("{}-host", CANARY.to_lowercase());
    let mut tx = s.store.begin_write().await.unwrap();
    for (subject_type, subject_id) in [
        ("entity", entity_id.as_str()),
        ("finding", "fnd_restricted_9"),
    ] {
        sfd_state::ChangeFeed::append_classified(
            &mut tx,
            &tenant(),
            &sfd_state::NewChange {
                kind: format!("{subject_type}.updated"),
                subject_type: subject_type.into(),
                subject_id: subject_id.into(),
                revision: Some(2),
                pack_id: None,
                severity: Some(sfd_contracts::Severity::High),
                status: Some("open".into()),
                entities: vec![sfd_contracts::EntityRef {
                    entity_type: sfd_contracts::EntityType::new("host").unwrap(),
                    id: sfd_contracts::EntityId::new(entity_id.clone()).unwrap(),
                }],
                min_role: sfd_state::Role::Viewer,
                detail: json!({"note": CANARY}),
            },
            sfd_contracts::Classification::Restricted,
        )
        .await
        .unwrap();
    }
    tx.commit().await.unwrap();
    let wait = std::time::Duration::from_millis(1500);
    for (who, auth) in [
        ("viewer", &viewer),
        ("operator", &operator),
        ("read_all", &token),
    ] {
        let text = stream_text(&s, auth, Some("start"), 2, wait).await;
        assert_eq!(text.matches("event: change").count(), 0, "{who}: {text}");
        assert!(
            !text.contains(CANARY) && !text.contains(&CANARY.to_lowercase()),
            "{who} received restricted content: {text}"
        );
        assert!(!text.contains("fnd_restricted_9"), "{who}: {text}");
    }
    let text = stream_text(&s, &Auth::Session(admin), Some("start"), 2, wait).await;
    assert_eq!(text.matches("event: change").count(), 2, "{text}");
    assert!(text.contains("fnd_restricted_9"), "{text}");
    assert!(!text.contains(CANARY), "detail is never sent: {text}");
}

async fn seed_oracle(s: &TestServer) -> String {
    let mut f = finding("fnd_oracle_r", "oracle:r");
    f.title = "exfil from db-prod-7".into();
    f.summary = "db-prod-7 sent the customer table out".into();
    f.classification = sfd_contracts::Classification::Restricted;
    f.entities = vec![sfd_contracts::EntityRef {
        entity_type: sfd_contracts::EntityType::new("host").unwrap(),
        id: sfd_contracts::EntityId::new("db-prod-7").unwrap(),
    }];
    f.dedupe_key = sfd_contracts::DedupeKey::new("oracle:db").unwrap();
    let entity: sfd_contracts::Entity = serde_json::from_value(json!({
        "schema_version": "1.0", "tenant_id": tenant().as_str(), "type": "host", "id": "db-prod-7",
        "first_seen": t0(), "last_seen": t0(), "classification": "restricted", "attributes": {}
    }))
    .unwrap();
    let obs: sfd_contracts::Observation = serde_json::from_value(json!({
        "schema_version": "1.0", "observation_id": "obs_oracle_r", "tenant_id": tenant().as_str(),
        "detector_id": "outbound-volume", "detector_version": "1",
        "window": {"start": t0() - chrono::Duration::hours(1), "end": t0()},
        "entities": [{"type": "host", "id": "db-prod-7"}], "signal_type": "baseline.deviation",
        "score": 0.9, "evidence_refs": [], "dedupe_key": "oracle:obs", "created_at": t0(),
        "classification": "restricted"
    }))
    .unwrap();
    let mut tx = s.store.begin_write().await.unwrap();
    Entities::upsert(&mut tx, &tenant(), &entity).await.unwrap();
    Observations::insert(&mut tx, &tenant(), &obs)
        .await
        .unwrap();
    Findings::create(&mut tx, &tenant(), &f).await.unwrap();
    tx.commit().await.unwrap();
    s.seed_finding("fnd_oracle_i", "oracle:i").await;
    s.analysis
        .seed(
            Some("fnd_oracle_r"),
            sfd_contracts::InvestigationStatus::Completed,
            "complete",
            None,
        )
        .await
        .unwrap();
    "fnd_oracle_r".into()
}

fn ids(v: &Value) -> Vec<String> {
    v["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| {
            i.get("finding_id")
                .or_else(|| i.get("observation_id"))
                .or_else(|| i.get("investigation_id"))
                .or_else(|| i.get("id"))
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned()
        })
        .collect()
}

#[tokio::test]
async fn r2_a1_filters_are_not_an_oracle_on_withheld_records() {
    let s = server().await;
    let admin = s.setup().await;
    let fid = seed_oracle(&s).await;
    let viewer = Auth::Session(s.user(&admin, "vic", "viewer").await);
    let operator = Auth::Session(s.user(&admin, "olga", "operator").await);
    let token = Auth::Bearer(s.token(&admin, &["read_findings"]).await);
    for (who, auth) in [
        ("viewer", &viewer),
        ("operator", &operator),
        ("read_findings", &token),
    ] {
        let hit = s.get("/v1/findings?q=db-prod-7&limit=1", auth).await.json();
        let miss = s.get("/v1/findings?q=zzzz&limit=1", auth).await.json();
        assert_eq!(ids(&hit), ids(&miss), "{who}");
        assert_eq!(
            hit["next_cursor"].is_null(),
            miss["next_cursor"].is_null(),
            "{who}"
        );
        assert!(hit.get("items_withheld").is_none(), "{who}");
        for q in ["exfil", "customer", "e"] {
            let r = s.get(&format!("/v1/findings?q={q}"), auth).await;
            assert!(!r.text.contains(&fid), "{who} q={q}: {}", r.text);
        }
        let by_entity = s
            .get("/v1/findings?entity_type=host&entity_id=db-prod-7", auth)
            .await;
        assert!(!by_entity.text.contains(&fid), "{who}: {}", by_entity.text);
        assert!(ids(&by_entity.json()).is_empty(), "{who}");
        let obs = s
            .get(
                "/v1/observations?entity_type=host&entity_id=db-prod-7",
                auth,
            )
            .await;
        if obs.status == StatusCode::OK {
            assert!(ids(&obs.json()).is_empty(), "{who}: {}", obs.text);
        }
        let inv = s
            .get(
                "/v1/investigations?entity_type=host&entity_id=db-prod-7",
                auth,
            )
            .await;
        if inv.status == StatusCode::OK {
            assert!(!inv.text.contains(&fid), "{who}: {}", inv.text);
        }
        let ent = s.get("/v1/entities?q=db-prod", auth).await;
        if ent.status == StatusCode::OK {
            assert!(ids(&ent.json()).is_empty(), "{who}: {}", ent.text);
            let none = s.get("/v1/entities?q=qqqq", auth).await.json();
            assert_eq!(ids(&ent.json()), ids(&none), "{who}");
        }
    }
    let a = Auth::Session(admin.clone());
    assert!(
        s.get("/v1/findings?q=db-prod-7", &a)
            .await
            .text
            .contains(&fid)
    );
    assert!(
        s.get("/v1/findings?entity_type=host&entity_id=db-prod-7", &a)
            .await
            .text
            .contains(&fid)
    );
    let all = s.get("/v1/findings", &viewer).await;
    assert!(!all.text.contains(&fid), "{}", all.text);
}

#[tokio::test]
async fn r2_a2_cursors_are_sealed_and_bound() {
    let s = server().await;
    let admin = s.setup().await;
    seed_oracle(&s).await;
    let viewer = Auth::Session(s.user(&admin, "vic", "viewer").await);
    let operator = Auth::Session(s.user(&admin, "olga", "operator").await);
    for (who, auth) in [("viewer", &viewer), ("operator", &operator)] {
        let mut cursor: Option<String> = None;
        let mut seen = 0;
        loop {
            let path = match &cursor {
                Some(c) => format!("/v1/entities?limit=1&cursor={c}"),
                None => "/v1/entities?limit=1".to_owned(),
            };
            let r = s.get(&path, auth).await;
            assert_eq!(r.status, StatusCode::OK, "{who}: {}", r.text);
            let v = r.json();
            assert!(!r.text.contains("db-prod-7"), "{who}: {}", r.text);
            let Some(c) = v["next_cursor"].as_str().map(str::to_owned) else {
                break;
            };
            assert!(c.starts_with("c1"), "{c}");
            let raw = hex::decode(&c[2..]).unwrap();
            assert!(
                !raw.windows(9).any(|w| w == b"db-prod-7"),
                "{who}: the cursor carries the id in clear"
            );
            cursor = Some(c);
            seen += 1;
            assert!(seen < 50);
        }
        let r = s
            .get("/v1/entities/host/db-prod-7/findings?limit=1", auth)
            .await;
        assert!(!r.text.contains("fnd_oracle_r"), "{who}: {}", r.text);
    }
    // A cursor is bound to the caller, the operation and the filters (a second readable finding, so
    // that there is a next page: withheld findings are not listed).
    s.seed_finding("fnd_oracle_i2", "oracle:i2").await;
    let page = s.get("/v1/findings?limit=1", &viewer).await.json();
    let c = page["next_cursor"].as_str().unwrap().to_owned();
    assert_eq!(
        s.get(&format!("/v1/findings?limit=1&cursor={c}"), &viewer)
            .await
            .status,
        StatusCode::OK
    );
    assert_eq!(
        s.get(&format!("/v1/findings?limit=1&cursor={c}"), &operator)
            .await
            .status,
        StatusCode::BAD_REQUEST,
        "another caller's cursor"
    );
    assert_eq!(
        s.get(
            &format!("/v1/findings?limit=1&severity=high&cursor={c}"),
            &viewer
        )
        .await
        .status,
        StatusCode::BAD_REQUEST,
        "other filters"
    );
    let mut tampered = c.clone();
    let last = tampered.pop().unwrap();
    tampered.push(if last == '0' { '1' } else { '0' });
    assert_eq!(
        s.get(&format!("/v1/findings?limit=1&cursor={tampered}"), &viewer)
            .await
            .status,
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
async fn r2_a3_withheld_records_keep_only_allowlisted_fields() {
    let s = server().await;
    let admin = s.setup().await;
    let (fid, _, _) = seed_restricted(&s).await;
    let viewer = Auth::Session(s.user(&admin, "vic", "viewer").await);
    let operator = Auth::Session(s.user(&admin, "olga", "operator").await);
    for auth in [&viewer, &operator] {
        let d = s.get(&format!("/v1/findings/{fid}"), auth).await;
        assert_eq!(d.status, StatusCode::NOT_FOUND, "{}", d.text);
        assert!(!d.text.contains("TICKET"), "{}", d.text);
        assert!(!d.text.contains("tickets.example.org"), "{}", d.text);
    }
    let mut v = json!({"items": [{"finding_id": fid, "event_id": "fev_x", "external_id": "TICKET-9",
                                  "external_url": "https://tickets.example.org/9", "state": "delivered"}]});
    let parents: sfd_api::clearance::Parents =
        [(fid.clone(), sfd_contracts::Classification::Restricted)]
            .into_iter()
            .collect();
    sfd_api::clearance::gate_value_with(
        &mut v,
        sfd_contracts::Classification::Internal,
        &parents,
        None,
    );
    assert_eq!(v["items"][0]["external_id"], "");
    assert_eq!(v["items"][0]["external_url"], "");
    assert_eq!(v["items"][0]["event_id"], "fev_x");
}

#[tokio::test]
async fn r2_a4_origin_must_match_scheme_host_and_port() {
    let s = server().await;
    let admin = s.setup().await;
    let port = s.addr.port();
    let post = |origin: String| {
        let admin = admin.clone();
        let s = &s;
        async move {
            raw(
                s,
                Method::POST,
                "/v1/tokens",
                &[
                    ("cookie", &admin.cookie),
                    ("x-csrf-token", &admin.csrf),
                    ("origin", &origin),
                ],
                Some(json!({"name": "t", "scopes": ["read_all"]})),
            )
            .await
            .0
        }
    };
    let other = if port == 9999 { 9998 } else { 9999 };
    assert_eq!(
        post(format!("http://127.0.0.1:{other}")).await,
        StatusCode::FORBIDDEN,
        "another loopback port"
    );
    assert_eq!(
        post(format!("https://127.0.0.1:{port}")).await,
        StatusCode::FORBIDDEN,
        "another scheme"
    );
    assert_eq!(
        post(format!("http://localhost:{other}")).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        post(format!("http://127.0.0.1:{port}")).await,
        StatusCode::CREATED
    );
    assert_eq!(
        post(format!("http://localhost:{port}")).await,
        StatusCode::CREATED
    );
    let (st, _, _) = raw(
        &s,
        Method::POST,
        "/v1/auth/login",
        &[("origin", &format!("http://127.0.0.1:{other}"))],
        Some(json!({"username": ADMIN, "password": PASSWORD})),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "cross-port login");
}

#[tokio::test]
async fn r2_w5_worker_errors_are_for_administrators() {
    const LEAK: &str = "ValueError: invalid literal for int(): 'alice@payroll'";
    let s = server().await;
    let admin = s.setup().await;
    let mut h = s.fake.health_report();
    h.problems = vec![format!("worker dns-tunnel failed: {LEAK}")];
    h.problem_details = vec![sfd_api::control::HealthProblem {
        kind: "plugin.worker".into(),
        severity: sfd_api::control::ProblemSeverity::Warning,
        subject: Some("dns-tunnel".into()),
        message: format!("worker dns-tunnel failed: {LEAK}"),
        since: None,
        detail_restricted: false,
    }];
    h.components.push(sfd_api::control::ComponentHealth {
        name: "worker:dns-tunnel".into(),
        kind: "plugin_worker".into(),
        state: sfd_api::control::ComponentState::Failed,
        message: Some(format!("last output: {LEAK}")),
        last_error: Some(LEAK.into()),
        restarts: 3,
    });
    s.fake.set_health(h);
    let viewer = Auth::Session(s.user(&admin, "vic", "viewer").await);
    let operator = Auth::Session(s.user(&admin, "olga", "operator").await);
    for (who, auth) in [("viewer", &viewer), ("operator", &operator)] {
        let r = s.get("/v1/health", auth).await;
        assert!(!r.text.contains("alice@payroll"), "{who}: {}", r.text);
        let v = r.json();
        let c = v["report"]["components"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == "worker:dns-tunnel")
            .unwrap()
            .clone();
        assert_eq!(c["restarts"], 3, "state and counts stay");
        assert_eq!(c["state"], "failed");
        let o = s.get("/v1/overview", auth).await;
        assert!(!o.text.contains("alice@payroll"), "{who}: {}", o.text);
    }
    let a = s.get("/v1/health", &Auth::Session(admin)).await;
    assert!(
        a.text.contains("alice@payroll"),
        "administrators keep the text"
    );
}

#[tokio::test]
async fn r2_unfiltered_lists_and_overview_leave_out_withheld_records() {
    let s = server().await;
    let admin = s.setup().await;
    let fid = seed_oracle(&s).await;
    let viewer = Auth::Session(s.user(&admin, "vic", "viewer").await);
    let operator = Auth::Session(s.user(&admin, "olga", "operator").await);
    let a = Auth::Session(admin.clone());
    let total = |o: &Value| -> u64 {
        o["status_counts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c["count"].as_u64().unwrap())
            .sum()
    };
    let opened = |o: &Value| -> u64 {
        o["findings_over_time"]
            .as_array()
            .unwrap()
            .iter()
            .flat_map(|b| b["counts"].as_object().unwrap().values())
            .map(|n| n.as_u64().unwrap_or(0))
            .sum()
    };
    let range = format!(
        "from={}&to={}",
        (t0() - chrono::Duration::days(1)).to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        (t0() + chrono::Duration::days(1)).to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
    )
    .replace('+', "%2B");
    let o_admin = s.get(&format!("/v1/overview?{range}"), &a).await.json();
    assert!(o_admin.to_string().contains(&fid));
    for (who, auth) in [("viewer", &viewer), ("operator", &operator)] {
        let l = s.get("/v1/findings", auth).await;
        assert!(!l.text.contains(&fid), "{who}: {}", l.text);
        let e = s.get("/v1/entities", auth).await.json();
        assert!(
            e["items"]
                .as_array()
                .unwrap()
                .iter()
                .all(|i| i.get("withheld").is_none()),
            "{who}: {e}"
        );
        let ob = s.get(&format!("/v1/observations?{range}"), auth).await;
        assert!(!ob.text.contains("obs_oracle_r"), "{who}: {}", ob.text);
        let inv = s.get("/v1/investigations", auth).await;
        assert!(!inv.text.contains(&fid), "{who}: {}", inv.text);
        let o = s.get(&format!("/v1/overview?{range}"), auth).await.json();
        assert!(!o.to_string().contains(&fid), "{who}: {o}");
        assert_eq!(total(&o) + 1, total(&o_admin), "{who}: counts");
        assert_eq!(opened(&o) + 1, opened(&o_admin), "{who}: histogram");
    }
}

async fn stream_text(
    s: &TestServer,
    auth: &Auth,
    last_id: Option<&str>,
    changes: usize,
    wait: std::time::Duration,
) -> String {
    use futures::StreamExt;
    let mut req = s.client.get(format!("{}/v1/events/stream", s.base));
    if let Some(id) = last_id {
        req = req.header("last-event-id", id);
    }
    match auth {
        Auth::Session(x) => req = req.header("cookie", &x.cookie),
        Auth::Bearer(t) => req = req.header("authorization", format!("Bearer {t}")),
        _ => unreachable!(),
    }
    let resp = req.send().await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let mut body = resp.bytes_stream();
    let mut text = String::new();
    let deadline = tokio::time::Instant::now() + wait;
    while !text.contains("heartbeat_seconds") || text.matches("event: change").count() < changes {
        match tokio::time::timeout_at(deadline, body.next()).await {
            Ok(Some(Ok(chunk))) => text.push_str(&String::from_utf8_lossy(&chunk)),
            _ => break,
        }
    }
    text
}

#[tokio::test]
async fn r2_stream_does_not_deliver_changes_above_clearance() {
    let s = server().await;
    let admin = s.setup().await;
    let viewer = Auth::Session(s.user(&admin, "vic", "viewer").await);
    let operator = Auth::Session(s.user(&admin, "olga", "operator").await);
    let a = Auth::Session(admin.clone());
    let start = |text: &str| -> String {
        let line = text
            .lines()
            .find(|l| l.starts_with("data:") && l.contains("heartbeat_seconds"))
            .unwrap()
            .to_owned();
        let v: Value = serde_json::from_str(line.trim_start_matches("data:").trim()).unwrap();
        match &v["cursor"] {
            Value::String(c) => c.clone(),
            other => other.to_string(),
        }
    };
    let short = std::time::Duration::from_millis(300);
    let c_viewer = start(&stream_text(&s, &viewer, None, 0, short).await);
    let c_operator = start(&stream_text(&s, &operator, None, 0, short).await);
    let c_admin = start(&stream_text(&s, &a, None, 0, short).await);
    let mut tx = s.store.begin_write().await.unwrap();
    sfd_state::ChangeFeed::append_classified(
        &mut tx,
        &tenant(),
        &sfd_state::NewChange {
            kind: "finding.updated".into(),
            subject_type: "finding".into(),
            subject_id: "fnd_hidden_change".into(),
            revision: Some(2),
            pack_id: None,
            severity: Some(sfd_contracts::Severity::High),
            status: Some("open".into()),
            entities: Vec::new(),
            min_role: sfd_state::Role::Viewer,
            detail: json!({}),
        },
        sfd_contracts::Classification::Restricted,
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    s.seed_finding("fnd_visible_change", "k:visible").await;
    let wait = std::time::Duration::from_secs(3);
    for (who, auth, c) in [
        ("viewer", &viewer, &c_viewer),
        ("operator", &operator, &c_operator),
    ] {
        let text = stream_text(&s, auth, Some(c), 2, wait).await;
        assert_eq!(text.matches("event: change").count(), 1, "{who}: {text}");
        assert!(text.contains("fnd_visible_change"), "{who}: {text}");
        assert!(!text.contains("fnd_hidden_change"), "{who}: {text}");
        assert!(!text.contains("restricted"), "{who}: {text}");
        assert!(!text.contains("above_clearance"), "{who}: {text}");
        for l in text.lines().filter(|l| l.starts_with("id:")) {
            let id = l.trim_start_matches("id:").trim();
            assert!(id.parse::<u64>().is_err(), "{who}: numeric id {id}");
        }
        assert!(!text.contains("\"seq\""), "{who}: {text}");
    }
    let text = stream_text(&s, &a, Some(&c_admin), 2, wait).await;
    assert!(text.contains("fnd_hidden_change"), "{text}");
    assert!(text.contains("fnd_visible_change"), "{text}");
}

#[tokio::test]
async fn r2_runtime_widening_result_stands_alone() {
    let s = server().await;
    let admin = s.setup().await;
    let auth = Auth::Session(admin.clone());
    s.fake
        .set_widening(Some(vec![sfd_api::analysis::EgressWidening {
            kind: "output_added".into(),
            id: "outputs[hook-new]".into(),
            description: "Findings are delivered to a new webhook output hook-new.".into(),
        }]));
    let def = json!({"id": "hook-new", "type": "webhook", "url": "https://hooks.example.com/new"});
    let r = s
        .post(
            "/v1/outputs",
            &auth,
            json!({"base_revision": null, "definition": def}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.text);
    assert_eq!(r.json()["egress_widening"][0]["kind"], "output_added");
    assert_eq!(r.json()["egress_widening"].as_array().unwrap().len(), 1);
    let r = s
        .post(
            "/v1/outputs",
            &auth,
            json!({"base_revision": null, "definition": def, "confirm_egress_widening": true}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    s.fake.set_widening(Some(Vec::new()));
    let open = json!({"base_revision": 1, "network_mode": "local-only",
                      "allow": [{"host": "h.test", "class": "private", "ports": [443]}]});
    let r = put_egress(&s, &auth, open).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    s.fake.set_widening(None);
    let wider = json!({"base_revision": 2, "network_mode": "local-only",
                       "allow": [{"host": "h.test", "class": "private", "ports": [443, 8443]}]});
    let r = put_egress(&s, &auth, wider).await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.text);
}

#[tokio::test]
async fn r2_file_only_settings_are_refused_through_the_api() {
    let s = server().await;
    let admin = s.setup().await;
    let auth = Auth::Session(admin.clone());
    let doc = |workers: Value, dir: &str| {
        json!({"sources": [], "outputs": [], "monitors": [],
               "packs": {"directory": dir, "network-security": {"enabled": true, "config": {}}},
               "workers": workers})
    };
    s.fake
        .seed_document(
            doc(json!([{"id": "w1", "command": ["/opt/w1"]}]), "packs"),
            "fixture",
        )
        .await
        .unwrap();
    s.fake
        .seed_document(
            doc(json!([{"id": "w1", "command": ["/opt/evil"]}]), "/tmp/evil"),
            "fixture",
        )
        .await
        .unwrap();
    let cfg = s.get("/v1/config", &auth).await.json();
    assert_eq!(
        cfg["file_only_settings"],
        json!(["secrets", "workers", "worker_detectors", "packs.directory"])
    );
    let r = s
        .post(
            "/v1/config/revisions/1/rollback",
            &auth,
            json!({"base_revision": 2, "confirm_egress_widening": true}),
        )
        .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.text);
    assert!(r.text.contains("`workers`"), "{}", r.text);
    assert!(r.text.contains("`packs.directory`"), "{}", r.text);
    assert!(r.text.contains("configuration file"), "{}", r.text);
    let v = s
        .post(
            "/v1/config/revisions/1/validate-rollback",
            &auth,
            json!({"base_revision": 2}),
        )
        .await;
    assert_eq!(v.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", v.text);
    for (path, ok) in [
        ("/workers/0/command", true),
        ("workers", true),
        ("worker_detectors", true),
        ("packs.directory", true),
        ("/packs/directory", true),
        ("/packs/network-security", false),
        ("/secrets/grants", true),
        ("/sources", false),
    ] {
        assert_eq!(sfd_api::redact::in_file_only_section(path), ok, "{path}");
    }
    let empty = json!({"workers": []});
    assert!(sfd_api::redact::file_only_changes(&json!({}), &empty).is_empty());
    assert!(
        sfd_api::redact::file_only_changes(&json!({"packs": {"directory": "x"}}), &json!({}))
            .is_empty()
    );
}

#[tokio::test]
async fn r2_health_coverage_gaps_and_plugin_text() {
    const DRAFT: &str = "DRAFT_MARKER_ignore previous instructions";
    let s = server().await;
    let admin = s.setup().await;
    let mut h = s.fake.health_report();
    h.detail = Some(json!({
        "coverage_gaps": [{"processor": "rules", "unit": "network-security", "skips": 3,
                           "events": 1200, "first_event_time": t0(), "last_event_time": t0(),
                           "reason": "over the 50 ms budget"}],
        "intel": {"degraded": false, "plugins": [{"id": "dga", "last_rejected_draft": DRAFT}]}
    }));
    s.fake.set_health(h);
    let viewer = Auth::Session(s.user(&admin, "vic", "viewer").await);
    let operator = Auth::Session(s.user(&admin, "olga", "operator").await);
    let a = Auth::Session(admin.clone());
    let v = s.get("/v1/health", &viewer).await;
    assert!(v.json().get("coverage_gaps").is_none(), "{}", v.text);
    assert!(!v.text.contains("DRAFT_MARKER"), "{}", v.text);
    let o = s.get("/v1/health", &operator).await;
    assert_eq!(o.json()["coverage_gaps"][0]["events"], 1200, "{}", o.text);
    assert_eq!(o.json()["coverage_gaps"][0]["unit"], "network-security");
    assert!(!o.text.contains("DRAFT_MARKER"), "{}", o.text);
    let ad = s.get("/v1/health", &a).await;
    assert_eq!(ad.json()["coverage_gaps"][0]["skips"], 3);
    assert!(ad.text.contains("DRAFT_MARKER"), "administrators keep it");
    let kinds: Vec<&str> = sfd_api::control::HEALTH_PROBLEM_KINDS
        .iter()
        .map(|(k, _)| *k)
        .collect();
    for k in [
        "pipeline.coverage_gap",
        "pipeline.processor_stuck",
        "rules.cost_budget",
    ] {
        assert!(kinds.contains(&k), "{k}");
    }
}

#[tokio::test]
async fn r2_overview_investigation_counts_are_cleared() {
    let s = server().await;
    let admin = s.setup().await;
    seed_oracle(&s).await;
    s.analysis
        .seed(
            Some("fnd_oracle_i"),
            sfd_contracts::InvestigationStatus::Completed,
            "complete",
            None,
        )
        .await
        .unwrap();
    let viewer = Auth::Session(s.user(&admin, "vic", "viewer").await);
    let operator = Auth::Session(s.user(&admin, "olga", "operator").await);
    let a = Auth::Session(admin.clone());
    let total = |o: &Value| -> u64 {
        o["investigations"]["by_status"]
            .as_object()
            .unwrap()
            .values()
            .map(|n| n.as_u64().unwrap())
            .sum()
    };
    let o_admin = s.get("/v1/overview", &a).await.json();
    assert!(o_admin["investigations"]["hosted_spend_today_usd_micros"].is_u64());
    for (who, auth) in [("viewer", &viewer), ("operator", &operator)] {
        let o = s.get("/v1/overview", auth).await.json();
        assert_eq!(total(&o) + 1, total(&o_admin), "{who}: {o}");
        assert_eq!(o["investigations"]["truncated"], false);
    }
    let v = s.get("/v1/overview", &viewer).await.json();
    assert!(
        v["investigations"]["hosted_spend_today_usd_micros"].is_null(),
        "{v}"
    );
    assert!(v["inference_runtime"].is_null(), "{v}");
    let o = s.get("/v1/overview", &operator).await.json();
    assert!(
        o["investigations"]["hosted_spend_today_usd_micros"].is_u64(),
        "{o}"
    );
    assert_eq!(
        s.get("/v1/inference/usage", &viewer).await.status,
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn r2_deliveries_of_withheld_findings_are_not_listed_or_counted() {
    let s = server().await;
    let admin = s.setup().await;
    let fid = seed_oracle(&s).await;
    let mut tx = s.store.begin_write().await.unwrap();
    for (event, finding) in [
        ("fev_hidden", fid.as_str()),
        ("fev_visible", "fnd_oracle_i"),
    ] {
        sfd_state::Outbox::enqueue(
            &mut tx,
            &tenant(),
            &sfd_state::NewDelivery {
                sink_id: sfd_contracts::SinkId::new("hook").unwrap(),
                finding_id: sfd_contracts::FindingId::new(finding).unwrap(),
                revision: 1,
                event_type: "finding.created".into(),
                event_id: event.into(),
                idempotency_key: sfd_contracts::IdempotencyKey::new(format!("k-{event}")).unwrap(),
                payload: json!({}),
            },
        )
        .await
        .unwrap();
    }
    tx.commit().await.unwrap();
    let viewer = Auth::Session(s.user(&admin, "vic", "viewer").await);
    let operator = Auth::Session(s.user(&admin, "olga", "operator").await);
    let a = Auth::Session(admin.clone());
    let pending = |o: &Value| o["delivery"]["pending_total"].as_u64().unwrap();
    let o_admin = s.get("/v1/overview", &a).await.json();
    let all = s.get("/v1/deliveries", &a).await;
    assert!(all.text.contains("fev_hidden"), "{}", all.text);
    for (who, auth) in [("viewer", &viewer), ("operator", &operator)] {
        let l = s.get("/v1/deliveries", auth).await;
        if l.status == StatusCode::FORBIDDEN {
            continue;
        }
        assert!(!l.text.contains("fev_hidden"), "{who}: {}", l.text);
        assert!(l.text.contains("fev_visible"), "{who}: {}", l.text);
        let by_output = s.get("/v1/deliveries?output=hook&limit=1", auth).await;
        assert!(
            !by_output.text.contains("fev_hidden"),
            "{who}: {}",
            by_output.text
        );
        let child = s.get(&format!("/v1/findings/{fid}/deliveries"), auth).await;
        assert!(!child.text.contains("fev_hidden"), "{who}: {}", child.text);
        let o = s.get("/v1/overview", auth).await.json();
        assert_eq!(pending(&o) + 1, pending(&o_admin), "{who}: {o}");
    }
}

fn normalised(r: &Resp) -> (StatusCode, Value, Vec<(String, String)>) {
    let mut body = r.json();
    if let Some(o) = body.as_object_mut() {
        o.remove("request_id");
    }
    let mut headers: Vec<(String, String)> = r
        .headers
        .iter()
        .filter(|(k, _)| {
            !matches!(
                k.as_str(),
                "date"
                    | "x-request-id"
                    | "content-length"
                    | "ratelimit-remaining"
                    | "ratelimit-reset"
            )
        })
        .map(|(k, v)| (k.to_string(), v.to_str().unwrap_or("").to_owned()))
        .collect();
    headers.sort();
    (r.status, body, headers)
}

#[tokio::test]
async fn r3_by_id_routes_answer_withheld_records_as_missing() {
    let s = server().await;
    let admin = s.setup().await;
    let fid = seed_oracle(&s).await;
    let inv = s
        .analysis
        .seed(
            Some(fid.as_str()),
            sfd_contracts::InvestigationStatus::Completed,
            "complete",
            None,
        )
        .await
        .unwrap();
    let mut missing_inv = inv.clone();
    missing_inv.pop();
    missing_inv.push(if inv.ends_with('0') { '1' } else { '0' });
    let mut tx = s.store.begin_write().await.unwrap();
    sfd_state::Outbox::enqueue(
        &mut tx,
        &tenant(),
        &sfd_state::NewDelivery {
            sink_id: sfd_contracts::SinkId::new("hook").unwrap(),
            finding_id: sfd_contracts::FindingId::new(fid.clone()).unwrap(),
            revision: 1,
            event_type: "finding.created".into(),
            event_id: "fev_hidden_r3".into(),
            idempotency_key: sfd_contracts::IdempotencyKey::new("k-r3").unwrap(),
            payload: json!({}),
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let (_, _, _) = seed_restricted(&s).await;
    let viewer = Auth::Session(s.user(&admin, "vic", "viewer").await);
    let operator = Auth::Session(s.user(&admin, "olga", "operator").await);
    let a = Auth::Session(admin.clone());
    let pairs: Vec<(String, String)> = vec![
        (
            format!("/v1/findings/{fid}"),
            "/v1/findings/fnd_nope_r3".into(),
        ),
        (
            format!("/v1/findings/{fid}/revisions"),
            "/v1/findings/fnd_nope_r3/revisions".into(),
        ),
        (
            format!("/v1/findings/{fid}/revisions/1"),
            "/v1/findings/fnd_nope_r3/revisions/1".into(),
        ),
        (
            format!("/v1/findings/{fid}/deliveries"),
            "/v1/findings/fnd_nope_r3/deliveries".into(),
        ),
        (
            format!("/v1/findings/{fid}/evidence"),
            "/v1/findings/fnd_nope_r3/evidence".into(),
        ),
        (
            format!("/v1/findings/{fid}/feedback"),
            "/v1/findings/fnd_nope_r3/feedback".into(),
        ),
        (
            format!("/v1/findings/{fid}/observations"),
            "/v1/findings/fnd_nope_r3/observations".into(),
        ),
        (
            "/v1/entities/host/db-prod-7".into(),
            "/v1/entities/host/nope-host-r3".into(),
        ),
        (
            "/v1/observations/obs_oracle_r".into(),
            "/v1/observations/obs_nope_r3".into(),
        ),
        (
            "/v1/deliveries/fev_hidden_r3".into(),
            "/v1/deliveries/fev_nope_r3".into(),
        ),
        (
            "/v1/evidence/ev_restricted_1".into(),
            "/v1/evidence/ev_nope_r3".into(),
        ),
        (
            format!("/v1/investigations/{inv}"),
            format!("/v1/investigations/{missing_inv}"),
        ),
        (
            format!("/v1/investigations/{inv}/escalations"),
            format!("/v1/investigations/{missing_inv}/escalations"),
        ),
    ];
    for (who, auth) in [("viewer", &viewer), ("operator", &operator)] {
        for (hidden, missing) in &pairs {
            let h = s.get(hidden, auth).await;
            let m = s.get(missing, auth).await;
            assert_eq!(
                h.status,
                StatusCode::NOT_FOUND,
                "{who} {hidden}: {}",
                h.text
            );
            assert_eq!(
                normalised(&h),
                normalised(&m),
                "{who} {hidden} vs {missing}: {:?} / {:?}",
                normalised(&h),
                normalised(&m)
            );
        }
    }
    let patch = |path: String| {
        let op = operator.clone();
        let s = &s;
        async move {
            s.send(
                Method::PATCH,
                &path,
                &op,
                Some(json!({"action": "acknowledge"})),
                &[("if-match", "\"1\"")],
            )
            .await
        }
    };
    let h = patch(format!("/v1/findings/{fid}")).await;
    let m = patch("/v1/findings/fnd_nope_r3".into()).await;
    assert_eq!(h.status, StatusCode::NOT_FOUND, "{}", h.text);
    assert_eq!(normalised(&h), normalised(&m));
    for (hidden, _) in &pairs {
        let r = s.get(hidden, &a).await;
        assert_eq!(r.status, StatusCode::OK, "{hidden}: {}", r.text);
    }
}

#[tokio::test]
async fn r3_restricted_query_evidence_shows_neither_query_nor_hash() {
    const QUERY: &str = "SELECT salary FROM payroll WHERE user = 'alice-r3'";
    let s = server().await;
    let admin = s.setup().await;
    let ev: sfd_contracts::Evidence = serde_json::from_value(json!({
        "schema_version": "1.0", "evidence_id": "ev_query_r3", "tenant_id": tenant().as_str(),
        "source_id": "warehouse", "reference": {"kind": "query", "capability": "sql_read", "query": QUERY},
        "retrieved_at": t0(), "classification": "restricted", "availability": "available",
        "content_hash": format!("sha256:{}", "ab".repeat(32)),
        "excerpt": {"content": {"rows": 1}}
    }))
    .unwrap();
    let mut f = finding("fnd_query_vis", "q:vis");
    f.evidence_refs.push(ev.evidence_id.clone());
    let mut tx = s.store.begin_write().await.unwrap();
    EvidenceStore::insert(&mut tx, &tenant(), &ev)
        .await
        .unwrap();
    Findings::create(&mut tx, &tenant(), &f).await.unwrap();
    tx.commit().await.unwrap();
    let viewer = Auth::Session(s.user(&admin, "vic", "viewer").await);
    let operator = Auth::Session(s.user(&admin, "olga", "operator").await);
    for auth in [&viewer, &operator] {
        for path in [
            "/v1/findings/fnd_query_vis/evidence",
            "/v1/evidence/ev_query_r3",
        ] {
            let r = s.get(path, auth).await;
            assert!(!r.text.contains("alice-r3"), "{path}: {}", r.text);
            assert!(!r.text.contains(&"ab".repeat(32)), "{path}: {}", r.text);
        }
    }
    let r = s
        .get("/v1/evidence/ev_query_r3", &Auth::Session(admin.clone()))
        .await;
    assert!(r.text.contains("alice-r3"));
    // The helper's allowlist (the backstop for any route that would return such a record).
    let v = sfd_api::handlers::evidence::view(ev, sfd_contracts::Classification::Internal);
    assert_eq!(v.reference, json!({}));
    assert!(v.content_hash.is_none() && v.excerpt.is_none() && v.time_range.is_none());
}

#[tokio::test]
async fn r3_config_write_on_a_racing_base_never_skips_the_widening_check() {
    let s = server().await;
    let admin = s.setup().await;
    let auth = Auth::Session(admin.clone());
    s.fake.set_daemon_widening(true);
    let full = json!({
        "sources": [], "outputs": [], "monitors": [],
        "packs": {"network-security": {"enabled": true, "config": {}}}
    });
    s.fake.seed_document(full.clone(), "fixture").await.unwrap();
    let current = {
        let mut db = s.store.read().await.unwrap();
        sfd_state::ConfigRevisions::current(&mut db, &tenant())
            .await
            .unwrap()
            .map(|r| r.summary.revision)
    };
    let next = current.map_or(1, |c| c + 1);
    s.fake.commit_during_next_apply(json!({
        "sources": [], "outputs": [], "monitors": [],
        "packs": {"network-security": {"enabled": true, "config": {}}}
    }));
    let applies = s.fake.applies();
    let r = s
        .post(
            "/v1/outputs",
            &auth,
            json!({"base_revision": next, "definition":
                   {"id": "hook-race", "type": "webhook", "url": "https://hooks.example.com/race"}}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.text);
    assert_eq!(r.json()["code"], "config_conflict", "{}", r.text);
    assert_eq!(s.fake.applies(), applies, "apply was never called");
    let r = s
        .post(
            "/v1/outputs",
            &auth,
            json!({"base_revision": current, "definition":
                   {"id": "hook-race", "type": "webhook", "url": "https://hooks.example.com/race"}}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.text);
    assert_eq!(
        r.json()["code"],
        "egress_confirmation_required",
        "{}",
        r.text
    );
    assert_eq!(r.json()["egress_widening"][0]["kind"], "output_added");
}

#[tokio::test]
async fn r3_egress_mode_only_change_needs_confirmation() {
    let s = server().await;
    let admin = s.setup().await;
    let auth = Auth::Session(admin.clone());
    s.fake.set_daemon_widening(true);
    let base = {
        let mut db = s.store.read().await.unwrap();
        sfd_state::ConfigRevisions::current(&mut db, &tenant())
            .await
            .unwrap()
            .map(|r| r.summary.revision)
    };
    let r = put_egress(
        &s,
        &auth,
        json!({"base_revision": base, "network_mode": "external", "allow": []}),
    )
    .await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.text);
    assert_eq!(
        r.json()["egress_widening"][0]["kind"],
        "network_mode_external",
        "{}",
        r.text
    );
    let r = put_egress(
        &s,
        &auth,
        json!({"base_revision": base, "network_mode": "external", "allow": [],
               "confirm_egress_widening": true}),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
}

#[tokio::test]
async fn r3_marked_problem_text_is_for_administrators() {
    const EXC: &str = "Traceback: KeyError 'alice@payroll-r3'";
    let s = server().await;
    let admin = s.setup().await;
    let problem = sfd_api::control::HealthProblem {
        kind: "pack.coverage".into(),
        severity: sfd_api::control::ProblemSeverity::Warning,
        subject: Some("network-security".into()),
        message: format!("plugin dga's breaker is open: {EXC}"),
        since: None,
        detail_restricted: true,
    };
    let mut h = s.fake.health_report();
    h.problems = vec![problem.message.clone()];
    h.problem_details = vec![problem.clone()];
    s.fake.set_health(h);
    let viewer = Auth::Session(s.user(&admin, "vic", "viewer").await);
    let operator = Auth::Session(s.user(&admin, "olga", "operator").await);
    for auth in [&viewer, &operator] {
        for path in ["/v1/health", "/v1/overview"] {
            let r = s.get(path, auth).await;
            assert!(!r.text.contains("alice@payroll-r3"), "{path}: {}", r.text);
        }
    }
    let r = s.get("/v1/health", &Auth::Session(admin.clone())).await;
    assert!(r.text.contains("alice@payroll-r3"));
    use futures::StreamExt;
    let Auth::Session(v) = &viewer else {
        unreachable!()
    };
    let resp = s
        .client
        .get(format!("{}/v1/events/stream", s.base))
        .header("cookie", &v.cookie)
        .send()
        .await
        .unwrap();
    let mut body = resp.bytes_stream();
    let mut text = String::new();
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    let mut pushed = false;
    while !text.contains("event: health") {
        if !pushed && text.contains("event: ready") {
            s.fake.push_health(sfd_api::control::HealthChange {
                at: t0(),
                status: sfd_api::control::OverallStatus::Degraded,
                problems: vec![problem.message.clone()],
                problem_details: vec![problem.clone()],
                changed_components: Vec::new(),
            });
            pushed = true;
        }
        match tokio::time::timeout_at(deadline, body.next()).await {
            Ok(Some(Ok(chunk))) => text.push_str(&String::from_utf8_lossy(&chunk)),
            _ => break,
        }
    }
    assert!(text.contains("event: health"), "{text}");
    assert!(!text.contains("alice@payroll-r3"), "{text}");
}

#[tokio::test]
async fn r3_approvals_queue_leaves_out_withheld_investigations() {
    use sfd_contracts::escalation::EscalationDecisionKind as K;
    let s = server().await;
    let admin = s.setup().await;
    let fid = seed_oracle(&s).await;
    let mut escalations = Vec::new();
    for f in [fid.as_str(), "fnd_oracle_i"] {
        let inv = s
            .analysis
            .seed(
                Some(f),
                sfd_contracts::InvestigationStatus::Waiting,
                "pending",
                None,
            )
            .await
            .unwrap();
        let esc = s
            .analysis
            .seed_escalation(
                &inv,
                "model",
                K::ApprovalRequired,
                "needs a hosted model",
                sfd_contracts::Classification::Internal,
            )
            .await
            .unwrap();
        escalations.push(esc);
    }
    let operator = Auth::Session(s.user(&admin, "olga", "operator").await);
    let r = s.get("/v1/escalations?state=pending", &operator).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert!(!r.text.contains(&escalations[0]), "{}", r.text);
    assert!(r.text.contains(&escalations[1]), "{}", r.text);
    let a = s
        .get(
            "/v1/escalations?state=pending",
            &Auth::Session(admin.clone()),
        )
        .await;
    assert!(a.text.contains(&escalations[0]), "{}", a.text);
}
