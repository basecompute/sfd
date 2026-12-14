mod common;

use std::time::{Duration, Instant};

use common::*;
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use sfd_api::write::FaultPoint;
use sfd_contracts::FindingId;
use sfd_state::{AuditFilter, AuditLog, ConfigRevisions, Findings, Users};

async fn audit_count(s: &TestServer, action: &str, target: Option<&str>) -> usize {
    let mut db = s.store.read().await.unwrap();
    let f = AuditFilter {
        actor: None,
        action_prefix: Some(action.into()),
        target: target.map(str::to_owned),
        from: None,
        to: None,
    };
    AuditLog::list_desc(&mut db, &tenant(), &f, None, 1000)
        .await
        .unwrap()
        .items
        .len()
}

#[tokio::test]
async fn a_failed_step_rolls_back_the_change_audit_and_key() {
    for point in [
        FaultPoint::AfterChange,
        FaultPoint::AfterAudit,
        FaultPoint::BeforeCommit,
    ] {
        let s = server().await;
        let admin = s.setup().await;
        let auth = Auth::Session(admin.clone());
        s.seed_finding("fnd_t", "k:t").await;
        let audits_before = audit_count(&s, "api.request", Some("/v1/findings/fnd_t")).await;
        s.faults.arm(point);
        let patch = |key: &'static str| {
            let s = &s;
            let auth = auth.clone();
            async move {
                s.send(
                    Method::PATCH,
                    "/v1/findings/fnd_t",
                    &auth,
                    Some(json!({"action": "acknowledge"})),
                    &[("if-match", "\"1\""), ("idempotency-key", key)],
                )
                .await
            }
        };
        let r = patch("k-1").await;
        assert_eq!(r.status, StatusCode::INTERNAL_SERVER_ERROR, "{point:?}");
        let mut db = s.store.read().await.unwrap();
        let f = Findings::get(&mut db, &tenant(), &FindingId::new("fnd_t").unwrap())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(f.revision, 1, "{point:?}: the change was rolled back");
        assert_eq!(f.status.as_str(), "open");
        let mut db2 = s.store.read().await.unwrap();
        let recs = AuditLog::list_desc(
            &mut db2,
            &tenant(),
            &AuditFilter {
                action_prefix: Some("api.request".into()),
                target: Some("/v1/findings/fnd_t".into()),
                ..AuditFilter::default()
            },
            None,
            100,
        )
        .await
        .unwrap();
        assert!(
            recs.items.iter().all(|r| r.detail["status"] != 200),
            "{point:?}"
        );
        assert!(
            audit_count(&s, "finding.", None).await <= 1,
            "no lifecycle audit committed"
        );
        let r = patch("k-1").await;
        assert_eq!(r.status, StatusCode::OK, "{point:?}: {}", r.text);
        let rev = r.json()["revision"].as_u64().unwrap();
        let r2 = patch("k-1").await;
        assert_eq!(r2.status, StatusCode::OK);
        assert_eq!(r2.header("idempotent-replayed").as_deref(), Some("true"));
        assert_eq!(r2.json()["revision"].as_u64().unwrap(), rev);
        let f = Findings::get(&mut db, &tenant(), &FindingId::new("fnd_t").unwrap())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(u64::from(f.revision), rev);
        let history = Findings::history_attributed(&mut db, &tenant(), &f.finding_id)
            .await
            .unwrap();
        let acks = history
            .iter()
            .filter(|h| {
                matches!(
                    h.revision.change,
                    sfd_contracts::finding::RevisionChange::StatusChanged { .. }
                )
            })
            .count();
        assert_eq!(acks, 1, "{point:?}: applied exactly once");
        assert!(audit_count(&s, "api.request", Some("/v1/findings/fnd_t")).await > audits_before);
    }
}

#[tokio::test]
async fn feedback_and_tokens_are_atomic_with_their_audit() {
    let s = server().await;
    let admin = s.setup().await;
    let auth = Auth::Session(admin.clone());
    s.seed_finding("fnd_f", "k:f").await;
    s.faults.arm(FaultPoint::BeforeCommit);
    let r = s
        .post(
            "/v1/findings/fnd_f/feedback",
            &auth,
            json!({"verdict": "unsure"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::INTERNAL_SERVER_ERROR);
    let l = s.get("/v1/findings/fnd_f/feedback", &auth).await.json();
    assert!(
        l["items"].as_array().unwrap().is_empty(),
        "feedback rolled back"
    );
    assert_eq!(audit_count(&s, "finding.feedback", None).await, 0);
    s.faults.arm(FaultPoint::AfterChange);
    let r = s
        .post(
            "/v1/tokens",
            &auth,
            json!({"name": "x", "scopes": ["read_all"]}),
        )
        .await;
    assert_eq!(r.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(
        !r.text.contains("sfd_st_"),
        "the secret of a rolled-back token is never shown"
    );
    let list = s.get("/v1/tokens", &auth).await.json();
    assert!(list["items"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn a_retried_configuration_apply_recovers_instead_of_applying_twice() {
    let s = server().await;
    let admin = s.setup().await;
    let auth = Auth::Session(admin.clone());
    let body = json!({"base_revision": null, "definition": {"id": "zeek", "type": "jsonl"}});
    s.faults.arm(FaultPoint::AfterChange);
    let send = || {
        s.send(
            Method::POST,
            "/v1/sources",
            &auth,
            Some(body.clone()),
            &[("idempotency-key", "cfg-1")],
        )
    };
    let r = send().await;
    assert_eq!(r.status, StatusCode::INTERNAL_SERVER_ERROR);
    let r = send().await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.json()["recovered"], true);
    assert_eq!(r.json()["applied"]["revision"], 1);
    let r = send().await;
    assert_eq!(r.header("idempotent-replayed").as_deref(), Some("true"));
    let mut db = s.store.read().await.unwrap();
    let revs = ConfigRevisions::list(&mut db, &tenant(), None, 10)
        .await
        .unwrap();
    assert_eq!(revs.items.len(), 1, "applied once");
    // Without a key, a stale retry is a plain conflict (never a second revision).
    let r = s.post("/v1/sources", &auth, body.clone()).await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    // Another caller's commit is never claimed as recovered.
    let other = s.user(&admin, "admin2", "administrator").await;
    let r = s
        .send(
            Method::POST,
            "/v1/sources",
            &Auth::Session(other),
            Some(json!({"base_revision": null, "definition": {"id": "z2", "type": "jsonl"}})),
            &[("idempotency-key", "cfg-2")],
        )
        .await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    let r = s
        .post(
            "/v1/config/revisions/1/validate-rollback",
            &auth,
            json!({"base_revision": 1}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.json()["valid"], true);
}

#[tokio::test]
async fn weaker_hashes_are_upgraded_at_login_without_revoking_sessions() {
    let clock = sfd_contracts::ManualClock::new(t0());
    let store = sfd_state::Store::open_temporary(std::sync::Arc::new(clock.clone()))
        .await
        .unwrap();
    let s1 = builder().start_with(store.clone(), clock.clone()).await;
    let admin = s1.setup().await;
    let mut b = builder();
    b.config.password = sfd_api::PasswordParams {
        memory_kib: 128,
        iterations: 2,
        parallelism: 1,
        max_concurrent: 4,
    };
    let s2 = b.start_with(store.clone(), clock).await;
    let before = {
        let mut db = store.read().await.unwrap();
        Users::credentials_by_username(&mut db, &tenant(), ADMIN)
            .await
            .unwrap()
            .unwrap()
    };
    assert!(before.password_hash.contains("m=64,t=1"));
    s2.login_ok(ADMIN, PASSWORD).await;
    let after = {
        let mut db = store.read().await.unwrap();
        Users::credentials_by_username(&mut db, &tenant(), ADMIN)
            .await
            .unwrap()
            .unwrap()
    };
    assert!(
        after.password_hash.contains("m=128,t=2"),
        "{}",
        after.password_hash
    );
    assert_eq!(after.user.version, before.user.version);
    assert_eq!(audit_count(&s2, "auth.password_rehashed", None).await, 1);
    assert_eq!(
        s2.get("/v1/auth/session", &Auth::Session(admin))
            .await
            .status,
        StatusCode::OK
    );
    assert_eq!(s2.login(ADMIN, PASSWORD).await.status, StatusCode::OK);
    assert_eq!(audit_count(&s2, "auth.password_rehashed", None).await, 1);
}

#[tokio::test]
async fn unlock_and_session_expiry_reporting() {
    let s = server().await;
    let admin = s.setup().await;
    let auth = Auth::Session(admin.clone());
    let u = s.user(&admin, "lou", "viewer").await;
    for _ in 0..5 {
        s.login("lou", "wrong password here").await;
    }
    assert_eq!(
        s.login("lou", PASSWORD).await.status,
        StatusCode::UNAUTHORIZED
    );
    let r = s
        .send(
            Method::POST,
            &format!("/v1/users/{}/unlock", u.user_id),
            &auth,
            None,
            &[],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert!(r.json()["locked_until"].is_null());
    assert_eq!(s.login("lou", PASSWORD).await.status, StatusCode::OK);
    assert_eq!(audit_count(&s, "user.unlocked", None).await, 1);
    let first = s.get("/v1/auth/session", &auth).await.json()["idle_expires_at"].clone();
    s.advance(chrono::Duration::minutes(10));
    let second = s.get("/v1/auth/session", &auth).await.json()["idle_expires_at"].clone();
    assert_ne!(first, second);
    let idle: chrono::DateTime<chrono::Utc> = serde_json::from_value(second).unwrap();
    assert_eq!(idle, t0() + chrono::Duration::minutes(40));
}

#[tokio::test]
async fn trusted_proxies_and_forwarded_for() {
    use std::net::IpAddr;
    let h = |v: &str| {
        let mut m = axum::http::HeaderMap::new();
        m.insert("x-forwarded-for", v.parse().unwrap());
        m
    };
    let proxy: IpAddr = "10.0.0.1".parse().unwrap();
    let client: IpAddr = "203.0.113.9".parse().unwrap();
    let r = sfd_api::middleware::resolve_client;
    assert_eq!(r(proxy, &h("203.0.113.9"), &[]), proxy, "off by default");
    assert_eq!(
        r(client, &h("1.2.3.4"), &[proxy]),
        client,
        "untrusted peer: header ignored"
    );
    assert_eq!(
        r(proxy, &h("198.51.100.7, 203.0.113.9"), &[proxy]),
        client,
        "rightmost untrusted"
    );
    let proxy2: IpAddr = "10.0.0.2".parse().unwrap();
    assert_eq!(
        r(proxy, &h("203.0.113.9, 10.0.0.2"), &[proxy, proxy2]),
        client
    );
    assert_eq!(
        r(proxy, &h("garbage"), &[proxy]),
        proxy,
        "malformed: the proxy is the client"
    );

    for (trusted, expect_separate) in [(vec![], false), (vec!["127.0.0.1".parse().unwrap()], true)]
    {
        let mut b = builder();
        b.config.rate_limits.per_ip = sfd_api::Rate::new(3, 3);
        b.config.trusted_proxies = trusted;
        let s = b.start().await;
        let mut limited_a = false;
        for _ in 0..4 {
            let st = s
                .send(
                    Method::GET,
                    "/v1/setup",
                    &Auth::None,
                    None,
                    &[("x-forwarded-for", "198.51.100.1")],
                )
                .await
                .status;
            limited_a |= st == StatusCode::TOO_MANY_REQUESTS;
        }
        assert!(limited_a);
        let st = s
            .send(
                Method::GET,
                "/v1/setup",
                &Auth::None,
                None,
                &[("x-forwarded-for", "198.51.100.2")],
            )
            .await
            .status;
        assert_eq!(st == StatusCode::OK, expect_separate);
    }
}

#[tokio::test]
async fn tls_certificate_reload_while_serving() {
    let dir = tempfile::tempdir().unwrap();
    let cert = dir.path().join("cert.pem");
    let key = dir.path().join("key.pem");
    let fixtures = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");
    std::fs::copy(format!("{fixtures}/cert.pem"), &cert).unwrap();
    std::fs::copy(format!("{fixtures}/key.pem"), &key).unwrap();
    let mut b = builder();
    let mut tls = sfd_api::TlsConfig::new(&cert, &key);
    tls.reload_interval = None;
    b.config.tls = Some(tls);
    let s = b.start().await;
    let req = b"GET /v1/setup HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    let first = tls_get(s.addr, &format!("{fixtures}/cert.pem"), req)
        .await
        .unwrap();
    assert!(first.starts_with("HTTP/1.1 200"));
    std::fs::copy(format!("{fixtures}/cert2.pem"), &cert).unwrap();
    std::fs::copy(format!("{fixtures}/key2.pem"), &key).unwrap();
    assert!(
        tls_get(s.addr, &format!("{fixtures}/cert2.pem"), req)
            .await
            .is_err(),
        "not yet reloaded"
    );
    s.tls.as_ref().unwrap().reload().unwrap();
    let after = tls_get(s.addr, &format!("{fixtures}/cert2.pem"), req)
        .await
        .unwrap();
    assert!(after.starts_with("HTTP/1.1 200"));
    assert!(
        tls_get(s.addr, &format!("{fixtures}/cert.pem"), req)
            .await
            .is_err()
    );
    std::fs::write(&cert, "not a certificate").unwrap();
    assert!(s.tls.as_ref().unwrap().reload().is_err());
    assert!(
        tls_get(s.addr, &format!("{fixtures}/cert2.pem"), req)
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn tls_files_are_polled_for_changes() {
    let dir = tempfile::tempdir().unwrap();
    let cert = dir.path().join("cert.pem");
    let key = dir.path().join("key.pem");
    let fixtures = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");
    std::fs::copy(format!("{fixtures}/cert.pem"), &cert).unwrap();
    std::fs::copy(format!("{fixtures}/key.pem"), &key).unwrap();
    let mut b = builder();
    let mut tls = sfd_api::TlsConfig::new(&cert, &key);
    tls.reload_interval = Some(Duration::from_millis(100));
    b.config.tls = Some(tls);
    let s = b.start().await;
    tokio::time::sleep(Duration::from_millis(1100)).await;
    std::fs::copy(format!("{fixtures}/cert2.pem"), &cert).unwrap();
    std::fs::copy(format!("{fixtures}/key2.pem"), &key).unwrap();
    let req = b"GET /v1/setup HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    let mut ok = false;
    for _ in 0..40 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        if tls_get(s.addr, &format!("{fixtures}/cert2.pem"), req)
            .await
            .is_ok()
        {
            ok = true;
            break;
        }
    }
    assert!(ok, "the changed files were picked up");
}

async fn tls_get(addr: std::net::SocketAddr, root: &str, raw: &[u8]) -> Result<String, String> {
    use rustls_pki_types::pem::PemObject;
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let cert = rustls_pki_types::CertificateDer::from_pem_file(root).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert).unwrap();
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let tcp = tokio::net::TcpStream::connect(addr)
        .await
        .map_err(|e| e.to_string())?;
    let name = rustls_pki_types::ServerName::try_from("localhost").unwrap();
    let mut tls = connector
        .connect(name, tcp)
        .await
        .map_err(|e| e.to_string())?;
    tls.write_all(raw).await.map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    let _ = tls.read_to_end(&mut out).await;
    Ok(String::from_utf8_lossy(&out).into_owned())
}

#[tokio::test]
async fn a_panicking_handler_is_a_uniform_500_and_the_server_lives_on() {
    use async_trait::async_trait;
    use sfd_api::control::*;
    struct Panics(sfd_api::testing::FakeControlPlane);
    #[async_trait]
    impl ControlPlane for Panics {
        async fn health(&self) -> HealthReport {
            self.0.health().await
        }
        async fn coverage(&self) -> Result<Option<CoverageView>, ControlError> {
            panic!("secret-internal-state 0xdeadbeef");
        }
        async fn packs(&self) -> Result<Vec<PackView>, ControlError> {
            self.0.packs().await
        }
        async fn monitors(&self) -> Result<Vec<MonitorView>, ControlError> {
            self.0.monitors().await
        }
        async fn sources(&self) -> Result<Vec<SourceView>, ControlError> {
            self.0.sources().await
        }
        async fn outputs(&self) -> Result<Vec<OutputView>, ControlError> {
            self.0.outputs().await
        }
        async fn validate(&self, p: &ConfigProposal) -> Result<ValidationReport, ControlError> {
            self.0.validate(p).await
        }
        async fn apply(
            &self,
            p: &ConfigProposal,
            a: &ChangeAuthor,
        ) -> Result<ApplyOutcome, ControlError> {
            self.0.apply(p, a).await
        }
        async fn rollback(
            &self,
            t: u64,
            b: u64,
            a: &ChangeAuthor,
        ) -> Result<ApplyOutcome, ControlError> {
            self.0.rollback(t, b, a).await
        }
        async fn test_source(
            &self,
            i: &str,
            r: &SourceTestRequest,
            a: &str,
        ) -> Result<SourceTestResult, ControlError> {
            self.0.test_source(i, r, a).await
        }
        async fn test_output(&self, i: &str, a: &str) -> Result<OutputTestResult, ControlError> {
            self.0.test_output(i, a).await
        }
        async fn validate_monitor(
            &self,
            i: &str,
            d: Option<&Value>,
        ) -> Result<MonitorValidation, ControlError> {
            self.0.validate_monitor(i, d).await
        }
        fn routing(&self) -> sfd_findings::RoutingPolicy {
            self.0.routing()
        }
        fn metrics(&self) -> Vec<MetricFamily> {
            Vec::new()
        }
        fn subscribe_health(&self) -> tokio::sync::broadcast::Receiver<HealthChange> {
            self.0.subscribe_health()
        }
    }
    let clock = sfd_contracts::ManualClock::new(t0());
    let store = sfd_state::Store::open_temporary(std::sync::Arc::new(clock.clone()))
        .await
        .unwrap();
    let mut b = builder();
    b.control = Some(std::sync::Arc::new(Panics(
        sfd_api::testing::FakeControlPlane::new(store.clone(), tenant()),
    )));
    let s = b.start_with(store, clock).await;
    let auth = Auth::Session(s.setup().await);
    let r = s.get("/v1/coverage", &auth).await;
    assert_eq!(r.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(r.json()["code"], "internal");
    assert!(r.json()["request_id"].as_str().unwrap().starts_with("req_"));
    assert!(!r.text.contains("deadbeef") && !r.text.contains("secret-internal"));
    assert_eq!(
        r.header("content-security-policy").as_deref(),
        Some(sfd_api::middleware::CSP_API)
    );
    let r = s
        .post("/v1/diagnostics/synthetic-finding", &auth, json!({}))
        .await;
    assert_eq!(r.status, StatusCode::NOT_IMPLEMENTED);
    assert_eq!(r.json()["code"], "not_supported");
    let r = s.get("/v1/sources/types", &auth).await;
    assert_eq!(r.json()["items"], json!([]));
    assert_eq!(s.get("/v1/findings", &auth).await.status, StatusCode::OK);
}

#[tokio::test]
async fn every_paginated_route_accepts_limit_and_cursor() {
    let doc = sfd_api::openapi::document();
    let mut n = 0;
    for (path, ops) in doc["paths"].as_object().unwrap() {
        for (method, op) in ops.as_object().unwrap() {
            let Some(r) =
                op["responses"]["200"]["content"]["application/json"]["schema"]["$ref"].as_str()
            else {
                continue;
            };
            let name = r.trim_start_matches("#/components/schemas/");
            let props = &doc["components"]["schemas"][name]["properties"];
            if props.get("next_cursor").is_none() {
                continue;
            }
            n += 1;
            let params: Vec<&str> = op["parameters"]
                .as_array()
                .map(|a| a.iter().filter_map(|p| p["name"].as_str()).collect())
                .unwrap_or_default();
            assert!(
                params.contains(&"limit") && params.contains(&"cursor"),
                "{method} {path}"
            );
        }
    }
    assert!(n >= 13, "{n}");
}

#[tokio::test]
async fn findings_sort_by_severity_filter_by_confidence_and_origin() {
    let s = server().await;
    let auth = Auth::Session(s.setup().await);
    let sevs = [
        "info", "critical", "low", "high", "medium", "critical", "high",
    ];
    for (i, sev) in sevs.iter().enumerate() {
        let mut f = finding(&format!("fnd_s{i}"), &format!("k:s{i}"));
        f.severity = serde_json::from_value(json!(sev)).unwrap();
        f.created_at = t0() + chrono::Duration::seconds(i as i64);
        if i % 2 == 0 {
            f.confidence =
                serde_json::from_value(json!({"level": "low", "calibrated": false})).unwrap();
        }
        let mut tx = s.store.begin_write().await.unwrap();
        Findings::create(&mut tx, &tenant(), &f).await.unwrap();
        tx.commit().await.unwrap();
    }
    let mut seen = Vec::new();
    let mut cursor: Option<String> = None;
    loop {
        let path = match &cursor {
            Some(c) => format!("/v1/findings?sort=severity_desc&limit=2&cursor={c}"),
            None => "/v1/findings?sort=severity_desc&limit=2".into(),
        };
        let page = s.get(&path, &auth).await.json();
        for i in page["items"].as_array().unwrap() {
            seen.push((
                i["severity"].as_str().unwrap().to_owned(),
                i["finding_id"].as_str().unwrap().to_owned(),
            ));
        }
        match page["next_cursor"].as_str() {
            Some(c) => cursor = Some(c.to_owned()),
            None => break,
        }
    }
    let order: Vec<&str> = seen.iter().map(|(s, _)| s.as_str()).collect();
    assert_eq!(
        order,
        [
            "critical", "critical", "high", "high", "medium", "low", "info"
        ]
    );
    assert_eq!(seen[0].1, "fnd_s5");
    let r = s
        .get("/v1/findings?confidence=low&limit=10", &auth)
        .await
        .json();
    let ids: Vec<&str> = r["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["finding_id"].as_str().unwrap())
        .collect();
    assert_eq!(ids.len(), 4);
    assert!(r["next_cursor"].is_null());
    let r = s
        .get("/v1/findings?confidence=low&limit=1", &auth)
        .await
        .json();
    assert!(r["next_cursor"].is_string());
    let r = s
        .get("/v1/findings?severity=high&sort=severity_desc", &auth)
        .await
        .json();
    assert_eq!(r["items"].as_array().unwrap().len(), 2);
    assert_eq!(
        s.get("/v1/findings?confidence=certain", &auth).await.status,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    let d = s.get("/v1/findings/fnd_s1", &auth).await.json();
    assert_eq!(d["origin"]["initial_severity"], "critical");
    assert_eq!(d["origin"]["initial_confidence"]["level"], "medium");
    assert!(!d["origin"]["limitations"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn catalogues_display_synthetic_check_and_coverage_kinds() {
    let s = server().await;
    let admin = s.setup().await;
    let viewer = Auth::Session(s.user(&admin, "vic", "viewer").await);
    let auth = Auth::Session(admin.clone());
    let r = s.get("/v1/packs/display", &viewer).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(
        r.json()["items"][0]["display"]["entity_types"]["host"],
        "Host"
    );
    assert!(r.json()["items"][0].get("config").is_none());
    assert_eq!(
        s.get("/v1/packs", &viewer).await.status,
        StatusCode::FORBIDDEN
    );
    let t = s.get("/v1/sources/types", &auth).await.json();
    assert_eq!(t["items"][0]["type"], "jsonl");
    let t = s.get("/v1/outputs/types", &auth).await.json();
    assert_eq!(t["items"][0]["secret_fields"][0], "/signing_key");
    let cov = s.get("/v1/coverage", &viewer).await.json();
    assert_eq!(
        cov["coverage"]["plugins"][0]["required_kinds"][0],
        "network.flow"
    );
    let ov = s.get("/v1/overview", &viewer).await;
    assert_eq!(ov.status, StatusCode::OK);
    let r = s
        .post("/v1/diagnostics/synthetic-finding", &auth, json!({}))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let id = r.json()["finding_id"].as_str().unwrap().to_owned();
    let f = s.get(&format!("/v1/findings/{id}"), &auth).await.json();
    assert_eq!(f["finding"]["type"], "sfd.synthetic_test");
    assert!(
        f["finding"]["title"]
            .as_str()
            .unwrap()
            .starts_with("[SYNTHETIC TEST]")
    );
    assert_eq!(f["origin"]["created_by"]["component"], "synthetic-check");
    assert_eq!(
        s.post("/v1/diagnostics/synthetic-finding", &viewer, json!({}))
            .await
            .status,
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn audit_filters_return_full_pages() {
    let s = server().await;
    let admin = s.setup().await;
    let auth = Auth::Session(admin.clone());
    s.seed_finding("fnd_a", "k:a").await;
    for _ in 0..30 {
        s.post(
            "/v1/findings/fnd_a/feedback",
            &auth,
            json!({"verdict": "unsure"}),
        )
        .await;
        s.get("/v1/users", &auth).await;
    }
    let p = s
        .get("/v1/audit?action=finding.feedback&limit=10", &auth)
        .await
        .json();
    assert_eq!(p["items"].as_array().unwrap().len(), 10);
    let c = p["next_cursor"].as_str().unwrap();
    let p2 = s
        .get(
            &format!("/v1/audit?action=finding.feedback&limit=25&cursor={c}"),
            &auth,
        )
        .await
        .json();
    assert_eq!(p2["items"].as_array().unwrap().len(), 20);
    assert!(p2["next_cursor"].is_null());
    let p = s
        .get(
            "/v1/audit?target=/v1/findings/fnd_a/feedback&limit=5",
            &auth,
        )
        .await
        .json();
    assert_eq!(p["items"].as_array().unwrap().len(), 5);
    assert!(p["head_seq"].as_u64().unwrap() > 60);
}

#[tokio::test]
async fn login_failure_timing_is_equalised() {
    let s = server().await;
    let admin = s.setup().await;
    s.user(&admin, "tina", "viewer").await;
    let mut unknown = Vec::new();
    let mut known = Vec::new();
    for i in 0..12 {
        // Unlock between rounds so the real user never locks.
        let t = Instant::now();
        s.login(&format!("ghost{i}"), "wrong password here").await;
        unknown.push(t.elapsed());
        let t = Instant::now();
        s.login("tina", "wrong password here").await;
        known.push(t.elapsed());
        if i % 4 == 3 {
            s.advance(chrono::Duration::hours(2));
        }
    }
    unknown.sort();
    known.sort();
    let (mu, mk) = (unknown[6].as_secs_f64(), known[6].as_secs_f64());
    eprintln!(
        "median unknown {:.3} ms, known {:.3} ms",
        mu * 1e3,
        mk * 1e3
    );
    let ratio = if mu > mk { mu / mk } else { mk / mu };
    assert!(ratio < 3.0, "unknown {mu} vs known {mk}");
    assert!(audit_count(&s, "auth.login_refused", None).await >= 1);
}

#[tokio::test]
async fn synthetic_findings_are_excluded_by_default_and_flagged() {
    let s = server().await;
    let auth = Auth::Session(s.setup().await);
    s.seed_finding("fnd_real", "k:real").await;
    let r = s
        .post("/v1/diagnostics/synthetic-finding", &auth, json!({}))
        .await;
    let synth = r.json()["finding_id"].as_str().unwrap().to_owned();
    let ids = |v: &Value| -> Vec<String> {
        v["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| i["finding_id"].as_str().unwrap().to_owned())
            .collect()
    };
    let l = s.get("/v1/findings", &auth).await.json();
    assert_eq!(ids(&l), ["fnd_real"]);
    assert_eq!(l["items"][0]["synthetic"], false);
    let l = s
        .get("/v1/findings?include_synthetic=true", &auth)
        .await
        .json();
    assert_eq!(ids(&l).len(), 2);
    let item = l["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["finding_id"] == synth.as_str())
        .unwrap()
        .clone();
    assert_eq!(item["synthetic"], true);
    let l = s.get("/v1/findings?pack=sfd-test", &auth).await.json();
    assert_eq!(ids(&l), std::slice::from_ref(&synth));
    assert_eq!(
        s.get("/v1/findings?include_synthetic=maybe", &auth)
            .await
            .status,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    let d = s.get(&format!("/v1/findings/{synth}"), &auth).await.json();
    assert_eq!(d["synthetic"], true);
    let o = s.get("/v1/overview", &auth).await.json();
    let total: u64 = o["status_counts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["count"].as_u64().unwrap())
        .sum();
    assert_eq!(total, 1);
    assert_eq!(o["open_by_severity"]["info"], 0);
    let recent: Vec<&str> = o["recent_findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["finding_id"].as_str().unwrap())
        .collect();
    assert_eq!(recent, ["fnd_real"]);
    let opened: u64 = o["findings_over_time"]
        .as_array()
        .unwrap()
        .iter()
        .map(|b| b["counts"]["info"].as_u64().unwrap())
        .sum();
    assert_eq!(opened, 0);
}
