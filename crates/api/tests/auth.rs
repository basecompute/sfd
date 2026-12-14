//! Setup, sessions, passwords, users and tokens.

mod common;

use common::*;
use reqwest::{Method, StatusCode};
use serde_json::json;
use sfd_api::SetupToken;
use sfd_state::{AuditLog, Sessions, Users};

#[tokio::test]
async fn setup_status_then_setup_once() {
    let s = server().await;
    let r = s.get("/v1/setup", &Auth::None).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.json()["setup_complete"], false);
    assert_eq!(r.json()["setup_token_required"], true);
    let admin = s.setup().await;
    assert!(admin.cookie.starts_with("sfd_session=sfd_ss_"));
    let r = s.get("/v1/setup", &Auth::None).await;
    assert_eq!(r.json()["setup_complete"], true);
    let r = s
        .post(
            "/v1/setup",
            &Auth::None,
            json!({"username": "other", "password": PASSWORD}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    assert_eq!(r.json()["code"], "setup_complete");
}

#[tokio::test]
async fn concurrent_setup_has_exactly_one_winner() {
    let s = server().await;
    let mut tasks = Vec::new();
    for i in 0..8 {
        let client = s.client.clone();
        let url = format!("{}/v1/setup", s.base);
        tasks.push(tokio::spawn(async move {
            client
                .post(url)
                .json(
                    &json!({"username": format!("admin{i}"), "password": PASSWORD,
                              "setup_token": SETUP_TOKEN}),
                )
                .send()
                .await
                .unwrap()
                .status()
        }));
    }
    let mut created = 0;
    for t in tasks {
        let st = t.await.unwrap();
        if st == StatusCode::CREATED {
            created += 1;
        } else {
            assert_eq!(st, StatusCode::CONFLICT);
        }
    }
    assert_eq!(created, 1);
    let mut db = s.store.read().await.unwrap();
    assert_eq!(
        Users::list(&mut db, &tenant(), None, 100)
            .await
            .unwrap()
            .items
            .len(),
        1
    );
}

#[tokio::test]
async fn non_loopback_without_tls_is_refused() {
    let store = sfd_state::Store::open_temporary(std::sync::Arc::new(
        sfd_contracts::ManualClock::new(t0()),
    ))
    .await
    .unwrap();
    let mut cfg = sfd_api::ApiConfig::new(tenant());
    cfg.listen = "0.0.0.0:8443".parse().unwrap();
    let fake = sfd_api::testing::FakeControlPlane::new(store.clone(), tenant());
    assert!(matches!(
        sfd_api::ApiServer::new(cfg, store, std::sync::Arc::new(fake)),
        Err(sfd_api::ServerConfigError::NonLoopbackWithoutTls(_))
    ));
}

#[tokio::test]
async fn setup_token_checked_on_network_listener() {
    use std::sync::Arc;
    let token = SetupToken::generate();
    let clock = sfd_contracts::ManualClock::new(t0());
    let store = sfd_state::Store::open_temporary(Arc::new(clock.clone()))
        .await
        .unwrap();
    let mut config = sfd_api::ApiConfig::new(tenant());
    config.password = sfd_api::PasswordParams::insecure_for_tests();
    config.rate_limits = generous_limits();
    config.listen = "0.0.0.0:8443".parse().unwrap();
    config.tls = Some(sfd_api::TlsConfig::new(
        concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/cert.pem"),
        concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/key.pem"),
    ));
    config.setup_token = Some(token.clone());
    config.allowed_hosts = vec!["sfd.example.org".into()];
    let fake = sfd_api::testing::FakeControlPlane::new(store.clone(), tenant());
    let server = sfd_api::ApiServer::new(config, store.clone(), Arc::new(fake)).unwrap();
    let app = server.router();
    use tower::ServiceExt;
    let call = |body: serde_json::Value| {
        let app = app.clone();
        async move {
            let req = axum::http::Request::post("/v1/setup")
                .header("host", "sfd.example.org")
                .header("content-type", "application/json")
                .body(axum::body::Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap();
            let resp = app.oneshot(req).await.unwrap();
            let status = resp.status();
            let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
                .await
                .unwrap();
            (
                status,
                serde_json::from_slice::<serde_json::Value>(&bytes).unwrap_or_default(),
            )
        }
    };
    let (st, body) = call(json!({"username": "admin", "password": PASSWORD})).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(body["code"], "setup_token_required");
    let (st, _) =
        call(json!({"username": "admin", "password": PASSWORD, "setup_token": "sfd_setup_wrong"}))
            .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, _) =
        call(json!({"username": "admin", "password": PASSWORD, "setup_token": token.reveal()}))
            .await;
    assert_eq!(st, StatusCode::CREATED);
    let (st, _) =
        call(json!({"username": "admin2", "password": PASSWORD, "setup_token": token.reveal()}))
            .await;
    assert_eq!(st, StatusCode::CONFLICT);
}

#[tokio::test]
async fn login_failure_lockout_and_uniform_responses() {
    let s = server().await;
    let admin = s.setup().await;
    s.user(&admin, "alice", "viewer").await;

    let dummy_before = dummy_runs(&s);
    let unknown = s.login("nobody", "wrong password here").await;
    let wrong = s.login("alice", "wrong password here").await;
    assert_eq!(unknown.status, StatusCode::UNAUTHORIZED);
    assert_eq!(wrong.status, StatusCode::UNAUTHORIZED);
    let strip = |r: &Resp| {
        let mut v = r.json();
        v.as_object_mut().unwrap().remove("request_id");
        v
    };
    assert_eq!(strip(&unknown), strip(&wrong));
    assert!(
        dummy_runs(&s) > dummy_before,
        "the unknown-user path ran a dummy verification"
    );

    for _ in 0..4 {
        assert_eq!(
            s.login("alice", "wrong password here").await.status,
            StatusCode::UNAUTHORIZED
        );
    }
    let locked = s.login("alice", PASSWORD).await;
    assert_eq!(
        locked.status,
        StatusCode::UNAUTHORIZED,
        "locked accounts refuse even the right password"
    );
    assert_eq!(strip(&locked), strip(&unknown));
    s.advance(chrono::Duration::minutes(2));
    assert_eq!(s.login("alice", PASSWORD).await.status, StatusCode::OK);
    let mut db = s.store.read().await.unwrap();
    let audit = AuditLog::list(&mut db, &tenant(), 0, 1000).await.unwrap();
    assert!(audit.iter().any(|r| r.action == "auth.login_failed"));
    assert!(audit.iter().any(|r| r.action == "auth.login_succeeded"));
}

fn dummy_runs(s: &TestServer) -> u64 {
    let _ = s;
    sfd_api::auth::password::DUMMY_VERIFICATIONS.load(std::sync::atomic::Ordering::Relaxed)
}

#[tokio::test]
async fn session_expiry_idle_and_absolute() {
    let s = server().await;
    let admin = s.setup().await;
    let auth = Auth::Session(admin.clone());
    assert_eq!(
        s.get("/v1/auth/session", &auth).await.status,
        StatusCode::OK
    );
    s.advance(chrono::Duration::minutes(31));
    assert_eq!(
        s.get("/v1/auth/session", &auth).await.status,
        StatusCode::UNAUTHORIZED
    );

    let session = s.login_ok(ADMIN, PASSWORD).await;
    let auth = Auth::Session(session);
    for _ in 0..30 {
        s.advance(chrono::Duration::minutes(25));
        let r = s.get("/v1/auth/session", &auth).await;
        if r.status != StatusCode::OK {
            break;
        }
    }
    let r = s.get("/v1/auth/session", &auth).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "absolute expiry");
}

#[tokio::test]
async fn login_rotates_and_logout_revokes() {
    let s = server().await;
    let first = s.setup().await;
    let r = s
        .send(
            Method::POST,
            "/v1/auth/login",
            &Auth::SessionNoCsrf(first.clone()),
            Some(json!({"username": ADMIN, "password": PASSWORD})),
            &[],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    let second = session_from(&r);
    assert_ne!(first.cookie, second.cookie);
    assert_ne!(first.csrf, second.csrf);
    assert_eq!(
        s.get("/v1/auth/session", &Auth::Session(first))
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    let auth = Auth::Session(second.clone());
    let r = s
        .send(Method::POST, "/v1/auth/logout", &auth, None, &[])
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    assert!(r.set_cookie().unwrap().contains("Max-Age=0"));
    assert_eq!(
        s.get("/v1/auth/session", &auth).await.status,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn password_change_revokes_other_sessions() {
    let s = server().await;
    let a = s.setup().await;
    let b = s.login_ok(ADMIN, PASSWORD).await;
    let r = s
        .post("/v1/auth/password", &Auth::Session(a.clone()),
              json!({"current_password": "not the password", "new_password": "another long passphrase"}))
        .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY);
    let r = s
        .post(
            "/v1/auth/password",
            &Auth::Session(a.clone()),
            json!({"current_password": PASSWORD, "new_password": "password1234"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(r.json()["code"], "weak_password");
    let r = s
        .post(
            "/v1/auth/password",
            &Auth::Session(a.clone()),
            json!({"current_password": PASSWORD, "new_password": "another long passphrase"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let fresh = session_from(&r);
    assert_eq!(
        s.get("/v1/auth/session", &Auth::Session(a)).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        s.get("/v1/auth/session", &Auth::Session(b)).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        s.get("/v1/auth/session", &Auth::Session(fresh))
            .await
            .status,
        StatusCode::OK
    );
    assert_eq!(
        s.login(ADMIN, PASSWORD).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        s.login(ADMIN, "another long passphrase").await.status,
        StatusCode::OK
    );
}

#[tokio::test]
async fn cookie_attributes_on_loopback() {
    let s = server().await;
    let r = s
        .post(
            "/v1/setup",
            &Auth::None,
            json!({"username": ADMIN, "password": PASSWORD}),
        )
        .await;
    let c = r.set_cookie().unwrap();
    assert!(c.starts_with("sfd_session=sfd_ss_"), "{c}");
    assert!(c.contains("HttpOnly"));
    assert!(c.contains("SameSite=Strict"));
    assert!(c.contains("Path=/"));
    assert!(!c.contains("Domain"));
    assert!(!c.contains("Secure"), "plain HTTP on loopback");
}

#[tokio::test]
async fn last_administrator_is_protected() {
    let s = server().await;
    let admin = s.setup().await;
    let auth = Auth::Session(admin.clone());
    let me = s.get(&format!("/v1/users/{}", admin.user_id), &auth).await;
    let etag = me.header("etag").unwrap();
    let r = s
        .patch(
            &format!("/v1/users/{}", admin.user_id),
            &auth,
            json!({"role": "viewer"}),
            &etag,
        )
        .await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    assert_eq!(r.json()["code"], "last_administrator");
    let r = s
        .patch(
            &format!("/v1/users/{}", admin.user_id),
            &auth,
            json!({"disabled": true}),
            &etag,
        )
        .await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    let r = s
        .send(
            Method::PATCH,
            &format!("/v1/users/{}", admin.user_id),
            &auth,
            Some(json!({"disabled": false})),
            &[],
        )
        .await;
    assert_eq!(r.status, StatusCode::PRECONDITION_REQUIRED);
    let r = s
        .patch(
            &format!("/v1/users/{}", admin.user_id),
            &auth,
            json!({"password": "yet another passphrase"}),
            "\"99\"",
        )
        .await;
    assert_eq!(r.status, StatusCode::PRECONDITION_FAILED);
    assert_eq!(r.json()["current_version"], 1);
}

#[tokio::test]
async fn users_and_tokens_lifecycle() {
    let s = server().await;
    let admin = s.setup().await;
    let auth = Auth::Session(admin.clone());
    let viewer = s.user(&admin, "vera", "viewer").await;
    let r = s
        .post(
            "/v1/users",
            &auth,
            json!({"username": "VERA", "password": PASSWORD, "role": "viewer"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    assert_eq!(r.json()["code"], "username_taken");
    let r = s.get("/v1/users?limit=1", &auth).await;
    assert_eq!(r.json()["items"].as_array().unwrap().len(), 1);
    let next = r.json()["next_cursor"].as_str().unwrap().to_owned();
    let r2 = s
        .get(&format!("/v1/users?limit=1&cursor={next}"), &auth)
        .await;
    assert_ne!(
        r.json()["items"][0]["user_id"],
        r2.json()["items"][0]["user_id"]
    );

    let u = s.get(&format!("/v1/users/{}", viewer.user_id), &auth).await;
    let r = s
        .patch(
            &format!("/v1/users/{}", viewer.user_id),
            &auth,
            json!({"disabled": true}),
            &u.header("etag").unwrap(),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(
        s.get("/v1/auth/session", &Auth::Session(viewer))
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );

    let r = s
        .post(
            "/v1/tokens",
            &auth,
            json!({"name": "ci", "scopes": ["read_findings"]}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED);
    let secret = r.json()["secret"].as_str().unwrap().to_owned();
    assert!(secret.starts_with("sfd_st_") && secret.len() == 7 + 64);
    let id = r.json()["token"]["token_id"].as_str().unwrap().to_owned();
    let list = s.get("/v1/tokens", &auth).await;
    assert!(!list.text.contains(&secret));
    let bearer = Auth::Bearer(secret.clone());
    assert_eq!(s.get("/v1/findings", &bearer).await.status, StatusCode::OK);
    let r = s
        .send(
            Method::DELETE,
            &format!("/v1/tokens/{id}"),
            &auth,
            None,
            &[],
        )
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    assert_eq!(
        s.get("/v1/findings", &bearer).await.status,
        StatusCode::UNAUTHORIZED
    );
    let db = std::fs::read(s.store.path()).unwrap();
    assert!(!db.windows(secret.len()).any(|w| w == secret.as_bytes()));
    let mut conn = s.store.read().await.unwrap();
    assert!(
        Sessions::get_valid(&mut conn, &tenant(), b"0123456789abcdef")
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn tls_cookie_attributes_and_hsts() {
    use std::sync::Arc;
    let mut b = builder();
    b.config.tls = Some(sfd_api::TlsConfig::new(
        concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/cert.pem"),
        concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/key.pem"),
    ));
    let s = b.start().await;
    let body = serde_json::to_vec(
        &json!({"username": ADMIN, "password": PASSWORD, "setup_token": SETUP_TOKEN}),
    )
    .unwrap();
    let req = format!(
        "POST /v1/setup HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let mut raw = req.into_bytes();
    raw.extend_from_slice(&body);
    let text = tls_request(s.addr, &raw).await;
    assert!(text.starts_with("HTTP/1.1 201"), "{text}");
    let lower = text.to_ascii_lowercase();
    let cookie = lower
        .lines()
        .find(|l| l.starts_with("set-cookie:"))
        .unwrap();
    assert!(cookie.contains("__host-sfd_session=sfd_ss_"), "{cookie}");
    assert!(cookie.contains("secure"));
    assert!(cookie.contains("httponly"));
    assert!(cookie.contains("samesite=strict"));
    assert!(lower.contains("strict-transport-security: max-age=31536000"));
    let _ = Arc::new(());
}

pub async fn tls_request(addr: std::net::SocketAddr, raw: &[u8]) -> String {
    use rustls_pki_types::pem::PemObject;
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let cert = rustls_pki_types::CertificateDer::from_pem_file(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/cert.pem"
    ))
    .unwrap();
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
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let name = rustls_pki_types::ServerName::try_from("localhost").unwrap();
    let mut tls = connector.connect(name, tcp).await.unwrap();
    tls.write_all(raw).await.unwrap();
    let mut out = Vec::new();
    let _ = tls.read_to_end(&mut out).await;
    String::from_utf8_lossy(&out).into_owned()
}
