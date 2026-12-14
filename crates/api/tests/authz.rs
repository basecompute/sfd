//! Authorisation generated from the route table: every route × every role and token scope, CSRF on
//! every state-changing route, denial audit.

mod common;

use common::*;
use reqwest::{Method, StatusCode};
use serde_json::json;
use sfd_api::access::Access;
use sfd_api::routes::{RouteKind, route_table};
use sfd_state::{AuditLog, Role, TokenScope};

fn concrete(path: &str) -> String {
    path.replace("{id}", "x_unknown")
        .replace("{type}", "host")
        .replace("{revision}", "999")
}

fn method(m: &axum::http::Method) -> Method {
    Method::from_bytes(m.as_str().as_bytes()).unwrap()
}

async fn call(s: &TestServer, r: &sfd_api::routes::RouteDef, auth: &Auth) -> StatusCode {
    let path = concrete(r.path);
    let m = method(&r.method);
    if r.kind == RouteKind::Stream {
        // Only the status matters; do not wait for the body.
        let mut req = s.client.get(format!("{}{}", s.base, path));
        match auth {
            Auth::Session(x) | Auth::SessionNoCsrf(x) => req = req.header("cookie", &x.cookie),
            Auth::Bearer(t) => req = req.header("authorization", format!("Bearer {t}")),
            Auth::None => {}
        }
        return req.send().await.unwrap().status();
    }
    let body = r.is_unsafe().then(|| json!({}));
    s.send(m, &path, auth, body, &[("if-match", "\"1\"")])
        .await
        .status
}

#[tokio::test]
async fn every_route_times_every_role_and_scope() {
    let s = server().await;
    let admin = s.setup().await;
    let scopes = [
        TokenScope::Ingest,
        TokenScope::ReadFindings,
        TokenScope::ReadAll,
        TokenScope::Operate,
        TokenScope::Admin,
        TokenScope::Metrics,
    ];
    let mut tokens = Vec::new();
    for sc in scopes {
        tokens.push((sc, s.token(&admin, &[sc.as_str()]).await));
    }
    for (name, role) in [("viewer1", "viewer"), ("operator1", "operator")] {
        s.user(&admin, name, role).await;
    }
    let mut checked = 0;
    for r in route_table() {
        let st = call(&s, &r, &Auth::None).await;
        if r.access.is_public() {
            assert!(
                st != StatusCode::UNAUTHORIZED && st != StatusCode::FORBIDDEN,
                "{} anonymous: {st}",
                r.operation_id
            );
        } else {
            assert_eq!(st, StatusCode::UNAUTHORIZED, "{} anonymous", r.operation_id);
        }
        for (user, role) in [
            ("viewer1", Role::Viewer),
            ("operator1", Role::Operator),
            (ADMIN, Role::Administrator),
        ] {
            let sess = s.login_ok(user, PASSWORD).await;
            let st = call(&s, &r, &Auth::Session(sess)).await;
            let allowed = r.access.allows_role(role);
            if allowed {
                assert!(
                    st != StatusCode::UNAUTHORIZED && st != StatusCode::FORBIDDEN,
                    "{} as {role:?} should be allowed, got {st}",
                    r.operation_id
                );
            } else {
                assert!(
                    st == StatusCode::UNAUTHORIZED || st == StatusCode::FORBIDDEN,
                    "{} as {role:?} should be denied, got {st}",
                    r.operation_id
                );
            }
            checked += 1;
        }
        for (scope, secret) in &tokens {
            let st = call(&s, &r, &Auth::Bearer(secret.clone())).await;
            let allowed = r.access.allows_scopes([*scope].iter());
            if allowed {
                assert!(
                    st != StatusCode::UNAUTHORIZED && st != StatusCode::FORBIDDEN,
                    "{} with {scope:?} should be allowed, got {st}",
                    r.operation_id
                );
            } else {
                assert!(
                    st == StatusCode::UNAUTHORIZED || st == StatusCode::FORBIDDEN,
                    "{} with {scope:?} should be denied, got {st}",
                    r.operation_id
                );
            }
            if *scope == TokenScope::Ingest && !r.access.is_public() && r.access != Access::Ingest {
                assert!(!allowed, "{} accepts an ingest-only token", r.operation_id);
            }
            if *scope == TokenScope::Metrics && !r.access.is_public() {
                assert_eq!(
                    allowed,
                    r.path == "/metrics",
                    "{} with a metrics token",
                    r.operation_id
                );
            }
            checked += 1;
        }
    }
    assert!(checked > 400, "{checked}");
}

#[tokio::test]
async fn csrf_enforced_on_every_state_changing_route() {
    let s = server().await;
    let admin = s.setup().await;
    let other = s.login_ok(ADMIN, PASSWORD).await;
    for r in route_table()
        .into_iter()
        .filter(|r| r.is_unsafe() && !r.access.is_public() && r.access != Access::Ingest)
    {
        let path = concrete(r.path);
        let m = method(&r.method);
        let st = s
            .send(
                m.clone(),
                &path,
                &Auth::SessionNoCsrf(admin.clone()),
                Some(json!({})),
                &[],
            )
            .await;
        assert_eq!(
            st.status,
            StatusCode::FORBIDDEN,
            "{} without CSRF",
            r.operation_id
        );
        assert_eq!(st.json()["code"], "csrf_failed");
        let mut wrong = admin.clone();
        wrong.csrf = "00".repeat(32);
        let st = s
            .send(
                m.clone(),
                &path,
                &Auth::Session(wrong),
                Some(json!({})),
                &[],
            )
            .await;
        assert_eq!(
            st.status,
            StatusCode::FORBIDDEN,
            "{} wrong CSRF",
            r.operation_id
        );
        let mut cross = admin.clone();
        cross.csrf = other.csrf.clone();
        let st = s
            .send(
                m.clone(),
                &path,
                &Auth::Session(cross),
                Some(json!({})),
                &[],
            )
            .await;
        assert_eq!(
            st.status,
            StatusCode::FORBIDDEN,
            "{} cross-session CSRF",
            r.operation_id
        );
        let st = s
            .send(
                m.clone(),
                &path,
                &Auth::Session(admin.clone()),
                Some(json!({})),
                &[("origin", "https://evil.example")],
            )
            .await;
        assert_eq!(
            st.status,
            StatusCode::FORBIDDEN,
            "{} cross-origin",
            r.operation_id
        );
    }
    let origin = s.base.clone();
    let r = s
        .send(
            Method::POST,
            "/v1/tokens",
            &Auth::Session(admin.clone()),
            Some(json!({"name": "x", "scopes": ["read_all"]})),
            &[("origin", origin.as_str())],
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED);
    let r = s
        .send(
            Method::POST,
            "/v1/auth/login",
            &Auth::None,
            Some(json!({"username": ADMIN, "password": PASSWORD})),
            &[("sec-fetch-site", "cross-site")],
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn malformed_and_unknown_credentials_are_401() {
    let s = server().await;
    let admin = s.setup().await;
    for h in [
        "Bearer nope",
        "Basic YWRtaW46eA==",
        "Bearer sfd_st_0000000000000000000000000000000000000000000000000000000000000000",
    ] {
        let r = s
            .send(
                Method::GET,
                "/v1/findings",
                &Auth::None,
                None,
                &[("authorization", h)],
            )
            .await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{h}");
    }
    let r = s
        .send(
            Method::GET,
            "/v1/findings",
            &Auth::SessionNoCsrf(admin),
            None,
            &[("authorization", "Bearer nope")],
        )
        .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    let r = s
        .send(
            Method::GET,
            "/v1/findings",
            &Auth::None,
            None,
            &[("cookie", "sfd_session=garbage")],
        )
        .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn denials_are_audited_with_a_bound() {
    let s = server().await;
    let admin = s.setup().await;
    let viewer = s.user(&admin, "v", "viewer").await;
    for _ in 0..200 {
        let r = s.get("/v1/users", &Auth::Session(viewer.clone())).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN);
        let r = s.get(&format!("/v1/audit?x={}", 1), &Auth::None).await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    }
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let mut db = s.store.read().await.unwrap();
    let all = AuditLog::list(&mut db, &tenant(), 0, 1000).await.unwrap();
    let denied: Vec<_> = all.iter().filter(|r| r.action == "api.denied").collect();
    assert!(!denied.is_empty());
    assert!(
        denied.len() <= 4,
        "denials are deduplicated per caller/operation/reason: {}",
        denied.len()
    );
    assert!(
        denied
            .iter()
            .any(|r| r.actor == format!("user:{}", viewer.user_id))
    );
    s.mono.advance(std::time::Duration::from_secs(61));
    s.get("/v1/users", &Auth::Session(viewer.clone())).await;
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    let all = AuditLog::list(&mut db, &tenant(), 0, 1000).await.unwrap();
    let last = all.iter().rev().find(|r| r.action == "api.denied").unwrap();
    assert!(last.detail["suppressed"].as_u64().unwrap() > 300);
}

#[tokio::test]
async fn ingest_route_and_authorizer() {
    use axum::routing::post;
    let ingest = axum::Router::new().route(
        "/v1/events",
        post(|| async { (StatusCode::ACCEPTED, "{\"accepted\":1}") }),
    );
    let mut b = builder();
    b.ingest = Some(ingest);
    let s = b.start().await;
    let admin = s.setup().await;
    let ingest_token = s.token(&admin, &["ingest"]).await;
    let read_token = s.token(&admin, &["read_all"]).await;
    let r = s
        .post(
            "/v1/events",
            &Auth::Bearer(ingest_token.clone()),
            json!({"x": 1}),
        )
        .await;
    assert_eq!(r.status, StatusCode::ACCEPTED, "{}", r.text);
    let r = s
        .post("/v1/events", &Auth::Bearer(read_token), json!({"x": 1}))
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = s
        .post("/v1/events", &Auth::Session(admin), json!({"x": 1}))
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = s
        .get("/v1/findings", &Auth::Bearer(ingest_token.clone()))
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);

    use sfd_ingest::auth::{IngestAuthorizer, PushRequestInfo, PushTransport};
    let authz = sfd_api::ServiceTokenAuthorizer::new(s.store.clone(), tenant());
    assert!(authz.authenticates());
    let source = sfd_contracts::SourceId::new("otlp").unwrap();
    let mut headers = axum::http::HeaderMap::new();
    let t = tenant();
    let info = PushRequestInfo {
        transport: PushTransport::OtlpGrpc,
        tenant_id: &t,
        source_id: &source,
        headers: &headers,
    };
    assert!(authz.authorize(&info).await.is_err());
    headers.insert(
        "authorization",
        format!("Bearer {ingest_token}").parse().unwrap(),
    );
    let info = PushRequestInfo {
        transport: PushTransport::OtlpGrpc,
        tenant_id: &t,
        source_id: &source,
        headers: &headers,
    };
    assert!(authz.authorize(&info).await.is_ok());
}
