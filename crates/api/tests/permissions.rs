//! Per-caller permissions in the session and capabilities responses agree with what the middleware
//! actually enforces, for every role and token scope and both access configurations.

mod common;

use common::*;
use reqwest::{Method, StatusCode};
use serde_json::Value;
use sfd_api::permissions::PERMISSIONS;
use sfd_api::routes::route_table;

async fn allowed(s: &TestServer, auth: &Auth, operation_id: &str) -> bool {
    let route = route_table()
        .into_iter()
        .find(|r| r.operation_id == operation_id)
        .unwrap();
    let mut path = route.path.to_owned();
    while let Some(start) = path.find('{') {
        let end = path[start..].find('}').unwrap() + start;
        path.replace_range(start..=end, "zz-missing");
    }
    let method = Method::from_bytes(route.method.as_str().as_bytes()).unwrap();
    let mut req = s
        .client
        .request(method.clone(), format!("{}{}", s.base, path));
    match auth {
        Auth::Session(x) => {
            req = req
                .header("cookie", &x.cookie)
                .header("x-csrf-token", &x.csrf)
        }
        Auth::Bearer(t) => req = req.header("authorization", format!("Bearer {t}")),
        _ => unreachable!(),
    }
    if method != Method::GET {
        req = req
            .header("content-type", "application/json")
            .header("if-match", "\"0\"")
            .body("{}");
    }
    let r = req.send().await.unwrap();
    let status = r.status();
    drop(r);
    assert_ne!(status, StatusCode::UNAUTHORIZED, "{operation_id}");
    status != StatusCode::FORBIDDEN
}

async fn check(s: &TestServer, who: &str, auth: &Auth, permissions: &Value, features: &Value) {
    assert_eq!(
        permissions.as_object().unwrap().len(),
        PERMISSIONS.len(),
        "{permissions}"
    );
    for (name, ops) in PERMISSIONS {
        let mut all = true;
        for op in *ops {
            all &= allowed(s, auth, op).await;
        }
        assert_eq!(
            permissions[*name].as_bool().unwrap(),
            all,
            "{who}: permission {name} (operations {ops:?}) disagrees with the server; \
             features {features}"
        );
    }
}

async fn matrix(s: &TestServer, admin: &Session) {
    let admin = admin.clone();
    let mut callers: Vec<(String, Auth)> = Vec::new();
    for role in ["viewer", "operator", "administrator"] {
        let session = if role == "administrator" {
            s.user(&admin, "ada2", role).await
        } else {
            s.user(&admin, &format!("{role}1"), role).await
        };
        callers.push((format!("{role} session"), Auth::Session(session)));
    }
    for scopes in [
        &["read_findings"][..],
        &["read_all"],
        &["operate"],
        &["admin"],
        &["read_all", "operate"],
    ] {
        callers.push((
            format!("token {scopes:?}"),
            Auth::Bearer(s.token(&admin, scopes).await),
        ));
    }
    for (who, auth) in &callers {
        let caps = s.get("/v1/capabilities", auth).await;
        assert_eq!(caps.status, StatusCode::OK, "{who}");
        let caps = caps.json();
        for f in ["event_tail", "escalations", "investigations", "inference"] {
            assert_eq!(caps["features"][f], true, "{f}");
        }
        check(s, who, auth, &caps["permissions"], &caps["features"]).await;
        if let Auth::Session(_) = auth {
            let session = s.get("/v1/auth/session", auth).await.json();
            assert_eq!(
                session["capabilities"]["permissions"], caps["permissions"],
                "{who}"
            );
        }
    }
}

#[tokio::test]
async fn permissions_match_the_access_matrix_by_default() {
    let s = server().await;
    let admin = s.setup().await;
    let viewer = Auth::Session(s.user(&admin, "vic", "viewer").await);
    let caps = s.get("/v1/capabilities", &viewer).await.json();
    assert_eq!(caps["features"]["event_tail"], true);
    assert_eq!(caps["permissions"]["open_event_tail"], false);
    assert_eq!(caps["permissions"]["triage_findings"], false);
    for feature in ["incidents", "knowledge", "cases"] {
        assert_eq!(caps["features"][feature], true, "{feature}");
    }
    assert_eq!(caps["permissions"]["write_knowledge"], false);
    let op = Auth::Session(s.user(&admin, "olga", "operator").await);
    let caps = s.get("/v1/auth/session", &op).await.json()["capabilities"].clone();
    assert_eq!(caps["permissions"]["open_event_tail"], true);
    assert_eq!(caps["permissions"]["triage_findings"], true);
    assert_eq!(caps["permissions"]["approve_escalations"], false);
    assert_eq!(caps["permissions"]["administer_configuration"], false);
    assert_eq!(caps["permissions"]["write_knowledge"], true);
    matrix(&s, &admin).await;
}

#[tokio::test]
async fn permissions_follow_the_configured_roles() {
    let mut b = builder();
    b.config.approval_role = sfd_state::Role::Operator;
    b.config.tail.role = sfd_state::Role::Viewer;
    let s = b.start().await;
    let admin = s.setup().await;
    let viewer = Auth::Session(s.user(&admin, "vic", "viewer").await);
    let caps = s.get("/v1/capabilities", &viewer).await.json();
    assert_eq!(caps["permissions"]["open_event_tail"], true);
    let op = Auth::Session(s.user(&admin, "olga", "operator").await);
    let caps = s.get("/v1/capabilities", &op).await.json();
    assert_eq!(caps["permissions"]["approve_escalations"], true);
    matrix(&s, &admin).await;
}

#[tokio::test]
async fn unavailable_features_grant_no_permission() {
    let mut b = builder();
    b.with_analysis = false;
    let s = b.start().await;
    let admin = s.setup().await;
    let caps = s
        .get("/v1/capabilities", &Auth::Session(admin))
        .await
        .json();
    assert_eq!(caps["features"]["investigations"], false);
    assert_eq!(caps["permissions"]["start_investigations"], false);
    assert_eq!(caps["permissions"]["approve_escalations"], false);
    assert_eq!(caps["permissions"]["read_inference_configuration"], false);
    assert_eq!(caps["permissions"]["administer_configuration"], true);
}
