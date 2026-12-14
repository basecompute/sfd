//! Static serving, security headers, body limits, rate limits, error hygiene.

mod common;

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use common::*;
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use sfd_api::control::*;
use sfd_api::middleware::{CSP_API, CSP_DOCUMENT};
use sfd_api::{AssetSource, Rate};

fn assert_security_headers(r: &Resp, csp: &str) {
    assert_eq!(
        r.header("x-content-type-options").as_deref(),
        Some("nosniff")
    );
    assert_eq!(r.header("referrer-policy").as_deref(), Some("no-referrer"));
    assert_eq!(r.header("x-frame-options").as_deref(), Some("DENY"));
    assert_eq!(r.header("content-security-policy").as_deref(), Some(csp));
    assert!(r.header("x-request-id").unwrap().starts_with("req_"));
    assert!(r.header("access-control-allow-origin").is_none(), "no CORS");
    assert!(
        r.header("strict-transport-security").is_none(),
        "no HSTS without TLS"
    );
}

fn dist() -> AssetSource {
    AssetSource::memory([
        (
            "index.html".to_owned(),
            b"<!doctype html><script type=\"module\" src=\"/assets/app-abc123.js\"></script>"
                .to_vec(),
        ),
        (
            "assets/app-abc123.js".to_owned(),
            format!("console.log({:?});", "x".repeat(4000)).into_bytes(),
        ),
        ("favicon.svg".to_owned(), b"<svg/>".to_vec()),
    ])
}

#[tokio::test]
async fn static_assets_spa_fallback_and_headers() {
    let mut b = builder();
    b.assets = dist();
    let s = b.start().await;
    let r = s.get("/", &Auth::None).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.text.contains("app-abc123.js"));
    assert_eq!(r.header("cache-control").as_deref(), Some("no-cache"));
    assert!(r.header("content-type").unwrap().starts_with("text/html"));
    assert_security_headers(&r, CSP_DOCUMENT);
    let r = s.get("/findings/fnd_1", &Auth::None).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.text.contains("app-abc123.js"));
    let r = s
        .send(
            Method::GET,
            "/assets/app-abc123.js",
            &Auth::None,
            None,
            &[("accept-encoding", "gzip")],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(
        r.header("cache-control").as_deref(),
        Some("public, max-age=31536000, immutable")
    );
    assert!(r.header("content-type").unwrap().contains("javascript"));
    assert_eq!(r.header("content-encoding").as_deref(), Some("gzip"));
    assert_eq!(
        s.get("/favicon.svg", &Auth::None)
            .await
            .header("cache-control")
            .as_deref(),
        Some("no-cache")
    );
    // Missing files are 404, traversal is refused, API paths are never the SPA.
    assert_eq!(
        s.get("/assets/missing.js", &Auth::None).await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        s.get("/../Cargo.toml", &Auth::None).await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        s.get("/%2e%2e/secret.txt", &Auth::None).await.status,
        StatusCode::NOT_FOUND
    );
    let r = s.get("/v1/does-not-exist", &Auth::None).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    assert_eq!(r.json()["code"], "not_found");
    assert_security_headers(&r, CSP_API);
    let r = s
        .send(Method::POST, "/findings", &Auth::None, Some(json!({})), &[])
        .await;
    assert_eq!(r.status, StatusCode::METHOD_NOT_ALLOWED);
}

#[tokio::test]
async fn placeholder_without_dist() {
    let s = server().await;
    let r = s.get("/overview", &Auth::None).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.text.contains("dashboard has not been built"));
    assert!(!r.text.contains("<script"), "the placeholder has no script");
    assert_security_headers(&r, CSP_DOCUMENT);
    assert!(
        sfd_api::AssetSource::none()
            .describe()
            .contains("placeholder")
    );
}

#[tokio::test]
async fn headers_on_every_api_response_type() {
    let s = server().await;
    let admin = s.setup().await;
    let auth = Auth::Session(admin.clone());
    let tok = s.token(&admin, &["read_all"]).await;
    for (path, a) in [
        ("/v1/setup", Auth::None),
        ("/v1/findings", auth.clone()),
        ("/v1/findings", Auth::None),
        ("/v1/openapi.json", Auth::None),
        ("/metrics", Auth::Bearer(tok)),
        ("/v1/users", Auth::Bearer("sfd_st_bad".into())),
    ] {
        let r = s.get(path, &a).await;
        assert_security_headers(&r, CSP_API);
        assert_eq!(
            r.header("cache-control").as_deref(),
            Some("no-store"),
            "{path}"
        );
        if r.status.is_client_error() {
            let v = r.json();
            assert!(
                v["code"].is_string() && v["request_id"].is_string(),
                "{path}: {}",
                r.text
            );
            assert_eq!(
                v["request_id"].as_str(),
                r.header("x-request-id").as_deref()
            );
        }
    }
    let resp = s
        .client
        .get(format!("{}/v1/events/stream", s.base))
        .header("cookie", &admin.cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.headers()["content-security-policy"], CSP_API);
    assert_eq!(resp.headers()["content-type"], "text/event-stream");
    assert!(resp.headers().get("content-encoding").is_none());
}

#[tokio::test]
async fn body_limits_and_strict_json() {
    let s = server().await;
    let admin = s.setup().await;
    let auth = Auth::Session(admin);
    s.seed_finding("fnd_b", "k:b").await;
    let big = json!({"verdict": "unsure", "note": "x".repeat(70 * 1024)});
    let r = s.post("/v1/findings/fnd_b/feedback", &auth, big).await;
    assert_eq!(r.status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(r.json()["code"], "payload_too_large");
    let def = json!({"id": "big", "blob": "y".repeat(200 * 1024)});
    let r = s
        .post(
            "/v1/sources",
            &auth,
            json!({"base_revision": null, "definition": def, "dry_run": true}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let def = json!({"id": "big", "blob": "y".repeat(2 * 1024 * 1024)});
    let r = s
        .post(
            "/v1/sources",
            &auth,
            json!({"base_revision": null, "definition": def, "dry_run": true}),
        )
        .await;
    assert_eq!(r.status, StatusCode::PAYLOAD_TOO_LARGE);
    let r = s
        .send(
            Method::POST,
            "/v1/auth/login",
            &Auth::None,
            None,
            &[("content-type", "text/plain")],
        )
        .await;
    assert_eq!(r.status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    let r = s
        .post(
            "/v1/auth/login",
            &Auth::None,
            json!({"username": "a", "password": "b", "role": "administrator"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY);
    let r = s
        .client
        .post(format!("{}/v1/auth/login", s.base))
        .header("content-type", "application/json")
        .body("{not json")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn rate_limits_with_headers() {
    let mut b = builder();
    b.config.rate_limits.auth_per_username = Rate::new(3, 3);
    b.config.rate_limits.per_ip = Rate::new(400, 400);
    let s = b.start().await;
    s.setup().await;
    let mut last = None;
    for _ in 0..4 {
        last = Some(s.login("someone", "wrong password here").await);
    }
    let r = last.unwrap();
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(r.json()["code"], "rate_limited");
    assert!(r.header("retry-after").is_some());
    s.mono.advance(Duration::from_secs(60));
    assert_eq!(
        s.login("someone", "wrong password here").await.status,
        StatusCode::UNAUTHORIZED
    );
    let r = s.get("/v1/setup", &Auth::None).await;
    assert!(r.header("ratelimit-limit").is_some());
    assert!(r.header("ratelimit-remaining").is_some());
    assert!(r.header("ratelimit-reset").is_some());
    let mut limited = false;
    for _ in 0..500 {
        if s.get("/v1/setup", &Auth::None).await.status == StatusCode::TOO_MANY_REQUESTS {
            limited = true;
            break;
        }
    }
    assert!(limited);
}

const CANARY: &str = "CANARY-7f3e-postgres://admin:hunter2@db/internal";

struct Leaky(sfd_api::testing::FakeControlPlane);

#[async_trait]
impl ControlPlane for Leaky {
    async fn health(&self) -> HealthReport {
        self.0.health().await
    }
    async fn coverage(&self) -> Result<Option<CoverageView>, ControlError> {
        panic!("{CANARY}");
    }
    async fn packs(&self) -> Result<Vec<PackView>, ControlError> {
        Err(ControlError::Internal(CANARY.into()))
    }
    async fn monitors(&self) -> Result<Vec<MonitorView>, ControlError> {
        Err(ControlError::Internal(CANARY.into()))
    }
    async fn sources(&self) -> Result<Vec<SourceView>, ControlError> {
        Ok(vec![SourceView {
            id: "s".into(),
            source_type: "http".into(),
            mode: SourceMode::Live,
            enabled: true,
            state: ComponentState::Running,
            last_event_at: None,
            events_per_second: None,
            lag_seconds: None,
            events_accepted: 0,
            records_rejected: 0,
            restarts: 0,
            failing: false,
            last_error: None,
            kinds: vec![],
            classification: "internal".into(),
            idle: false,
            idle_since: None,
            config: json!({"id": "s", "password": CANARY, "nested": {"api_key": CANARY}}),
        }])
    }
    async fn outputs(&self) -> Result<Vec<OutputView>, ControlError> {
        Err(ControlError::Internal(CANARY.into()))
    }
    async fn validate(&self, p: &ConfigProposal) -> Result<ValidationReport, ControlError> {
        self.0.validate(p).await
    }
    async fn apply(
        &self,
        _p: &ConfigProposal,
        _a: &ChangeAuthor,
    ) -> Result<ApplyOutcome, ControlError> {
        Err(ControlError::Internal(CANARY.into()))
    }
    async fn rollback(
        &self,
        _t: u64,
        _b: u64,
        _a: &ChangeAuthor,
    ) -> Result<ApplyOutcome, ControlError> {
        tokio::time::sleep(Duration::from_secs(5)).await;
        Err(ControlError::Internal(CANARY.into()))
    }
    async fn test_source(
        &self,
        _: &str,
        _: &SourceTestRequest,
        _: &str,
    ) -> Result<SourceTestResult, ControlError> {
        Err(ControlError::Internal(CANARY.into()))
    }
    async fn test_output(&self, _: &str, _: &str) -> Result<OutputTestResult, ControlError> {
        Err(ControlError::Internal(CANARY.into()))
    }
    async fn validate_monitor(
        &self,
        _: &str,
        _: Option<&Value>,
    ) -> Result<MonitorValidation, ControlError> {
        Err(ControlError::Internal(CANARY.into()))
    }
    fn routing(&self) -> sfd_findings::RoutingPolicy {
        self.0.routing()
    }
    fn metrics(&self) -> Vec<MetricFamily> {
        vec![]
    }
    fn subscribe_health(&self) -> tokio::sync::broadcast::Receiver<HealthChange> {
        self.0.subscribe_health()
    }
}

#[tokio::test]
async fn errors_never_leak_internal_details() {
    let clock = sfd_contracts::ManualClock::new(t0());
    let store = sfd_state::Store::open_temporary(Arc::new(clock.clone()))
        .await
        .unwrap();
    let mut b = builder();
    b.control = Some(Arc::new(Leaky(sfd_api::testing::FakeControlPlane::new(
        store.clone(),
        tenant(),
    ))));
    b.config.control_timeout = Duration::from_millis(300);
    let s = b.start_with(store, clock).await;
    let admin = s.setup().await;
    let auth = Auth::Session(admin);
    let mut checked = 0;
    for (m, path, body) in [
        (Method::GET, "/v1/packs", None),
        (Method::GET, "/v1/monitors", None),
        (Method::GET, "/v1/outputs", None),
        (Method::GET, "/v1/coverage", None),
        (Method::GET, "/v1/sources", None),
        (
            Method::POST,
            "/v1/sources",
            Some(json!({"base_revision": null, "definition": {"id": "x"}})),
        ),
        (Method::POST, "/v1/sources/s/test", None),
        (
            Method::POST,
            "/v1/config/revisions/1/rollback",
            Some(json!({"base_revision": 1})),
        ),
    ] {
        let r = s.send(m, path, &auth, body, &[]).await;
        assert!(
            !r.text.contains("CANARY") && !r.text.contains("hunter2"),
            "{path} leaked: {}",
            r.text
        );
        for (_, v) in r.headers.iter() {
            assert!(!v.to_str().unwrap_or("").contains("CANARY"));
        }
        if r.status.is_server_error() {
            let v = r.json();
            assert!(
                v["code"] == "internal" || v["code"] == "timeout",
                "{path}: {}",
                r.text
            );
            assert!(v["request_id"].is_string());
            checked += 1;
        }
    }
    assert!(checked >= 6, "{checked}");
    let src = s.get("/v1/sources", &auth).await.json();
    assert_eq!(src["items"][0]["config"]["password"], "<redacted>");
}
