//! Test harness: a real server on an ephemeral loopback port, a real temporary store, the fake
//! control plane, a manual clock and a manual monotonic clock.

#![allow(dead_code)]

use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, TimeZone, Utc};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use sfd_api::control::ControlPlane;
use sfd_api::limits::ManualMonotonic;
use sfd_api::testing::FakeControlPlane;
use sfd_api::{
    ApiConfig, ApiServer, AssetSource, PasswordParams, Rate, RateLimitConfig, ServerOptions,
    StreamConfig,
};
use sfd_contracts::{Finding, ManualClock, SharedClock, TenantId};
use sfd_state::{Findings, Store};
use tokio_util::sync::CancellationToken;

pub const ADMIN: &str = "admin";
pub const PASSWORD: &str = "correct horse battery staple";
pub const SETUP_TOKEN: &str = "sfd_setup_test_token_0123456789abcdef0123456789";

pub fn t0() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 12, 6, 0, 0).unwrap()
}

pub fn tenant() -> TenantId {
    TenantId::new("tenant_a").unwrap()
}

pub struct TestServer {
    pub base: String,
    pub addr: std::net::SocketAddr,
    pub store: Store,
    pub clock: ManualClock,
    pub mono: Arc<ManualMonotonic>,
    pub fake: FakeControlPlane,
    pub shutdown: CancellationToken,
    pub client: reqwest::Client,
    pub faults: Arc<sfd_api::write::Faults>,
    pub analysis: sfd_api::testing::FakeAnalysisPlane,
    pub tls: Option<sfd_api::TlsReloader>,
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.shutdown.cancel();
    }
}

pub struct Builder {
    pub config: ApiConfig,
    pub assets: AssetSource,
    pub ingest: Option<axum::Router>,
    pub control: Option<Arc<dyn ControlPlane>>,
    pub with_analysis: bool,
}

pub fn generous_limits() -> RateLimitConfig {
    RateLimitConfig {
        per_ip: Rate::new(100_000, 100_000),
        per_identity: Rate::new(100_000, 100_000),
        auth_per_ip: Rate::new(100_000, 100_000),
        auth_per_username: Rate::new(100_000, 100_000),
        expensive_per_identity: Rate::new(100_000, 100_000),
        max_keys: 10_000,
    }
}

pub fn builder() -> Builder {
    let mut config = ApiConfig::new(tenant());
    config.password = PasswordParams::insecure_for_tests();
    config.rate_limits = generous_limits();
    config.setup_token = Some(sfd_api::SetupToken::from_configured(SETUP_TOKEN).unwrap());
    config.stream = StreamConfig {
        heartbeat: Duration::from_millis(300),
        poll_interval: Duration::from_millis(50),
        client_buffer: 64,
        max_per_identity: 4,
        max_total: 64,
        slow_client_timeout: Duration::from_secs(2),
    };
    Builder {
        config,
        assets: AssetSource::none(),
        ingest: None,
        control: None,
        with_analysis: true,
    }
}

impl Builder {
    pub async fn start(self) -> TestServer {
        let clock = ManualClock::new(t0());
        let shared: SharedClock = Arc::new(clock.clone());
        let store = Store::open_temporary(shared).await.unwrap();
        self.start_with(store, clock).await
    }

    pub async fn start_with(mut self, store: Store, clock: ManualClock) -> TestServer {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        self.config.listen = addr;
        let fake = FakeControlPlane::new(store.clone(), tenant());
        let control: Arc<dyn ControlPlane> = self
            .control
            .clone()
            .unwrap_or_else(|| Arc::new(fake.clone()));
        let mono = Arc::new(ManualMonotonic::default());
        let tls = self.config.tls.is_some();
        let mut server = ApiServer::with_options(
            self.config,
            store.clone(),
            control,
            ServerOptions {
                assets: Some(self.assets),
                monotonic: Some(mono.clone()),
            },
        )
        .unwrap();
        if let Some(r) = self.ingest {
            server = server.with_ingest(r);
        }
        let analysis = sfd_api::testing::FakeAnalysisPlane::new(store.clone(), tenant());
        if self.with_analysis {
            server = server.with_analysis(Arc::new(analysis.clone()));
        }
        let faults = server.faults();
        let tls_reloader = server.tls_reloader();
        let shutdown = CancellationToken::new();
        let s = shutdown.clone();
        tokio::spawn(async move {
            server.serve(listener, s).await.unwrap();
        });
        let scheme = if tls { "https" } else { "http" };
        TestServer {
            base: format!("{scheme}://{addr}"),
            addr,
            store,
            clock,
            mono,
            fake,
            shutdown,
            client: reqwest::Client::builder().no_proxy().build().unwrap(),
            faults,
            analysis,
            tls: tls_reloader,
        }
    }
}

pub async fn server() -> TestServer {
    builder().start().await
}

#[derive(Clone, Debug)]
pub struct Session {
    pub cookie: String,
    pub csrf: String,
    pub user_id: String,
}

#[derive(Clone, Debug)]
pub enum Auth {
    None,
    Session(Session),
    SessionNoCsrf(Session),
    Bearer(String),
}

pub struct Resp {
    pub status: StatusCode,
    pub headers: reqwest::header::HeaderMap,
    pub text: String,
}

impl Resp {
    pub fn json(&self) -> Value {
        serde_json::from_str(&self.text).unwrap_or(Value::Null)
    }
    pub fn header(&self, name: &str) -> Option<String> {
        self.headers
            .get(name)
            .map(|v| v.to_str().unwrap().to_owned())
    }
    pub fn set_cookie(&self) -> Option<String> {
        self.header("set-cookie")
    }
}

impl TestServer {
    pub async fn send(
        &self,
        method: Method,
        path: &str,
        auth: &Auth,
        body: Option<Value>,
        extra: &[(&str, &str)],
    ) -> Resp {
        let mut req = self
            .client
            .request(method.clone(), format!("{}{}", self.base, path));
        match auth {
            Auth::None => {}
            Auth::Session(s) => {
                req = req
                    .header("cookie", &s.cookie)
                    .header("x-csrf-token", &s.csrf);
            }
            Auth::SessionNoCsrf(s) => {
                req = req.header("cookie", &s.cookie);
            }
            Auth::Bearer(t) => {
                req = req.header("authorization", format!("Bearer {t}"));
            }
        }
        for (k, v) in extra {
            req = req.header(*k, *v);
        }
        let mut body = body;
        if method == Method::POST
            && path == "/v1/setup"
            && let Some(Value::Object(m)) = body.as_mut()
            && !m.contains_key("setup_token")
        {
            m.insert("setup_token".into(), Value::String(SETUP_TOKEN.into()));
        }
        if let Some(b) = body {
            req = req
                .header("content-type", "application/json")
                .body(serde_json::to_vec(&b).unwrap());
        }
        let r = req.send().await.unwrap();
        let status = r.status();
        let headers = r.headers().clone();
        let text = r.text().await.unwrap_or_default();
        let resp = Resp {
            status,
            headers,
            text,
        };
        contract::check(&method, path, &resp);
        resp
    }

    pub async fn get(&self, path: &str, auth: &Auth) -> Resp {
        self.send(Method::GET, path, auth, None, &[]).await
    }

    pub async fn post(&self, path: &str, auth: &Auth, body: Value) -> Resp {
        self.send(Method::POST, path, auth, Some(body), &[]).await
    }

    pub async fn patch(&self, path: &str, auth: &Auth, body: Value, if_match: &str) -> Resp {
        self.send(
            Method::PATCH,
            path,
            auth,
            Some(body),
            &[("if-match", if_match)],
        )
        .await
    }

    pub async fn setup(&self) -> Session {
        let r = self
            .post(
                "/v1/setup",
                &Auth::None,
                json!({"username": ADMIN, "password": PASSWORD}),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
        session_from(&r)
    }

    pub async fn login(&self, username: &str, password: &str) -> Resp {
        self.post(
            "/v1/auth/login",
            &Auth::None,
            json!({"username": username, "password": password}),
        )
        .await
    }

    pub async fn login_ok(&self, username: &str, password: &str) -> Session {
        let r = self.login(username, password).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text);
        session_from(&r)
    }

    pub async fn user(&self, admin: &Session, username: &str, role: &str) -> Session {
        let r = self
            .post(
                "/v1/users",
                &Auth::Session(admin.clone()),
                json!({"username": username, "password": PASSWORD, "role": role}),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
        self.login_ok(username, PASSWORD).await
    }

    pub async fn token(&self, admin: &Session, scopes: &[&str]) -> String {
        let r = self
            .post(
                "/v1/tokens",
                &Auth::Session(admin.clone()),
                if scopes.contains(&"ingest") {
                    json!({"name": format!("t-{}", scopes.join("-")), "scopes": scopes, "sources": ["http", "otlp"]})
                } else {
                    json!({"name": format!("t-{}", scopes.join("-")), "scopes": scopes})
                },
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
        r.json()["secret"].as_str().unwrap().to_owned()
    }

    pub async fn seed_finding(&self, id: &str, dedupe: &str) -> Finding {
        let f = finding(id, dedupe);
        let mut tx = self.store.begin_write().await.unwrap();
        Findings::create(&mut tx, &tenant(), &f).await.unwrap();
        tx.commit().await.unwrap();
        f
    }

    pub fn advance(&self, d: chrono::Duration) {
        self.clock.advance_by(d);
    }
}

pub fn session_from(r: &Resp) -> Session {
    let cookie = r.set_cookie().expect("set-cookie");
    let pair = cookie.split(';').next().unwrap().to_owned();
    let v = r.json();
    Session {
        cookie: pair,
        csrf: v["csrf_token"].as_str().unwrap().to_owned(),
        user_id: v["user"]["user_id"].as_str().unwrap().to_owned(),
    }
}

pub fn finding(id: &str, dedupe: &str) -> Finding {
    let mut v: Value = json!({
        "schema_version": "1.0",
        "finding_id": id,
        "revision": 1,
        "tenant_id": "tenant_a",
        "pack_id": "network-security",
        "type": "security.suspected_data_exfiltration",
        "title": "Unusual outbound data transfer",
        "summary": "Outbound volume materially exceeds the host's baseline.",
        "severity": "high",
        "confidence": {"level": "medium", "calibrated": false},
        "status": "open",
        "entities": [{"type": "host", "id": "host_042"}],
        "first_observed_at": "2026-12-12T05:00:00Z",
        "last_observed_at": "2026-12-12T05:15:00Z",
        "facts": [{"claim": "Outbound volume exceeded the configured baseline.", "evidence_refs": ["ev_001"]}],
        "hypotheses": [],
        "recommended_actions": [],
        "evidence_refs": ["ev_001"],
        "analysis_state": "not_requested",
        "dedupe_key": dedupe,
        "external_refs": [],
        "classification": "internal",
        "created_at": "2026-12-12T05:16:00Z"
    });
    v["finding_id"] = json!(id);
    serde_json::from_value(v).unwrap()
}

pub mod contract {
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock};

    use serde_json::{Value, json};

    fn doc() -> &'static Value {
        static DOC: OnceLock<Value> = OnceLock::new();
        DOC.get_or_init(sfd_api::openapi::document)
    }

    fn matches(template: &str, path: &str) -> bool {
        let t: Vec<&str> = template.split('/').collect();
        let p: Vec<&str> = path.split('/').collect();
        t.len() == p.len()
            && t.iter()
                .zip(&p)
                .all(|(a, b)| (a.starts_with('{') && !b.is_empty()) || a == b)
    }

    pub fn operation(method: &str, path: &str) -> Option<(String, &'static Value)> {
        let paths = doc()["paths"].as_object()?;
        let mut best: Option<(&String, usize)> = None;
        for (template, ops) in paths {
            if ops.get(method).is_some() && matches(template, path) {
                let statics = template.split('/').filter(|s| !s.starts_with('{')).count();
                if best.is_none_or(|(_, n)| statics > n) {
                    best = Some((template, statics));
                }
            }
        }
        best.map(|(t, _)| (t.clone(), &paths[t][method]))
    }

    pub fn check(method: &reqwest::Method, path_and_query: &str, resp: &super::Resp) {
        let path = path_and_query.split('?').next().unwrap_or("");
        if !(path.starts_with("/v1/") || path == "/metrics") {
            return;
        }
        let m = method.as_str().to_ascii_lowercase();
        let Some((template, op)) = operation(&m, path) else {
            return;
        };
        let status = resp.status.as_u16().to_string();
        let declared = &op["responses"][&status];
        assert!(
            declared.is_object(),
            "{method} {template} returned undocumented status {status}: {}",
            resp.text
        );
        let Some(schema) = declared["content"]["application/json"]["schema"].as_object() else {
            return;
        };
        let body: Value = serde_json::from_str(&resp.text).unwrap_or_else(|_| {
            panic!(
                "{method} {template} {status}: body is not JSON: {}",
                resp.text
            )
        });
        let Some(name) = schema
            .get("$ref")
            .and_then(Value::as_str)
            .map(str::to_owned)
        else {
            return;
        };
        static CACHE: OnceLock<Mutex<HashMap<String, jsonschema::Validator>>> = OnceLock::new();
        let mut cache = CACHE
            .get_or_init(Default::default)
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let v = cache.entry(name.clone()).or_insert_with(|| {
            jsonschema::validator_for(&json!({
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "$ref": name,
                "components": doc()["components"],
            }))
            .expect("schema compiles")
        });
        let errors: Vec<String> = v
            .iter_errors(&body)
            .map(|e| format!("{e} at {}", e.instance_path()))
            .collect();
        assert!(
            errors.is_empty(),
            "{method} {template} {status}: {errors:?}"
        );
    }
}
