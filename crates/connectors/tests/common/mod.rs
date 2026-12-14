//! Shared fixtures: local HTTP servers on ephemeral loopback ports, findings, requests and sinks
//! wired to a controllable resolver.

#![allow(dead_code)]

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::http::{HeaderMap, Method, Uri};
use axum::response::Response;
use chrono::{DateTime, TimeZone, Utc};
use futures::future::BoxFuture;
use serde_json::json;
use sfd_connectors::egress::{
    EgressGuard, EgressPolicy, EgressPolicyConfig, EgressRuleConfig, NetworkMode, StaticResolver,
};
use sfd_connectors::{
    AddressClass, InMemorySecretResolver, SecretRef, SinkDeps, WebhookSink, WebhookSinkConfig,
};
use sfd_contracts::{Finding, IdempotencyKey, SinkId, TenantId};
use sfd_plugins::{DeliveryRequest, FindingEventType, OriginMarker};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

pub const SECRET_A: &str = "test-signing-secret-AAAA-0123456789";
pub const SECRET_B: &str = "test-signing-secret-BBBB-9876543210";
pub const HOST: &str = "hooks.test";

#[derive(Debug, Clone)]
pub struct Captured {
    pub method: Method,
    pub path: String,
    pub query: String,
    pub headers: HeaderMap,
    pub body: Bytes,
}

type Responder = Arc<dyn Fn(usize) -> BoxFuture<'static, Response> + Send + Sync>;

#[derive(Clone)]
struct AppState {
    captured: Arc<Mutex<Vec<Captured>>>,
    respond: Responder,
}

pub struct TestServer {
    pub addr: SocketAddr,
    pub captured: Arc<Mutex<Vec<Captured>>>,
}

impl TestServer {
    pub fn requests(&self) -> Vec<Captured> {
        self.captured.lock().unwrap().clone()
    }

    pub fn count(&self) -> usize {
        self.captured.lock().unwrap().len()
    }

    pub fn port(&self) -> u16 {
        self.addr.port()
    }
}

async fn handler(
    State(s): State<AppState>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let n = {
        let mut c = s.captured.lock().unwrap();
        c.push(Captured {
            method,
            path: uri.path().to_owned(),
            query: uri.query().unwrap_or("").to_owned(),
            headers,
            body,
        });
        c.len()
    };
    (s.respond)(n).await
}

pub async fn server<F, Fut>(respond: F) -> TestServer
where
    F: Fn(usize) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = Response> + Send + 'static,
{
    let captured = Arc::new(Mutex::new(Vec::new()));
    let respond: Responder = Arc::new(move |n| Box::pin(respond(n)));
    let state = AppState {
        captured: captured.clone(),
        respond,
    };
    let app = Router::new().fallback(handler).with_state(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    TestServer { addr, captured }
}

pub fn response(status: u16, headers: &[(&str, &str)], body: impl Into<Body>) -> Response {
    let mut b = Response::builder().status(status);
    for (k, v) in headers {
        b = b.header(*k, *v);
    }
    b.body(body.into()).unwrap()
}

pub async fn raw_server<F, Fut>(script: F) -> SocketAddr
where
    F: Fn(tokio::net::TcpStream) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let script = Arc::new(script);
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let script = script.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 64 * 1024];
                let mut read = 0;
                while read < buf.len() {
                    match sock.read(&mut buf[read..]).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => read += n,
                    }
                    if buf[..read].windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                script(sock).await;
            });
        }
    });
    addr
}

pub async fn write_slowly(sock: &mut tokio::net::TcpStream, bytes: &[u8], every_ms: u64) {
    for b in bytes {
        if sock.write_all(&[*b]).await.is_err() {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(every_ms)).await;
    }
}

pub fn now() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 12, 6, 20, 0).unwrap()
}

pub fn finding() -> Finding {
    serde_json::from_value(json!({
        "schema_version": "1.0",
        "finding_id": "fnd_001",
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
        "first_observed_at": "2026-12-12T06:00:00Z",
        "last_observed_at": "2026-12-12T06:15:00Z",
        "facts": [
            {"claim": "Outbound volume exceeded the configured baseline.", "evidence_refs": ["ev_001"]}
        ],
        "hypotheses": [
            {"claim": "Possible unauthorised data transfer", "status": "unconfirmed", "evidence_refs": ["ev_001"]}
        ],
        "recommended_actions": ["Review destination ownership and authorised backup activity."],
        "evidence_refs": ["ev_001"],
        "investigation_id": "inv_001",
        "analysis_state": "pending",
        "dedupe_key": "network-security:host_042:outbound-volume",
        "external_refs": [],
        "classification": "internal",
        "created_at": "2026-12-12T06:16:00Z"
    }))
    .unwrap()
}

pub fn request(f: Finding) -> DeliveryRequest {
    DeliveryRequest {
        incident_id: None,
        tenant: TenantId::new("tenant_a").unwrap(),
        sink_id: SinkId::new("hook").unwrap(),
        event_id: "evt_5f2c9a0d1e".into(),
        event_type: FindingEventType::Created,
        origin: OriginMarker {
            deployment_id: "dep-lab-1".into(),
            finding_id: f.finding_id.clone(),
            revision: f.revision,
        },
        idempotency_key: IdempotencyKey::new("delivery:tenant_a:fnd_001:1:hook").unwrap(),
        external_id: None,
        attempt: 1,
        now: now(),
        synthetic_test: false,
        finding: f,
    }
}

pub struct Env {
    pub deps: SinkDeps,
    pub secrets: Arc<InMemorySecretResolver>,
    pub dns: Arc<StaticResolver>,
}

pub fn secret_a() -> SecretRef {
    SecretRef::parse("secret://hook-signing-a").unwrap()
}

pub fn secret_b() -> SecretRef {
    SecretRef::parse("secret://hook-signing-b").unwrap()
}

pub fn loopback_env(port: u16) -> Env {
    env_with(
        NetworkMode::LocalOnly,
        vec![
            EgressRuleConfig {
                host: Some("127.0.0.1".into()),
                cidr: None,
                ports: vec![port],
                class: AddressClass::Loopback,
                allow_plaintext: false,
            },
            EgressRuleConfig {
                host: Some(HOST.into()),
                cidr: None,
                ports: vec![port],
                class: AddressClass::Loopback,
                allow_plaintext: false,
            },
        ],
    )
}

pub fn env_with_rules(mode: NetworkMode, allow: Vec<sfd_connectors::EgressRule>) -> Env {
    let policy = EgressPolicy::from_rules(mode, &allow).unwrap();
    let dns = Arc::new(StaticResolver::new());
    dns.set(HOST, vec!["127.0.0.1".parse().unwrap()]);
    let secrets = Arc::new(InMemorySecretResolver::new());
    secrets.insert(&secret_a(), SECRET_A);
    secrets.insert(&secret_b(), SECRET_B);
    let deps = SinkDeps {
        egress: Arc::new(EgressGuard::new(policy, dns.clone())),
        secrets: secrets.clone(),
    };
    Env { deps, secrets, dns }
}

pub fn env_with(mode: NetworkMode, allow: Vec<EgressRuleConfig>) -> Env {
    let policy = EgressPolicy::from_config(&EgressPolicyConfig {
        network_mode: mode,
        allow,
    })
    .unwrap();
    let dns = Arc::new(StaticResolver::new());
    dns.set(HOST, vec!["127.0.0.1".parse().unwrap()]);
    let secrets = Arc::new(InMemorySecretResolver::new());
    secrets.insert(&secret_a(), SECRET_A);
    secrets.insert(&secret_b(), SECRET_B);
    let deps = SinkDeps {
        egress: Arc::new(EgressGuard::new(policy, dns.clone())),
        secrets: secrets.clone(),
    };
    Env { deps, secrets, dns }
}

pub fn config(endpoint: &str) -> WebhookSinkConfig {
    let mut c = WebhookSinkConfig::new(SinkId::new("hook").unwrap(), endpoint, secret_a());
    c.timeout = sfd_connectors::ConfigDuration(std::time::Duration::from_secs(3));
    c.connect_timeout = sfd_connectors::ConfigDuration(std::time::Duration::from_secs(1));
    c
}

pub fn sink(env: &Env, endpoint: &str, tweak: impl FnOnce(&mut WebhookSinkConfig)) -> WebhookSink {
    let mut c = config(endpoint);
    tweak(&mut c);
    WebhookSink::new(c, env.deps.clone()).unwrap()
}

pub fn header<'a>(c: &'a Captured, name: &str) -> &'a str {
    c.headers
        .get(name)
        .unwrap_or_else(|| panic!("missing header {name}"))
        .to_str()
        .unwrap()
}

pub fn body_json(c: &Captured) -> serde_json::Value {
    serde_json::from_slice(&c.body).unwrap()
}

pub mod vendor;
