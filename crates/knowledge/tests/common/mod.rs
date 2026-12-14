#![allow(dead_code)]
//! Test harness: temporary store, manual clock, loopback provider, restrictive egress guard.

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::http::{HeaderMap, Method, Uri};
use axum::response::Response;
use chrono::{DateTime, TimeZone, Utc};
use sfd_connectors::egress::{
    EgressGuard, EgressPolicy, EgressPolicyConfig, EgressRuleConfig, NetworkMode, StaticResolver,
};
use sfd_connectors::{AddressClass, InMemorySecretResolver, SecretRef};
use sfd_contracts::{ManualClock, SharedClock, TenantId};
use sfd_knowledge::{KnowledgeConfig, KnowledgeDeps, KnowledgeService};
use sfd_state::Store;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

pub const HOST: &str = "provider.test";

pub fn tenant() -> TenantId {
    TenantId::new("acme").unwrap()
}

pub fn t0() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 1, 12, 0, 0).unwrap()
}

pub fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

pub fn fixture_bytes(name: &str) -> Vec<u8> {
    std::fs::read(fixture(name)).unwrap()
}

#[derive(Debug, Clone)]
pub struct Captured {
    pub method: Method,
    pub path: String,
    pub query: String,
    pub headers: HeaderMap,
    pub body: Bytes,
}

type Responder = Arc<dyn Fn(&Captured) -> (u16, Vec<u8>) + Send + Sync>;

#[derive(Clone)]
struct AppState {
    captured: Arc<Mutex<Vec<Captured>>>,
    respond: Arc<Mutex<Responder>>,
}

pub struct Provider {
    pub port: u16,
    pub captured: Arc<Mutex<Vec<Captured>>>,
    respond: Arc<Mutex<Responder>>,
}

impl Provider {
    pub fn requests(&self) -> Vec<Captured> {
        self.captured.lock().unwrap().clone()
    }

    pub fn count(&self) -> usize {
        self.captured.lock().unwrap().len()
    }

    pub fn respond(&self, f: impl Fn(&Captured) -> (u16, Vec<u8>) + Send + Sync + 'static) {
        *self.respond.lock().unwrap() = Arc::new(f);
    }

    pub fn url(&self, path: &str) -> String {
        format!("http://{HOST}:{}{path}", self.port)
    }
}

async fn handler(
    State(s): State<AppState>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let c = Captured {
        method,
        path: uri.path().to_owned(),
        query: uri.query().unwrap_or("").to_owned(),
        headers,
        body,
    };
    s.captured.lock().unwrap().push(c.clone());
    let f = s.respond.lock().unwrap().clone();
    let (status, body) = f(&c);
    Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(Body::from(body))
        .unwrap()
}

pub async fn provider(
    respond: impl Fn(&Captured) -> (u16, Vec<u8>) + Send + Sync + 'static,
) -> Provider {
    let captured = Arc::new(Mutex::new(Vec::new()));
    let respond: Arc<Mutex<Responder>> = Arc::new(Mutex::new(Arc::new(respond)));
    let app = Router::new().fallback(handler).with_state(AppState {
        captured: captured.clone(),
        respond: respond.clone(),
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    Provider {
        port,
        captured,
        respond,
    }
}

pub struct Env {
    pub clock: ManualClock,
    pub store: Store,
    pub service: KnowledgeService,
    pub secrets: Arc<InMemorySecretResolver>,
}

impl Env {
    pub fn clock_now(&self) -> DateTime<Utc> {
        use sfd_contracts::Clock;
        self.clock.now()
    }
}

pub fn guard(ports: Vec<u16>) -> Arc<EgressGuard> {
    let policy = EgressPolicy::from_config(&EgressPolicyConfig {
        network_mode: NetworkMode::LocalOnly,
        allow: if ports.is_empty() {
            Vec::new()
        } else {
            vec![EgressRuleConfig {
                host: Some(HOST.into()),
                cidr: None,
                ports,
                class: AddressClass::Loopback,
                allow_plaintext: false,
            }]
        },
    })
    .unwrap();
    let dns = Arc::new(StaticResolver::new());
    dns.set(HOST, vec!["127.0.0.1".parse().unwrap()]);
    Arc::new(EgressGuard::new(policy, dns))
}

pub fn config(yaml: &str) -> KnowledgeConfig {
    let c: KnowledgeConfig = yaml_serde::from_str(yaml).unwrap();
    assert!(c.validate().is_empty(), "{:?}", c.validate());
    c
}

pub async fn env(yaml: &str, ports: Vec<u16>) -> Env {
    let clock = ManualClock::new(t0());
    let shared: SharedClock = Arc::new(clock.clone());
    let store = Store::open_temporary(shared.clone()).await.unwrap();
    env_on(yaml, ports, store, clock).await
}

pub async fn env_on(yaml: &str, ports: Vec<u16>, store: Store, clock: ManualClock) -> Env {
    let secrets = Arc::new(InMemorySecretResolver::new());
    secrets.insert(
        &SecretRef::parse("secret://provider-key").unwrap(),
        "s3cr3t-value",
    );
    let service = KnowledgeService::new(KnowledgeDeps {
        tenant: tenant(),
        store: store.clone(),
        clock: Arc::new(clock.clone()),
        egress: guard(ports),
        secrets: secrets.clone(),
        config: config(yaml),
    });
    Env {
        clock,
        store,
        service,
        secrets,
    }
}

pub async fn lookups_audited(store: &Store) -> Vec<serde_json::Value> {
    let mut r = store.read().await.unwrap();
    sfd_state::AuditLog::list(&mut r, &tenant(), 0, 1000)
        .await
        .unwrap()
        .into_iter()
        .filter(|a| a.action == "knowledge.lookup")
        .map(|a| {
            let mut d = a.detail.clone();
            d["actor"] = serde_json::json!(a.actor);
            d
        })
        .collect()
}
