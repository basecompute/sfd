#![allow(dead_code)]

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::post;
use serde_json::Value;
use tokio_util::sync::CancellationToken;

#[derive(Debug, Clone)]
pub struct Received {
    pub webhook_id: String,
    pub idempotency_key: String,
    pub event_type: String,
    pub test: bool,
    pub body: Value,
}

impl Received {
    pub fn finding(&self) -> &Value {
        &self.body["data"]["finding"]
    }
    pub fn finding_id(&self) -> String {
        self.finding()["finding_id"]
            .as_str()
            .unwrap_or("")
            .to_owned()
    }
    pub fn revision(&self) -> u64 {
        self.finding()["revision"].as_u64().unwrap_or(0)
    }
    pub fn origin(&self) -> &Value {
        &self.body["data"]["origin"]
    }
}

#[derive(Default)]
struct Inner {
    received: Mutex<Vec<Received>>,
    /// Requests whose signature did not verify (must stay 0).
    bad_signatures: AtomicU32,
    requests: AtomicU32,
    fail_next: AtomicU32,
    always: AtomicU32,
    delay_ms: AtomicU32,
}

pub struct Receiver {
    pub addr: SocketAddr,
    secret: Vec<u8>,
    inner: Arc<Inner>,
    stop: CancellationToken,
    task: Option<tokio::task::JoinHandle<()>>,
}

struct Ctx {
    inner: Arc<Inner>,
    secret: Vec<u8>,
}

async fn handle(State(ctx): State<Arc<Ctx>>, headers: HeaderMap, body: Bytes) -> StatusCode {
    let h = |n: &str| {
        headers
            .get(n)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_owned()
    };
    ctx.inner.requests.fetch_add(1, Ordering::SeqCst);
    let verified = sfd_connectors::signing::verify(
        &[&ctx.secret],
        &h("webhook-id"),
        &h("webhook-timestamp"),
        &h("webhook-signature"),
        &body,
        chrono::Utc::now(),
        Duration::from_secs(400 * 86_400),
    );
    if verified.is_err() {
        ctx.inner.bad_signatures.fetch_add(1, Ordering::SeqCst);
        return StatusCode::UNAUTHORIZED;
    }
    let delay = ctx.inner.delay_ms.load(Ordering::SeqCst);
    if delay != 0 {
        // A dropped connection drops this future: the request is never recorded.
        tokio::time::sleep(Duration::from_millis(u64::from(delay))).await;
    }
    let always = ctx.inner.always.load(Ordering::SeqCst);
    if always != 0 {
        return StatusCode::from_u16(always as u16).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    }
    if ctx
        .inner
        .fail_next
        .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
        .is_ok()
    {
        return StatusCode::SERVICE_UNAVAILABLE;
    }
    let body: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    ctx.inner.received.lock().unwrap().push(Received {
        webhook_id: h("webhook-id"),
        idempotency_key: h("idempotency-key"),
        event_type: h("sfd-event-type"),
        test: h("sfd-test") == "true",
        body,
    });
    StatusCode::OK
}

impl Receiver {
    pub async fn start_on(addr: SocketAddr, secret: &[u8]) -> Self {
        Self::start_shared(addr, secret, Arc::new(Inner::default())).await
    }

    pub async fn start(secret: &[u8]) -> Self {
        Self::start_on(SocketAddr::from(([127, 0, 0, 1], 0)), secret).await
    }

    async fn start_shared(addr: SocketAddr, secret: &[u8], inner: Arc<Inner>) -> Self {
        let listener = tokio::net::TcpListener::bind(addr)
            .await
            .expect("bind receiver");
        let addr = listener.local_addr().unwrap();
        let ctx = Arc::new(Ctx {
            inner: inner.clone(),
            secret: secret.to_vec(),
        });
        let app = Router::new()
            .route("/findings", post(handle))
            .with_state(ctx);
        let stop = CancellationToken::new();
        let s = stop.clone();
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app)
                .with_graceful_shutdown(s.cancelled_owned())
                .await;
        });
        Self {
            addr,
            secret: secret.to_vec(),
            inner,
            stop,
            task: Some(task),
        }
    }

    pub fn url(&self) -> String {
        format!("http://{}/findings", self.addr)
    }

    pub async fn stop(&mut self) {
        self.stop.cancel();
        if let Some(t) = self.task.take() {
            let _ = t.await;
        }
        let listener = tokio::net::TcpListener::bind(self.addr)
            .await
            .expect("re-bind the receiver port");
        let stop = CancellationToken::new();
        self.stop = stop.clone();
        self.task = Some(tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = stop.cancelled() => return,
                    r = listener.accept() => drop(r),
                }
            }
        }));
    }

    pub async fn restart(&mut self) {
        self.stop.cancel();
        if let Some(t) = self.task.take() {
            let _ = t.await;
        }
        let fresh = Self::start_shared(self.addr, &self.secret, self.inner.clone()).await;
        self.stop = fresh.stop.clone();
        let mut fresh = fresh;
        self.task = fresh.task.take();
        fresh.stop = CancellationToken::new();
    }

    pub fn fail_next(&self, n: u32) {
        self.inner.fail_next.store(n, Ordering::SeqCst);
    }

    pub fn delay(&self, d: Duration) {
        self.inner
            .delay_ms
            .store(d.as_millis() as u32, Ordering::SeqCst);
    }

    pub fn always(&self, status: u16) {
        self.inner.always.store(status as u32, Ordering::SeqCst);
    }

    pub fn received(&self) -> Vec<Received> {
        self.inner.received.lock().unwrap().clone()
    }

    pub fn bad_signatures(&self) -> u32 {
        self.inner.bad_signatures.load(Ordering::SeqCst)
    }

    pub fn requests(&self) -> u32 {
        self.inner.requests.load(Ordering::SeqCst)
    }
}

impl Drop for Receiver {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}
