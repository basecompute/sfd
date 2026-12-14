//! Fixtures for the vendor sinks: a stateful fake server that sees each request, the finding
//! lifecycle as delivery requests, hostile and over-classified findings.

use super::*;
use axum::response::IntoResponse;
use sfd_contracts::FindingStatus;
use sfd_plugins::SinkError;

pub type Handler = Arc<dyn Fn(&Captured) -> Response + Send + Sync>;

pub async fn fake<F>(handle: F) -> TestServer
where
    F: Fn(&Captured) -> Response + Send + Sync + 'static,
{
    let captured = Arc::new(Mutex::new(Vec::<Captured>::new()));
    let handle: Handler = Arc::new(handle);
    let c2 = captured.clone();
    let app = Router::new().fallback(
        move |method: Method, uri: Uri, headers: HeaderMap, body: Bytes| {
            let captured = c2.clone();
            let handle = handle.clone();
            async move {
                let c = Captured {
                    method,
                    path: uri.path().to_owned(),
                    query: uri.query().unwrap_or("").to_owned(),
                    headers,
                    body,
                };
                let resp = handle(&c);
                captured.lock().unwrap().push(c);
                resp.into_response()
            }
        },
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    TestServer { addr, captured }
}

pub fn json_response(status: u16, body: serde_json::Value) -> Response {
    response(
        status,
        &[("content-type", "application/json")],
        body.to_string(),
    )
}

pub fn base(port: u16) -> String {
    format!("http://127.0.0.1:{port}")
}

pub fn vendor_env(port: u16, secrets: &[(&str, &str)]) -> Env {
    let env = loopback_env(port);
    for (r, v) in secrets {
        env.secrets.insert(&SecretRef::parse(r).unwrap(), *v);
    }
    env
}

pub fn revision(rev: u32, event: FindingEventType, status: FindingStatus) -> DeliveryRequest {
    let mut f = finding();
    f.revision = rev;
    f.status = status;
    if rev > 1 {
        f.updated_at = Some(now() + chrono::Duration::minutes(rev as i64));
        f.title = format!("Unusual outbound data transfer (revision {rev})");
    }
    if status.is_closed() {
        f.closed_at = f.updated_at;
    }
    let mut r = request(f);
    r.event_type = event;
    r.event_id = format!("evt_rev_{rev}");
    r.idempotency_key =
        IdempotencyKey::new(format!("delivery:tenant_a:fnd_001:{rev}:hook")).unwrap();
    r
}

pub fn lifecycle() -> [DeliveryRequest; 4] {
    [
        revision(1, FindingEventType::Created, FindingStatus::Open),
        revision(2, FindingEventType::Updated, FindingStatus::Open),
        revision(3, FindingEventType::Resolved, FindingStatus::Resolved),
        revision(4, FindingEventType::Updated, FindingStatus::Open),
    ]
}

pub const HOSTILE_TITLE: &str = "<script>alert(1)</script> <b>x</b> **bold** _i_ <at>everyone</at> @here [click](https://evil.example/p) {\"type\":\"doc\",\"content\":[]} |CEF:0|a\\b=c|\u{7}\u{1b}[31m\u{202E}\u{200B}\r\nX-Injected: yes\nSubject: pwned";

pub fn hostile_request() -> DeliveryRequest {
    let mut f = finding();
    f.classification = sfd_contracts::Classification::Public;
    f.title = HOSTILE_TITLE.into();
    f.summary = format!("{HOSTILE_TITLE}\nsecond line\r\nthird line");
    request(f)
}

pub fn assert_clean(s: &str, multiline: bool) {
    for c in s.chars() {
        if multiline && c == '\n' {
            continue;
        }
        assert!(
            !sfd_contracts::text::is_neutralised(c) && c != '\r' && (multiline || c != '\n'),
            "unneutralised {c:?} in {s:?}"
        );
    }
}

pub const SENTINEL: &str = "CONFIDENTIAL-SENTINEL-7f3a";

pub fn confidential_request() -> DeliveryRequest {
    let mut f = finding();
    f.classification = sfd_contracts::Classification::Confidential;
    f.title = format!("Exfiltration to {SENTINEL}");
    f.summary = format!("Summary mentions {SENTINEL}");
    f.facts[0].claim = format!("Fact {SENTINEL}");
    f.entities[0].id = sfd_contracts::EntityId::new(format!("host-{SENTINEL}").to_lowercase())
        .unwrap_or_else(|_| f.entities[0].id.clone());
    request(f)
}

pub fn huge_request() -> DeliveryRequest {
    let mut f = finding();
    f.classification = sfd_contracts::Classification::Public;
    f.summary = "x".repeat(400_000);
    f.facts = (0..200)
        .map(|i| {
            let mut fact = finding().facts[0].clone();
            fact.claim = format!("{i} {}", "y".repeat(2000));
            fact
        })
        .collect();
    request(f)
}

pub fn retryable(
    r: Result<sfd_plugins::DeliveryReceipt, SinkError>,
) -> (String, Option<std::time::Duration>) {
    match r {
        Err(SinkError::Retryable {
            message,
            retry_after,
        }) => (message, retry_after),
        other => panic!("expected retryable, got {other:?}"),
    }
}

pub fn permanent(r: Result<sfd_plugins::DeliveryReceipt, SinkError>) -> String {
    match r {
        Err(SinkError::Permanent(m)) => m,
        other => panic!("expected permanent, got {other:?}"),
    }
}

pub fn rebinding_env(port: u16, secrets: &[(&str, &str)]) -> Env {
    let env = vendor_env(port, secrets);
    env.dns.set(HOST, vec!["10.1.2.3".parse().unwrap()]);
    env
}

pub fn named_base(port: u16) -> String {
    format!("http://{HOST}:{port}")
}

pub fn strings(v: &serde_json::Value, out: &mut Vec<String>) {
    match v {
        serde_json::Value::String(s) => out.push(s.clone()),
        serde_json::Value::Array(a) => a.iter().for_each(|x| strings(x, out)),
        serde_json::Value::Object(o) => o.values().for_each(|x| strings(x, out)),
        _ => {}
    }
}
