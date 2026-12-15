//! The live event tail against the fake's flood generator.

mod common;

use std::time::Duration;

use common::*;
use futures::StreamExt;
use reqwest::StatusCode;
use serde_json::Value;
use sfd_state::{AuditFilter, AuditLog};

struct Tail {
    body: futures::stream::BoxStream<'static, reqwest::Result<bytes::Bytes>>,
    buf: String,
    pub status: StatusCode,
    pub bytes: usize,
}

impl Tail {
    async fn open(s: &TestServer, auth: &Auth, query: &str) -> Tail {
        let mut req = s.client.get(format!("{}/v1/events/tail{query}", s.base));
        match auth {
            Auth::Session(x) | Auth::SessionNoCsrf(x) => req = req.header("cookie", &x.cookie),
            Auth::Bearer(t) => req = req.header("authorization", format!("Bearer {t}")),
            Auth::None => {}
        }
        let r = req.send().await.unwrap();
        let status = r.status();
        Tail {
            body: r.bytes_stream().boxed(),
            buf: String::new(),
            status,
            bytes: 0,
        }
    }

    async fn next(&mut self, wait: Duration) -> Option<(String, Value)> {
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            if let Some(pos) = self.buf.find("\n\n") {
                let block: String = self.buf.drain(..pos + 2).collect();
                let mut name = String::new();
                let mut data = String::new();
                for line in block.lines() {
                    if let Some(v) = line.strip_prefix("event:") {
                        name = v.trim().to_owned();
                    } else if let Some(v) = line.strip_prefix("data:") {
                        data.push_str(v.trim_start());
                    }
                }
                if name.is_empty() {
                    continue;
                }
                return Some((name, serde_json::from_str(&data).unwrap_or(Value::Null)));
            }
            let chunk = tokio::time::timeout_at(deadline, self.body.next())
                .await
                .ok()??
                .ok()?;
            self.bytes += chunk.len();
            self.buf.push_str(&String::from_utf8_lossy(&chunk));
        }
    }

    async fn until(&mut self, name: &str) -> Option<Value> {
        loop {
            let (n, v) = self.next(Duration::from_secs(5)).await?;
            if n == name {
                return Some(v);
            }
        }
    }
}

#[tokio::test]
async fn a_flood_is_bounded_sampled_and_accounted() {
    let s = server().await;
    let admin = s.setup().await;
    let op = Auth::Session(s.user(&admin, "olga", "operator").await);
    s.fake.set_tail_rate(20_000);
    let mut t = Tail::open(&s, &op, "?max_rate=10").await;
    assert_eq!(t.status, StatusCode::OK);
    let ready = t.until("ready").await.unwrap();
    assert_eq!(ready["limits"]["max_events_per_second"], 10);
    let back = t.until("backfill").await.unwrap();
    assert_eq!(back["backfill"], true);
    assert!(back["items"].as_array().unwrap().len() <= 50);
    let start = tokio::time::Instant::now();
    let mut delivered = 0usize;
    let mut batches = 0usize;
    let mut last_status = Value::Null;
    let mut statuses = Vec::new();
    while start.elapsed() < Duration::from_secs(3) {
        match t.next(Duration::from_secs(2)).await {
            Some((n, v)) if n == "events" => {
                batches += 1;
                delivered += v["items"].as_array().unwrap().len();
            }
            Some((n, v)) if n == "status" => {
                statuses.push(v.clone());
                last_status = v;
            }
            Some(_) => {}
            None => break,
        }
    }
    let secs = start.elapsed().as_secs_f64();
    assert!(
        delivered as f64 <= 10.0 * (secs + 1.0) + 1.0,
        "{delivered} events in {secs} s"
    );
    assert!(
        batches as f64 <= secs * 4.0 + 6.0,
        "{batches} batches: not one message per event"
    );
    assert!(
        last_status["dropped"].as_u64().unwrap() > 1000,
        "{last_status}"
    );
    assert!(last_status["source_rate_per_second"].as_f64().unwrap() > 1000.0);
    // The rate is measured from the first status on (never a placeholder 0), and every status
    // satisfies the identities.
    assert!(statuses.len() >= 2, "{statuses:?}");
    for st in &statuses {
        assert_identities(st);
        let rate = st["source_rate_per_second"]
            .as_f64()
            .expect("measured from the first status");
        assert!(rate > 1000.0, "{st}");
    }
    for st in &statuses[1..] {
        let rate = st["source_rate_per_second"].as_f64().unwrap();
        let elapsed = st["elapsed_seconds"].as_f64().unwrap();
        let arrived =
            (st["offered"].as_u64().unwrap() + st["dropped_upstream"].as_u64().unwrap()) as f64;
        let ratio = rate * elapsed / arrived;
        assert!(
            (0.3..3.0).contains(&ratio),
            "rate x elapsed / arrived = {ratio}: {st}"
        );
        let total = st["source_total_rate_per_second"].as_f64().unwrap();
        assert!(
            (0.3..3.0).contains(&(total / rate)),
            "no filter: total ~ matching: {st}"
        );
        assert!(rate > 5_000.0 && rate < 26_000.0, "{st}");
    }
    s.fake.set_tail_rate(0);
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let mut settled = Value::Null;
    for _ in 0..6 {
        let st = t.until("status").await.unwrap();
        assert_identities(&st);
        let m = st["matched"].as_u64().unwrap();
        settled = st;
        if m == s
            .fake
            .tail
            .matched
            .load(std::sync::atomic::Ordering::Relaxed)
        {
            break;
        }
    }
    assert_eq!(
        settled["matched"].as_u64().unwrap(),
        s.fake
            .tail
            .matched
            .load(std::sync::atomic::Ordering::Relaxed),
        "matched counts every matching event the runtime saw"
    );
    assert_eq!(
        settled["dropped_upstream"].as_u64().unwrap(),
        s.fake
            .tail
            .publish_dropped
            .load(std::sync::atomic::Ordering::Relaxed),
    );
    // Bounded memory and a publisher that never waits.
    let max_pending = s
        .fake
        .tail
        .max_publish_nanos
        .load(std::sync::atomic::Ordering::Relaxed);
    // `try_send` never waits; the bound only absorbs scheduler preemption on a busy machine.
    assert!(max_pending < 50_000_000, "a publish took {max_pending} ns");
    let metrics_tok = s.token(&admin, &["metrics"]).await;
    let m = s.get("/metrics", &Auth::Bearer(metrics_tok)).await.text;
    let line = m
        .lines()
        .find(|l| l.starts_with("sfd_api_event_tail_max_pending "))
        .unwrap();
    let pending: f64 = line.split_whitespace().nth(1).unwrap().parse().unwrap();
    assert!(
        pending <= 10.0,
        "at most one second of events held: {pending}"
    );
}

fn assert_identities(st: &Value) {
    let n = |k: &str| st[k].as_u64().unwrap_or_else(|| panic!("{k}: {st}"));
    assert_eq!(n("matched"), n("offered") + n("dropped_upstream"), "{st}");
    assert_eq!(
        n("offered"),
        n("delivered") + n("dropped_rate_limit"),
        "{st}"
    );
    assert_eq!(
        n("dropped"),
        n("dropped_upstream") + n("dropped_rate_limit"),
        "{st}"
    );
    assert!(st["elapsed_seconds"].as_f64().unwrap() > 0.0);
    assert_eq!(
        st["source_rate_per_second"].is_null(),
        st["source_rate_interval_seconds"].is_null()
    );
}

#[tokio::test]
async fn a_filtered_tail_reports_matching_and_total_source_rates() {
    let s = server().await;
    let admin = s.setup().await;
    let op = Auth::Session(s.user(&admin, "olga", "operator").await);
    s.fake.set_tail_rate(2_000);
    let mut t = Tail::open(&s, &op, "?kind=network.flow&backfill=0").await;
    assert_eq!(t.status, StatusCode::OK);
    let first = t.until("status").await.unwrap();
    assert_identities(&first);
    assert!(
        first["source_rate_per_second"].as_f64().is_some(),
        "{first}"
    );
    let mut last = first;
    for _ in 0..2 {
        last = t.until("status").await.unwrap();
        assert_identities(&last);
    }
    let rate = last["source_rate_per_second"].as_f64().unwrap();
    let total = last["source_total_rate_per_second"].as_f64().unwrap();
    assert!((700.0..1300.0).contains(&rate), "matching ~1,000/s: {last}");
    assert!(
        (1400.0..2600.0).contains(&total),
        "all kinds ~2,000/s: {last}"
    );
    let elapsed = last["elapsed_seconds"].as_f64().unwrap();
    let ratio = rate * elapsed / last["matched"].as_u64().unwrap() as f64;
    assert!((0.75..1.33).contains(&ratio), "{ratio}: {last}");
    s.fake.set_tail_rate(0);
}

#[tokio::test]
async fn bytes_per_second_are_capped() {
    let mut b = builder();
    b.config.tail.max_bytes_per_second = 4096;
    b.config.tail.max_events_per_second = 200;
    let s = b.start().await;
    let admin = s.setup().await;
    s.fake.set_tail_rate(5_000);
    let mut t = Tail::open(&s, &Auth::Session(admin), "?backfill=0").await;
    t.until("ready").await.unwrap();
    let before = t.bytes;
    let start = tokio::time::Instant::now();
    let mut event_bytes = 0usize;
    while start.elapsed() < Duration::from_secs(3) {
        if let Some((n, v)) = t.next(Duration::from_secs(2)).await
            && n == "events"
        {
            for i in v["items"].as_array().unwrap() {
                event_bytes += serde_json::to_vec(i).unwrap().len();
            }
        }
    }
    let secs = start.elapsed().as_secs_f64();
    assert!(
        event_bytes as f64 <= 4096.0 * (secs + 1.0),
        "{event_bytes} bytes of events in {secs} s"
    );
    assert!(t.bytes > before);
}

#[tokio::test]
async fn clearance_gating_access_audit_and_caps() {
    let mut b = builder();
    b.config.tail.role = sfd_state::Role::Viewer;
    let s = b.start().await;
    let admin = s.setup().await;
    let viewer = Auth::Session(s.user(&admin, "vic", "viewer").await);
    s.fake.set_tail_rate(200);
    let mut t = Tail::open(&s, &viewer, "").await;
    assert_eq!(t.status, StatusCode::OK);
    let back = t.until("backfill").await.unwrap();
    let items = back["items"].as_array().unwrap();
    assert!(!items.is_empty());
    assert!(
        items.iter().all(|i| i["classification"] != "restricted"),
        "no restricted event reaches a viewer"
    );
    let visible = items
        .iter()
        .find(|i| i["classification"] == "internal" && i["attributes_truncated"] == false)
        .unwrap();
    assert!(visible["attributes"].is_object());
    assert!(visible["attributes_preview"].is_null());
    let cut = items
        .iter()
        .find(|i| i["classification"] == "internal" && i["attributes_truncated"] == true)
        .expect("the generator truncates every eleventh event");
    assert!(cut["attributes"].is_null(), "{cut}");
    let preview = cut["attributes_preview"].as_str().unwrap();
    assert!(
        preview.starts_with("{\"") && preview.len() <= 2048,
        "{preview}"
    );
    assert!(!preview.contains("_truncated"));
    assert!(cut["original_size_bytes"].as_u64().unwrap() > 2048);
    assert!(!t.buf.contains('\u{0007}'));
    drop(t);
    tokio::time::sleep(Duration::from_millis(300)).await;
    let mut db = s.store.read().await.unwrap();
    let audit = AuditLog::list_desc(
        &mut db,
        &tenant(),
        &AuditFilter {
            action_prefix: Some("telemetry.tail".into()),
            ..AuditFilter::default()
        },
        None,
        10,
    )
    .await
    .unwrap();
    let actions: Vec<_> = audit.items.iter().map(|a| a.action.clone()).collect();
    assert!(actions.contains(&"telemetry.tail_opened".to_owned()));
    assert!(
        actions.contains(&"telemetry.tail_closed".to_owned()),
        "{actions:?}"
    );
    let a = Tail::open(&s, &viewer, "").await;
    let b2 = Tail::open(&s, &viewer, "").await;
    let c = Tail::open(&s, &viewer, "").await;
    assert_eq!(
        (a.status, b2.status, c.status),
        (
            StatusCode::OK,
            StatusCode::OK,
            StatusCode::TOO_MANY_REQUESTS
        )
    );

    let s2 = server().await;
    let admin2 = s2.setup().await;
    let v2 = Auth::Session(s2.user(&admin2, "vic", "viewer").await);
    assert_eq!(Tail::open(&s2, &v2, "").await.status, StatusCode::FORBIDDEN);
    for (scope, ok) in [
        ("read_findings", false),
        ("ingest", false),
        ("metrics", false),
        ("read_all", true),
        ("operate", true),
    ] {
        let tok = s2.token(&admin2, &[scope]).await;
        let st = Tail::open(&s2, &Auth::Bearer(tok), "").await.status;
        assert_eq!(st == StatusCode::OK, ok, "{scope}: {st}");
    }
}

#[tokio::test]
async fn filters_are_validated_and_applied() {
    let s = server().await;
    let auth = Auth::Session(s.setup().await);
    s.fake.set_tail_rate(500);
    for bad in [
        format!("?q={}", "a".repeat(101)),
        format!(
            "?source={}",
            (0..21)
                .map(|i| format!("s{i}"))
                .collect::<Vec<_>>()
                .join(",")
        ),
        "?kind=NOT_A_KIND".into(),
        "?timeliness=whenever".into(),
        "?max_rate=0".into(),
        "?entity_type=host".into(),
    ] {
        let r = s.get(&format!("/v1/events/tail{bad}"), &auth).await;
        assert_eq!(
            r.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{bad}: {}",
            r.text
        );
    }
    let mut t = Tail::open(&s, &auth, "?source=zeek-office&kind=network.&max_rate=1000").await;
    let ready = t.until("ready").await.unwrap();
    assert_eq!(
        ready["limits"]["max_events_per_second"], 20,
        "clamped to the server maximum"
    );
    let b = t.until("events").await.unwrap();
    for i in b["items"].as_array().unwrap() {
        assert_eq!(i["source_id"], "zeek-office");
        assert!(i["kind"].as_str().unwrap().starts_with("network."));
    }
}

#[tokio::test]
async fn slow_clients_and_revoked_sessions_are_disconnected() {
    let mut b = builder();
    b.config.tail.client_buffer = 1;
    b.config.tail.max_events_per_second = 5_000;
    b.config.tail.max_bytes_per_second = 8 * 1024 * 1024;
    b.config.tail.batch_interval = Duration::from_millis(20);
    b.config.stream.slow_client_timeout = Duration::from_millis(100);
    let s = b.start().await;
    let admin = s.setup().await;
    s.fake.set_tail_rate(20_000);
    let t = Tail::open(&s, &Auth::Session(admin.clone()), "?backfill=50").await;
    assert_eq!(t.status, StatusCode::OK);
    let mut gone = false;
    for _ in 0..60 {
        tokio::time::sleep(Duration::from_millis(250)).await;
        if s.get("/v1/capabilities", &Auth::Session(admin.clone()))
            .await
            .status
            == StatusCode::OK
            && tails_active(&s, &admin).await == 0.0
        {
            gone = true;
            break;
        }
    }
    assert!(gone, "the slow tail was closed");
    let m = s.get("/metrics", &Auth::Session(admin.clone())).await.text;
    let pending: f64 = m
        .lines()
        .find(|l| l.starts_with("sfd_api_event_tail_max_pending "))
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|v| v.parse().ok())
        .unwrap_or(-1.0);
    assert!((0.0..=5_000.0).contains(&pending), "{pending}");
    drop(t);

    s.fake.set_tail_rate(10);
    let session = s.login_ok(ADMIN, PASSWORD).await;
    let auth = Auth::Session(session);
    let mut t = Tail::open(&s, &auth, "").await;
    t.until("ready").await.unwrap();
    s.send(reqwest::Method::POST, "/v1/auth/logout", &auth, None, &[])
        .await;
    let mut ended = false;
    for _ in 0..30 {
        if t.next(Duration::from_secs(2)).await.is_none() {
            ended = true;
            break;
        }
    }
    assert!(ended);
}

async fn tails_active(s: &TestServer, admin: &Session) -> f64 {
    let m = s.get("/metrics", &Auth::Session(admin.clone())).await.text;
    m.lines()
        .find(|l| l.starts_with("sfd_api_event_tails_active "))
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|v| v.parse().ok())
        .unwrap_or(-1.0)
}

async fn collect(t: &mut Tail, wait: Duration) -> (Vec<Value>, Value) {
    let start = tokio::time::Instant::now();
    let mut items = Vec::new();
    let mut status = Value::Null;
    while start.elapsed() < wait {
        match t.next(Duration::from_millis(500)).await {
            Some((n, v)) if n == "events" || n == "backfill" => {
                items.extend(v["items"].as_array().cloned().unwrap_or_default());
            }
            Some((n, v)) if n == "status" => status = v,
            Some(_) => {}
            None => {}
        }
    }
    (items, status)
}

#[tokio::test]
async fn the_tail_filters_are_not_an_oracle_on_events_above_clearance() {
    let mut b = builder();
    b.config.tail.role = sfd_state::Role::Viewer;
    let s = b.start().await;
    let admin = s.setup().await;
    s.fake.set_tail_rate(200);
    tokio::time::sleep(Duration::from_millis(300)).await;
    let viewer = Auth::Session(s.user(&admin, "vic", "viewer").await);
    let operator = Auth::Session(s.user(&admin, "olga", "operator").await);
    let token = Auth::Bearer(s.token(&admin, &["read_all"]).await);
    for (who, auth) in [
        ("viewer", &viewer),
        ("operator", &operator),
        ("read_all", &token),
    ] {
        let mut outputs = Vec::new();
        for q in [
            "?q=rxcase-1",
            "?q=zzzz-nothing",
            "?entity_type=host&entity_id=rx-host-1",
            "?entity_type=host&entity_id=zz-host-9",
        ] {
            let mut t = Tail::open(&s, auth, q).await;
            assert_eq!(t.status, StatusCode::OK, "{who} {q}");
            let (items, status) = collect(&mut t, Duration::from_millis(2600)).await;
            assert!(items.is_empty(), "{who} {q}: {items:?}");
            for k in [
                "matched",
                "offered",
                "delivered",
                "dropped",
                "dropped_upstream",
            ] {
                assert_eq!(status[k], 0, "{who} {q}: {k} in {status}");
            }
            outputs.push(status["source_rate_per_second"].clone());
        }
        let mut t = Tail::open(&s, auth, "").await;
        let (items, _) = collect(&mut t, Duration::from_millis(1500)).await;
        assert!(!items.is_empty(), "{who}");
        for i in &items {
            assert_ne!(i["classification"], "restricted", "{who}: {i}");
            assert!(
                i.get("attributes_withheld").is_none_or(Value::is_null),
                "{who}: {i}"
            );
        }
    }
    let mut t = Tail::open(&s, &Auth::Session(admin.clone()), "?q=rxcase-1").await;
    let (items, _) = collect(&mut t, Duration::from_millis(2600)).await;
    assert!(!items.is_empty());
}
