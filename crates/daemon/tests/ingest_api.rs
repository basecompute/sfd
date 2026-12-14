mod common;

use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::api::{Api, Auth};
use common::{MAPPING, TENANT, records, wait_for, write_file};
use reqwest::StatusCode;
use sfd_daemon::{Daemon, DaemonOptions};

#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl Write for Captured {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Captured {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn service_token_ingestion_on_the_api_listener() {
    let logs = Captured::default();
    let w = logs.clone();
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::new(
            "debug,sqlx=warn,hyper=info,hyper_util=info,h2=info,reqwest=info,rustls=info",
        ))
        .with_ansi(false)
        .with_writer(move || w.clone())
        .try_init()
        .expect("the test's log capture");

    let dir = tempfile::tempdir().unwrap();
    let mapping = MAPPING.replace("\n        ", "\n      ");
    let cfg_path = dir.path().join("sfd.yaml");
    write_file(
        &cfg_path,
        &format!(
            r#"
runtime: {{tenant: {TENANT}, shutdown_drain: 10s, health_log_interval: 1h}}
state: {{provider: sqlite, path: ./data/state.db, durability: normal}}
stream: {{provider: in-process}}
sources:
  - id: pushed
    type: http
    listen: api
    default_classification: internal
    mapping:{mapping}
web:
  enabled: true
  listen: "127.0.0.1:0"
  password: {{memory_kib: 19456, iterations: 2, parallelism: 1}}
"#
        ),
    );
    let loaded = sfd_daemon::config::load(&cfg_path).unwrap();
    let daemon = Daemon::start(&loaded, DaemonOptions::new(common::clock()))
        .await
        .expect("daemon starts");
    let api = Api::for_daemon(&daemon);
    let (_, admin) = api.setup("admin", None).await;
    let admin = admin.expect("setup");
    let ingest = api.token_for(&admin, &["ingest"], &["pushed"]).await;
    let read_only = api.token(&admin, &["read_findings"]).await;
    assert!(ingest.starts_with("sfd_st_"));

    let body = records("pushed", 0..20);
    let post = |auth: Auth| {
        let api = api.clone();
        let body = body.clone();
        async move {
            let mut req = api
                .client
                .post(format!("{}/v1/events", api.base))
                .header("content-type", "application/x-ndjson")
                .body(body);
            if let Auth::Bearer(t) = &auth {
                req = req.header("authorization", format!("Bearer {t}"));
            }
            let r = req.send().await.unwrap();
            let id = r
                .headers()
                .get("x-request-id")
                .map(|v| v.to_str().unwrap().to_owned());
            (r.status(), id, r.text().await.unwrap_or_default())
        }
    };
    let (status, _, text) = post(Auth::None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{text}");
    let (status, _, text) = post(Auth::Bearer(read_only.clone())).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{text}");
    let (status, _, text) = post(Auth::Bearer("sfd_st_not-a-real-token".into())).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{text}");
    let (status, request_id, text) = post(Auth::Bearer(ingest.clone())).await;
    assert!(status.is_success(), "{status} {text}");
    let request_id = request_id.expect("x-request-id");
    wait_for(
        Duration::from_secs(30),
        "the pushed records processed",
        || async { (daemon.health().pipeline.metrics.events_processed >= 20).then_some(()) },
    )
    .await;
    let h = daemon.health();
    let s = h
        .sources
        .iter()
        .find(|s| s.id == "pushed")
        .expect("source health");
    assert_eq!(s.metrics.records_received, 20, "{s:?}");

    let listed = api
        .get("/v1/tokens", &Auth::Session(admin.clone()))
        .await
        .json();
    let id = listed["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["scopes"] == serde_json::json!(["ingest"]))
        .unwrap()["token_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let r = api
        .send(
            reqwest::Method::DELETE,
            &format!("/v1/tokens/{id}"),
            &Auth::Session(admin.clone()),
            None,
            &[],
        )
        .await;
    assert!(r.status.is_success(), "{} {}", r.status, r.text);
    let (status, _, _) = post(Auth::Bearer(ingest.clone())).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    daemon.stop().await.expect("clean stop");
    let text = logs.text();
    assert!(!text.is_empty(), "logs were captured");
    for secret in [&ingest, &read_only] {
        assert!(
            !text.contains(secret.as_str()),
            "a service token reached the logs"
        );
        assert!(
            !text.contains(&secret["sfd_st_".len()..]),
            "a token fragment reached the logs"
        );
    }
    assert!(
        text.contains(&request_id),
        "the API's request id {request_id} appears in the daemon's logs"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn loopback_push_sources_require_a_token_by_default() {
    let dir = tempfile::tempdir().unwrap();
    let mapping = MAPPING.replace("\n        ", "\n      ");
    let port = common::free_port();
    let cfg_path = dir.path().join("sfd.yaml");
    write_file(
        &cfg_path,
        &format!(
            r#"
runtime: {{tenant: {TENANT}, shutdown_drain: 10s, health_log_interval: 1h}}
state: {{provider: sqlite, path: ./data/state.db, durability: normal}}
stream: {{provider: in-process}}
sources:
  - id: pushed
    type: http
    listen: 127.0.0.1:{port}
    default_classification: internal
    mapping:{mapping}
  - id: other
    type: http
    listen: api
    default_classification: internal
    mapping:{mapping}
web:
  enabled: true
  listen: "127.0.0.1:0"
  password: {{memory_kib: 19456, iterations: 2, parallelism: 1}}
"#
        ),
    );
    let loaded = sfd_daemon::config::load(&cfg_path).unwrap();
    assert_eq!(
        loaded.config.sources[0].authentication,
        sfd_daemon::config::PushAuthentication::ServiceToken,
        "the default is service_token"
    );
    let report = sfd_daemon::cli::describe(&loaded);
    assert!(!report.contains("WITHOUT authentication"), "{report}");
    let daemon = Daemon::start(&loaded, DaemonOptions::new(common::clock()))
        .await
        .expect("daemon starts");
    let api = Api::for_daemon(&daemon);
    let (_, admin) = api.setup("admin", None).await;
    let admin = admin.expect("setup");
    let bound = api.token_for(&admin, &["ingest"], &["pushed"]).await;
    let elsewhere = api.token_for(&admin, &["ingest"], &["other"]).await;
    let client = common::http_client();
    let body = records("pushed", 0..5);
    let post = |token: Option<String>| {
        let client = client.clone();
        let body = body.clone();
        async move {
            let mut req = client
                .post(format!("http://127.0.0.1:{port}/v1/events"))
                .header("content-type", "application/x-ndjson")
                .body(body);
            if let Some(t) = token {
                req = req.header("authorization", format!("Bearer {t}"));
            }
            let r = req.send().await.unwrap();
            (r.status(), r.text().await.unwrap_or_default())
        }
    };
    let (status, text) = post(None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "no token: {text}");
    let (status, text) = post(Some(elsewhere)).await;
    assert!(
        status == StatusCode::FORBIDDEN || status == StatusCode::UNAUTHORIZED,
        "a token bound to another source: {status} {text}"
    );
    let (status, text) = post(Some(bound)).await;
    assert!(status.is_success(), "bound token: {status} {text}");
    wait_for(Duration::from_secs(30), "the pushed records", || async {
        (daemon.health().pipeline.metrics.events_processed >= 5).then_some(())
    })
    .await;
    daemon.stop().await.expect("clean stop");

    let text = std::fs::read_to_string(&cfg_path).unwrap().replacen(
        "    listen: 127.0.0.1:",
        "    authentication: none\n    listen: 127.0.0.1:",
        1,
    );
    write_file(&cfg_path, &text);
    let loaded = sfd_daemon::config::load(&cfg_path).unwrap();
    assert_eq!(
        loaded.config.sources[0].authentication,
        sfd_daemon::config::PushAuthentication::None
    );
    let report = sfd_daemon::cli::describe(&loaded);
    assert!(
        report.contains("WARNING: source \"pushed\" accepts pushes WITHOUT authentication"),
        "{report}"
    );
    assert!(report.contains("can inject events"), "{report}");
    let doc = loaded.config.to_document();
    assert_eq!(doc["sources"][0]["authentication"], "none");
    assert!(doc["sources"][1].get("authentication").is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn future_events_are_adjusted_and_reported_per_source() {
    let dir = tempfile::tempdir().unwrap();
    let port = common::free_port();
    let cfg_path = dir.path().join("sfd.yaml");
    write_file(
        &cfg_path,
        &format!(
            r#"
runtime: {{tenant: {TENANT}, shutdown_drain: 10s, health_log_interval: 1h}}
state: {{provider: sqlite, path: ./data/state.db, durability: normal}}
stream: {{provider: in-process}}
pipeline: {{max_future_skew: 1m}}
sources:{}"#,
            common::http_source("pushed", port)
        ),
    );
    let loaded = sfd_daemon::config::load(&cfg_path).unwrap();
    let daemon = Daemon::start(&loaded, DaemonOptions::new(common::clock()))
        .await
        .expect("daemon starts");
    let ahead = (chrono::Utc::now() + chrono::Duration::days(1))
        .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let body = format!(
        "{{\"uid\":\"f-1\",\"ts\":\"{ahead}\",\"host\":\"h1\",\"kind\":\"flow\"}}\n{{\"uid\":\"f-2\",\"ts\":\"{ahead}\",\"host\":\"h2\",\"kind\":\"flow\"}}\n"
    );
    let r = common::http_client()
        .post(format!("http://127.0.0.1:{port}/v1/events"))
        .header("content-type", "application/x-ndjson")
        .body(body)
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{}", r.status());
    let p = wait_for(
        Duration::from_secs(30),
        "the future-events problem",
        || async {
            daemon
                .health()
                .problem_details
                .into_iter()
                .find(|p| p.kind == "source.future_events")
        },
    )
    .await;
    assert_eq!(p.subject.as_deref(), Some("pushed"));
    assert!(p.message.contains("2 event(s)"), "{}", p.message);
    let metrics = daemon.control().metrics();
    let fam = metrics
        .iter()
        .find(|f| f.name == "sfd_source_event_time_adjusted_total")
        .expect("the metric family");
    assert!(
        fam.samples.iter().any(|s| s.value == 2.0),
        "{:?}",
        fam.samples
    );
    daemon.stop().await.expect("clean stop");
}
