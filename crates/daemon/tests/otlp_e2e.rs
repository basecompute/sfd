mod common;

use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, TimeZone, Utc};
use common::{TENANT, free_port, wait_for, write_file};
use serde_json::Value;
use sfd_contracts::{ManualClock, SharedClock};
use sfd_daemon::{Daemon, DaemonOptions};
use sfd_state::{FindingFilter, FindingSort, Findings, Store};

fn times(v: &Value, out: &mut Vec<DateTime<Utc>>) {
    match v {
        Value::Object(m) => {
            for (k, v) in m {
                if k.ends_with("UnixNano")
                    && let Some(n) = v.as_str().and_then(|s| s.parse::<i64>().ok())
                    && n > 0
                {
                    out.push(Utc.timestamp_nanos(n));
                }
                times(v, out);
            }
        }
        Value::Array(a) => a.iter().for_each(|v| times(v, out)),
        _ => {}
    }
}

struct Export {
    at: DateTime<Utc>,
    port: u16,
    path: &'static str,
    body: String,
}

fn exports(file: &std::path::Path, port: u16) -> Vec<Export> {
    std::fs::read_to_string(file)
        .unwrap()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| {
            let v: Value = serde_json::from_str(l).unwrap();
            let mut t = Vec::new();
            times(&v, &mut t);
            let path = if v.get("resourceSpans").is_some() {
                "/v1/traces"
            } else if v.get("resourceMetrics").is_some() {
                "/v1/metrics"
            } else {
                "/v1/logs"
            };
            Export {
                at: t.into_iter().max().expect("timestamps"),
                port,
                path,
                body: l.to_owned(),
            }
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn otlp_export_produces_the_packs_findings() {
    let packs_dir = common::fixtures::packs_dir();
    let set = common::fixtures::load_packs();
    let (genai_port, metrics_port) = (free_port(), free_port());
    let genai = exports(
        &packs_dir.join("ai-operations/fixtures/otlp-unexpected-tool-access.otlp.jsonl"),
        genai_port,
    );
    let metrics = exports(
        &packs_dir.join("compute-infrastructure/fixtures/otlp-thermal-throttle.otlp.jsonl"),
        metrics_port,
    );
    let mut all = Vec::with_capacity(genai.len() + metrics.len());
    let (mut a, mut b) = (genai.into_iter().peekable(), metrics.into_iter().peekable());
    loop {
        let take_a = match (a.peek(), b.peek()) {
            (Some(x), Some(y)) => x.at <= y.at,
            (Some(_), None) => true,
            (None, Some(_)) => false,
            (None, None) => break,
        };
        all.push(if take_a { a.next() } else { b.next() }.unwrap());
    }
    let dir = tempfile::tempdir().unwrap();
    let cfg_path = dir.path().join("sfd.yaml");
    write_file(
        &cfg_path,
        &format!(
            r#"
runtime: {{tenant: {TENANT}, shutdown_drain: 10s, health_log_interval: 1h}}
state: {{provider: sqlite, path: ./data/state.db, durability: normal}}
stream: {{provider: in-process}}
sources:
  - id: otel-genai
    type: otlp
    authentication: none
    preset: packs
    http_listen: 127.0.0.1:{genai_port}
    grpc_listen: null
    default_classification: internal
    lateness: {{allowed_lateness: 60s, idle_timeout: 15m}}
  - id: otel-metrics
    type: otlp
    authentication: none
    preset: packs
    http_listen: 127.0.0.1:{metrics_port}
    grpc_listen: null
    default_classification: internal
    lateness: {{allowed_lateness: 60s, idle_timeout: 15m}}
packs:
  directory: {packs}
  enabled: [{{id: ai-operations}}, {{id: compute-infrastructure}}]
"#,
            packs = packs_dir.display(),
        ),
    );
    let loaded = sfd_daemon::config::load(&cfg_path).expect("config loads");
    let (check, _) = sfd_daemon::ops::check_report(&loaded).await;
    assert!(
        !check.contains("produces none of the event kinds"),
        "{check}"
    );
    let first = all.first().unwrap().at;
    let last = all.last().unwrap().at;
    let mclock = ManualClock::new(first - chrono::Duration::minutes(1));
    let shared: SharedClock = Arc::new(mclock.clone());
    let daemon = Daemon::start(
        &loaded,
        DaemonOptions {
            clock: shared,
            stream_override: None,
            demo: false,
            provider_overrides: Vec::new(),
            egress_resolver: None,
            store_handle: None,
            demo_note: None,
            free_space_probe: None,
        },
    )
    .await
    .expect("daemon starts");
    let client = common::http_client();
    let mut t = first - chrono::Duration::minutes(1);
    let mut i = 0;
    while i < all.len() {
        let end = t + chrono::Duration::minutes(1);
        mclock.advance_to(end + chrono::Duration::seconds(1));
        let mut any = false;
        while i < all.len() && all[i].at < end {
            let e = &all[i];
            let r = client
                .post(format!("http://127.0.0.1:{}{}", e.port, e.path))
                .header("content-type", "application/json")
                .body(e.body.clone())
                .send()
                .await
                .unwrap();
            assert!(
                r.status().is_success(),
                "{} {}",
                r.status(),
                r.text().await.unwrap()
            );
            i += 1;
            any = true;
        }
        if any {
            wait_for(Duration::from_secs(60), "the step processed", || async {
                let m = daemon.health().pipeline.metrics;
                (m.events_processed + m.duplicates_skipped >= m.sink_accepted).then_some(())
            })
            .await;
        }
        t = end;
    }
    for minutes in [5, 10, 16, 20, 30, 45, 60] {
        mclock.advance_to(last + chrono::Duration::minutes(minutes));
        tokio::time::sleep(Duration::from_millis(1200)).await;
    }
    let h = daemon.health();
    for id in ["otel-genai", "otel-metrics"] {
        let s = h.sources.iter().find(|s| s.id == id).unwrap();
        assert_eq!(s.metrics.records_rejected, 0, "{s:?}");
        assert!(s.metrics.events_accepted > 0, "{s:?}");
    }
    daemon.stop().await.expect("clean stop");

    let store = Store::open(&loaded.config.state.path, common::clock())
        .await
        .unwrap();
    let mut conn = store.read().await.unwrap();
    let findings = Findings::list(
        &mut conn,
        &common::tenant(),
        &FindingFilter::default(),
        FindingSort::CreatedDesc,
        None,
        1000,
    )
    .await
    .unwrap()
    .items;
    let types: std::collections::BTreeSet<String> = findings
        .iter()
        .map(|f| f.finding_type.to_string())
        .collect();
    for (pack, fixture) in [
        ("ai-operations", "otlp-unexpected-tool-access"),
        ("compute-infrastructure", "otlp-thermal-throttle"),
    ] {
        let p = set.get(pack).unwrap();
        let ev = p
            .evaluations()
            .iter()
            .find(|e| e.fixture == fixture)
            .expect("evaluation");
        for f in &ev.expect.findings {
            assert!(
                types.contains(f.finding_type.as_str()),
                "{pack}/{fixture}: expected a {} finding; got {types:?}",
                f.finding_type
            );
        }
    }
    drop(conn);
    store.close().await;
}

#[tokio::test]
async fn config_check_warns_about_an_otlp_source_feeding_no_pack() {
    let dir = tempfile::tempdir().unwrap();
    let cfg_path = dir.path().join("sfd.yaml");
    write_file(
        &cfg_path,
        &format!(
            r#"
runtime: {{tenant: {TENANT}}}
state: {{provider: sqlite, path: ./data/state.db}}
stream: {{provider: in-process}}
sources:
  - id: raw-otel
    type: otlp
packs:
  directory: {packs}
  enabled: [{{id: compute-infrastructure}}]
"#,
            packs = common::fixtures::packs_dir().display(),
        ),
    );
    let loaded = sfd_daemon::config::load(&cfg_path).unwrap();
    let (check, _) = sfd_daemon::ops::check_report(&loaded).await;
    assert!(
        check.contains(
            "OTLP source \"raw-otel\" produces none of the event kinds the enabled packs require"
        ),
        "{check}"
    );
    assert!(check.contains("compute-infrastructure:"), "{check}");
}
