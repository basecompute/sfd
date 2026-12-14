//! The daemon in-process (library entry point, in-process stream, temporary data directory).

mod common;

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use common::*;
use sfd_daemon::cli::{AuditCommand, Command, EXIT_OK};
use sfd_daemon::config::{self, LoadedConfig};
use sfd_daemon::{Daemon, DaemonError, DaemonOptions, HealthSnapshot, TaskState};
use sfd_state::{AuditLog, ChainStatus, ConfigRevisions, NewConfigRevision, StateError, Store};
use sfd_stream::{EventStream, InProcessStream};

fn inprocess_config(dir: &Path, input: &Path, extra_runtime: &str) -> LoadedConfig {
    let text = format!(
        r#"
runtime:
  tenant: {TENANT}
  shutdown_drain: 5s
  health_log_interval: 1h{extra_runtime}
state:
  provider: sqlite
  path: ./data/state.db
  durability: normal
stream:
  provider: in-process
pipeline:
  ack_wait: 2s
sources:{}"#,
        jsonl_source("files", input)
    );
    let path = dir.join("sfd.yaml");
    write_file(&path, &text);
    config::load(&path).expect("test config loads")
}

fn source_metrics(h: &HealthSnapshot, id: &str) -> sfd_ingest::IngestMetricsSnapshot {
    h.sources.iter().find(|s| s.id == id).unwrap().metrics
}

async fn wait_processed(daemon: &Daemon, n: u64) {
    wait_for(
        Duration::from_secs(30),
        &format!("{n} events processed"),
        || async {
            let h = daemon.health();
            (h.pipeline.metrics.events_processed >= n).then_some(())
        },
    )
    .await;
}

async fn reference_digest(n: u64) -> ActivitySummary {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("in.jsonl");
    append(&input, &records("f", 0..n));
    let loaded = inprocess_config(dir.path(), &input, "");
    let daemon = Daemon::start(&loaded, DaemonOptions::new(clock()))
        .await
        .unwrap();
    wait_processed(&daemon, n).await;
    daemon.stop().await.unwrap();
    activity(&loaded.config.state.path).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jsonl_to_state_restart_resume_and_config_revisions() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("in.jsonl");
    append(&input, &records("f", 0..200));
    let loaded = inprocess_config(dir.path(), &input, "");
    let db = loaded.config.state.path.clone();

    let daemon = Daemon::start(&loaded, DaemonOptions::new(clock()))
        .await
        .unwrap();
    assert_eq!(daemon.config_revision(), 1);
    wait_processed(&daemon, 200).await;
    let report = daemon.stop().await.unwrap();
    assert!(report.clean, "{report:?}");
    assert_eq!(report.undrained_events, Some(0));
    let h = &report.health;
    assert_eq!(h.pipeline.metrics.events_processed, 200);
    assert_eq!(h.pipeline.metrics.duplicates_skipped, 0);
    assert_eq!(source_metrics(h, "files").records_rejected, 0);
    let first = activity(&db).await;
    assert_eq!(first.host_events, 200);
    assert_eq!(first.user_events, 200);
    assert_eq!(first.entities, 17 + 13);

    let daemon = Daemon::start(&loaded, DaemonOptions::new(clock()))
        .await
        .unwrap();
    assert_eq!(daemon.config_revision(), 1);
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let h = daemon.health();
    assert_eq!(source_metrics(&h, "files").records_received, 0, "{h:#?}");
    assert_eq!(h.pipeline.metrics.sink_accepted, 0);
    assert_eq!(h.pipeline.metrics.events_processed, 0);

    append(&input, &records("f", 200..250));
    wait_processed(&daemon, 50).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let report = daemon.stop().await.unwrap();
    let h = &report.health;
    assert_eq!(source_metrics(h, "files").records_received, 50);
    assert_eq!(h.pipeline.metrics.sink_accepted, 50);
    assert_eq!(h.pipeline.metrics.events_processed, 50);
    assert_eq!(h.pipeline.metrics.duplicates_skipped, 0);
    let second = activity(&db).await;
    assert_eq!(second.host_events, 250);
    assert_eq!(second.user_events, 250);
    assert_eq!(
        second,
        reference_digest(250).await,
        "state differs from a single run"
    );

    let changed = inprocess_config(dir.path(), &input, "\n  network_mode: external");
    let daemon = Daemon::start(&changed, DaemonOptions::new(clock()))
        .await
        .unwrap();
    assert_eq!(daemon.config_revision(), 2);
    daemon.stop().await.unwrap();
    let daemon = Daemon::start(&changed, DaemonOptions::new(clock()))
        .await
        .unwrap();
    assert_eq!(daemon.config_revision(), 2);
    daemon.stop().await.unwrap();

    let store = Store::open(&db, clock()).await.unwrap();
    {
        let mut conn = store.read().await.unwrap();
        let cur = ConfigRevisions::current(&mut conn, &tenant())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(cur.summary.revision, 2);
        assert_eq!(cur.summary.based_on, Some(1));
        assert_eq!(
            cur.summary.author,
            format!("file:{}", changed.path.display())
        );
        assert_eq!(cur.document, changed.config.to_document());
        match AuditLog::verify_chain(&mut conn, &tenant()).await.unwrap() {
            ChainStatus::Intact { records, .. } => assert_eq!(records, 3),
            broken => panic!("audit chain broken: {broken:?}"),
        }
        let page = AuditLog::list_desc(&mut conn, &tenant(), &Default::default(), None, 10)
            .await
            .unwrap();
        assert!(
            page.items
                .iter()
                .any(|r| r.action == "config.egress_widened" && r.actor == "system:startup"),
            "{:?}",
            page.items.iter().map(|r| &r.action).collect::<Vec<_>>()
        );
    }

    // A document that fails validation never becomes current.
    let mut bad = changed.config.to_document();
    bad["sources"][0]["poll_interval_ms"] = serde_json::json!(0);
    let r = store
        .commit_config(
            &tenant(),
            NewConfigRevision {
                base_revision: Some(2),
                document: bad,
                author: "test".into(),
                comment: String::new(),
            },
            &sfd_daemon::validate_document,
        )
        .await;
    assert!(matches!(r, Err(StateError::InvalidConfig(_))), "{r:?}");
    store.close().await;

    let code = sfd_daemon::cli::execute(
        Command::Audit {
            command: AuditCommand::Verify {
                config: changed.path.clone(),
            },
        },
        clock(),
    )
    .await;
    assert_eq!(code, EXIT_OK);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn invalid_config_is_refused_and_not_recorded() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("in.jsonl");
    let mut loaded = inprocess_config(dir.path(), &input, "");
    let daemon = Daemon::start(&loaded, DaemonOptions::new(clock()))
        .await
        .unwrap();
    daemon.stop().await.unwrap();
    loaded.config.runtime.tenant = "NOT VALID".into();
    let err = Daemon::start(&loaded, DaemonOptions::new(clock()))
        .await
        .unwrap_err();
    assert!(matches!(err, DaemonError::Config(_)), "{err}");
    assert!(err.to_string().contains("runtime.tenant"), "{err}");
    let store = Store::open(&loaded.config.state.path, clock())
        .await
        .unwrap();
    let mut conn = store.read().await.unwrap();
    let cur = ConfigRevisions::current(&mut conn, &tenant())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(cur.summary.revision, 1);
    drop(conn);
    store.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_daemon_per_data_directory() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("in.jsonl");
    let loaded = inprocess_config(dir.path(), &input, "");
    let daemon = Daemon::start(&loaded, DaemonOptions::new(clock()))
        .await
        .unwrap();
    let err = Daemon::start(&loaded, DaemonOptions::new(clock()))
        .await
        .unwrap_err();
    assert!(matches!(err, DaemonError::AlreadyRunning(_)), "{err}");
    daemon.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn missing_nats_binary_fails_clearly() {
    let dir = tempfile::tempdir().unwrap();
    let text = format!(
        r#"
runtime: {{tenant: {TENANT}}}
state: {{provider: sqlite, path: ./data/state.db}}
stream:
  provider: nats-jetstream
  endpoint: nats://127.0.0.1:{}
  managed: true
  server: {{binary: /nonexistent/bin/nats-server}}
"#,
        free_port()
    );
    let path = dir.path().join("sfd.yaml");
    write_file(&path, &text);
    let loaded = config::load(&path).unwrap();
    let err = Daemon::start(&loaded, DaemonOptions::new(clock()))
        .await
        .unwrap_err();
    let msg = err.to_string();
    assert!(matches!(err, DaemonError::ManagedNats(_)), "{msg}");
    assert!(msg.contains("/nonexistent/bin/nats-server"), "{msg}");
    assert!(msg.contains("was not found"), "{msg}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unreachable_external_stream_fails_clearly() {
    let dir = tempfile::tempdir().unwrap();
    let port = free_port();
    // An external event-stream server must be allowlisted for the `nats` transport (M9).
    let text = format!(
        r#"
runtime: {{tenant: {TENANT}}}
state: {{provider: sqlite, path: ./data/state.db}}
stream:
  provider: nats-jetstream
  endpoint: nats://127.0.0.1:{port}
  connect_timeout: 1s
egress: {{allow: [{{host: 127.0.0.1, ports: [{port}], class: loopback, transports: [nats], allow_plaintext: true}}]}}
"#
    );
    let path = dir.path().join("sfd.yaml");
    write_file(&path, &text);
    let loaded = config::load(&path).unwrap();
    let err = Daemon::start(&loaded, DaemonOptions::new(clock()))
        .await
        .unwrap_err();
    let msg = err.to_string();
    assert!(matches!(err, DaemonError::Stream(_)), "{msg}");
    assert!(msg.contains("cannot connect"), "{msg}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn graceful_shutdown_mid_read_is_bounded_and_lossless() {
    const N: u64 = 60_000;
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("in.jsonl");
    append(&input, &records("f", 0..N));
    let loaded = inprocess_config(dir.path(), &input, "");
    let drain = loaded.config.runtime.shutdown_drain.get();
    let stream: Arc<dyn EventStream> = Arc::new(InProcessStream::new(clock()));
    let options = DaemonOptions {
        clock: clock(),
        stream_override: Some(stream.clone()),
        demo: false,
        provider_overrides: Vec::new(),
        egress_resolver: None,
        store_handle: None,
        demo_note: None,
        free_space_probe: None,
    };

    let daemon = Daemon::start(&loaded, options.clone()).await.unwrap();
    wait_for(
        Duration::from_secs(30),
        "the source to be reading",
        || async {
            let h = daemon.health();
            (h.pipeline.metrics.sink_accepted >= 2_000).then_some(())
        },
    )
    .await;
    let before = daemon.health();
    assert!(
        before.pipeline.metrics.sink_accepted < N,
        "input finished before shutdown; the test needs a bigger file"
    );
    assert_eq!(
        before.sources[0].state,
        TaskState::Running,
        "source should be mid-read"
    );
    let t0 = std::time::Instant::now();
    let report = daemon.stop().await.unwrap();
    let elapsed = t0.elapsed();
    loud(&format!(
        "graceful stop mid-read: {elapsed:?} (drain {drain:?}), accepted {} of {N}, clean {}",
        report.health.pipeline.metrics.sink_accepted, report.clean
    ));
    assert!(elapsed < drain + Duration::from_secs(1), "{elapsed:?}");
    assert!(report.clean, "{report:?}");
    assert!(
        report
            .health
            .sources
            .iter()
            .all(|s| s.state == TaskState::Stopped)
    );

    let daemon = Daemon::start(&loaded, options).await.unwrap();
    wait_for(Duration::from_secs(120), "all input processed", || async {
        let a = activity(&loaded.config.state.path).await;
        (a.host_events >= N).then_some(())
    })
    .await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    daemon.stop().await.unwrap();
    let a = activity(&loaded.config.state.path).await;
    assert_eq!(a.host_events, N, "lost or double-applied events");
    assert_eq!(a.user_events, N, "lost or double-applied events");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn repeatedly_failing_source_is_surfaced_in_health() {
    let dir = tempfile::tempdir().unwrap();
    let bad = dir.path().join("not-a-file");
    std::fs::create_dir_all(&bad).unwrap();
    let good = dir.path().join("in.jsonl");
    append(&good, &records("f", 0..10));
    let text = format!(
        r#"
runtime:
  tenant: {TENANT}
  health_log_interval: 1h
  supervisor: {{source_restart_initial: 20ms, source_restart_max: 100ms, source_failing_after: 3}}
state: {{provider: sqlite, path: ./data/state.db, durability: normal}}
stream: {{provider: in-process}}
sources:{}{}"#,
        jsonl_source("broken", &bad),
        jsonl_source("files", &good)
    );
    let path = dir.path().join("sfd.yaml");
    write_file(&path, &text);
    let loaded = config::load(&path).unwrap();
    let daemon = Daemon::start(&loaded, DaemonOptions::new(clock()))
        .await
        .unwrap();
    let h = wait_for(
        Duration::from_secs(20),
        "the broken source to be failing",
        || async {
            let h = daemon.health();
            let s = h.sources.iter().find(|s| s.id == "broken")?;
            (s.failing && s.restarts >= 3).then_some(h)
        },
    )
    .await;
    let broken = h.sources.iter().find(|s| s.id == "broken").unwrap();
    assert!(
        broken
            .last_error
            .as_deref()
            .unwrap_or("")
            .contains("not-a-file"),
        "{broken:?}"
    );
    assert_eq!(h.status, sfd_daemon::OverallStatus::Degraded);
    assert!(
        h.problems
            .iter()
            .any(|p| p.contains("source broken is failing repeatedly")),
        "{:?}",
        h.problems
    );
    wait_processed(&daemon, 10).await;
    let report = daemon.stop().await.unwrap();
    assert!(report.clean, "{report:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn health_reports_waiting_sources_and_missing_pack_kinds() {
    let dir = tempfile::tempdir().unwrap();
    let text = format!(
        r#"
runtime: {{tenant: {TENANT}, health_log_interval: 1h}}
state: {{provider: sqlite, path: ./data/state.db, durability: normal}}
stream: {{provider: in-process}}
sources:
  - id: flows
    type: http
    listen: 127.0.0.1:{}
    mapping: {{kind: network.flow, event_time: {{field: ts}}}}
  - id: dns
    type: http
    listen: 127.0.0.1:{}
    expected: false
    mapping: {{kind: dns.query, event_time: {{field: ts}}}}
packs:
  directory: {}
  enabled: [{{id: network-security}}]
"#,
        free_port(),
        free_port(),
        fixtures::packs_dir().display()
    );
    let path = dir.path().join("sfd.yaml");
    write_file(&path, &text);
    let loaded = config::load(&path).unwrap();
    let daemon = Daemon::start(&loaded, DaemonOptions::new(clock()))
        .await
        .unwrap();
    let hs = daemon.health_state();
    hs.refresh().await;
    let h = hs.snapshot();
    assert_eq!(
        h.status,
        sfd_daemon::OverallStatus::Degraded,
        "{:?}",
        h.problems
    );
    assert_eq!(h.waiting_for_sources, vec!["flows".to_owned()]);
    let has = |s: &str| h.problems.iter().any(|p| p.contains(s));
    assert!(
        has("waiting for first event from source flows"),
        "{:?}",
        h.problems
    );
    assert!(!has("source dns"), "{:?}", h.problems);
    assert!(
        has("pack network-security: required event kind network.flow is not arriving"),
        "{:?}",
        h.problems
    );
    assert!(
        has("required event kind dns.query is not arriving"),
        "{:?}",
        h.problems
    );
    assert!(
        h.packs
            .iter()
            .any(|p| p.id == "network-security" && p.enabled)
    );
    let intel = h.intel.as_ref().unwrap();
    assert!(
        intel
            .plugins
            .iter()
            .all(|p| p.pack_id.as_ref().map(|x| x.as_str()) == Some("network-security"))
    );
    assert!(!intel.plugins.is_empty());
    assert!(h.coverage.is_some());
    assert!(h.delivery.is_some());
    assert!(
        h.deployment_id
            .as_deref()
            .is_some_and(|d| d.starts_with("sfd-"))
    );
    assert_eq!(h.fetch.consecutive_failures, 0);
    let json = serde_json::to_value(&h).unwrap();
    for k in [
        "intel",
        "coverage",
        "orphaned_namespaces",
        "delivery",
        "fetch",
        "packs",
        "sinks",
        "waiting_for_sources",
    ] {
        assert!(json.get(k).is_some(), "missing {k}");
    }
    daemon.stop().await.unwrap();

    let first = h.deployment_id.clone();
    let daemon = Daemon::start(&loaded, DaemonOptions::new(clock()))
        .await
        .unwrap();
    assert_eq!(daemon.health().deployment_id, first);
    daemon.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn health_shows_idle_sources_and_watermarks() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("events.jsonl");
    write_file(&input, "");
    let cfg = dir.path().join("sfd.yaml");
    write_file(
        &cfg,
        &format!(
            r#"
runtime: {{tenant: {TENANT}, shutdown_drain: 5s, health_log_interval: 1h}}
state: {{provider: sqlite, path: ./data/state.db, durability: normal}}
stream: {{provider: in-process}}
pipeline:
  lateness: {{allowed_lateness: 1s, idle_timeout: 1s}}
  health_check_interval: 200ms
  idle_flush_step: 1s
sources:{source}
"#,
            source = jsonl_source("events", &input),
        ),
    );
    let loaded = config::load(&cfg).unwrap();
    let daemon = Daemon::start(&loaded, DaemonOptions::new(clock()))
        .await
        .expect("daemon starts");
    append(&input, &records("idle", 0..10));
    let w = wait_for(
        Duration::from_secs(30),
        "the source treated as idle",
        || async {
            let h = daemon.health();
            let s = h.sources.iter().find(|s| s.id == "events")?;
            let w = s.watermark.clone()?;
            (w.idle && h.pipeline.watermarks.idle_sources >= 1).then_some(w)
        },
    )
    .await;
    let h = daemon.health();
    loud(&format!(
        "source watermark: {}\npipeline watermarks: {}\norder: {}",
        serde_json::to_string(&w).unwrap(),
        serde_json::to_string(&h.pipeline.watermarks).unwrap(),
        serde_json::to_string(&h.pipeline.order).unwrap()
    ));
    assert_eq!(h.pipeline.metrics.idle_sources, 1);
    assert_eq!(h.pipeline.metrics.watermark_sources, 1);
    assert!(h.pipeline.watermarks.low_watermark.is_some());
    assert_eq!(h.pipeline.order.held, 0);
    assert!(!h.problem_details.iter().any(|p| p.kind == "pipeline.held"));
    daemon.stop().await.unwrap();
}

#[test]
fn external_stream_needs_an_egress_rule() {
    let dir = tempfile::tempdir().unwrap();
    for (endpoint, egress) in [
        ("nats://127.0.0.1:4222", ""),
        (
            "nats://127.0.0.1:4222",
            "egress: {allow: [{host: 127.0.0.1, ports: [4222], class: loopback}]}\n",
        ),
        (
            "nats://8.8.8.8:4222",
            "egress: {allow: [{host: 8.8.8.8, ports: [4222], class: public, transports: [nats]}]}\n",
        ),
    ] {
        let text = format!(
            "runtime: {{tenant: {TENANT}}}\nstate: {{provider: sqlite, path: ./data/state.db}}\nstream:\n  provider: nats-jetstream\n  endpoint: {endpoint}\n{egress}"
        );
        let path = dir.path().join("sfd.yaml");
        write_file(&path, &text);
        let e = match config::load(&path) {
            Ok(_) => panic!("accepted an external stream outside the egress policy: {text}"),
            Err(e) => e.to_string(),
        };
        assert!(
            e.contains("stream.endpoint") || e.contains("egress.allow[0]"),
            "{endpoint}: {e}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn managed_nats_requires_a_token_and_files_are_private() {
    use std::os::unix::fs::PermissionsExt;
    let Some(nats) = nats_binary() else {
        loud("SKIPPED managed_nats_requires_a_token_and_files_are_private: no nats-server binary");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let port = free_port();
    let text = format!(
        r#"
runtime: {{tenant: {TENANT}}}
state: {{provider: sqlite, path: ./data/state.db}}
stream:
  provider: nats-jetstream
  endpoint: nats://127.0.0.1:{port}
  managed: true
  server: {{binary: {}, startup_timeout: 20s}}
"#,
        nats.display()
    );
    let path = dir.path().join("sfd.yaml");
    write_file(&path, &text);
    let loaded = config::load(&path).unwrap();
    let data = dir.path().join("data");
    std::fs::create_dir_all(&data).unwrap();
    std::fs::set_permissions(&data, std::fs::Permissions::from_mode(0o755)).unwrap();
    let daemon = Daemon::start(&loaded, DaemonOptions::new(clock()))
        .await
        .expect("daemon starts");
    let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&data), 0o700, "data directory");
    for f in [
        "state.db",
        "nats/nats-server.conf",
        "nats/client.nk",
        "nats/ca.pem",
        "nats/server-cert.pem",
        "nats/server-key.pem",
    ] {
        assert_eq!(mode(&data.join(f)), 0o600, "{f}");
    }
    assert!(
        !data.join("nats/client.token").exists(),
        "no static password"
    );
    let conf = std::fs::read_to_string(data.join("nats/nats-server.conf")).unwrap();
    assert!(conf.contains("authorization"), "{conf}");
    assert!(conf.contains("handshake_first: true"), "{conf}");
    let anonymous = tokio::time::timeout(
        Duration::from_secs(5),
        async_nats::ConnectOptions::new()
            .retry_on_initial_connect()
            .max_reconnects(Some(0))
            .connect(format!("nats://127.0.0.1:{port}")),
    )
    .await;
    let refused = match anonymous {
        Ok(Ok(c)) => tokio::time::timeout(Duration::from_secs(3), c.flush())
            .await
            .map_or(true, |r| r.is_err()),
        _ => true,
    };
    assert!(
        refused,
        "an unauthenticated client was accepted by the managed nats-server"
    );
    assert_eq!(daemon.health().stream.connected, Some(true));
    daemon.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_outputs_is_not_a_failure() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("in.jsonl");
    append(&input, &records("f", 0..10));
    let loaded = inprocess_config(dir.path(), &input, "");
    assert!(loaded.config.outputs.is_empty());
    let daemon = Daemon::start(&loaded, DaemonOptions::new(clock()))
        .await
        .expect("daemon starts");
    tokio::time::sleep(Duration::from_secs(20)).await;
    let h = daemon.health();
    assert!(
        !h.problems
            .iter()
            .any(|p| p.contains("delivery") || p.contains("fatal")),
        "{:?}",
        h.problems
    );
    daemon.stop().await.expect("clean stop");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn low_disk_space_refuses_start_and_is_reported() {
    use std::sync::atomic::{AtomicU64, Ordering};
    const GIB: u64 = 1024 * 1024 * 1024;
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("in.jsonl");
    write_file(&input, "");
    let loaded = inprocess_config(dir.path(), &input, "");
    let free = Arc::new(AtomicU64::new(GIB / 2));
    let probe_value = free.clone();
    let mut options = DaemonOptions::new(clock());
    options.free_space_probe = Some(Arc::new(move |_: &Path| {
        Some(probe_value.load(Ordering::SeqCst))
    }));
    let e = Daemon::start(&loaded, options.clone())
        .await
        .expect_err("below the critical floor (1 GiB by default) the daemon must not start")
        .to_string();
    assert!(e.contains("only 512 MiB free"), "{e}");
    assert!(e.contains("state.disk_space.critical_below_bytes"), "{e}");

    free.store(10 * GIB, Ordering::SeqCst);
    let daemon = Daemon::start(&loaded, options).await.expect("enough space");
    let disk_problem = |d: &Daemon| {
        d.health()
            .problem_details
            .into_iter()
            .find(|p| p.kind == "store.disk_space")
    };
    daemon.health_state().refresh().await;
    assert!(disk_problem(&daemon).is_none());
    free.store(3 * GIB, Ordering::SeqCst);
    daemon.health_state().refresh().await;
    let p = disk_problem(&daemon).expect("warning below 5 GiB");
    assert_eq!(p.severity, sfd_daemon::health::ProblemSeverity::Warning);
    free.store(GIB / 4, Ordering::SeqCst);
    daemon.health_state().refresh().await;
    let p = disk_problem(&daemon).expect("critical below 1 GiB");
    assert_eq!(p.severity, sfd_daemon::health::ProblemSeverity::Critical);
    assert!(p.message.contains("256 MiB"), "{}", p.message);
    let m = daemon.control().metrics();
    let f = m
        .iter()
        .find(|f| f.name == "sfd_store_disk_free_bytes")
        .expect("metric");
    assert_eq!(f.samples[0].value, (GIB / 4) as f64);
    daemon.stop().await.unwrap();
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        let t = to.join(e.file_name());
        if e.file_type().unwrap().is_dir() {
            copy_dir(&e.path(), &t);
        } else {
            std::fs::copy(e.path(), &t).unwrap();
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hostile_disabled_pack_affects_neither_a_start_nor_config_check() {
    let dir = tempfile::tempdir().unwrap();
    let packs = dir.path().join("packs");
    copy_dir(
        &fixtures::packs_dir().join("network-security"),
        &packs.join("network-security"),
    );
    copy_dir(
        &fixtures::packs_dir().join("network-security"),
        &packs.join("zz-impostor"),
    );
    std::fs::create_dir_all(packs.join("zz-huge")).unwrap();
    std::fs::write(
        packs.join("zz-huge/manifest.yaml"),
        "x: [".to_owned() + &"1, ".repeat(2_000_000) + "1]\n",
    )
    .unwrap();
    std::fs::create_dir_all(packs.join("zz-broken")).unwrap();
    std::fs::write(packs.join("zz-broken/manifest.yaml"), "{{{ not yaml").unwrap();
    let text = format!(
        r#"
runtime: {{tenant: {TENANT}, health_log_interval: 1h}}
state: {{provider: sqlite, path: ./data/state.db, durability: normal}}
stream: {{provider: in-process}}
sources:
  - id: flows
    type: http
    listen: 127.0.0.1:{}
    authentication: none
    mapping: {{kind: network.flow, event_time: {{field: ts}}}}
packs:
  directory: {}
  enabled: [{{id: network-security}}]
"#,
        free_port(),
        packs.display()
    );
    let path = dir.path().join("sfd.yaml");
    write_file(&path, &text);
    let loaded = config::load(&path).unwrap();
    let p = sfd_daemon::packs::load_runtime(&loaded.config);
    assert!(p.errors.is_empty(), "{:?}", p.errors);
    assert!(
        !p.warnings.iter().any(|w| w.contains("zz-")),
        "{:?}",
        p.warnings
    );
    let (report, problems) = sfd_daemon::ops::check_report_with(&loaded, true).await;
    assert!(
        !problems
            .iter()
            .any(|w| w.contains("zz-") || w.contains("network-security")),
        "{problems:?}"
    );
    assert!(!report.contains("failed to load"), "{report}");
    let daemon = Daemon::start(&loaded, DaemonOptions::new(clock()))
        .await
        .expect("starts despite the disabled packs");
    let h = daemon.health();
    assert!(
        h.packs
            .iter()
            .any(|p| p.id == "network-security" && p.enabled),
        "{:?}",
        h.packs
    );
    assert!(
        !h.problems.iter().any(|p| p.contains("zz-")),
        "{:?}",
        h.problems
    );
    daemon.stop().await.unwrap();
}
