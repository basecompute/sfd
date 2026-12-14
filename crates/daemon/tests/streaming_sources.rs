//! The streaming sources (syslog, NATS, Kafka) wired into a real daemon.

mod common;

use std::io::Write;
use std::time::Duration;

use common::{TENANT, free_port, loud, nats_binary, wait_for, write_file};
use sfd_daemon::{Daemon, DaemonOptions};

const BASE: &str = r#"
runtime: {tenant: TENANT, shutdown_drain: 5s, health_log_interval: 1h}
state: {provider: sqlite, path: ./data/state.db, durability: normal}
stream: {provider: in-process}
"#;

fn err_text(text: &str) -> String {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("sfd.yaml");
    std::fs::write(&p, text.replace("TENANT", TENANT)).unwrap();
    match sfd_daemon::config::load(&p) {
        Ok(_) => panic!("unexpectedly valid:\n{text}"),
        Err(e) => e.to_string(),
    }
}

fn loads(text: &str) {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("sfd.yaml");
    std::fs::write(&p, text.replace("TENANT", TENANT)).unwrap();
    sfd_daemon::config::load(&p).unwrap_or_else(|e| panic!("{e}"));
}

#[test]
fn configuration_rules() {
    let any_peer = format!(
        "{BASE}sources:\n  - id: sl\n    type: syslog\n    udp: 0.0.0.0:5514\n    insecure_accept_any_peer: true\n"
    );
    let e = err_text(&any_peer);
    assert!(e.contains("runtime.allow_unauthenticated_syslog"), "{e}");
    loads(&any_peer.replace(
        "health_log_interval: 1h}",
        "health_log_interval: 1h, allow_unauthenticated_syslog: true}",
    ));
    let open = format!("{BASE}sources:\n  - id: sl\n    type: syslog\n    udp: 0.0.0.0:5514\n");
    let e = err_text(&open);
    assert!(
        e.contains("allow_peers") || e.contains("non-loopback"),
        "{e}"
    );
    loads(&format!(
        "{BASE}sources:\n  - id: sl\n    type: syslog\n    udp: 0.0.0.0:5514\n    allow_peers: [10.0.0.0/8]\n"
    ));

    let e = err_text(&format!(
        "{BASE}sources:\n  - id: n\n    type: nats\n    servers: [nats://127.0.0.1:4222]\n    jetstream: {{stream: SFD_x_K_events, consumer: c, routes: [{{subject: \"a.>\", format: {{json: {{kind: a.b, event_time: {{field: ts}}}}}}}}]}}\negress: {{allow: [{{host: 127.0.0.1, ports: [4222], class: loopback, transports: [nats]}}]}}\n"
    ));
    assert!(e.contains("SFD's own internal streams"), "{e}");

    let e = err_text(&format!(
        "{BASE}sources:\n  - id: k\n    type: kafka\n    bootstrap: [\"10.9.9.9:9092\"]\n    topics: [{{name: t, format: {{json: {{kind: a.b, event_time: {{field: ts}}}}}}}}]\n"
    ));
    assert!(
        e.contains("bootstrap 10.9.9.9:9092") && e.contains("egress"),
        "{e}"
    );
}

fn syslog_line(i: usize) -> String {
    format!(
        "<34>1 2026-12-12T10:00:{:02}Z host-a app 1234 ID47 - message number {i}",
        i % 60
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn syslog_udp_and_tcp_reach_the_pipeline() {
    let dir = tempfile::tempdir().unwrap();
    let (udp, tcp) = (free_port(), free_port());
    let cfg = dir.path().join("sfd.yaml");
    write_file(
        &cfg,
        &format!(
            "{}sources:\n  - id: sl\n    type: syslog\n    expected: false\n    udp: 127.0.0.1:{udp}\n    tcp: 127.0.0.1:{tcp}\n",
            BASE.replace("TENANT", TENANT)
        ),
    );
    let loaded = sfd_daemon::config::load(&cfg).unwrap();
    let report = sfd_daemon::cli::describe(&loaded);
    assert!(
        report.contains("listens on UDP, which is lossy"),
        "{report}"
    );
    let daemon = Daemon::start(&loaded, DaemonOptions::new(common::clock()))
        .await
        .expect("daemon starts");
    let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    for i in 0..10 {
        sock.send_to(syslog_line(i).as_bytes(), ("127.0.0.1", udp))
            .unwrap();
    }
    let mut stream = std::net::TcpStream::connect(("127.0.0.1", tcp)).unwrap();
    for i in 10..20 {
        stream
            .write_all(format!("{}\n", syslog_line(i)).as_bytes())
            .unwrap();
    }
    stream.flush().unwrap();
    drop(stream);
    wait_for(
        Duration::from_secs(30),
        "syslog messages processed",
        || async {
            let h = daemon.health();
            let s = h.sources.iter().find(|s| s.id == "sl")?;
            (s.metrics.events_accepted >= 20 && h.pipeline.metrics.events_processed >= 20)
                .then_some(())
        },
    )
    .await;
    let h = daemon.health();
    let s = h.sources.iter().find(|s| s.id == "sl").unwrap();
    assert!(
        s.transport.is_some(),
        "the source's own health is shown: {s:?}"
    );
    daemon.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nats_core_subjects_from_a_real_server() {
    let Some(bin) = nats_binary() else {
        loud(
            "SKIPPED nats_core_subjects_from_a_real_server: nats-server not found (set NATS_SERVER_BIN)",
        );
        return;
    };
    let port = free_port();
    let mut server = std::process::Command::new(bin)
        .args(["-a", "127.0.0.1", "-p", &port.to_string()])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let url = format!("nats://127.0.0.1:{port}");
    let client = wait_for(Duration::from_secs(20), "nats-server up", || async {
        async_nats::connect(url.clone()).await.ok()
    })
    .await;
    let dir = tempfile::tempdir().unwrap();
    let cfg = dir.path().join("sfd.yaml");
    write_file(
        &cfg,
        &format!(
            "{}sources:\n  - id: bus\n    type: nats\n    expected: false\n    servers: [\"{url}\"]\n    core: {{routes: [{{subject: \"events.>\", format: {{json: {{kind: app.event, event_time: {{field: ts}}}}}}}}]}}\negress: {{allow: [{{host: 127.0.0.1, ports: [{port}], class: loopback, transports: [nats]}}]}}\n",
            BASE.replace("TENANT", TENANT)
        ),
    );
    let loaded = sfd_daemon::config::load(&cfg).unwrap();
    let daemon = Daemon::start(&loaded, DaemonOptions::new(common::clock()))
        .await
        .expect("daemon starts");
    wait_for(
        Duration::from_secs(30),
        "NATS messages processed",
        || async {
            for i in 0..5 {
                let body = format!(
                    "{{\"ts\":\"2026-12-12T10:00:0{i}Z\",\"n\":{i},\"r\":\"{}\"}}",
                    uuid::Uuid::now_v7()
                );
                client.publish("events.app", body.into()).await.ok()?;
            }
            client.flush().await.ok()?;
            tokio::time::sleep(Duration::from_millis(200)).await;
            (daemon.health().pipeline.metrics.events_processed >= 5).then_some(())
        },
    )
    .await;
    daemon.stop().await.unwrap();
    let _ = server.kill();
    let _ = server.wait();
}

#[test]
fn egress_rules_are_transport_aware() {
    let kafka = |egress: &str| {
        format!(
            "{BASE}sources:\n  - id: k\n    type: kafka\n    bootstrap: [\"10.1.2.3:9092\"]\n    topics: [{{name: t, format: {{json: {{kind: a.b, event_time: {{field: ts}}}}}}}}]\negress: {{allow: [{egress}]}}\n"
        )
    };
    let e = err_text(&kafka("{host: 10.1.2.3, ports: [9092], class: private}"));
    assert!(
        e.contains("kafka"),
        "an HTTP-only rule does not admit Kafka: {e}"
    );
    let e = err_text(&kafka(
        "{host: 10.1.2.3, ports: [9092], class: private, transports: [kafka]}",
    ));
    assert!(
        e.contains("plaintext"),
        "plaintext Kafka off loopback needs allow_plaintext: {e}"
    );
    loads(&kafka(
        "{host: 10.1.2.3, ports: [9092], class: private, transports: [kafka], allow_plaintext: true}",
    ));
}

const MAPPING_JSON: &str = r#"{"json": {"kind": "app.event", "event_time": {"field": "ts"}, "identity": {"basis": "native", "native_id_field": "uid"}}}"#;

fn kafka_config(dir: &std::path::Path, bootstrap: &str, port: u16) -> std::path::PathBuf {
    let cfg = dir.join("sfd.yaml");
    write_file(
        &cfg,
        &format!(
            "{}sources:\n  - id: kafka\n    type: kafka\n    expected: false\n    bootstrap: [\"{bootstrap}\"]\n    topics: [{{name: events, format: {MAPPING_JSON}}}]\n    start_from: earliest\negress: {{allow: [{{host: 127.0.0.1, ports: [{port}], class: loopback, transports: [kafka]}}]}}\n",
            BASE.replace("TENANT", TENANT)
        ),
    );
    cfg
}

fn records(from: u64, to: u64) -> Vec<sfd_ingest::test_support::kafka::TestRecord> {
    (from..to)
        .map(|i| {
            sfd_ingest::test_support::kafka::TestRecord::json(&serde_json::json!({
                "uid": format!("k-{i}"), "ts": format!("2026-12-12T10:{:02}:{:02}Z", (i / 60) % 60, i % 60), "n": i
            }))
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn kafka_through_the_daemon() {
    let kafka = sfd_ingest::test_support::kafka::TestKafka::start()
        .await
        .expect("fake broker");
    assert!(kafka.create_topic("events", 1));
    kafka.produce("events", 0, &records(0, 50)).await.unwrap();
    let port: u16 = kafka
        .bootstrap()
        .rsplit(':')
        .next()
        .unwrap()
        .parse()
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let cfg = kafka_config(dir.path(), &kafka.bootstrap(), port);
    let loaded = sfd_daemon::config::load(&cfg).unwrap();
    let report = sfd_daemon::cli::describe(&loaded);
    assert!(report.contains("experimental"), "{report}");
    let daemon = Daemon::start(&loaded, DaemonOptions::new(common::clock()))
        .await
        .expect("daemon starts");
    wait_for(Duration::from_secs(60), "the first 50 records", || async {
        (daemon.health().pipeline.metrics.events_processed >= 50).then_some(())
    })
    .await;
    daemon.stop().await.unwrap();
    kafka.produce("events", 0, &records(50, 80)).await.unwrap();
    let daemon = Daemon::start(&loaded, DaemonOptions::new(common::clock()))
        .await
        .expect("daemon restarts");
    wait_for(Duration::from_secs(60), "the next 30 records", || async {
        (daemon.health().pipeline.metrics.events_processed >= 30).then_some(())
    })
    .await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    let h = daemon.health();
    assert_eq!(
        h.pipeline.metrics.events_processed, 30,
        "resumed, nothing reprocessed"
    );
    daemon.stop().await.unwrap();
    let a = common::activity(&loaded.config.state.path).await;
    assert_eq!(a.host_events, 0, "the mapping has no host entity");

    let kafka2 = sfd_ingest::test_support::kafka::TestKafka::start()
        .await
        .expect("fake broker");
    assert!(kafka2.create_topic("events", 1));
    kafka2.produce("events", 0, &records(0, 5)).await.unwrap();
    kafka2.advertise(0, "127.0.0.2:9999".parse().unwrap());
    let port2: u16 = kafka2
        .bootstrap()
        .rsplit(':')
        .next()
        .unwrap()
        .parse()
        .unwrap();
    let dir2 = tempfile::tempdir().unwrap();
    let loaded2 =
        sfd_daemon::config::load(&kafka_config(dir2.path(), &kafka2.bootstrap(), port2)).unwrap();
    let daemon = Daemon::start(&loaded2, DaemonOptions::new(common::clock()))
        .await
        .expect("daemon starts");
    let problem = wait_for(
        Duration::from_secs(60),
        "the refused broker in health",
        || async {
            let report = sfd_api::control::ControlPlane::health(&*daemon.control()).await;
            report
                .problems
                .into_iter()
                .find(|p| p.contains("127.0.0.2") && p.contains("allowlist"))
        },
    )
    .await;
    loud(&format!("refused advertised broker: {problem}"));
    assert_eq!(daemon.health().pipeline.metrics.events_processed, 0);
    daemon.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dropped_udp_datagrams_are_reduced_coverage() {
    let dir = tempfile::tempdir().unwrap();
    let udp = free_port();
    let cfg = dir.path().join("sfd.yaml");
    write_file(
        &cfg,
        &format!(
            "{}sources:\n  - id: sl\n    type: syslog\n    expected: false\n    udp: 127.0.0.1:{udp}\n    limits: {{buffer_messages: 1, global_rate: 10, per_peer_rate: 10}}\n",
            BASE.replace("TENANT", TENANT)
        ),
    );
    let loaded = sfd_daemon::config::load(&cfg).unwrap();
    let daemon = Daemon::start(&loaded, DaemonOptions::new(common::clock()))
        .await
        .expect("daemon starts");
    let lines: Vec<String> = (0..2000).map(syslog_line).collect();
    let refs: Vec<&[u8]> = lines.iter().map(|l| l.as_bytes()).collect();
    sfd_ingest::test_support::syslog::send_udp(format!("127.0.0.1:{udp}").parse().unwrap(), &refs)
        .await
        .unwrap();
    let problem = wait_for(
        Duration::from_secs(30),
        "a reduced-coverage problem",
        || async {
            let report = sfd_api::control::ControlPlane::health(&*daemon.control()).await;
            report
                .problems
                .into_iter()
                .find(|p| p.contains("source sl lost") && p.contains("coverage is reduced"))
        },
    )
    .await;
    loud(&format!("dropped datagrams: {problem}"));
    daemon.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn kafka_retention_gap_is_reduced_coverage() {
    let kafka = sfd_ingest::test_support::kafka::TestKafka::start()
        .await
        .expect("fake broker");
    assert!(kafka.create_topic("events", 1));
    kafka.produce("events", 0, &records(0, 20)).await.unwrap();
    let port: u16 = kafka
        .bootstrap()
        .rsplit(':')
        .next()
        .unwrap()
        .parse()
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let loaded =
        sfd_daemon::config::load(&kafka_config(dir.path(), &kafka.bootstrap(), port)).unwrap();
    let daemon = Daemon::start(&loaded, DaemonOptions::new(common::clock()))
        .await
        .expect("daemon starts");
    wait_for(Duration::from_secs(60), "the first 20 records", || async {
        (daemon.health().pipeline.metrics.events_processed >= 20).then_some(())
    })
    .await;
    daemon.stop().await.unwrap();
    kafka.produce("events", 0, &records(20, 50)).await.unwrap();
    assert!(kafka.truncate_log_start("events", 0, 40));
    let daemon = Daemon::start(&loaded, DaemonOptions::new(common::clock()))
        .await
        .expect("daemon restarts");
    let problem = wait_for(
        Duration::from_secs(60),
        "the retention gap in health",
        || async {
            let report = sfd_api::control::ControlPlane::health(&*daemon.control()).await;
            report
                .problems
                .into_iter()
                .find(|p| p.contains("expired from retention") && p.contains("coverage is reduced"))
        },
    )
    .await;
    let h = daemon.health();
    let s = h.sources.iter().find(|s| s.id == "kafka").unwrap();
    loud(&format!(
        "retention gap: {problem}; lost {} records, data gaps {}",
        s.metrics.records_lost_to_retention, s.metrics.data_gaps
    ));
    assert_eq!(s.metrics.records_lost_to_retention, 20);
    assert!(
        s.metrics.data_gaps >= 1,
        "a data gap is recorded: {:?}",
        s.metrics
    );
    daemon.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn syslog_capture_under_the_data_directory() {
    let dir = tempfile::tempdir().unwrap();
    let udp = free_port();
    let source = |path: &str| {
        format!(
            "sources:\n  - id: sl\n    type: syslog\n    expected: false\n    default_classification: confidential\n    udp: 127.0.0.1:{udp}\n    capture: {{path: {path}, max_file_bytes: 1048576, keep_files: 2}}\n"
        )
    };
    let base = BASE.replace("TENANT", TENANT);
    // Outside the data directory: refused, unless allowed explicitly.
    let e = err_text(&format!(
        "{BASE}{}",
        source("/tmp/sfd-capture-elsewhere.jsonl")
    ));
    assert!(
        e.contains("capture.path") && e.contains("outside the data directory"),
        "{e}"
    );
    let e = err_text(&format!("{BASE}{}", source("../escape.jsonl")));
    assert!(e.contains("capture.path"), "{e}");
    let elsewhere = dir.path().join("elsewhere");
    loads(&format!(
        "{}{}",
        BASE.replace(
            "health_log_interval: 1h}",
            &format!(
                "health_log_interval: 1h, capture_directories: [{}]}}",
                elsewhere.display()
            )
        ),
        source(&elsewhere.join("c.jsonl").display().to_string())
    ));

    let cfg = dir.path().join("sfd.yaml");
    write_file(&cfg, &format!("{base}{}", source("captures/sl.jsonl")));
    let loaded = sfd_daemon::config::load(&cfg).unwrap();
    let report = sfd_daemon::cli::describe(&loaded);
    loud(&format!(
        "config check: {}",
        report
            .lines()
            .find(|l| l.contains("CAPTURE"))
            .unwrap_or("(none)")
    ));
    let expected = dir.path().join("data/captures/sl.jsonl");
    assert!(
        report.contains("CAPTURE ENABLED")
            && report.contains(&expected.display().to_string())
            && report.contains("classification confidential")
            && report.contains("raw telemetry"),
        "{report}"
    );
    let daemon = Daemon::start(&loaded, DaemonOptions::new(common::clock()))
        .await
        .expect("daemon starts");
    let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    for i in 0..10 {
        sock.send_to(syslog_line(i).as_bytes(), ("127.0.0.1", udp))
            .unwrap();
    }
    let cap = wait_for(Duration::from_secs(30), "the capture written", || async {
        let h = daemon.health();
        let s = h.sources.iter().find(|s| s.id == "sl")?;
        let c = s.transport.as_ref()?.capture.clone()?;
        (c.records_written >= 10).then_some(c)
    })
    .await;
    loud(&format!("capture health: {cap:?}"));
    assert_eq!(cap.records_dropped, 0);
    assert!(
        !daemon
            .health()
            .problem_details
            .iter()
            .any(|p| p.kind == "source.capture_drops")
    );
    daemon.stop().await.unwrap();
    let text = std::fs::read_to_string(&expected).unwrap();
    assert!(
        text.lines()
            .next()
            .unwrap()
            .contains("\"classification\":\"confidential\""),
        "{text}"
    );
    assert_eq!(text.lines().count(), 11, "header and ten messages");
}
