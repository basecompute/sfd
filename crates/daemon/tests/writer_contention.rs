//! How long can other writers wait for the store's single writer while the daemon works?

mod common;

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::receiver::Receiver;
use common::{TENANT, fixtures, loud, wait_for, write_file};
use sfd_api::control::{ChangeAuthor, ConfigChange, ConfigProposal};
use sfd_contracts::{ManualClock, SharedClock};
use sfd_daemon::{Daemon, DaemonOptions};

const SECRET: &[u8] = b"writer-contention-signing-secret-0123456789";

#[derive(Default)]
struct Probe {
    phase: Mutex<String>,
    waits: Mutex<Vec<(String, Duration)>>,
}

fn summary(waits: &[(String, Duration)], phase: &str) -> (usize, Duration, Duration, Duration) {
    let mut v: Vec<Duration> = waits
        .iter()
        .filter(|(p, _)| p == phase)
        .map(|(_, d)| *d)
        .collect();
    v.sort();
    if v.is_empty() {
        return (0, Duration::ZERO, Duration::ZERO, Duration::ZERO);
    }
    let pct = |q: f64| v[((v.len() as f64 - 1.0) * q).round() as usize];
    (v.len(), pct(0.5), pct(0.99), *v.last().unwrap())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn writer_wait_during_idle_reconfiguration_and_detection() {
    let set = fixtures::load_packs();
    let dir = tempfile::tempdir().unwrap();
    let inputs_dir = dir.path().join("inputs");
    std::fs::create_dir_all(&inputs_dir).unwrap();
    std::fs::create_dir_all(dir.path().join("secrets")).unwrap();
    std::fs::write(dir.path().join("secrets/webhook-signing"), SECRET).unwrap();
    let receiver = Receiver::start(SECRET).await;
    let inputs = fixtures::inputs_for(
        set.get("network-security").unwrap(),
        "exfil-burst",
        &inputs_dir,
        None,
    );
    let cfg_path = dir.path().join("sfd.yaml");
    write_file(
        &cfg_path,
        &format!(
            r#"
runtime: {{tenant: {TENANT}, shutdown_drain: 10s, health_log_interval: 1h}}
state:
  provider: sqlite
  path: ./data/state.db
  durability: normal
  # Tiny thresholds: the telemetry problems must fire during detection.
  maintenance: {{hold_p99_threshold: 1ms, wal_bytes_threshold: 1, checkpoint_interval: 1h}}
stream: {{provider: in-process}}
sources:{sources}
outputs:
  - id: webhook
    type: webhook
    endpoint: {url}
    signing_secrets: [secret://webhook-signing]
    min_severity: low
egress:
  allow: [{{host: 127.0.0.1, ports: [{port}], class: loopback}}]
secrets: {{directory: ./secrets, env_prefix: null, grants: [{{secret: secret://webhook-signing, consumers: [output:webhook], destinations: [http://127.0.0.1:{port}]}}]}}
delivery: {{idle_poll: 50ms}}
packs:
  directory: {packs}
  enabled: [{{id: network-security}}]
"#,
            sources = fixtures::sources_yaml(&inputs),
            url = receiver.url(),
            port = receiver.addr.port(),
            packs = fixtures::packs_dir().display(),
        ),
    );
    let loaded = sfd_daemon::config::load(&cfg_path).unwrap();
    let mclock = ManualClock::new(fixtures::first_time(&inputs) - chrono::Duration::minutes(1));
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

    let probe = Arc::new(Probe::default());
    *probe.phase.lock().unwrap() = "idle".into();
    let stop = tokio_util::sync::CancellationToken::new();
    // On its own thread and runtime, so the probe never shares executor threads with the daemon
    // (its waits are the store's, not scheduling noise).
    let task = {
        let (probe, stop, db) = (
            probe.clone(),
            stop.clone(),
            loaded.config.state.path.clone(),
        );
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                let store = sfd_state::Store::open(&db, common::clock()).await.unwrap();
                while !stop.is_cancelled() {
                    let t = Instant::now();
                    let tx = store.begin_write().await.unwrap();
                    let waited = t.elapsed();
                    tx.commit().await.unwrap();
                    let phase = probe.phase.lock().unwrap().clone();
                    probe.waits.lock().unwrap().push((phase, waited));
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                store.close().await;
            })
        })
    };
    tokio::time::sleep(Duration::from_secs(2)).await;

    *probe.phase.lock().unwrap() = "reconfiguration".into();
    let outcome = daemon
        .control()
        .apply(
            &ConfigProposal {
                base_revision: Some(1),
                changes: vec![ConfigChange::SetOutputEnabled {
                    id: "webhook".into(),
                    enabled: true,
                }],
            },
            &ChangeAuthor {
                actor: "user:probe".into(),
                display_name: "probe".into(),
                comment: String::new(),
                request_id: "probe".into(),
            },
        )
        .await;
    loud(&format!("reconfiguration: {outcome:?}"));
    tokio::time::sleep(Duration::from_secs(3)).await;

    *probe.phase.lock().unwrap() = "detection".into();
    let started = Instant::now();
    fixtures::feed_in_event_time(&inputs, &mclock, || daemon.health()).await;
    let feed = started.elapsed();
    stop.cancel();
    task.join().unwrap();
    let h = daemon.health();
    let report = sfd_api::control::ControlPlane::health(&*daemon.control()).await;
    let t = h.store.clone().expect("store telemetry in health");
    for o in &t.writers {
        loud(&format!(
            "owner {:<24} txs {:>6} hold max {:>8} us total {:>10} us wait max {:>8} us",
            o.owner, o.count, o.hold.max_us, o.hold.total_us, o.wait.max_us
        ));
    }
    loud(&format!(
        "current writer {:?}, waiters w{} r{}, wal {:?} bytes",
        t.current_writer, t.write_waiters, t.read_waiters, t.wal_bytes
    ));
    assert!(
        report.problems.iter().any(|p| p.contains("at p99")),
        "the hold-p99 problem fires: {:?}",
        report.problems
    );
    assert!(
        report
            .problems
            .iter()
            .any(|p| p.contains("write-ahead log")),
        "the WAL-size problem fires: {:?}",
        report.problems
    );
    let metrics = sfd_api::control::ControlPlane::metrics(&*daemon.control());
    assert!(
        format!("{metrics:?}").contains("sfd_store_write_hold_seconds_total"),
        "store telemetry in /metrics"
    );
    daemon.stop().await.unwrap();

    let waits = probe.waits.lock().unwrap().clone();
    let mut worst = Duration::ZERO;
    for phase in ["idle", "reconfiguration", "detection"] {
        let (n, p50, p99, max) = summary(&waits, phase);
        worst = worst.max(max);
        loud(&format!(
            "writer wait [{phase}]: {n} probes, p50 {p50:?}, p99 {p99:?}, max {max:?}"
        ));
    }
    loud(&format!(
        "detection phase: {} events in {feed:?}, {} batches committed",
        h.pipeline.metrics.events_processed, h.pipeline.metrics.batches_committed
    ));
    assert!(
        worst < Duration::from_secs(30),
        "a writer waited {worst:?} for the store"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn writer_held_and_read_pool_problems() {
    let dir = tempfile::tempdir().unwrap();
    let cfg_path = dir.path().join("sfd.yaml");
    write_file(
        &cfg_path,
        &format!(
            r#"
runtime: {{tenant: {TENANT}, shutdown_drain: 2s, health_log_interval: 1h}}
state:
  provider: sqlite
  path: ./data/state.db
  durability: normal
  maintenance: {{writer_held_threshold: 200ms}}
stream: {{provider: in-process}}
"#
        ),
    );
    let loaded = sfd_daemon::config::load(&cfg_path).unwrap();
    let handle = Arc::new(std::sync::OnceLock::new());
    let mut options = DaemonOptions::new(common::clock());
    options.store_handle = Some(handle.clone());
    let daemon = Daemon::start(&loaded, options)
        .await
        .expect("daemon starts");
    let store = handle.get().expect("the daemon's store").clone();
    let problems = |d: &Daemon| {
        let c = d.control();
        async move { sfd_api::control::ControlPlane::health(&*c).await.problems }
    };

    let tx = store.begin_write_as("test.hold").await.unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let p = problems(&daemon).await;
    assert!(
        p.iter()
            .any(|x| x.contains("writer has been held by test.hold")),
        "{p:?}"
    );
    drop(tx);

    let mut held = Vec::new();
    for _ in 0..4 {
        held.push(store.read().await.unwrap());
    }
    let waiter = {
        let store = store.clone();
        tokio::spawn(async move { store.read().await.map(drop) })
    };
    let p = wait_for(Duration::from_secs(20), "the read-pool problem", || async {
        let p = problems(&daemon).await;
        p.iter()
            .any(|x| x.contains("waiting for the state database's read pool"))
            .then_some(p)
    })
    .await;
    loud(&format!("read pool: {p:?}"));
    drop(held);
    let _ = waiter.await;
    daemon.stop().await.unwrap();
}
