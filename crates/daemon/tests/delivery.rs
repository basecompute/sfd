mod common;

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use common::receiver::Receiver;
use common::*;
use sfd_contracts::{ManualClock, SharedClock};
use sfd_daemon::cli::{Command as Cli, DeliveriesCommand};
use sfd_daemon::{Daemon, DaemonOptions, HealthSnapshot};
use sfd_state::{Outbox, OutboxFilter, OutboxState, Store};

const SECRET: &[u8] = b"delivery-test-signing-secret-0123456789";

struct Setup {
    _dir: tempfile::TempDir,
    cfg: PathBuf,
    db: PathBuf,
    clock: ManualClock,
    inputs: Vec<fixtures::Input>,
}

fn setup(receiver: &Receiver, max_attempts: u32) -> Setup {
    let dir = tempfile::tempdir().unwrap();
    let inputs_dir = dir.path().join("inputs");
    std::fs::create_dir_all(&inputs_dir).unwrap();
    std::fs::create_dir_all(dir.path().join("secrets")).unwrap();
    std::fs::write(dir.path().join("secrets/hook-signing"), SECRET).unwrap();
    let set = fixtures::load_packs();
    let inputs = fixtures::inputs_for(
        set.get("network-security").unwrap(),
        "dns-tunnel",
        &inputs_dir,
        None,
    );
    let cfg = dir.path().join("sfd.yaml");
    write_file(
        &cfg,
        &format!(
            r#"
runtime: {{tenant: {TENANT}, shutdown_drain: 10s, health_log_interval: 1h}}
state: {{provider: sqlite, path: ./data/state.db, durability: normal}}
stream: {{provider: in-process}}
sources:{sources}
outputs:
  - id: hook
    type: webhook
    endpoint: {url}
    signing_secrets: [secret://hook-signing]
    timeout: 2s
    connect_timeout: 1s
    redaction: {{max_classification: restricted, on_exceed: mark}}
    min_severity: low
egress:
  allow: [{{host: 127.0.0.1, ports: [{port}], class: loopback}}]
secrets: {{directory: ./secrets, env_prefix: null, grants: [{{secret: secret://hook-signing, consumers: [output:hook], destinations: [http://127.0.0.1:{port}]}}]}}
delivery:
  call_timeout: 3s
  base_backoff: 1s
  max_backoff: 2s
  max_attempts: {max_attempts}
  breaker_failures: 1000
  idle_poll: 50ms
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
    let clock = ManualClock::new(fixtures::first_time(&inputs) - chrono::Duration::minutes(1));
    Setup {
        db: dir.path().join("data/state.db"),
        _dir: dir,
        cfg,
        clock,
        inputs,
    }
}

async fn start(s: &Setup) -> Daemon {
    let loaded = sfd_daemon::config::load(&s.cfg).unwrap();
    let clock: SharedClock = Arc::new(s.clock.clone());
    Daemon::start(
        &loaded,
        DaemonOptions {
            clock,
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
    .unwrap()
}

async fn health(d: &Daemon) -> HealthSnapshot {
    let hs = d.health_state();
    hs.refresh().await;
    hs.snapshot()
}

async fn advance_until(
    d: &Daemon,
    clock: &ManualClock,
    what: &str,
    done: impl Fn(&HealthSnapshot) -> bool,
) -> HealthSnapshot {
    for _ in 0..400 {
        let h = health(d).await;
        if done(&h) {
            return h;
        }
        clock.advance_by(chrono::Duration::seconds(3));
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!(
        "timed out waiting for {what}: {:#?}",
        health(d).await.delivery
    );
}

async fn outbox(db: &Path, state: Option<OutboxState>) -> Vec<sfd_state::Delivery> {
    let store = Store::open(db, clock()).await.unwrap();
    let mut conn = store.read().await.unwrap();
    let page = Outbox::list(
        &mut conn,
        &tenant(),
        &OutboxFilter {
            state,
            ..OutboxFilter::default()
        },
        None,
        1000,
    )
    .await
    .unwrap();
    drop(conn);
    store.close().await;
    page.items
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn receiver_down_then_up_retries_with_backoff_and_loses_nothing() {
    let mut receiver = Receiver::start(SECRET).await;
    receiver.stop().await;
    // Feeding advances the manual clock by hours, one retry per step: the attempt budget must
    // outlast that, or the first finding is (correctly) dead-lettered while down.
    let s = setup(&receiver, 5000);
    let daemon = start(&s).await;
    fixtures::feed_in_event_time(&s.inputs, &s.clock, || daemon.health()).await;

    let h = advance_until(&daemon, &s.clock, "retries while down", |h| {
        h.delivery
            .as_ref()
            .is_some_and(|d| d.sinks.iter().any(|x| x.counters.retries >= 3))
    })
    .await;
    let sink = &h.delivery.as_ref().unwrap().sinks[0];
    assert_eq!(sink.delivered, 0);
    assert_eq!(sink.dead, 0);
    assert!(sink.pending + sink.leased > 0, "{sink:?}");
    assert!(sink.last_error.is_some());
    assert!(sink.oldest_pending_age_seconds.is_some());
    assert_eq!(receiver.received().len(), 0);

    receiver.restart().await;
    let h = advance_until(&daemon, &s.clock, "the outbox to drain", |h| {
        h.delivery
            .as_ref()
            .is_some_and(|d| d.sinks.iter().all(|x| x.pending == 0 && x.leased == 0))
    })
    .await;
    let sink = &h.delivery.as_ref().unwrap().sinks[0];
    assert_eq!(sink.dead, 0, "{sink:?}");
    assert!(sink.counters.retries >= 3);
    daemon.stop().await.unwrap();

    let all = outbox(&s.db, None).await;
    assert!(!all.is_empty(), "the fixture must produce deliveries");
    assert!(
        all.iter().all(|d| d.state == OutboxState::Delivered),
        "{all:#?}"
    );
    let sent: BTreeSet<String> = all.iter().map(|d| d.event_id.clone()).collect();
    let got: BTreeSet<String> = receiver
        .received()
        .iter()
        .map(|r| r.webhook_id.clone())
        .collect();
    assert_eq!(sent, got, "every outbox delivery arrived (nothing lost)");
    assert_eq!(receiver.bad_signatures(), 0);
    loud(&format!(
        "receiver down/up: {} deliveries, {} retries before the receiver came back",
        all.len(),
        sink.counters.retries
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn permanently_failing_receiver_dead_letters_degrades_health_and_retry_resends() {
    let receiver = Receiver::start(SECRET).await;
    receiver.always(500);
    let s = setup(&receiver, 3);
    let daemon = start(&s).await;
    fixtures::feed_in_event_time(&s.inputs, &s.clock, || daemon.health()).await;

    let h = advance_until(&daemon, &s.clock, "dead letters", |h| {
        h.delivery.as_ref().is_some_and(|d| {
            d.sinks
                .iter()
                .all(|x| x.pending == 0 && x.leased == 0 && x.dead > 0)
        })
    })
    .await;
    assert_eq!(h.status, sfd_daemon::OverallStatus::Degraded);
    assert!(
        h.problems
            .iter()
            .any(|p| p.contains("dead-lettered deliveries")),
        "{:?}",
        h.problems
    );
    let dead = outbox(&s.db, Some(OutboxState::Dead)).await;
    assert!(!dead.is_empty());
    assert!(dead.iter().all(|d| d.attempts >= 3), "{dead:#?}");

    receiver.always(0);
    let clock: SharedClock = Arc::new(s.clock.clone());
    let mut dead_ids: Vec<(u32, String)> = dead
        .iter()
        .map(|d| (d.revision, d.event_id.clone()))
        .collect();
    dead_ids.sort();
    for (_, id) in &dead_ids {
        let code = sfd_daemon::cli::execute(
            Cli::Deliveries {
                command: DeliveriesCommand::Retry {
                    event_id: id.clone(),
                    config: s.cfg.clone(),
                },
            },
            clock.clone(),
        )
        .await;
        assert_eq!(code, 0, "retry {id}");
    }
    let code = sfd_daemon::cli::execute(
        Cli::Deliveries {
            command: DeliveriesCommand::Retry {
                event_id: dead_ids[0].1.clone(),
                config: s.cfg.clone(),
            },
        },
        clock.clone(),
    )
    .await;
    assert_ne!(code, 0);
    advance_until(&daemon, &s.clock, "retried deliveries to arrive", |h| {
        h.delivery.as_ref().is_some_and(|d| {
            d.sinks
                .iter()
                .all(|x| x.pending == 0 && x.leased == 0 && x.dead == 0)
        })
    })
    .await;
    daemon.stop().await.unwrap();
    let got: BTreeSet<String> = receiver
        .received()
        .iter()
        .map(|r| r.webhook_id.clone())
        .collect();
    for (_, id) in &dead_ids {
        assert!(got.contains(id), "{id} was re-sent");
    }

    let run = |args: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_sfd"))
            .args(args)
            .arg("--config")
            .arg(&s.cfg)
            .env("SFD_LOG", "warn")
            .output()
            .unwrap();
        (
            out.status.code(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    };
    let (code, out, err) = run(&["findings", "list"]);
    assert_eq!(code, Some(0), "{err}");
    assert!(out.contains("security.suspected_dns_tunnelling"), "{out}");
    assert!(out.contains("network-security"), "{out}");
    let id = out
        .lines()
        .find(|l| l.contains("security.suspected_dns_tunnelling"))
        .and_then(|l| l.split('\t').next())
        .unwrap()
        .to_owned();
    let (code, out, err) = run(&["findings", "show", &id]);
    assert_eq!(code, Some(0), "{err}");
    assert!(
        out.contains(&id) && out.contains("revisions:") && out.contains("deliveries:"),
        "{out}"
    );
    assert!(out.contains("\tdelivered\t"), "{out}");
    let (code, _, _) = run(&["findings", "show", "fnd_doesnotexist000000000000000"]);
    assert_ne!(code, Some(0));
    let (code, out, err) = run(&["deliveries", "list", "--state", "delivered"]);
    assert_eq!(code, Some(0), "{err}");
    for (_, eid) in &dead_ids {
        assert!(out.contains(eid.as_str()), "{out}");
    }
    let (code, out, _) = run(&["deliveries", "list", "--state", "dead"]);
    assert_eq!(code, Some(0));
    assert_eq!(out.lines().count(), 1, "only the header: {out}");
    let (code, _, err) = run(&["deliveries", "list", "--state", "lost"]);
    assert_eq!(code, Some(2), "{err}");
    let (code, out, err) = run(&["packs", "list"]);
    assert_eq!(code, Some(0), "{err}");
    assert!(
        out.contains("network-security\t0.1.0\tenabled\tsha256:"),
        "{out}"
    );
    assert!(out.contains("compute-infrastructure\tdisabled"), "{out}");
    assert!(out.contains("install-time coverage:"), "{out}");
    assert!(
        out.contains("pack network-security: full")
            || out.contains("pack network-security: degraded"),
        "{out}"
    );
    assert!(
        out.contains("route recommendation: network-security -> webhook: sink_not_configured"),
        "{out}"
    );
}
