mod common;

use std::time::Duration;

use common::*;
use sfd_daemon::{Daemon, DaemonOptions};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn managed_nats_admits_only_the_daemon_with_exact_permissions() {
    let Some(nats) = nats_binary() else {
        println!("SKIPPED: nats-server not found (set NATS_SERVER_BIN)");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("in.jsonl");
    write_file(&input, "");
    let port = free_port();
    let cfg = dir.path().join("sfd.yaml");
    write_file(
        &cfg,
        &format!(
            r#"
runtime: {{tenant: {TENANT}, shutdown_drain: 10s, health_log_interval: 1h}}
state: {{provider: sqlite, path: ./data/state.db, durability: normal}}
stream:
  provider: nats-jetstream
  endpoint: nats://127.0.0.1:{port}
  managed: true
  server: {{binary: {}, startup_timeout: 20s}}
sources:{}"#,
            nats.display(),
            jsonl_source("files", &input)
        ),
    );
    let loaded = sfd_daemon::config::load(&cfg).unwrap();
    let daemon = Daemon::start(&loaded, DaemonOptions::new(clock()))
        .await
        .expect("the daemon starts against its managed nats-server");

    append(&input, &records("auth", 0..10));
    wait_for(Duration::from_secs(30), "the records processed", || async {
        (daemon.health().pipeline.metrics.events_processed >= 10).then_some(())
    })
    .await;

    let conf = std::fs::read_to_string(dir.path().join("data/nats/nats-server.conf")).unwrap();
    assert!(conf.contains("permissions"), "{conf}");
    assert!(conf.contains("nkey:"), "an nkey user: {conf}");
    assert!(conf.contains("handshake_first: true"), "TLS first: {conf}");
    assert!(
        !conf.contains("token:") && !conf.contains("password"),
        "no bare token, no password: {conf}"
    );
    assert!(
        !dir.path().join("data/nats/client.token").exists(),
        "no static password file"
    );
    let seed = std::fs::read_to_string(dir.path().join("data/nats/client.nk"))
        .unwrap()
        .trim()
        .to_owned();
    let ca = dir.path().join("data/nats/ca.pem");
    let url = format!("nats://127.0.0.1:{port}");
    let connect = |opts: async_nats::ConnectOptions| {
        let url = url.clone();
        async move {
            tokio::time::timeout(
                Duration::from_secs(5),
                opts.connection_timeout(Duration::from_secs(2))
                    .max_reconnects(Some(1))
                    .connect(url.as_str()),
            )
            .await
        }
    };
    let pinned = || {
        async_nats::ConnectOptions::new()
            .add_root_certificates(ca.clone())
            .tls_server_name(sfd_daemon::nats::MANAGED_SERVER_NAME)
            .require_tls(true)
            .tls_first()
    };
    let anonymous = connect(async_nats::ConnectOptions::new()).await;
    assert!(
        !matches!(anonymous, Ok(Ok(_))),
        "an anonymous client is refused"
    );
    let plaintext = connect(async_nats::ConnectOptions::new().nkey(seed.clone())).await;
    assert!(
        !matches!(plaintext, Ok(Ok(_))),
        "the daemon's key over plaintext is refused (TLS first)"
    );
    let anonymous_tls = connect(pinned()).await;
    assert!(
        !matches!(anonymous_tls, Ok(Ok(_))),
        "an anonymous TLS client is refused"
    );
    let other_key = nkeys::KeyPair::new_user().seed().unwrap();
    let wrong = connect(pinned().nkey(other_key)).await;
    assert!(!matches!(wrong, Ok(Ok(_))), "another nkey is refused");

    let client = connect(pinned().nkey(seed))
        .await
        .expect("connects in time")
        .expect("the daemon's credential is admitted");
    let tenant = sfd_contracts::TenantId::new(TENANT).unwrap();
    let events = sfd_core::codec::events_address(&tenant).stream_name();
    let own = tokio::time::timeout(
        Duration::from_secs(5),
        client.request(format!("$JS.API.STREAM.INFO.{events}"), "".into()),
    )
    .await;
    assert!(
        matches!(own, Ok(Ok(_))),
        "its own stream's info is allowed: {own:?}"
    );
    for subject in [
        "$JS.API.STREAM.LIST".to_owned(),
        "$JS.API.STREAM.INFO.SOMEONE_ELSE".to_owned(),
        "$JS.API.STREAM.DELETE.SOMEONE_ELSE".to_owned(),
    ] {
        let r = tokio::time::timeout(
            Duration::from_secs(3),
            client.request(subject.clone(), "".into()),
        )
        .await;
        assert!(!matches!(r, Ok(Ok(_))), "{subject} must be refused: {r:?}");
    }
    let other = sfd_contracts::TenantId::new("other-tenant").unwrap();
    let foreign = sfd_core::codec::events_address(&other).subject_filter();
    let r = tokio::time::timeout(
        Duration::from_secs(3),
        client.request(foreign.replace('*', "x"), "{}".into()),
    )
    .await;
    assert!(
        !matches!(r, Ok(Ok(_))),
        "another tenant's events subject must be refused: {r:?}"
    );
    drop(client);
    daemon.stop().await.expect("clean stop");
}
