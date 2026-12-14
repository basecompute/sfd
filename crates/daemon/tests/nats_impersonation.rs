mod common;

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::*;
use sfd_daemon::{Daemon, DaemonOptions};

struct Fake {
    seen: Arc<Mutex<Vec<Vec<u8>>>>,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Fake {
    fn bind(port: u16) -> std::io::Result<Self> {
        let listener = TcpListener::bind(("127.0.0.1", port))?;
        listener.set_nonblocking(true)?;
        let seen: Arc<Mutex<Vec<Vec<u8>>>> = Arc::default();
        let stop = Arc::new(AtomicBool::new(false));
        let (s2, stop2) = (seen.clone(), stop.clone());
        let thread = std::thread::spawn(move || {
            while !stop2.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut conn, _)) => {
                        let seen = s2.clone();
                        std::thread::spawn(move || {
                            let _ = conn.set_nonblocking(false);
                            let _ = conn.set_read_timeout(Some(Duration::from_millis(200)));
                            let info = format!(
                                "INFO {{\"server_id\":\"NFAKE\",\"server_name\":\"fake\",\
                                 \"version\":\"2.10.22\",\"proto\":1,\"go\":\"go1.22\",\
                                 \"host\":\"127.0.0.1\",\"port\":{port},\"headers\":true,\
                                 \"max_payload\":1048576,\"auth_required\":true}}\r\n"
                            );
                            let _ = conn.write_all(info.as_bytes());
                            let mut got = Vec::new();
                            let mut buf = [0u8; 4096];
                            let until = std::time::Instant::now() + Duration::from_secs(2);
                            while std::time::Instant::now() < until {
                                match conn.read(&mut buf) {
                                    Ok(0) => break,
                                    Ok(n) => {
                                        got.extend_from_slice(&buf[..n]);
                                        if got.windows(4).any(|w| w == b"PING") {
                                            let _ = conn.write_all(b"PONG\r\n");
                                        }
                                    }
                                    Err(e)
                                        if matches!(
                                            e.kind(),
                                            std::io::ErrorKind::WouldBlock
                                                | std::io::ErrorKind::TimedOut
                                        ) => {}
                                    Err(_) => break,
                                }
                            }
                            seen.lock().unwrap().push(got);
                        });
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        Ok(Self {
            seen,
            stop,
            thread: Some(thread),
        })
    }

    fn connections(&self) -> Vec<Vec<u8>> {
        self.seen.lock().unwrap().clone()
    }

    fn close(mut self) -> Vec<Vec<u8>> {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
        std::thread::sleep(Duration::from_millis(2300));
        self.connections()
    }
}

impl Drop for Fake {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle)
}

fn assert_nothing_disclosed(conns: &[Vec<u8>], secrets: &[String]) {
    for (i, c) in conns.iter().enumerate() {
        let text = String::from_utf8_lossy(c);
        assert!(
            !contains(c, b"CONNECT"),
            "connection {i} to the impostor received a CONNECT: {text}"
        );
        for s in secrets {
            assert!(
                !contains(c, s.as_bytes()),
                "connection {i} to the impostor received the credential: {text}"
            );
        }
    }
}

fn managed_yaml(nats: &Path, port: u16, startup_timeout: &str, extra: &str) -> String {
    format!(
        r#"
runtime: {{tenant: {TENANT}, shutdown_drain: 5s, health_log_interval: 1h,
  supervisor: {{companion_max_restarts: 50}}}}
state: {{provider: sqlite, path: ./data/state.db, durability: normal}}
stream:
  provider: nats-jetstream
  endpoint: nats://127.0.0.1:{port}
  managed: true
  server: {{binary: {}, startup_timeout: {startup_timeout}}}
{extra}"#,
        nats.display()
    )
}

fn client_secrets(nats_dir: &Path) -> Vec<String> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(nats_dir).unwrap().flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        if name.ends_with(".token") || name.ends_with(".nk") || name.ends_with(".seed") {
            let t = std::fs::read_to_string(e.path()).unwrap();
            out.extend(
                t.lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty())
                    .map(str::to_owned),
            );
        }
    }
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_start_probe_never_sends_the_credential_to_an_impostor() {
    let Some(nats) = nats_binary() else {
        loud("SKIPPED the_start_probe_never_sends_the_credential_to_an_impostor: no nats-server");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("spawned");
    let wrapper = dir.path().join("slow-nats-server");
    write_file(
        &wrapper,
        &format!(
            "#!/bin/sh\n: > '{}'\nsleep 1\nexec '{}' \"$@\"\n",
            marker.display(),
            nats.display()
        ),
    );
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&wrapper, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let port = free_port();
    let cfg = dir.path().join("sfd.yaml");
    write_file(&cfg, &managed_yaml(&wrapper, port, "6s", ""));
    let loaded = sfd_daemon::config::load(&cfg).unwrap();
    let mgr = sfd_daemon::nats::ManagedNats::prepare(&loaded.config, TENANT).unwrap();
    let secrets = client_secrets(&dir.path().join("data/nats"));
    assert!(
        !secrets.is_empty(),
        "the client credential is on disk (0600)"
    );
    let start = tokio::spawn(async move { mgr.start().await.map(|_| ()) });
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while !marker.exists() {
        assert!(
            std::time::Instant::now() < deadline,
            "the wrapper never ran"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let fake = Fake::bind(port).expect("the impostor binds the freed port");
    let result = tokio::time::timeout(Duration::from_secs(30), start)
        .await
        .expect("start returns")
        .unwrap();
    let conns = fake.close();
    assert!(
        !conns.is_empty(),
        "the readiness probe dialled the impostor (the race was won)"
    );
    assert_nothing_disclosed(&conns, &secrets);
    let err = result.expect_err("the managed server cannot start while the port is held");
    assert!(
        err.contains(&port.to_string()) && err.contains("another process"),
        "the error names the port held by another process: {err}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_reconnecting_client_never_sends_the_credential_to_an_impostor() {
    let Some(nats) = nats_binary() else {
        loud(
            "SKIPPED the_reconnecting_client_never_sends_the_credential_to_an_impostor: no \
             nats-server",
        );
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("in.jsonl");
    write_file(&input, "");
    let port = free_port();
    let cfg = dir.path().join("sfd.yaml");
    write_file(
        &cfg,
        &managed_yaml(
            &nats,
            port,
            "3s",
            &format!("sources:{}", jsonl_source("files", &input)),
        ),
    );
    let loaded = sfd_daemon::config::load(&cfg).unwrap();
    let daemon = Daemon::start(&loaded, DaemonOptions::new(clock()))
        .await
        .expect("the daemon starts against its managed nats-server");
    append(&input, &records("before", 0..5));
    wait_for(
        Duration::from_secs(30),
        "the first records processed",
        || async { (daemon.health().pipeline.metrics.events_processed >= 5).then_some(()) },
    )
    .await;
    let nats_dir = dir.path().join("data/nats");
    let secrets = client_secrets(&nats_dir);
    assert!(
        !secrets.is_empty(),
        "the client credential is on disk (0600)"
    );
    let pid: i32 = std::fs::read_to_string(nats_dir.join("nats-server.pid"))
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    nix::sys::signal::kill(
        nix::unistd::Pid::from_raw(pid),
        nix::sys::signal::Signal::SIGKILL,
    )
    .unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    let fake = loop {
        match Fake::bind(port) {
            Ok(f) => break f,
            Err(_) if std::time::Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(2));
            }
            Err(e) => panic!("cannot bind the freed port: {e}"),
        }
    };
    tokio::time::sleep(Duration::from_secs(6)).await;
    let conns = fake.close();
    assert!(
        !conns.is_empty(),
        "the daemon's client reconnected to the impostor (the race was won)"
    );
    assert_nothing_disclosed(&conns, &secrets);
    append(&input, &records("after", 0..5));
    wait_for(
        Duration::from_secs(60),
        "the records after the restart",
        || async { (daemon.health().pipeline.metrics.events_processed >= 10).then_some(()) },
    )
    .await;
    daemon.stop().await.expect("clean stop");
}
