mod common;

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use common::receiver::Receiver;
use common::*;
use nix::sys::signal::{Signal, kill};
use nix::unistd::Pid;

/// A value that must never leak.
const CANARY: &str = "SFD-LEAK-CANARY-7f3a9c2e1b5d4e6f";

fn sfd(args: &[&str], config: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sfd"))
        .args(args)
        .arg("--config")
        .arg(config)
        .env("SFD_LOG", "trace")
        .output()
        .expect("run sfd")
}

fn text(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

fn setup(dir: &Path, receiver_port: u16, allow_port: u16, extra: &str) -> PathBuf {
    std::fs::create_dir_all(dir.join("secrets")).unwrap();
    std::fs::write(dir.join("secrets/hook-signing"), format!("{CANARY}\n")).unwrap();
    let input = dir.join("in.jsonl");
    append(&input, &records("f", 0..20));
    let cfg = dir.join("sfd.yaml");
    write_file(
        &cfg,
        &format!(
            r#"
runtime:
  tenant: {TENANT}
  shutdown_drain: 5s
  health_log_interval: 1s{extra}
state: {{provider: sqlite, path: ./data/state.db, durability: normal}}
stream: {{provider: in-process}}
sources:{}
outputs:
  - id: hook
    type: webhook
    endpoint: http://127.0.0.1:{receiver_port}/findings
    signing_secrets: [secret://hook-signing]
egress:
  allow: [{{host: 127.0.0.1, ports: [{allow_port}], class: loopback}}]
secrets:
  directory: ./secrets
  env_prefix: null
  grants: [{{secret: secret://hook-signing, consumers: [output:hook], destinations: [http://127.0.0.1:{receiver_port}]}}]
"#,
            jsonl_source("files", &input)
        ),
    );
    cfg
}

fn assert_no_canary(what: &str, haystack: &[u8]) {
    let needle = CANARY.as_bytes();
    assert!(
        !haystack.windows(needle.len()).any(|w| w == needle),
        "the secret value leaked into {what}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn secrets_never_leak_and_outputs_test_delivers_signed() {
    let receiver = Receiver::start(CANARY.as_bytes()).await;
    let port = receiver.addr.port();
    let dir = tempfile::tempdir().unwrap();
    let cfg = setup(dir.path(), port, port, "");

    let out = sfd(&["config", "check"], &cfg);
    let t = text(&out);
    assert_eq!(out.status.code(), Some(0), "{t}");
    assert!(
        t.contains(&format!("hook: webhook http://127.0.0.1:{port}")),
        "{t}"
    );
    assert!(t.contains("address class loopback"), "{t}");
    assert!(t.contains("stays inside the trust boundary"), "{t}");
    assert!(t.contains("max classification"), "{t}");
    assert!(t.contains("secret://hook-signing"), "{t}");
    assert_no_canary("config check output", t.as_bytes());

    let out = sfd(&["outputs", "test", "hook"], &cfg);
    let t = text(&out);
    assert_eq!(out.status.code(), Some(0), "{t}");
    assert!(t.contains("test delivery to hook succeeded"), "{t}");
    assert_no_canary("outputs test output", t.as_bytes());
    let got = receiver.received();
    assert_eq!(got.len(), 1, "{got:?}");
    assert!(got[0].test, "must be marked as a test delivery");
    assert_eq!(receiver.bad_signatures(), 0);
    let deployment = got[0].origin()["deployment_id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(deployment.starts_with("sfd-"), "{deployment}");

    let out = sfd(&["outputs", "test", "nope"], &cfg);
    assert_eq!(out.status.code(), Some(5));
    assert!(text(&out).contains("no output \"nope\""));

    let log = dir.path().join("daemon.log");
    let f = std::fs::File::create(&log).unwrap();
    let mut child = common::ChildGuard::new(
        common::daemon_command()
            .args(["run", "--config"])
            .arg(&cfg)
            .env("SFD_LOG", "trace")
            .stdin(Stdio::null())
            .stdout(f.try_clone().unwrap())
            .stderr(f)
            .spawn()
            .unwrap(),
    );
    let t0 = Instant::now();
    loop {
        let l = std::fs::read_to_string(&log).unwrap_or_default();
        if l.contains("health status") {
            break;
        }
        assert!(
            child.try_wait().unwrap().is_none(),
            "daemon exited during startup:\n{l}"
        );
        assert!(
            t0.elapsed() < Duration::from_secs(30),
            "daemon not running:\n{l}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    kill(Pid::from_raw(child.id() as i32), Signal::SIGTERM).unwrap();
    let status = child.wait().unwrap();
    assert!(
        status.success(),
        "{}",
        std::fs::read_to_string(&log).unwrap()
    );
    let l = std::fs::read(&log).unwrap();
    assert!(String::from_utf8_lossy(&l).contains("output configured"));
    assert_no_canary("daemon logs (trace level)", &l);

    // The stored configuration revision holds the reference, never the value.
    let store = sfd_state::Store::open(dir.path().join("data/state.db"), clock())
        .await
        .unwrap();
    {
        let mut conn = store.read().await.unwrap();
        let cur = sfd_state::ConfigRevisions::current(&mut conn, &tenant())
            .await
            .unwrap()
            .unwrap();
        let doc = sfd_contracts::canonical::canonical_json(&cur.document);
        assert!(doc.contains("secret://hook-signing"), "{doc}");
        assert_no_canary("the stored configuration revision", doc.as_bytes());
    }
    let stored = sfd_daemon::wiring::stored_deployment_id(
        &store,
        &tenant(),
        &sfd_daemon::config::load(&cfg).unwrap().config,
    )
    .await
    .unwrap();
    assert_eq!(stored.as_deref(), Some(deployment.as_str()));
    store.close().await;

    for entry in walk(&dir.path().join("data")) {
        let bytes = std::fs::read(&entry).unwrap_or_default();
        assert_no_canary(&format!("{}", entry.display()), &bytes);
    }
}

fn walk(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                out.extend(walk(&p));
            } else {
                out.push(p);
            }
        }
    }
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn egress_refusal_stops_run_with_a_clear_message() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = setup(dir.path(), 9000, 9001, "");
    let out = sfd(&["run"], &cfg);
    let t = text(&out);
    assert_eq!(out.status.code(), Some(3), "{t}");
    assert!(t.contains("refused by the egress policy"), "{t}");
    assert!(t.contains("egress.allow"), "{t}");
    assert!(
        !dir.path().join("data/state.db").exists(),
        "nothing may start"
    );
    let out = sfd(&["config", "check"], &cfg);
    assert_eq!(out.status.code(), Some(3));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn missing_signing_secret_stops_startup_naming_the_reference() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = setup(dir.path(), 9000, 9000, "");
    std::fs::remove_file(dir.path().join("secrets/hook-signing")).unwrap();
    let out = sfd(&["config", "check"], &cfg);
    let t = text(&out);
    assert_eq!(out.status.code(), Some(3), "{t}");
    assert!(t.contains("secret://hook-signing"), "{t}");
    let out = sfd(&["run"], &cfg);
    let t = text(&out);
    assert_eq!(out.status.code(), Some(3), "{t}");
    assert!(t.contains("secret://hook-signing"), "{t}");
}
