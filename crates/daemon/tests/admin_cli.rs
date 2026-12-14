//! Administrative commands (`sfd users`, `sfd tokens`, `sfd config adopt-file / export`) and the
//! file-versus-revision precedence.

mod common;

use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

use common::{TENANT, write_file};
use serde_json::json;
use sfd_api::control::{ChangeAuthor, ConfigChange, ConfigProposal};
use sfd_daemon::{Daemon, DaemonOptions};

fn sfd(args: &[&str], cfg: &Path, stdin: Option<&str>) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_sfd"))
        .args(args)
        .arg("--config")
        .arg(cfg)
        .env("SFD_LOG", "warn")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut i = child.stdin.take().unwrap();
        if let Some(s) = stdin {
            i.write_all(s.as_bytes()).unwrap();
        }
    }
    child.wait_with_output().unwrap()
}

fn out(o: &Output) -> String {
    format!(
        "status {:?}\nstdout: {}\nstderr: {}",
        o.status.code(),
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

const CONFIG: &str = r#"
runtime: {tenant: TENANT, shutdown_drain: 5s, health_log_interval: 1h}
state: {provider: sqlite, path: ./data/state.db, durability: normal}
stream: {provider: in-process}
web: {password: {memory_kib: 19456, iterations: 2, parallelism: 1}}
"#;

#[test]
fn users_and_tokens() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = dir.path().join("sfd.yaml");
    write_file(&cfg, &CONFIG.replace("TENANT", TENANT));
    // A weak password is refused (read from stdin, never from arguments).
    let o = sfd(
        &["users", "create-admin", "--username", "admin"],
        &cfg,
        Some("short\n"),
    );
    assert_eq!(o.status.code(), Some(2), "{}", out(&o));
    let o = sfd(
        &["users", "create-admin", "--username", "admin"],
        &cfg,
        Some("correct horse battery staple\n"),
    );
    assert_eq!(o.status.code(), Some(0), "{}", out(&o));
    assert!(String::from_utf8_lossy(&o.stdout).contains("created administrator admin"));
    assert!(
        !out(&o).contains("correct horse"),
        "the password is never echoed"
    );
    let o = sfd(
        &["users", "create-admin", "--username", "other"],
        &cfg,
        Some("correct horse battery staple\n"),
    );
    assert_eq!(
        o.status.code(),
        Some(5),
        "only while no user exists: {}",
        out(&o)
    );

    let o = sfd(
        &["tokens", "create", "--name", "ci", "--scope", "everything"],
        &cfg,
        None,
    );
    assert_eq!(o.status.code(), Some(2), "{}", out(&o));
    // An ingest token must name the sources it may push to.
    let o = sfd(
        &["tokens", "create", "--name", "ci", "--scope", "ingest"],
        &cfg,
        None,
    );
    assert_eq!(o.status.code(), Some(2), "{}", out(&o));
    assert!(out(&o).contains("--source"), "{}", out(&o));
    let o = sfd(
        &[
            "tokens", "create", "--name", "ro", "--scope", "read_all", "--source", "push",
        ],
        &cfg,
        None,
    );
    assert_eq!(o.status.code(), Some(2), "{}", out(&o));
    let o = sfd(
        &["tokens", "create", "--name", "ro", "--scope", "read_all"],
        &cfg,
        None,
    );
    assert_eq!(o.status.code(), Some(0), "{}", out(&o));
    assert!(
        String::from_utf8_lossy(&o.stdout)
            .lines()
            .any(|l| l.starts_with("expires: 20")),
        "{}",
        out(&o)
    );
    let o = sfd(
        &[
            "tokens",
            "create",
            "--name",
            "ci",
            "--scope",
            "ingest",
            "--source",
            "push",
            "--expires-days",
            "30",
        ],
        &cfg,
        None,
    );
    assert_eq!(o.status.code(), Some(0), "{}", out(&o));
    let stdout = String::from_utf8_lossy(&o.stdout).into_owned();
    let id = stdout
        .lines()
        .find_map(|l| l.strip_prefix("token id: "))
        .unwrap()
        .to_owned();
    let secret = stdout
        .lines()
        .find_map(|l| l.split(": ").nth(1).filter(|s| s.starts_with("sfd_st_")))
        .unwrap()
        .to_owned();
    let o = sfd(&["tokens", "list"], &cfg, None);
    assert_eq!(o.status.code(), Some(0), "{}", out(&o));
    let listed = String::from_utf8_lossy(&o.stdout).into_owned();
    assert!(
        listed.contains(&id) && listed.contains("\tci\tingest\tpush\t"),
        "{listed}"
    );
    assert!(!listed.contains(&secret), "the secret is shown once only");
    let revoke = ["tokens", "revoke", id.as_str()];
    let o = sfd(&revoke, &cfg, None);
    assert_eq!(o.status.code(), Some(0), "{}", out(&o));
    let o = sfd(&revoke, &cfg, None);
    assert_eq!(o.status.code(), Some(5), "{}", out(&o));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn file_and_revision_precedence_adopt_and_export() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = dir.path().join("sfd.yaml");
    let text = CONFIG.replace("TENANT", TENANT);
    write_file(&cfg, &text);
    let loaded = sfd_daemon::config::load(&cfg).unwrap();
    let d = Daemon::start(&loaded, DaemonOptions::new(common::clock()))
        .await
        .unwrap();
    assert_eq!(d.config_revision(), 1);
    let control = d.control();
    let outcome = control
        .apply(
            &ConfigProposal {
                base_revision: Some(1),
                changes: vec![ConfigChange::CreateSource {
                    definition: json!({"id": "push", "type": "http", "listen": "127.0.0.1:0",
                        "mapping": {"kind": "app.event", "event_time": {"field": "ts"}}}),
                }],
            },
            &ChangeAuthor {
                actor: "user:usr_test".into(),
                display_name: "test".into(),
                comment: "add a push source".into(),
                request_id: "req-1".into(),
            },
        )
        .await
        .expect("applied");
    assert_eq!(outcome.revision, 2);
    d.stop().await.unwrap();

    write_file(
        &cfg,
        &text.replace("health_log_interval: 1h", "health_log_interval: 2h"),
    );
    let loaded = sfd_daemon::config::load(&cfg).unwrap();
    let d = Daemon::start(&loaded, DaemonOptions::new(common::clock()))
        .await
        .unwrap();
    assert_eq!(
        d.config_revision(),
        2,
        "the stored revision is authoritative"
    );
    assert!(d.health().sources.iter().any(|s| s.id == "push"));
    let report = sfd_api::control::ControlPlane::health(&*d.control()).await;
    assert!(
        report
            .problems
            .iter()
            .any(|p| p.contains("configuration file differs from active revision 2")),
        "{:?}",
        report.problems
    );
    d.stop().await.unwrap();

    let o = sfd(&["config", "export"], &cfg, None);
    assert_eq!(o.status.code(), Some(0), "{}", out(&o));
    let exported = String::from_utf8_lossy(&o.stdout).into_owned();
    assert!(
        exported.starts_with("# Active configuration revision 2"),
        "{exported}"
    );
    assert!(exported.contains("push"), "{exported}");
    let exported_path = dir.path().join("exported.yaml");
    let o = sfd(
        &[
            "config",
            "export",
            "--output",
            exported_path.to_str().unwrap(),
        ],
        &cfg,
        None,
    );
    assert_eq!(o.status.code(), Some(0), "{}", out(&o));
    sfd_daemon::config::load(&exported_path).expect("the export loads as a configuration file");
    let o = sfd(&["config", "adopt-file"], &cfg, None);
    assert_eq!(o.status.code(), Some(0), "{}", out(&o));
    assert!(
        String::from_utf8_lossy(&o.stdout).contains("committed the file as revision 3"),
        "{}",
        out(&o)
    );
    let o = sfd(&["config", "adopt-file"], &cfg, None);
    assert!(
        String::from_utf8_lossy(&o.stdout).contains("already the active configuration"),
        "{}",
        out(&o)
    );
    let d = Daemon::start(&loaded, DaemonOptions::new(common::clock()))
        .await
        .unwrap();
    assert_eq!(d.config_revision(), 3);
    assert!(
        !d.health().sources.iter().any(|s| s.id == "push"),
        "the file runs again"
    );
    d.stop().await.unwrap();
}
