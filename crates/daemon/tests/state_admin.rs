mod common;

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::Duration;

use common::*;
use sfd_daemon::health::ProblemSeverity;
use sfd_daemon::{Daemon, DaemonOptions, LoadedConfig, config};

const AUDIT_KEY: &str = "0123456789abcdef0123456789abcdef-audit-key";

fn sfd(args: &[&str], stdin: Option<&str>) -> Output {
    sfd_with_config_env(args, stdin, None)
}

fn sfd_with_config_env(args: &[&str], stdin: Option<&str>, config: Option<&Path>) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_sfd"));
    match config {
        Some(c) => cmd.env("SFD_CONFIG", c),
        None => cmd.env_remove("SFD_CONFIG"),
    };
    let mut child = cmd
        .args(args)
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

fn show(o: &Output) -> String {
    format!(
        "status {:?}\nstdout: {}\nstderr: {}",
        o.status.code(),
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn p(path: &Path) -> &str {
    path.to_str().unwrap()
}

fn write_config(
    dir: &Path,
    name: &str,
    data: &str,
    input: &Path,
    state_extra: &str,
    extra: &str,
) -> PathBuf {
    let text = format!(
        r#"
runtime:
  tenant: {TENANT}
  shutdown_drain: 5s
  health_log_interval: 1h
state:
  provider: sqlite
  path: ./{data}/state.db
  durability: normal{state_extra}
stream:
  provider: in-process
pipeline:
  ack_wait: 2s
sources:{}{extra}
"#,
        jsonl_source("files", input)
    );
    let path = dir.join(name);
    write_file(&path, &text);
    path
}

fn load(path: &Path) -> LoadedConfig {
    config::load(path).expect("test config loads")
}

async fn run_daemon_until(loaded: &LoadedConfig, processed: u64) {
    let daemon = Daemon::start(loaded, DaemonOptions::new(clock()))
        .await
        .unwrap();
    wait_for(Duration::from_secs(30), "events processed", || async {
        (daemon.health().pipeline.metrics.events_processed >= processed).then_some(())
    })
    .await;
    daemon.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn backup_verify_restore_round_trip_and_refusals() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("in.jsonl");
    append(&input, &records("b", 0..40));
    let cfg = write_config(dir.path(), "sfd.yaml", "data", &input, "", "");
    run_daemon_until(&load(&cfg), 40).await;
    let before = activity(&dir.path().join("data/state.db")).await;

    let bk = dir.path().join("backups/one");
    std::fs::create_dir_all(dir.path().join("backups")).unwrap();
    let o = sfd(
        &["backup", "create", "--config", p(&cfg), "--output", p(&bk)],
        None,
    );
    assert_eq!(o.status.code(), Some(0), "{}", show(&o));
    assert!(stdout(&o).contains("backup written"), "{}", show(&o));
    let o = sfd(&["backup", "verify", p(&bk)], None);
    assert_eq!(o.status.code(), Some(0), "{}", show(&o));
    assert!(
        stdout(&o).starts_with("backup consistent; signature NOT checked"),
        "{}",
        show(&o)
    );
    let o = sfd(
        &["backup", "verify", p(&dir.path().join("backups/none"))],
        None,
    );
    assert_eq!(o.status.code(), Some(5), "{}", show(&o));
    let o = sfd(
        &[
            "backup",
            "create",
            "--config",
            p(&cfg),
            "--output",
            p(&dir.path().join("data/bk")),
        ],
        None,
    );
    assert_eq!(o.status.code(), Some(2), "{}", show(&o));

    let bad = dir.path().join("backups/bad");
    std::fs::create_dir_all(&bad).unwrap();
    for f in ["state.db", "manifest.json"] {
        std::fs::copy(bk.join(f), bad.join(f)).unwrap();
    }
    let mut db = std::fs::OpenOptions::new()
        .append(true)
        .open(bad.join("state.db"))
        .unwrap();
    db.write_all(b"junk").unwrap();
    drop(db);
    let o = sfd(&["backup", "verify", p(&bad)], None);
    assert_eq!(o.status.code(), Some(1), "{}", show(&o));
    assert!(stdout(&o).contains("INVALID"), "{}", show(&o));

    // The operator sees what the backup holds and must confirm first.
    let cfg2 = write_config(dir.path(), "restored.yaml", "data2", &input, "", "");
    let o = sfd(
        &["backup", "restore", p(&bk), "--config", p(&cfg2)],
        Some("wrong\n"),
    );
    assert_eq!(o.status.code(), Some(2), "{}", show(&o));
    assert!(stdout(&o).contains("NOT authenticated"), "{}", show(&o));
    assert!(
        stdout(&o).contains(&format!("tenant {TENANT}:")),
        "{}",
        show(&o)
    );
    assert!(stderr(&o).contains("does not match"), "{}", show(&o));
    assert!(
        !dir.path().join("data2/state.db").exists(),
        "nothing restored"
    );
    let o = sfd(
        &["backup", "restore", p(&bk), "--config", p(&cfg2)],
        Some(&format!("{TENANT}\n")),
    );
    assert_eq!(o.status.code(), Some(0), "{}", show(&o));
    let out = stdout(&o);
    assert!(
        out.contains("State was restored from a backup taken at"),
        "the state crate's restore notice: {out}"
    );
    assert!(out.contains("Not in the backup"), "{out}");
    let after = activity(&dir.path().join("data2/state.db")).await;
    assert_eq!(after, before);
    let o = sfd(&["audit", "verify", "--config", p(&cfg2)], None);
    assert_eq!(o.status.code(), Some(0), "{}", show(&o));
    let o = sfd(&["db", "check", "--config", p(&cfg2)], None);
    assert_eq!(o.status.code(), Some(0), "{}", show(&o));
    assert!(
        stdout(&o).contains("integrity check passed"),
        "{}",
        show(&o)
    );
    assert!(stdout(&o).contains("records verified"), "{}", show(&o));

    let o = sfd(&["backup", "restore", p(&bk), "--config", p(&cfg2)], None);
    assert_eq!(o.status.code(), Some(1), "{}", show(&o));
    assert!(stderr(&o).contains("is not empty"), "{}", show(&o));
    let o = sfd(
        &[
            "backup",
            "restore",
            p(&bk),
            "--config",
            p(&cfg2),
            "--force",
            "--confirm",
            TENANT,
        ],
        None,
    );
    assert_eq!(o.status.code(), Some(0), "{}", show(&o));
    assert!(stdout(&o).contains("state.db.pre-restore-"), "{}", show(&o));

    let daemon = Daemon::start(&load(&cfg2), DaemonOptions::new(clock()))
        .await
        .unwrap();
    let o = sfd(
        &[
            "backup",
            "restore",
            p(&bk),
            "--config",
            p(&cfg2),
            "--force",
            "--confirm",
            TENANT,
        ],
        None,
    );
    assert_eq!(o.status.code(), Some(1), "{}", show(&o));
    assert!(stderr(&o).contains("sfd.lock is held"), "{}", show(&o));
    let o = sfd(
        &[
            "backup",
            "create",
            "--config",
            p(&cfg2),
            "--output",
            p(&dir.path().join("backups/live")),
        ],
        None,
    );
    assert_eq!(o.status.code(), Some(0), "{}", show(&o));
    daemon.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn scheduled_backups_keep_n() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("in.jsonl");
    append(&input, &records("s", 0..5));
    let backups = dir.path().join("backups");
    let state = format!(
        "\n  backup: {{directory: {}, every: 1m, keep: 2}}",
        backups.display()
    );
    let cfg = write_config(dir.path(), "sfd.yaml", "data", &input, &state, "");
    let loaded = load(&cfg);
    let daemon = Daemon::start(&loaded, DaemonOptions::new(clock()))
        .await
        .unwrap();
    let first = wait_for(Duration::from_secs(30), "a scheduled backup", || async {
        daemon
            .health()
            .state_care
            .and_then(|c| c.backup)
            .and_then(|b| b.last_path)
    })
    .await;
    assert!(first.starts_with(&backups));
    daemon.stop().await.unwrap();
    let o = sfd(&["backup", "verify", p(&first)], None);
    assert_eq!(o.status.code(), Some(0), "{}", show(&o));
    for _ in 0..2 {
        tokio::time::sleep(Duration::from_millis(1100)).await;
        let o = sfd(&["backup", "create", "--config", p(&cfg)], None);
        assert_eq!(o.status.code(), Some(0), "{}", show(&o));
    }
    let names: Vec<String> = std::fs::read_dir(&backups)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names.len(), 2, "{names:?}");
    assert!(
        names.iter().all(|n| n.starts_with("sfd-backup-")),
        "{names:?}"
    );
    assert!(!names.contains(&first.file_name().unwrap().to_string_lossy().into_owned()));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retention_plan_and_scheduled_run() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("in.jsonl");
    append(&input, &records("r", 0..60));
    let cfg = write_config(
        dir.path(),
        "sfd.yaml",
        "data",
        &input,
        "",
        "\nretention: {entity_state: 1h, age_by: event_time}",
    );
    run_daemon_until(&load(&cfg), 60).await;
    assert_eq!(
        activity(&dir.path().join("data/state.db")).await.entities,
        30
    );

    let o = sfd(&["retention", "plan", "--config", p(&cfg)], None);
    assert_eq!(o.status.code(), Some(0), "{}", show(&o));
    let out = stdout(&o);
    assert!(
        out.contains(&format!("retention plan for tenant {TENANT}")),
        "{out}"
    );
    assert!(out.contains("nothing was deleted"), "{out}");
    for class in [
        "raw_events",
        "observations",
        "evidence",
        "findings",
        "audit",
        "processed_ids",
    ] {
        assert!(out.contains(&format!("  {class}")), "{class}: {out}");
    }
    assert!(
        out.contains("entity_state    would delete 30 records"),
        "{out}"
    );
    assert_eq!(
        activity(&dir.path().join("data/state.db")).await.entities,
        30
    );

    let cfg = write_config(
        dir.path(),
        "sfd.yaml",
        "data",
        &input,
        "",
        "\nretention: {entity_state: 1h, start_delay: 0s, every: 1h, age_by: event_time}",
    );
    let daemon = Daemon::start(&load(&cfg), DaemonOptions::new(clock()))
        .await
        .unwrap();
    wait_for(Duration::from_secs(30), "a retention run", || async {
        daemon
            .health()
            .state_care
            .filter(|c| c.retention.last_run_at.is_some())
    })
    .await;
    let care = daemon.health().state_care.unwrap();
    assert_eq!(care.retention.deleted_total.get("entity_state"), Some(&30));
    assert_eq!(care.retention.failures, 0);
    let metrics = daemon.control().metrics();
    let deleted = metrics
        .iter()
        .find(|f| f.name == "sfd_retention_deleted_total")
        .expect("sfd_retention_deleted_total");
    assert!(deleted.samples.iter().any(|s| s.labels
        == vec![("class".to_owned(), "entity_state".to_owned())]
        && s.value == 30.0));
    let last = metrics
        .iter()
        .find(|f| f.name == "sfd_retention_last_run_unix")
        .unwrap();
    assert!(last.samples[0].value > 0.0);
    assert!(
        !daemon
            .health()
            .problem_details
            .iter()
            .any(|p| p.kind == "store.retention"),
        "{:?}",
        daemon.health().problems
    );
    daemon.stop().await.unwrap();
    assert_eq!(
        activity(&dir.path().join("data/state.db")).await.entities,
        0
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn purges_need_typed_confirmation() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("in.jsonl");
    append(&input, &records("p", 0..10));
    let cfg = write_config(dir.path(), "sfd.yaml", "data", &input, "", "");
    run_daemon_until(&load(&cfg), 10).await;

    // Entity: the reference must be typed back.
    let o = sfd(
        &["purge", "entity", "host/h1", "--config", p(&cfg)],
        Some("host/h2\n"),
    );
    assert_eq!(o.status.code(), Some(2), "{}", show(&o));
    assert!(stderr(&o).contains("does not match"), "{}", show(&o));
    let o = sfd(&["purge", "entity", "host/h1", "--config", p(&cfg)], None);
    assert_eq!(o.status.code(), Some(2), "nothing typed: {}", show(&o));
    let o = sfd(
        &[
            "purge",
            "entity",
            "h1",
            "--config",
            p(&cfg),
            "--confirm",
            "h1",
        ],
        None,
    );
    assert_eq!(o.status.code(), Some(2), "{}", show(&o));
    let o = sfd(
        &["purge", "entity", "host/h1", "--config", p(&cfg)],
        Some("host/h1\n"),
    );
    assert_eq!(o.status.code(), Some(0), "{}", show(&o));
    let out = stdout(&o);
    assert!(out.contains("NOT purged"), "{out}");
    assert!(
        out.contains("audit_log: records mentioning the entity stay"),
        "{out}"
    );

    let daemon = Daemon::start(&load(&cfg), DaemonOptions::new(clock()))
        .await
        .unwrap();
    let o = sfd(
        &[
            "purge",
            "tenant",
            TENANT,
            "--config",
            p(&cfg),
            "--confirm",
            TENANT,
        ],
        None,
    );
    assert_eq!(o.status.code(), Some(1), "{}", show(&o));
    assert!(stderr(&o).contains("sfd.lock is held"), "{}", show(&o));
    daemon.stop().await.unwrap();
    let o = sfd(
        &[
            "purge",
            "tenant",
            TENANT,
            "--config",
            p(&cfg),
            "--confirm",
            "other-tenant",
        ],
        None,
    );
    assert_eq!(o.status.code(), Some(2), "{}", show(&o));
    assert_eq!(
        activity(&dir.path().join("data/state.db"))
            .await
            .host_events,
        10
    );
    let o = sfd(
        &[
            "purge",
            "tenant",
            TENANT,
            "--config",
            p(&cfg),
            "--confirm",
            TENANT,
        ],
        None,
    );
    assert_eq!(o.status.code(), Some(0), "{}", show(&o));
    let out = stdout(&o);
    assert!(out.contains("NOT purged"), "{out}");
    assert!(out.contains("audit_log: not requested"), "{out}");
    assert!(out.contains("config_revisions"), "{out}");
    assert_eq!(
        activity(&dir.path().join("data/state.db")).await.entities,
        0
    );
    let o = sfd(&["audit", "verify", "--config", p(&cfg)], None);
    assert_eq!(o.status.code(), Some(0), "{}", show(&o));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn quota_limits_are_health_problems_and_metrics() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("in.jsonl");
    append(&input, &records("q", 0..10));
    let cfg = write_config(
        dir.path(),
        "sfd.yaml",
        "data",
        &input,
        "\n  wal_size_limit: 1048576",
        "\nstorage:\n  database: {soft: 1, hard: 1099511627776}\n  tenant_total: {soft: 1, hard: 2}\n  check_every: 1s",
    );
    let daemon = Daemon::start(&load(&cfg), DaemonOptions::new(clock()))
        .await
        .unwrap();
    let problems = wait_for(Duration::from_secs(30), "quota problems", || async {
        let h = daemon.health();
        let q: Vec<_> = h
            .problem_details
            .into_iter()
            .filter(|p| p.kind == "store.quota")
            .collect();
        (q.len() >= 2).then_some(q)
    })
    .await;
    let soft = problems
        .iter()
        .find(|p| p.subject.is_none())
        .expect("database soft limit");
    assert_eq!(soft.severity, ProblemSeverity::Warning, "{soft:?}");
    assert!(soft.message.contains("soft limit"), "{soft:?}");
    let hard = problems
        .iter()
        .find(|p| p.subject.as_deref() == Some(TENANT))
        .expect("tenant hard limit");
    assert_eq!(hard.severity, ProblemSeverity::Critical, "{hard:?}");
    assert!(hard.message.contains("HARD limit"), "{hard:?}");
    assert!(
        hard.message.contains("raw-event buffering is refused"),
        "names what is refused: {hard:?}"
    );
    assert!(hard.message.contains("never refused"), "{hard:?}");
    let metrics = daemon.control().metrics();
    let level = metrics
        .iter()
        .find(|f| f.name == "sfd_store_quota_level")
        .unwrap();
    assert_eq!(level.samples[0].value, 2.0);
    assert!(
        metrics
            .iter()
            .any(|f| f.name == "sfd_store_usage_bytes" && !f.samples.is_empty())
    );
    assert!(metrics.iter().any(|f| f.name == "sfd_store_database_bytes"));
    daemon.stop().await.unwrap();
}

fn keyed_state(dir: &Path, anchors: &Path) -> String {
    std::fs::create_dir_all(dir.join("secrets")).unwrap();
    std::fs::write(dir.join("secrets/audit-key"), AUDIT_KEY).unwrap();
    format!(
        "\n  audit:\n    key_ref: secret://audit-key\n    key_id: k1\n    anchors: {{path: {}, every: 1s}}",
        anchors.display()
    )
}

const GRANT: &str = "\nsecrets: {directory: ./secrets, grants: [{secret: secret://audit-key, consumers: [state:audit]}]}";

#[test]
fn config_check_says_whether_the_audit_chain_is_keyed() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("in.jsonl");
    append(&input, "");
    let plain = write_config(dir.path(), "plain.yaml", "data", &input, "", "");
    let o = sfd(
        &["config", "check", "--config", p(&plain), "--offline"],
        None,
    );
    assert_eq!(o.status.code(), Some(0), "{}", show(&o));
    let out = stdout(&o);
    assert!(out.contains("the audit chain is UNKEYED"), "{out}");
    assert!(
        out.contains("detects accidental corruption"),
        "says what it detects: {out}"
    );
    assert!(
        out.contains("does NOT detect a writer with database access who rewrites records and recomputes the chain"),
        "says what it does not detect: {out}"
    );
    assert!(
        out.contains("retention: ON. First run 5m after start"),
        "{out}"
    );
    assert!(out.contains("then every 1h"), "{out}");
    for row in [
        "observations         clock (stored_at)                30d",
        "evidence excerpts    clock (retrieved_at)             30d (kept while an active finding cites it)",
        "evidence records     clock (expired_at)               90d after expiry",
        "evidence tombstones  clock (deleted_at)               365d",
        "entities             clock (stored_at)                180d",
        "findings             clock (closed_at)                365d after closing (never open/acknowledged/investigating)",
        "investigations       clock (completed_at)             90d after finishing",
        "deliveries           clock (updated_at)               30d after delivered/dead",
        "change_feed          clock (recorded_at)              7d",
        "usage                clock (at)                       90d",
        "audit                clock (recorded_at)              never (kept: everything)",
        "processed_ids        clock (first_seen_at)            own expiry, not before 7d",
        "entity_state         EVENT time (last seen)           90d",
    ] {
        assert!(out.contains(row), "{row}: {out}");
    }
    assert!(
        out.contains("note: entity_state is aged by EVENT time"),
        "{out}"
    );
    assert!(!out.contains("observations, entities"), "{out}");
    assert!(
        out.contains("max 100000 rows") || out.contains("or 100000 rows"),
        "{out}"
    );
    assert!(out.contains("storage quotas: none"), "{out}");
    assert!(out.contains("backups: not scheduled"), "{out}");
    assert!(
        out.contains("backups are NOT authenticated"),
        "recommends the key for backups: {out}"
    );

    let anchors = dir.path().join("anchors/anchors.jsonl");
    std::fs::create_dir_all(dir.path().join("anchors")).unwrap();
    let state = keyed_state(dir.path(), &anchors);
    let keyed = write_config(dir.path(), "keyed.yaml", "data", &input, &state, GRANT);
    let o = sfd(
        &["config", "check", "--config", p(&keyed), "--offline"],
        None,
    );
    assert_eq!(o.status.code(), Some(0), "{}", show(&o));
    let out = stdout(&o);
    assert!(out.contains("audit chain: KEYED"), "{out}");
    assert!(
        out.contains("backups (scheduled and `sfd backup create`) are MAC'd"),
        "{out}"
    );
    assert!(!out.contains("UNKEYED"), "{out}");
    assert!(
        out.contains("audit anchors: chain heads exported every 1s"),
        "{out}"
    );
    assert!(!out.contains("SECRET GRANTS MISSING"), "{out}");

    let ungranted = write_config(
        dir.path(),
        "ungranted.yaml",
        "data",
        &input,
        &state,
        "\nsecrets: {directory: ./secrets}",
    );
    let o = sfd(
        &["config", "check", "--config", p(&ungranted), "--offline"],
        None,
    );
    let out = stdout(&o);
    assert!(out.contains("SECRET GRANTS MISSING"), "{}", show(&o));
    assert!(
        out.contains("{secret: secret://audit-key, consumers: [state:audit]}"),
        "{out}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn keyed_chain_and_anchor_mismatch_is_critical() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("in.jsonl");
    append(&input, &records("a", 0..5));
    let anchors = dir.path().join("anchors/anchors.jsonl");
    std::fs::create_dir_all(dir.path().join("anchors")).unwrap();
    let state = keyed_state(dir.path(), &anchors);
    let cfg = write_config(dir.path(), "sfd.yaml", "data", &input, &state, GRANT);
    let loaded = load(&cfg);
    let daemon = Daemon::start(&loaded, DaemonOptions::new(clock()))
        .await
        .unwrap();
    wait_for(Duration::from_secs(30), "an anchor export", || async {
        daemon
            .health()
            .state_care
            .and_then(|c| c.audit.last_export_at)
    })
    .await;
    let h = daemon.health();
    assert!(
        !h.problem_details
            .iter()
            .any(|p| p.kind == "store.integrity"),
        "{:?}",
        h.problems
    );
    assert!(h.state_care.as_ref().unwrap().audit.keyed);
    daemon.stop().await.unwrap();
    let text = std::fs::read_to_string(&anchors).unwrap();
    assert!(text.contains("\"key_id\":\"k1\""), "keyed heads: {text}");

    let o = sfd(&["db", "check", "--config", p(&cfg)], None);
    assert_eq!(o.status.code(), Some(0), "{}", show(&o));
    assert!(stdout(&o).contains("0 unkeyed"), "{}", show(&o));
    assert!(stdout(&o).contains("chain head(s) match"), "{}", show(&o));

    let last = text.lines().last().unwrap();
    let mut v: serde_json::Value = serde_json::from_str(last).unwrap();
    v["hash"] = serde_json::Value::String("0".repeat(64));
    let mut f = std::fs::OpenOptions::new()
        .append(true)
        .open(&anchors)
        .unwrap();
    writeln!(f, "{v}").unwrap();
    drop(f);
    let tampered_len = std::fs::metadata(&anchors).unwrap().len();

    let o = sfd(&["db", "check", "--config", p(&cfg)], None);
    assert_eq!(o.status.code(), Some(4), "{}", show(&o));
    assert!(
        stdout(&o).contains("does NOT match its exported anchor"),
        "{}",
        show(&o)
    );

    let daemon = Daemon::start(&loaded, DaemonOptions::new(clock()))
        .await
        .unwrap();
    let problem = wait_for(Duration::from_secs(30), "store.integrity", || async {
        daemon
            .health()
            .problem_details
            .into_iter()
            .find(|p| p.kind == "store.integrity")
    })
    .await;
    assert_eq!(problem.severity, ProblemSeverity::Critical, "{problem:?}");
    assert!(problem.message.contains("exported anchor"), "{problem:?}");
    assert_eq!(problem.subject.as_deref(), Some(TENANT));
    let m = daemon.control().metrics();
    let n = m
        .iter()
        .find(|f| f.name == "sfd_audit_integrity_problems")
        .unwrap();
    assert_eq!(n.samples[0].value, 1.0);
    tokio::time::sleep(Duration::from_millis(1500)).await;
    daemon.stop().await.unwrap();
    assert_eq!(std::fs::metadata(&anchors).unwrap().len(), tampered_len);
}

#[test]
fn validation_of_the_new_sections() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("in.jsonl");
    append(&input, "");
    let data = dir.path().join("data");
    let state = format!(
        "\n  backup: {{directory: {}/backups, every: 10s, keep: 0}}\n  audit:\n    key_ref: plain-text-key\n    anchors: {{path: {}/anchors.jsonl}}",
        data.display(),
        data.display()
    );
    let extra = "\nretention:\n  audit: {max_age: 7d}\n  processed_ids: {min_horizon: 1d}\n  observations: 0s\n  budget: {max_rows_per_run: 0}\nstorage:\n  database: {soft: 10, hard: 5}\n  tenant_class: {bogus: {soft: 1, hard: 2}}";
    let cfg = write_config(dir.path(), "bad.yaml", "data", &input, &state, extra);
    let o = sfd(&["config", "check", "--config", p(&cfg)], None);
    assert_eq!(o.status.code(), Some(3), "{}", show(&o));
    let err = stderr(&o);
    for needle in [
        "state.backup.directory",
        "inside the data directory",
        "state.backup.every must be at least 1m",
        "state.backup.keep must be at least 1",
        "state.audit.key_ref",
        "state.audit.anchors.path",
        "retention.audit.max_age",
        "retention.processed_ids.min_horizon",
        "retention.observations must be greater than zero",
        "storage.database: need 0 < hard and soft <= hard",
        "storage.tenant_class.bogus: unknown data class",
        "retention.budget.max_rows_per_run must be at least 1",
    ] {
        assert!(err.contains(needle), "{needle}: {err}");
    }
    let cfg = write_config(
        dir.path(),
        "typo.yaml",
        "data",
        &input,
        "",
        "\nretention: {obsevations: 1d}",
    );
    let o = sfd(&["config", "check", "--config", p(&cfg)], None);
    assert_eq!(o.status.code(), Some(3), "{}", show(&o));
    assert!(stderr(&o).contains("retention"), "{}", show(&o));

    let cfg = write_config(
        dir.path(),
        "ageby.yaml",
        "data",
        &input,
        "",
        "\nretention: {age_by: arrival_time}",
    );
    let o = sfd(&["config", "check", "--config", p(&cfg)], None);
    assert_eq!(o.status.code(), Some(3), "{}", show(&o));
    assert!(stderr(&o).contains("retention.age_by"), "{}", show(&o));

    let plain = write_config(dir.path(), "plain.yaml", "data", &input, "", "");
    let doc = load(&plain).config.to_document();
    assert!(
        doc.get("retention").is_none() && doc.get("storage").is_none(),
        "{doc}"
    );
    let st = doc.get("state").unwrap();
    for k in ["backup", "audit", "wal_size_limit"] {
        assert!(st.get(k).is_none(), "{k}: {st}");
    }
    let example = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/sfd.example.yaml");
    let loaded = load(&example);
    assert!(loaded.config.validate().is_empty());
}

fn historical_lines(n: u64) -> String {
    (0..n)
        .map(|i| {
            format!(
                "{{\"uid\":\"hist-{i}\",\"ts\":\"2024-03-01T{:02}:{:02}:{:02}Z\",\"host\":\"h{i}\",\"user\":\"u1\",\"kind\":\"flow\",\"bytes\":1}}\n",
                i / 3600,
                (i / 60) % 60,
                i % 60
            )
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn first_retention_run_after_upgrade_is_planned_and_bounded() {
    const HOSTS: u64 = 3000;
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("in.jsonl");
    append(&input, &historical_lines(HOSTS));
    // A store that never ran retention (as before the upgrade).
    let cfg = write_config(
        dir.path(),
        "sfd.yaml",
        "data",
        &input,
        "",
        "\nretention: {enabled: false}",
    );
    run_daemon_until(&load(&cfg), HOSTS).await;
    let db = dir.path().join("data/state.db");
    assert_eq!(activity(&db).await.entities as u64, HOSTS + 1);

    let cfg = write_config(
        dir.path(),
        "sfd.yaml",
        "data",
        &input,
        "",
        "\nretention: {entity_state: 1h, start_delay: 0s, every: 1s, age_by: event_time, budget: {batch_rows: 1, max_run: 100ms}}",
    );
    let daemon = Daemon::start(&load(&cfg), DaemonOptions::new(clock()))
        .await
        .unwrap();
    let care = wait_for(Duration::from_secs(30), "the plan at start", || async {
        daemon
            .health()
            .state_care
            .filter(|c| c.retention.first_run_on_store.is_some())
    })
    .await;
    assert_eq!(care.retention.first_run_on_store, Some(true), "{care:?}");
    assert_eq!(
        care.retention.plan_at_start.get("entity_state"),
        Some(&(HOSTS + 1)),
        "{care:?}"
    );
    // Wait on progress, not on a total: fail only when retention stops deleting for 30 s.
    let stall = Duration::from_secs(30);
    let (mut last, mut last_change) = (0u64, tokio::time::Instant::now());
    let done = loop {
        let care = daemon.health().state_care;
        let deleted = care
            .as_ref()
            .and_then(|c| c.retention.deleted_total.get("entity_state").copied())
            .unwrap_or(0);
        if deleted == HOSTS + 1 {
            break care.unwrap();
        }
        if deleted > last {
            (last, last_change) = (deleted, tokio::time::Instant::now());
        }
        assert!(
            last_change.elapsed() < stall,
            "retention made no progress for {stall:?} at {deleted} of {} rows: {:?}",
            HOSTS + 1,
            care.map(|c| c.retention)
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    eprintln!(
        "retention: {} runs, at most {} rows per run, {} rows",
        done.retention.runs,
        done.retention.max_run_deleted,
        HOSTS + 1
    );
    let r = &done.retention;
    assert!(
        r.max_run_deleted < HOSTS + 1,
        "no single run deleted everything: {r:?}"
    );
    assert!(r.runs >= 2, "{r:?}");
    assert_eq!(r.failures_total, 0, "{r:?}");
    daemon.stop().await.unwrap();
    assert_eq!(activity(&db).await.entities, 0);
}

mod seeded {
    use chrono::{DateTime, TimeZone, Utc};
    use serde_json::json;
    use sfd_contracts::common::{EntityRef, TimeRange};
    use sfd_contracts::evidence::{EvidenceReference, Excerpt};
    use sfd_contracts::{
        AnalysisState, Classification, Confidence, ConfidenceLevel, ContentHash, DedupeKey,
        EntityId, EntityType, EventId, Evidence, EvidenceAvailability, EvidenceId, Finding,
        FindingId, FindingStatus, FindingType, PackId, SchemaVersion, Severity, SourceId, TenantId,
    };

    pub fn day(y: i32, m: u32, d: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(y, m, d, 12, 0, 0).unwrap()
    }

    pub fn evidence(t: &TenantId, id: &str, at: DateTime<Utc>) -> Evidence {
        let content = json!({"event": id, "bytes": 2500});
        Evidence {
            schema_version: SchemaVersion::CURRENT,
            evidence_id: EvidenceId::new(format!("ev_{id}")).unwrap(),
            tenant_id: t.clone(),
            source_id: SourceId::new("zeek-office").unwrap(),
            reference: EvidenceReference::Event {
                event_id: EventId::new(format!("evt_{id}")).unwrap(),
            },
            time_range: Some(TimeRange::new(at, at + chrono::Duration::minutes(5)).unwrap()),
            retrieved_at: at,
            content_hash: Some(ContentHash::of_json(&content)),
            classification: Classification::Confidential,
            excerpt: Some(Excerpt {
                content,
                truncated: false,
            }),
            availability: EvidenceAvailability::Available,
            availability_note: None,
            source_expires_at: None,
        }
    }

    pub fn finding(t: &TenantId, id: &str, at: DateTime<Utc>, ev: &Evidence) -> Finding {
        Finding {
            schema_version: SchemaVersion::CURRENT,
            finding_id: FindingId::new(format!("fnd_{id}")).unwrap(),
            revision: 1,
            tenant_id: t.clone(),
            pack_id: PackId::new("network-security").unwrap(),
            finding_type: FindingType::new("security.suspected_data_exfiltration").unwrap(),
            title: format!("Unusual outbound transfer {id}"),
            summary: "Outbound volume materially exceeds the host's baseline.".into(),
            severity: Severity::High,
            confidence: Confidence::uncalibrated(ConfidenceLevel::Medium),
            status: FindingStatus::Open,
            entities: vec![EntityRef::new(
                EntityType::new("host").unwrap(),
                EntityId::new("host_042").unwrap(),
            )],
            first_observed_at: at - chrono::Duration::minutes(10),
            last_observed_at: at,
            facts: vec![],
            hypotheses: vec![],
            recommended_actions: vec!["Review destination ownership.".into()],
            evidence_refs: vec![ev.evidence_id.clone()],
            investigation_id: None,
            analysis_state: AnalysisState::Pending,
            dedupe_key: DedupeKey::new(format!("k:{id}")).unwrap(),
            external_refs: vec![],
            classification: Classification::Unknown,
            created_at: at,
            updated_at: None,
            closed_at: None,
            disposition: None,
            priority: Default::default(),
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retention_keeps_active_findings_and_their_evidence() {
    use sfd_contracts::{FindingStatus, ManualClock, SharedClock};
    use sfd_state::{EvidenceStore, Findings, RetentionBudget, RetentionEngine, RetentionPolicies};
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("in.jsonl");
    append(&input, "");
    let data = dir.path().join("data");
    std::fs::create_dir_all(&data).unwrap();
    let t = tenant();
    let jan = seeded::day(2024, 1, 1);

    let manual = ManualClock::new(jan);
    let past: SharedClock = std::sync::Arc::new(manual.clone());
    let store = sfd_state::Store::open(data.join("state.db"), past)
        .await
        .unwrap();
    let mut ids = Vec::new();
    for (name, to) in [
        ("open", None),
        ("ack", Some(FindingStatus::Acknowledged)),
        ("inv", Some(FindingStatus::Investigating)),
        ("old", Some(FindingStatus::Resolved)),
    ] {
        let ev = seeded::evidence(&t, name, jan);
        let f = seeded::finding(&t, name, jan, &ev);
        let mut tx = store.begin_write().await.unwrap();
        EvidenceStore::insert(&mut tx, &t, &ev).await.unwrap();
        Findings::create(&mut tx, &t, &f).await.unwrap();
        tx.commit().await.unwrap();
        if let Some(to) = to {
            let mut next = f.clone();
            let rev = next
                .transition(to, jan + chrono::Duration::days(1))
                .unwrap();
            let mut tx = store.begin_write().await.unwrap();
            Findings::update(&mut tx, &t, f.revision, &next, &[rev])
                .await
                .unwrap();
            tx.commit().await.unwrap();
        }
        ids.push((f.finding_id.clone(), ev.evidence_id.clone()));
    }
    manual.advance_to(seeded::day(2024, 6, 1));
    RetentionEngine::new(RetentionPolicies::default(), RetentionBudget::default())
        .unwrap()
        .run(&store, &t)
        .await
        .unwrap();
    store.close().await;

    let cfg = write_config(
        dir.path(),
        "sfd.yaml",
        "data",
        &input,
        "",
        "\nretention: {start_delay: 0s, every: 1s}",
    );
    let handle = std::sync::Arc::new(std::sync::OnceLock::new());
    let mut opts = DaemonOptions::new(clock());
    opts.store_handle = Some(handle.clone());
    let daemon = Daemon::start(&load(&cfg), opts).await.unwrap();
    let store = handle.get().unwrap().clone();
    let (old_finding, old_ev) = ids[3].clone();
    let tomb = wait_for(
        Duration::from_secs(30),
        "the old evidence's tombstone",
        || async {
            let mut r = store.read().await.ok()?;
            EvidenceStore::tombstone(&mut r, &t, &old_ev).await.ok()?
        },
    )
    .await;
    assert!(tomb.policy.contains("retention"), "{tomb:?}");
    assert!(tomb.expired_at.is_some(), "{tomb:?}");
    let mut r = store.read().await.unwrap();
    assert!(
        Findings::get(&mut r, &t, &old_finding)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        EvidenceStore::get(&mut r, &t, &old_ev)
            .await
            .unwrap()
            .is_none()
    );
    for ((fid, eid), status) in ids.iter().take(3).zip([
        FindingStatus::Open,
        FindingStatus::Acknowledged,
        FindingStatus::Investigating,
    ]) {
        let f = Findings::get(&mut r, &t, fid)
            .await
            .unwrap()
            .unwrap_or_else(|| panic!("{fid} survives"));
        assert_eq!(f.status, status);
        let e = EvidenceStore::get(&mut r, &t, eid)
            .await
            .unwrap()
            .unwrap_or_else(|| panic!("{eid} survives"));
        assert!(
            e.excerpt.is_some(),
            "{eid}: excerpt kept for an active finding"
        );
        assert!(
            EvidenceStore::tombstone(&mut r, &t, eid)
                .await
                .unwrap()
                .is_none(),
            "{eid}"
        );
    }
    drop(r);
    let care = daemon.health().state_care.unwrap();
    assert!(
        care.retention
            .deleted_total
            .get("findings")
            .is_some_and(|n| *n >= 1)
    );
    daemon.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unavailable_audit_key_names_the_grant_and_reads_still_work() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("in.jsonl");
    append(&input, &records("k", 0..3));
    let anchors = dir.path().join("anchors/anchors.jsonl");
    std::fs::create_dir_all(dir.path().join("anchors")).unwrap();
    let state = keyed_state(dir.path(), &anchors);
    let cfg = write_config(dir.path(), "sfd.yaml", "data", &input, &state, GRANT);
    run_daemon_until(&load(&cfg), 3).await;

    let ungranted = write_config(
        dir.path(),
        "ungranted.yaml",
        "data",
        &input,
        &state,
        "\nsecrets: {directory: ./secrets}",
    );
    let o = sfd(&["tokens", "list", "--config", p(&ungranted)], None);
    assert_eq!(o.status.code(), Some(1), "{}", show(&o));
    let err = stderr(&o);
    assert!(err.contains("secret://audit-key"), "{err}");
    assert!(err.contains("not granted to consumer state:audit"), "{err}");
    assert!(
        err.contains("- {secret: secret://audit-key, consumers: [state:audit]}"),
        "{err}"
    );
    let o = sfd(&["db", "check", "--config", p(&ungranted)], None);
    assert_eq!(o.status.code(), Some(0), "{}", show(&o));
    let out = stdout(&o);
    assert!(out.contains("MAC not verified: key unavailable"), "{out}");
    assert!(out.contains("integrity check passed"), "{out}");
    let bk = dir.path().join("bk");
    let o = sfd(
        &["backup", "create", "--config", p(&cfg), "--output", p(&bk)],
        None,
    );
    assert_eq!(o.status.code(), Some(0), "{}", show(&o));
    let o = sfd(&["backup", "verify", p(&bk)], None);
    assert_eq!(o.status.code(), Some(0), "{}", show(&o));
    assert!(
        stdout(&o).starts_with("backup consistent; signature NOT checked"),
        "{}",
        show(&o)
    );
    let o = sfd(
        &["backup", "verify", p(&bk), "--config", p(&ungranted)],
        None,
    );
    assert_eq!(o.status.code(), Some(7), "{}", show(&o));
    assert!(
        stdout(&o).contains("not granted to consumer state:audit"),
        "{}",
        show(&o)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn scheduled_backups_distrust_the_backup_directory() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("in.jsonl");
    append(&input, &records("s", 0..5));
    let backups = dir.path().join("backups");
    std::fs::create_dir(&backups).unwrap();
    std::fs::set_permissions(&backups, std::fs::Permissions::from_mode(0o700)).unwrap();
    let seed = sfd_state::Store::open_temporary(clock()).await.unwrap();
    let planted = backups.join("sfd-backup-29991231T000000Z");
    seed.backup_to(&planted, &sfd_state::BackupOptions::default())
        .await
        .unwrap();
    let manifest = planted.join(sfd_state::BACKUP_MANIFEST_FILE);
    let mut m: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&manifest).unwrap()).unwrap();
    m["created_at"] = serde_json::json!("2999-12-31T00:00:00Z");
    std::fs::write(&manifest, serde_json::to_vec(&m).unwrap()).unwrap();
    let state = format!(
        "\n  backup: {{directory: {}, every: 1m, keep: 1}}",
        backups.display()
    );
    let cfg = write_config(dir.path(), "sfd.yaml", "data", &input, &state, "");
    let daemon = Daemon::start(&load(&cfg), DaemonOptions::new(clock()))
        .await
        .unwrap();
    let first = wait_for(
        Duration::from_secs(30),
        "a scheduled backup despite the planted future one",
        || async {
            daemon
                .health()
                .state_care
                .and_then(|c| c.backup)
                .and_then(|b| b.last_path)
        },
    )
    .await;
    daemon.stop().await.unwrap();
    assert!(first.is_dir(), "the real backup was not pruned");
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let o = sfd(&["backup", "create", "--config", p(&cfg)], None);
    assert_eq!(o.status.code(), Some(0), "{}", show(&o));
    let real: Vec<String> = std::fs::read_dir(&backups)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with("sfd-backup-") && !n.starts_with("sfd-backup-2999"))
        .collect();
    assert_eq!(real.len(), 1, "{real:?}");
    assert!(!first.exists(), "the older real backup is pruned (keep 1)");

    std::fs::set_permissions(&backups, std::fs::Permissions::from_mode(0o777)).unwrap();
    let daemon = Daemon::start(&load(&cfg), DaemonOptions::new(clock()))
        .await
        .unwrap();
    wait_for(
        Duration::from_secs(30),
        "a store.backup problem",
        || async {
            daemon
                .health()
                .problem_details
                .iter()
                .any(|p| p.kind == "store.backup" && p.message.contains("writable"))
                .then_some(())
        },
    )
    .await;
    daemon.stop().await.unwrap();
    let o = sfd(&["backup", "create", "--config", p(&cfg)], None);
    assert_eq!(o.status.code(), Some(1), "{}", show(&o));
    assert!(stderr(&o).contains("writable"), "{}", show(&o));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn backups_are_authenticated_with_the_audit_key() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("in.jsonl");
    append(&input, &records("m", 0..3));
    let anchors = dir.path().join("anchors/anchors.jsonl");
    std::fs::create_dir_all(dir.path().join("anchors")).unwrap();
    let state = keyed_state(dir.path(), &anchors);
    let keyed = write_config(dir.path(), "keyed.yaml", "data", &input, &state, GRANT);
    run_daemon_until(&load(&keyed), 3).await;
    std::fs::create_dir_all(dir.path().join("bk")).unwrap();

    let mac = dir.path().join("bk/mac");
    let o = sfd(
        &[
            "backup",
            "create",
            "--config",
            p(&keyed),
            "--output",
            p(&mac),
        ],
        None,
    );
    assert_eq!(o.status.code(), Some(0), "{}", show(&o));
    assert!(stdout(&o).contains("MAC'd under key k1"), "{}", show(&o));
    let o = sfd(&["backup", "verify", p(&mac), "--config", p(&keyed)], None);
    assert_eq!(o.status.code(), Some(0), "{}", show(&o));
    let out = stdout(&o);
    assert!(out.contains("authenticated: yes"), "{out}");
    assert!(
        out.contains(&format!(
            "tenant {TENANT}: 0 users (0 administrators, 0 enabled)"
        )),
        "{out}"
    );
    assert!(out.contains("configuration revisions"), "{out}");

    let resealed = dir.path().join("bk/resealed");
    std::fs::create_dir_all(&resealed).unwrap();
    for f in ["state.db", "manifest.json"] {
        std::fs::copy(mac.join(f), resealed.join(f)).unwrap();
    }
    let m = std::fs::read_to_string(resealed.join("manifest.json")).unwrap();
    let mut v: serde_json::Value = serde_json::from_str(&m).unwrap();
    v["created_at"] = serde_json::json!("2030-01-01T00:00:00Z");
    std::fs::write(resealed.join("manifest.json"), v.to_string()).unwrap();
    let o = sfd(
        &["backup", "verify", p(&resealed), "--config", p(&keyed)],
        None,
    );
    assert_eq!(o.status.code(), Some(1), "{}", show(&o));
    assert!(stdout(&o).contains("MAC does not verify"), "{}", show(&o));
    let o = sfd(&["backup", "verify", p(&resealed)], None);
    assert_eq!(o.status.code(), Some(0), "{}", show(&o));
    let out = stdout(&o);
    assert!(out.contains("NOT authenticated"), "{out}");
    assert!(
        out.contains("can add an administrator or a service token"),
        "says what an unkeyed backup does not protect: {out}"
    );

    let restored = write_config(dir.path(), "restored.yaml", "data2", &input, &state, GRANT);
    let o = sfd(
        &[
            "backup",
            "restore",
            p(&resealed),
            "--config",
            p(&restored),
            "--confirm",
            TENANT,
            "--allow-unauthenticated",
        ],
        None,
    );
    assert_eq!(o.status.code(), Some(1), "{}", show(&o));
    assert!(!dir.path().join("data2/state.db").exists());

    let plain_cfg = write_config(dir.path(), "plain.yaml", "data", &input, "", GRANT);
    let plain = dir.path().join("bk/plain");
    let o = sfd(
        &[
            "backup",
            "create",
            "--config",
            p(&plain_cfg),
            "--output",
            p(&plain),
        ],
        None,
    );
    assert_eq!(o.status.code(), Some(0), "{}", show(&o));
    let o = sfd(
        &[
            "backup",
            "restore",
            p(&plain),
            "--config",
            p(&restored),
            "--confirm",
            TENANT,
        ],
        None,
    );
    assert_eq!(o.status.code(), Some(1), "{}", show(&o));
    assert!(
        stdout(&o).contains("no manifest MAC") || stderr(&o).contains("no manifest MAC"),
        "{}",
        show(&o)
    );
    assert!(!dir.path().join("data2/state.db").exists());
    let o = sfd(
        &[
            "backup",
            "restore",
            p(&plain),
            "--config",
            p(&restored),
            "--confirm",
            TENANT,
            "--allow-unauthenticated",
        ],
        None,
    );
    assert_eq!(o.status.code(), Some(0), "{}", show(&o));
    assert!(stdout(&o).contains("NOT authenticated"), "{}", show(&o));

    let o = sfd(
        &[
            "backup",
            "restore",
            p(&mac),
            "--config",
            p(&restored),
            "--force",
            "--confirm",
            TENANT,
        ],
        None,
    );
    assert_eq!(o.status.code(), Some(0), "{}", show(&o));
    assert!(stdout(&o).contains("authenticated: yes"), "{}", show(&o));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn backfilled_history_is_kept_by_write_time_ageing() {
    use sfd_contracts::common::{EntityRef, TimeRange};
    use sfd_contracts::{
        Classification, DedupeKey, DetectorId, Entity, EntityId, EntityType, Observation,
        ObservationId, PackId, SchemaVersion, Severity, SignalType,
    };
    use sfd_state::{Entities, Observations};
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("in.jsonl");
    append(&input, "");
    let data = dir.path().join("data");
    std::fs::create_dir_all(&data).unwrap();
    let t = tenant();
    let old = seeded::day(2024, 3, 1);
    let store = sfd_state::Store::open(data.join("state.db"), clock())
        .await
        .unwrap();
    let host = EntityRef::new(
        EntityType::new("host").unwrap(),
        EntityId::new("backfilled").unwrap(),
    );
    let obs = Observation {
        schema_version: SchemaVersion::CURRENT,
        observation_id: ObservationId::new("obs_backfill").unwrap(),
        tenant_id: t.clone(),
        detector_id: DetectorId::new("det-a").unwrap(),
        detector_version: "1.0.0".into(),
        window: TimeRange::new(old, old + chrono::Duration::minutes(5)).unwrap(),
        entities: vec![host.clone()],
        signal_type: SignalType::new("net.volume").unwrap(),
        score: 0.75,
        score_calibrated: false,
        evidence_refs: vec![],
        dedupe_key: DedupeKey::new("k:backfill").unwrap(),
        created_at: old,
        observation_refs: vec![],
        join_confidence: None,
        expected_value: None,
        observed_value: None,
        threshold: None,
        severity: Some(Severity::Medium),
        pack_id: Some(PackId::new("net").unwrap()),
        classification: Classification::Internal,
        attributes: serde_json::Map::new(),
    };
    let entity = Entity {
        schema_version: SchemaVersion::CURRENT,
        tenant_id: t.clone(),
        entity_type: host.entity_type.clone(),
        id: host.id.clone(),
        aliases: vec![],
        attributes: serde_json::Map::new(),
        relationships: vec![],
        provenance: vec![],
        observation_refs: vec![],
        baselines: vec![],
        classification: Classification::Internal,
        first_seen: old,
        last_seen: old,
    };
    let mut tx = store.begin_write().await.unwrap();
    assert!(Observations::insert(&mut tx, &t, &obs).await.unwrap());
    Entities::upsert(&mut tx, &t, &entity).await.unwrap();
    tx.commit().await.unwrap();
    store.close().await;

    let present = |db: PathBuf| async move {
        let s = sfd_state::Store::open(&db, clock()).await.unwrap();
        let mut r = s.read().await.unwrap();
        let o = Observations::get(
            &mut r,
            &tenant(),
            &ObservationId::new("obs_backfill").unwrap(),
        )
        .await
        .unwrap()
        .is_some();
        drop(r);
        s.close().await;
        o
    };
    let run = |extra: &'static str| {
        let cfg = write_config(dir.path(), "sfd.yaml", "data", &input, "", extra);
        async move {
            let daemon = Daemon::start(&load(&cfg), DaemonOptions::new(clock()))
                .await
                .unwrap();
            wait_for(Duration::from_secs(30), "a retention run", || async {
                daemon.health().state_care.filter(|c| c.retention.runs >= 1)
            })
            .await;
            daemon.stop().await.unwrap();
        }
    };
    run("\nretention: {start_delay: 0s, every: 1h}").await;
    assert!(present(data.join("state.db")).await, "kept: stored today");
    run("\nretention: {start_delay: 0s, every: 1h, age_by: event_time}").await;
    assert!(
        !present(data.join("state.db")).await,
        "event-time ageing deletes the backfill"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn backup_verify_without_the_key_never_reads_as_authenticated() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("in.jsonl");
    append(&input, &records("m", 0..3));
    let anchors = dir.path().join("anchors/anchors.jsonl");
    std::fs::create_dir_all(dir.path().join("anchors")).unwrap();
    let state = keyed_state(dir.path(), &anchors);
    let keyed = write_config(dir.path(), "keyed.yaml", "data", &input, &state, GRANT);
    run_daemon_until(&load(&keyed), 3).await;
    std::fs::create_dir_all(dir.path().join("bk")).unwrap();
    let mac = dir.path().join("bk/mac");
    let o = sfd(
        &[
            "backup",
            "create",
            "--config",
            p(&keyed),
            "--output",
            p(&mac),
        ],
        None,
    );
    assert_eq!(o.status.code(), Some(0), "{}", show(&o));

    let o = sfd_with_config_env(&["backup", "verify", p(&mac)], None, Some(&keyed));
    assert_eq!(o.status.code(), Some(0), "{}", show(&o));
    let first = stdout(&o).lines().next().unwrap_or_default().to_owned();
    assert!(
        first.starts_with("backup consistent; signature verified (audit key k1)"),
        "the verdict is the first line: {}",
        show(&o)
    );

    if !std::path::Path::new("/etc/sfd/sfd.yaml").exists() {
        let o = sfd_with_config_env(&["backup", "verify", p(&mac)], None, None);
        assert_eq!(o.status.code(), Some(0), "{}", show(&o));
        let out = stdout(&o);
        assert!(
            out.starts_with("backup consistent; signature NOT checked"),
            "{out}"
        );
        assert!(
            !out.contains("backup OK"),
            "never reads as authenticated: {out}"
        );
        assert!(out.contains("--config"), "says how to check it: {out}");
    }

    // A keyed default configuration whose key cannot be read: exit 7, verdict NOT checked.
    std::fs::rename(
        dir.path().join("secrets/audit-key"),
        dir.path().join("audit-key.moved"),
    )
    .unwrap();
    let o = sfd_with_config_env(&["backup", "verify", p(&mac)], None, Some(&keyed));
    assert_eq!(o.status.code(), Some(7), "{}", show(&o));
    let out = stdout(&o);
    assert!(
        out.starts_with("backup consistent; signature NOT checked"),
        "{out}"
    );
    assert!(!out.contains("backup OK"), "{out}");
    // A default configuration that cannot be read: exit 7 as well.
    let missing = dir.path().join("no-such.yaml");
    let o = sfd_with_config_env(&["backup", "verify", p(&mac)], None, Some(&missing));
    assert_eq!(o.status.code(), Some(7), "{}", show(&o));
    let o = sfd_with_config_env(
        &["backup", "verify", p(&mac), "--no-verify-signature"],
        None,
        Some(&keyed),
    );
    assert_eq!(o.status.code(), Some(0), "{}", show(&o));
    assert!(
        stdout(&o).starts_with("backup consistent; signature NOT checked"),
        "{}",
        show(&o)
    );
}
