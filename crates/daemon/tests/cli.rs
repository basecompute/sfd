//! The `sfd` binary: exit codes and operator-facing messages.

mod common;

use std::path::Path;
use std::process::{Command, Output};

use common::*;

fn sfd(args: &[&str], config: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sfd"))
        .args(args)
        .arg("--config")
        .arg(config)
        .env("SFD_LOG", "warn")
        .output()
        .expect("run sfd")
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

#[test]
fn config_check_example_succeeds() {
    let example = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/sfd.example.yaml");
    let out = Command::new(env!("CARGO_BIN_EXE_sfd"))
        .args(["config", "check", "--config"])
        .arg(&example)
        .env("SFD_LOG", "warn")
        .env(
            "SFD_SECRET_LOCAL_WORKFLOW_SIGNING",
            "example-signing-secret-0123456789",
        )
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let stdout = text(&out.stdout);
    assert!(
        stdout.starts_with("checking the configuration file"),
        "{stdout}"
    );
    assert!(stdout.contains("configuration OK"), "{stdout}");
    assert!(
        stdout.contains("configured but not active in this build: response"),
        "{stdout}"
    );
}

#[test]
fn config_check_invalid_exits_3_with_every_problem() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = dir.path().join("sfd.yaml");
    write_file(
        &cfg,
        r#"
runtime: {tenant: Not-Valid}
state: {provider: sqlite, path: ./state.db}
stream: {provider: in-process}
sources:
  - id: hook
    type: http
    listen: 0.0.0.0:9000
    authentication: none
    mapping: {kind: a.b, event_time: {field: ts}}
"#,
    );
    let out = sfd(&["config", "check"], &cfg);
    assert_eq!(out.status.code(), Some(3));
    let stderr = text(&out.stderr);
    assert!(stderr.contains("configuration is invalid"), "{stderr}");
    assert!(stderr.contains("runtime.tenant"), "{stderr}");
    assert!(stderr.contains("not a loopback address"), "{stderr}");
    assert!(out.stdout.is_empty());

    let out = sfd(&["run"], &cfg);
    assert_eq!(out.status.code(), Some(3));
    assert!(!dir.path().join("state.db").exists());
}

#[test]
fn config_check_syntax_error_exits_3_with_location() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = dir.path().join("sfd.yaml");
    write_file(&cfg, "runtime:\n  tenant: [unclosed\n");
    let out = sfd(&["config", "check"], &cfg);
    assert_eq!(out.status.code(), Some(3));
    assert!(text(&out.stderr).contains("line"), "{}", text(&out.stderr));
}

#[test]
fn missing_config_file_exits_1() {
    let out = sfd(&["config", "check"], Path::new("/nonexistent/sfd.yaml"));
    assert_eq!(out.status.code(), Some(1));
    assert!(text(&out.stderr).contains("cannot read configuration file"));
}

#[test]
fn usage_error_exits_2() {
    let out = Command::new(env!("CARGO_BIN_EXE_sfd"))
        .args(["frobnicate"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn audit_verify_reports_intact_and_broken_chains() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = dir.path().join("sfd.yaml");
    write_file(
        &cfg,
        &format!(
            "runtime: {{tenant: {TENANT}}}\nstate: {{provider: sqlite, path: ./data/state.db}}\nstream: {{provider: in-process}}\n"
        ),
    );
    let out = sfd(&["audit", "verify"], &cfg);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        text(&out.stderr).contains("no state database"),
        "{}",
        text(&out.stderr)
    );

    let loaded = sfd_daemon::config::load(&cfg).unwrap();
    let d = sfd_daemon::Daemon::start(&loaded, sfd_daemon::DaemonOptions::new(clock()))
        .await
        .unwrap();
    d.stop().await.unwrap();
    let out = sfd(&["audit", "verify"], &cfg);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let stdout = text(&out.stdout);
    assert!(stdout.contains("audit chain intact"), "{stdout}");
    assert!(stdout.contains("1 records"), "{stdout}");
    assert!(
        stdout.contains("current configuration revision: 1"),
        "{stdout}"
    );

    let db = loaded.config.state.path.clone();
    let tampered = Command::new("sqlite3")
        .arg(&db)
        .arg("DROP TRIGGER audit_log_no_update; UPDATE audit_log SET actor = 'mallory' WHERE seq = 1;")
        .output();
    match tampered {
        Err(_) => loud("SKIPPED cli::audit_verify tamper case: sqlite3 shell not available"),
        Ok(o) => {
            assert!(o.status.success(), "tampering failed: {}", text(&o.stderr));
            let out = sfd(&["audit", "verify"], &cfg);
            assert_eq!(out.status.code(), Some(4), "{}", text(&out.stdout));
            let stdout = text(&out.stdout);
            assert!(stdout.contains("audit chain BROKEN"), "{stdout}");
            assert!(stdout.contains("seq 1"), "{stdout}");
        }
    }
}

#[test]
fn config_check_shows_sinks_packs_and_coverage() {
    let example = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/sfd.example.yaml");
    let out = Command::new(env!("CARGO_BIN_EXE_sfd"))
        .args(["config", "check", "--config"])
        .arg(&example)
        .env("SFD_LOG", "warn")
        .env(
            "SFD_SECRET_LOCAL_WORKFLOW_SIGNING",
            "example-signing-secret-0123456789",
        )
        .output()
        .unwrap();
    let stdout = text(&out.stdout);
    assert_eq!(out.status.code(), Some(0), "{}{stdout}", text(&out.stderr));
    assert!(
        stdout.contains("local-workflow: webhook http://127.0.0.1:9000"),
        "{stdout}"
    );
    assert!(
        stdout.contains("stays inside the trust boundary"),
        "{stdout}"
    );
    assert!(stdout.contains("routing: min_severity Medium"), "{stdout}");
    assert!(
        stdout.contains("network-security 0.1.0 [enabled] content hash sha256:"),
        "{stdout}"
    );
    assert!(
        stdout.contains("compute-infrastructure [installed, not enabled: not opened at run time]"),
        "{stdout}"
    );
    assert!(stdout.contains("install-time coverage:"), "{stdout}");
    assert!(
        stdout.contains("missing required kinds: dns.query"),
        "{stdout}"
    );
    assert!(
        stdout.contains("network-security -> webhook: sink_not_configured"),
        "{stdout}"
    );
    assert!(
        !stdout.contains("example-signing-secret"),
        "secret value leaked"
    );

    let out = Command::new(env!("CARGO_BIN_EXE_sfd"))
        .args(["config", "check", "--config"])
        .arg(&example)
        .env("SFD_LOG", "warn")
        .env_remove("SFD_SECRET_LOCAL_WORKFLOW_SIGNING")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(3));
    assert!(text(&out.stderr).contains("secret://local-workflow-signing"));
}

fn packs_config(dir: &Path, packs_dir: &Path, enabled: &str) -> std::path::PathBuf {
    let cfg = dir.join("sfd.yaml");
    write_file(
        &cfg,
        &format!(
            "runtime: {{tenant: {TENANT}}}\nstate: {{provider: sqlite, path: ./data/state.db}}\nstream: {{provider: in-process}}\npacks:\n  directory: {}\n  enabled: [{enabled}]\n",
            packs_dir.display()
        ),
    );
    cfg
}

#[test]
fn unknown_or_incompatible_enabled_pack_fails_config_check() {
    let dir = tempfile::tempdir().unwrap();
    let packs = fixtures::packs_dir();
    let cfg = packs_config(dir.path(), &packs, "{id: no-such-pack}");
    let out = sfd(&["config", "check"], &cfg);
    assert_eq!(out.status.code(), Some(3));
    let e = text(&out.stderr);
    assert!(
        e.contains("pack \"no-such-pack\" is enabled but not installed"),
        "{e}"
    );
    assert!(
        e.contains("network-security"),
        "lists what is installed: {e}"
    );
    let out = sfd(&["packs", "list"], &cfg);
    assert_eq!(out.status.code(), Some(3));

    // A copy of network-security that requires another runtime contract.
    let local = dir.path().join("packs");
    copy_dir(
        &packs.join("network-security"),
        &local.join("network-security"),
    );
    let manifest = local.join("network-security/manifest.yaml");
    let m = std::fs::read_to_string(&manifest).unwrap();
    let changed: String = m
        .lines()
        .map(|l| {
            if l.starts_with("runtime_contract:") {
                "runtime_contract: '99.x'".to_owned()
            } else {
                l.to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join("\n");
    std::fs::write(&manifest, changed + "\n").unwrap();
    let cfg = packs_config(dir.path(), &local, "{id: network-security}");
    let out = sfd(&["config", "check"], &cfg);
    let e = text(&out.stderr);
    assert_eq!(out.status.code(), Some(3), "{e}");
    assert!(e.contains("network-security"), "{e}");
    assert!(e.contains("99"), "names the incompatible contract: {e}");
    // Installed but not enabled: never opened at run time, so not even a warning; `sfd packs check`
    // still reads it.
    let cfg = packs_config(dir.path(), &local, "");
    let out = sfd(&["config", "check"], &cfg);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert!(
        !text(&out.stdout).contains("failed to load")
            && text(&out.stdout).contains("network-security [installed, not enabled"),
        "{}",
        text(&out.stdout)
    );
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap().flatten() {
        let p = e.path();
        if p.is_dir() {
            copy_dir(&p, &to.join(e.file_name()));
        } else {
            std::fs::copy(&p, to.join(e.file_name())).unwrap();
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_broken_fixture_does_not_stop_a_start_and_packs_check_reports_it() {
    let dir = tempfile::tempdir().unwrap();
    let packs = dir.path().join("packs");
    copy_dir(
        &common::fixtures::packs_dir().join("network-security"),
        &packs.join("network-security"),
    );
    let fixture = packs.join("network-security/fixtures/dns-tunnel.dns.jsonl");
    assert!(fixture.is_file(), "the fixture this test removes exists");
    std::fs::remove_file(&fixture).unwrap();
    let cfg = dir.path().join("sfd.yaml");
    write_file(
        &cfg,
        &format!(
            r#"
runtime: {{tenant: {TENANT}, health_log_interval: 1h}}
state: {{provider: sqlite, path: ./data/state.db, durability: normal}}
stream: {{provider: in-process}}
packs:
  directory: {}
  enabled: [{{id: network-security}}]
"#,
            packs.display()
        ),
    );
    let loaded = sfd_daemon::config::load(&cfg).expect("the configuration loads");
    let daemon = sfd_daemon::Daemon::start(&loaded, sfd_daemon::DaemonOptions::new(clock()))
        .await
        .expect("the daemon starts although a fixture is missing");
    assert!(
        daemon
            .health()
            .packs
            .iter()
            .any(|p| p.id == "network-security" && p.enabled),
        "the pack is enabled"
    );
    daemon.stop().await.expect("clean stop");

    let out = sfd(&["packs", "check"], &cfg);
    let stdout = text(&out.stdout);
    assert_eq!(
        out.status.code(),
        Some(3),
        "{stdout}\n{}",
        text(&out.stderr)
    );
    assert!(stdout.contains("FAILED"), "{stdout}");
    assert!(stdout.contains("network-security"), "{stdout}");
    let out = sfd(&["config", "check", "--offline"], &cfg);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
}

#[test]
fn config_check_names_missing_deployment_grants() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = dir.path().join("sfd.yaml");
    let base = format!(
        r#"
runtime: {{tenant: {TENANT}}}
state: {{provider: sqlite, path: ./data/state.db}}
stream: {{provider: in-process}}
packs:
  directory: {}
  enabled: [{{id: compute-infrastructure}}, {{id: network-security}}]
egress:
  allow: [{{host: 127.0.0.1, ports: [8453], class: loopback}}]
inference:
  providers:
    local: {{type: superfluid, endpoint: "http://127.0.0.1:8453", trust_zone: local, enabled: true}}
  roles:
    investigator: {{primary: {{provider: local, model: small}}, requires: [generation, structured-output]}}
"#,
        common::fixtures::packs_dir().display()
    );
    write_file(
        &cfg,
        &format!("{base}investigations:\n  pack_roles: {{network-security: [investigator]}}\n"),
    );
    let out = sfd(&["config", "check", "--file", "--offline"], &cfg);
    let stdout = text(&out.stdout);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert!(stdout.contains("deployment grants"), "{stdout}");
    // network-security: granted explicitly; sfd served by the built-in provider.
    assert!(
        stdout.contains("pack network-security: role investigator: granted; evidence sfd: served"),
        "{stdout}"
    );
    assert!(
        stdout.contains(
            "pack compute-infrastructure: inference role `investigator` not granted to the pack"
        ),
        "{stdout}"
    );
    assert!(
        stdout.contains("pack compute-infrastructure: evidence scope `metrics`"),
        "{stdout}"
    );
    assert!(
        stdout.contains(
            "INVESTIGATOR UNRESOLVED: pack compute-infrastructure investigator compute-performance-investigation does not resolve"
        ),
        "{stdout}"
    );
    assert!(
        !stdout.contains("INVESTIGATOR UNRESOLVED: pack network-security"),
        "{stdout}"
    );
    write_file(&cfg, &base);
    let out = sfd(&["config", "check", "--file", "--offline"], &cfg);
    let stdout = text(&out.stdout);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert!(
        !stdout.contains("inference role `investigator` not granted"),
        "{stdout}"
    );
    assert!(
        stdout.contains(
            "evidence scope `metrics` not granted to the pack by `investigations.pack_scopes`"
        ),
        "{stdout}"
    );
    assert!(
        stdout.contains("pack compute-infrastructure: role investigator: granted"),
        "{stdout}"
    );
}

#[test]
fn production_example_passes_config_check() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../deploy/config/sfd.production.example.yaml");
    let Ok(text) = std::fs::read_to_string(&src) else {
        println!("SKIPPED: {} not present", src.display());
        return;
    };
    let root = tempfile::tempdir().unwrap();
    let r = root.path();
    let at = |p: &str| r.join(p.trim_start_matches('/'));
    for d in [
        "var/lib/sfd",
        "var/lib/sfd-backups",
        "var/lib/sfd-anchors",
        "etc/sfd/secrets",
        "etc/sfd/tls",
        "usr/local/bin",
    ] {
        std::fs::create_dir_all(at(d)).unwrap();
    }
    write_file(
        &at("etc/sfd/secrets/audit-key"),
        "0123456789abcdef0123456789abcdef0123\n",
    );
    write_file(
        &at("etc/sfd/secrets/findings-webhook-signing"),
        "production-example-signing-secret-0123\n",
    );
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec!["sfd.example.internal".to_owned()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    write_file(&at("etc/sfd/tls/cert.pem"), &cert.pem());
    write_file(&at("etc/sfd/tls/key.pem"), &key.serialize_pem());
    let nats = nats_binary().unwrap_or_else(|| at("usr/local/bin/nats-server"));
    let mut text = text.replace("tenant: CHANGE-ME", &format!("tenant: {TENANT}"));
    for p in [
        "/var/lib/sfd-backups",
        "/var/lib/sfd-anchors",
        "/var/lib/sfd/",
        "/etc/sfd/",
    ] {
        text = text.replace(p, &format!("{}/", at(p).display()).replace("//", "/"));
    }
    text = text
        .replace("/usr/local/bin/nats-server", &nats.display().to_string())
        .replace(
            "/usr/share/sfd/packs",
            &common::fixtures::packs_dir().display().to_string(),
        );
    let cfg = at("etc/sfd/sfd.yaml");
    write_file(&cfg, &text);
    let out = sfd(&["config", "check", "--file", "--offline"], &cfg);
    let stdout = text_of(&out.stdout);
    assert_eq!(
        out.status.code(),
        Some(0),
        "deploy/config/sfd.production.example.yaml fails `config check`:\nstderr:\n{}\nstdout:\n{stdout}",
        text_of(&out.stderr)
    );
    assert!(stdout.contains("configuration OK"), "{stdout}");
    assert!(!stdout.contains("SECRET GRANTS MISSING"), "{stdout}");
}

fn text_of(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

#[test]
fn cli_commands_create_private_files_under_a_permissive_umask() {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let cfg = dir.path().join("sfd.yaml");
    write_file(
        &cfg,
        &format!(
            "runtime: {{tenant: {TENANT}}}\nstate: {{provider: sqlite, path: ./data/state.db}}\nstream: {{provider: in-process}}\nweb: {{enabled: true, password: {{memory_kib: 19456, iterations: 2, parallelism: 1}}}}\n"
        ),
    );
    let mut child = Command::new("/bin/sh")
        .arg("-c")
        .arg("umask 022; exec \"$0\" \"$@\"")
        .arg(env!("CARGO_BIN_EXE_sfd"))
        .args(["users", "create-admin", "--username", "admin", "--config"])
        .arg(&cfg)
        .env("SFD_LOG", "warn")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"correct horse battery staple\n")
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&dir.path().join("data")), 0o700, "data directory");
    assert_eq!(
        mode(&dir.path().join("data/state.db")),
        0o600,
        "state database"
    );
}
